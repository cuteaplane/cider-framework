// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B3 (machine) verification tests.
//
// Verifies:
//   1. Exact 4 KiB Commpage mapping at 0x00007FFFFFE00000 via
//      MAP_FIXED_NOREPLACE, read-only protection, and conflict safety.
//   2. Published XNU layout fields: signature, version, page shift, cache line,
//      CPU counts, memory, CPUFAMILY, CPUID capability bits and timebase.
//   3. CPUID capability agreement across Commpage, MachineInfo and sysctl.
//   4. Calibrated TSC timebase agreement with CLOCK_MONOTONIC_RAW.
//   5. Strict monotonicity of concurrent two-thread clock reads, including the
//      CLOCK_MONOTONIC_RAW fallback path.
//   6. Unmap releases the host mapping and re-install restores it.

#include <cpuid.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "api/cpu.h"
#include "arch/x86_64/machine/commpage.h"
#include "arch/x86_64/machine/sysctl.h"

namespace {

namespace machine = cider::arch::x86_64::machine;

__extension__ typedef unsigned __int128 u128;

struct MapRange {
  uint64_t start = 0;
  uint64_t end = 0;
  std::string perms;
};

bool find_mapping(uint64_t address, MapRange& out) {
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return false;
  }
  char line[512] = {};
  bool found = false;
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long start = 0;
    unsigned long long end = 0;
    char perms[16] = {};
    if (std::sscanf(line, "%llx-%llx %15s", &start, &end, perms) != 3) {
      continue;
    }
    if (address >= static_cast<uint64_t>(start) &&
        address < static_cast<uint64_t>(end)) {
      out.start = static_cast<uint64_t>(start);
      out.end = static_cast<uint64_t>(end);
      out.perms = perms;
      found = true;
      break;
    }
  }
  std::fclose(maps);
  return found;
}

bool any_mapping_overlaps(uint64_t start, uint64_t end) {
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return true;
  }
  char line[512] = {};
  bool overlaps = false;
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long map_start = 0;
    unsigned long long map_end = 0;
    if (std::sscanf(line, "%llx-%llx", &map_start, &map_end) != 2) {
      continue;
    }
    if (static_cast<uint64_t>(map_end) <= start ||
        static_cast<uint64_t>(map_start) >= end) {
      continue;
    }
    overlaps = true;
    break;
  }
  std::fclose(maps);
  return overlaps;
}

template <typename T>
T read_commpage(const uint8_t* page, uint32_t offset) {
  T value{};
  std::memcpy(&value, page + offset, sizeof(value));
  return value;
}

struct TestCpuid {
  bool leaf1_ok = false;
  bool leaf7_ok = false;
  bool ext1_ok = false;
  bool ext7_ok = false;
  bool osxsave = false;
  uint32_t leaf1_eax = 0;
  uint32_t leaf1_ecx = 0;
  uint32_t leaf1_edx = 0;
  uint32_t leaf7_ebx = 0;
  uint32_t leaf7_ecx = 0;
  uint32_t ext1_edx = 0;
  uint32_t ext7_edx = 0;
  uint64_t xcr0 = 0;
};

uint64_t read_xcr0_test() {
  uint32_t lo = 0;
  uint32_t hi = 0;
  __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0) : "memory");
  return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

TestCpuid read_test_cpuid() {
  TestCpuid out{};
  unsigned int eax = 0;
  unsigned int ebx = 0;
  unsigned int ecx = 0;
  unsigned int edx = 0;

  if (__get_cpuid_count(1, 0, &eax, &ebx, &ecx, &edx) != 0) {
    out.leaf1_ok = true;
    out.leaf1_eax = static_cast<uint32_t>(eax);
    out.leaf1_ecx = static_cast<uint32_t>(ecx);
    out.leaf1_edx = static_cast<uint32_t>(edx);
    out.osxsave = (out.leaf1_ecx & (1u << 27)) != 0;
    if (out.osxsave) {
      out.xcr0 = read_xcr0_test();
    }
  }
  eax = ebx = ecx = edx = 0;
  if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) != 0) {
    out.leaf7_ok = true;
    out.leaf7_ebx = static_cast<uint32_t>(ebx);
    out.leaf7_ecx = static_cast<uint32_t>(ecx);
  }
  eax = ebx = ecx = edx = 0;
  if (__get_cpuid_count(0x80000001u, 0, &eax, &ebx, &ecx, &edx) != 0) {
    out.ext1_ok = true;
    out.ext1_edx = static_cast<uint32_t>(edx);
  }
  eax = ebx = ecx = edx = 0;
  if (__get_cpuid_count(0x80000007u, 0, &eax, &ebx, &ecx, &edx) != 0) {
    out.ext7_ok = true;
    out.ext7_edx = static_cast<uint32_t>(edx);
  }
  return out;
}

bool sysctl_equal(const machine::SysctlValue& lhs,
                  const machine::SysctlValue& rhs) {
  if (lhs.type != rhs.type || lhs.size != rhs.size) {
    return false;
  }
  if (lhs.type == machine::SysctlType::string) {
    return lhs.str != nullptr && rhs.str != nullptr &&
           std::strcmp(lhs.str, rhs.str) == 0;
  }
  return lhs.data() != nullptr && rhs.data() != nullptr &&
         std::memcmp(lhs.data(), rhs.data(), lhs.size) == 0;
}

bool run_clock_threads(machine::MonotonicClock& clock, const char* label,
                       int& failures) {
  constexpr int kThreads = 2;
  constexpr size_t kIterations = 100000;
  std::array<std::vector<uint64_t>, kThreads> values;
  for (auto& thread_values : values) {
    thread_values.resize(kIterations);
  }

  std::atomic<int> ready{0};
  std::atomic<bool> start{false};
  auto worker = [&](int id) {
    ready.fetch_add(1, std::memory_order_release);
    while (!start.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
    auto& out = values[static_cast<size_t>(id)];
    for (size_t i = 0; i < kIterations; ++i) {
      out[i] = clock.now_ns();
    }
  };

  std::thread t0(worker, 0);
  std::thread t1(worker, 1);
  while (ready.load(std::memory_order_acquire) < kThreads) {
    std::this_thread::yield();
  }
  start.store(true, std::memory_order_release);
  t0.join();
  t1.join();

  bool per_thread_strict = true;
  for (const auto& thread_values : values) {
    for (size_t i = 1; i < thread_values.size(); ++i) {
      if (thread_values[i] <= thread_values[i - 1]) {
        per_thread_strict = false;
        break;
      }
    }
    if (!per_thread_strict) {
      break;
    }
  }

  std::vector<uint64_t> all;
  all.reserve(kThreads * kIterations);
  all.insert(all.end(), values[0].begin(), values[0].end());
  all.insert(all.end(), values[1].begin(), values[1].end());
  const uint64_t min_value = *std::min_element(all.begin(), all.end());
  const uint64_t max_value = *std::max_element(all.begin(), all.end());
  std::sort(all.begin(), all.end());
  bool globally_unique = true;
  for (size_t i = 1; i < all.size(); ++i) {
    if (all[i] <= all[i - 1]) {
      globally_unique = false;
      break;
    }
  }

  const bool ok = per_thread_strict && globally_unique && min_value > 0;
  std::printf(
      "%s %s (samples=%zu min=%" PRIu64 " max=%" PRIu64 " span_ns=%" PRIu64
      ")\n",
      ok ? "PASS:" : "FAIL:", label, all.size(), min_value, max_value,
      max_value - min_value);
  if (!ok) {
    ++failures;
  }
  return ok;
}

}  // namespace

int main() {
  std::setvbuf(stdout, nullptr, _IOLBF, 0);
  std::printf(
      "=== Cider B3: x86_64 Commpage, clock calibration and sysctl ===\n");
  int failures = 0;
  auto check = [&](bool condition, const char* label) {
    std::printf("%s %s\n", condition ? "PASS:" : "FAIL:", label);
    if (!condition) {
      ++failures;
    }
    return condition;
  };

  // ---------------- 1. Initial state and address-conflict handling --------
  check(!machine::commpage_mapped(), "commpage initially unmapped");
  check(machine::commpage_base() == nullptr,
        "commpage_base() is null before install");
  check(!any_mapping_overlaps(machine::kCommpageBase,
                              machine::kCommpageBase +
                                  machine::kCommpageSize),
        "0x7FFFFFE00000 is free before install");

  void* const sentinel =
      ::mmap(reinterpret_cast<void*>(machine::kCommpageBase),
             machine::kCommpageSize, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  const bool sentinel_ok =
      sentinel == reinterpret_cast<void*>(machine::kCommpageBase);
  check(sentinel_ok, "pre-place sentinel page at 0x7FFFFFE00000");
  if (sentinel_ok) {
    std::array<uint8_t, 32> sentinel_pattern{};
    for (size_t i = 0; i < sentinel_pattern.size(); ++i) {
      sentinel_pattern[i] = static_cast<uint8_t>(0xA0u + i);
    }
    std::memcpy(sentinel, sentinel_pattern.data(), sentinel_pattern.size());

    machine::CommpageError conflict_error{};
    const machine::CommpageStatus conflict_status =
        machine::install_commpage(&conflict_error);
    check(conflict_status == machine::CommpageStatus::address_conflict &&
              conflict_error.status ==
                  machine::CommpageStatus::address_conflict &&
              conflict_error.host_errno == EEXIST,
          "install_commpage rejects occupied address via MAP_FIXED_NOREPLACE");

    std::array<uint8_t, 32> sentinel_readback{};
    std::memcpy(sentinel_readback.data(), sentinel, sentinel_readback.size());
    check(sentinel_readback == sentinel_pattern,
          "pre-existing sentinel page is byte-for-byte untouched");
    check(!machine::commpage_mapped(),
          "commpage remains unmapped after address conflict");
    ::munmap(sentinel, machine::kCommpageSize);
  } else {
    if (sentinel != MAP_FAILED) {
      ::munmap(sentinel, machine::kCommpageSize);
    }
  }

  // ---------------- 2. Install and verify read-only mapping ----------------
  machine::CommpageError install_error{};
  const machine::CommpageStatus install_status =
      machine::install_commpage(&install_error);
  check(install_status == machine::CommpageStatus::ok &&
            install_error.status == machine::CommpageStatus::ok &&
            install_error.host_errno == 0,
        "install_commpage succeeds at 0x7FFFFFE00000");
  check(machine::commpage_mapped(), "commpage_mapped() is true after install");
  const uint8_t* const page = machine::commpage_base();
  check(page == reinterpret_cast<const uint8_t*>(machine::kCommpageBase),
        "commpage_base() == 0x7FFFFFE00000");
  if (page == nullptr ||
      page != reinterpret_cast<const uint8_t*>(machine::kCommpageBase)) {
    return 1;
  }

  machine::CommpageError again_error{};
  check(machine::install_commpage(&again_error) ==
            machine::CommpageStatus::ok &&
            again_error.status == machine::CommpageStatus::ok &&
            machine::commpage_mapped(),
        "second install_commpage is idempotent");

  MapRange map_range{};
  const bool mapped_exact =
      find_mapping(machine::kCommpageBase, map_range) &&
      map_range.start == machine::kCommpageBase &&
      map_range.end == machine::kCommpageBase + machine::kCommpageSize;
  check(mapped_exact, "host mapping is exactly 4 KiB at 0x7FFFFFE00000");
  check(mapped_exact && map_range.perms.size() >= 3 &&
            map_range.perms[0] == 'r' && map_range.perms[1] == '-' &&
            map_range.perms[2] == '-',
        "host mapping permissions are read-only (r--)");

  {
    const pid_t child = ::fork();
    bool child_faulted = false;
    if (child == 0) {
      volatile uint8_t* const writable = const_cast<volatile uint8_t*>(page);
      *writable = 0x5A;
      ::_exit(0);
    } else if (child > 0) {
      int child_status = 0;
      if (::waitpid(child, &child_status, 0) == child) {
        child_faulted =
            WIFSIGNALED(child_status) && WTERMSIG(child_status) == SIGSEGV;
      }
    }
    check(child_faulted,
          "write to Commpage raises SIGSEGV (read-only enforced)");
  }

  // ---------------- 3. Commpage fields and CPUID agreement -----------------
  char signature[16] = {};
  std::memcpy(signature, page + machine::kOffsetSignature, sizeof(signature));
  check(std::memcmp(signature, "commpage 64-bit", 15) == 0 &&
            signature[15] == '\0',
        "signature is \"commpage 64-bit\" NUL-padded to 16 bytes");

  const uint16_t version =
      read_commpage<uint16_t>(page, machine::kOffsetVersion);
  check(version == 14 && version == machine::kCommpageVersion,
        "CommPage version == 14");

  const uint64_t caps64 =
      read_commpage<uint64_t>(page, machine::kOffsetCpuCapabilities64);
  const uint32_t caps32 =
      read_commpage<uint32_t>(page, machine::kOffsetCpuCapabilities);
  check(caps32 == static_cast<uint32_t>(caps64) && caps32 != 0,
        "32-bit CPU capabilities field equals low 32 bits of 64-bit field");

  const TestCpuid cpu = read_test_cpuid();
  const bool ymm_ok =
      cpu.osxsave && (cpu.xcr0 & 0x6u) == 0x6u;
  const bool zmm_ok = ymm_ok && (cpu.xcr0 & 0xE0u) == 0xE0u;
  auto b1c = [&](unsigned bit) {
    return cpu.leaf1_ok && (cpu.leaf1_ecx & (1u << bit)) != 0;
  };
  auto b1d = [&](unsigned bit) {
    return cpu.leaf1_ok && (cpu.leaf1_edx & (1u << bit)) != 0;
  };
  auto b7b = [&](unsigned bit) {
    return cpu.leaf7_ok && (cpu.leaf7_ebx & (1u << bit)) != 0;
  };
  auto b7c = [&](unsigned bit) {
    return cpu.leaf7_ok && (cpu.leaf7_ecx & (1u << bit)) != 0;
  };
  auto e1d = [&](unsigned bit) {
    return cpu.ext1_ok && (cpu.ext1_edx & (1u << bit)) != 0;
  };
  auto e7d = [&](unsigned bit) {
    return cpu.ext7_ok && (cpu.ext7_edx & (1u << bit)) != 0;
  };

  std::printf(
      "INFO: CPUID MMX=%d SSE=%d SSE2=%d SSE3=%d SSSE3=%d SSE4.1=%d "
      "SSE4.2=%d AES=%d AVX=%d AVX2=%d FMA=%d RDTSCP=%d invariant_tsc=%d\n",
      b1d(23) ? 1 : 0, b1d(25) ? 1 : 0, b1d(26) ? 1 : 0, b1c(0) ? 1 : 0,
      b1c(9) ? 1 : 0, b1c(19) ? 1 : 0, b1c(20) ? 1 : 0, b1c(25) ? 1 : 0,
      (b1c(28) && ymm_ok) ? 1 : 0, (b7b(5) && ymm_ok) ? 1 : 0,
      (b1c(12) && ymm_ok) ? 1 : 0, e1d(27) ? 1 : 0, e7d(8) ? 1 : 0);
  std::printf("INFO: CommPage capabilities64=0x%016" PRIx64
              " capabilities32=0x%08x\n",
              caps64, caps32);

  bool bit_checks_ok = true;
  auto expect_comm_bit = [&](const char* name, uint64_t bit, bool expected) {
    const bool actual = (caps64 & bit) != 0;
    if (actual != expected) {
      std::printf("FAIL: commpage bit %s actual=%d expected=%d\n", name,
                  actual ? 1 : 0, expected ? 1 : 0);
      bit_checks_ok = false;
    }
  };
  expect_comm_bit("MMX", machine::kCommCapHasMMX, b1d(23));
  expect_comm_bit("SSE", machine::kCommCapHasSSE, b1d(25));
  expect_comm_bit("SSE2", machine::kCommCapHasSSE2, b1d(26));
  expect_comm_bit("SSE3", machine::kCommCapHasSSE3, b1c(0));
  expect_comm_bit("SSSE3", machine::kCommCapHasSupplementalSSE3, b1c(9));
  expect_comm_bit("SSE4.1", machine::kCommCapHasSSE4_1, b1c(19));
  expect_comm_bit("SSE4.2", machine::kCommCapHasSSE4_2, b1c(20));
  expect_comm_bit("AES", machine::kCommCapHasAES, b1c(25));
  expect_comm_bit("AVX", machine::kCommCapHasAVX1_0, b1c(28) && ymm_ok);
  expect_comm_bit("AVX2", machine::kCommCapHasAVX2_0, b7b(5) && ymm_ok);
  expect_comm_bit("FMA", machine::kCommCapHasFMA, b1c(12) && ymm_ok);
  expect_comm_bit("F16C", machine::kCommCapHasF16C, b1c(29));
  expect_comm_bit("RDRAND", machine::kCommCapHasRDRAND, b1c(30));
  expect_comm_bit("BMI1", machine::kCommCapHasBMI1, b7b(3));
  expect_comm_bit("BMI2", machine::kCommCapHasBMI2, b7b(8));
  expect_comm_bit("ENFSTRG", machine::kCommCapHasENFSTRG, b7b(9));
  expect_comm_bit("ADX", machine::kCommCapHasADX, b7b(19));
  expect_comm_bit("RDSEED", machine::kCommCapHasRDSEED, b7b(18));
  expect_comm_bit("64Bit", machine::kCommCap64Bit, e1d(29));
  expect_comm_bit("AVX512F", machine::kCommCapHasAVX512F,
                  b7b(16) && zmm_ok);
  check(bit_checks_ok,
        "required CommPage capability bits match independent host CPUID");

  const long logical_long = sysconf(_SC_NPROCESSORS_CONF);
  const uint32_t logical_cpus =
      logical_long > 0 && logical_long <= 255
          ? static_cast<uint32_t>(logical_long)
          : 1u;
  const long cache_line_long = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
  const uint32_t cache_line =
      cache_line_long > 0 ? static_cast<uint32_t>(cache_line_long) : 64u;

  uint64_t expected_caps = 0;
  if (b1d(23)) expected_caps |= machine::kCommCapHasMMX;
  if (b1d(25)) expected_caps |= machine::kCommCapHasSSE;
  if (b1d(26)) expected_caps |= machine::kCommCapHasSSE2;
  if (b1c(0)) expected_caps |= machine::kCommCapHasSSE3;
  if (cache_line == 32) {
    expected_caps |= machine::kCommCapCache32;
  } else if (cache_line == 64) {
    expected_caps |= machine::kCommCapCache64;
  } else if (cache_line == 128) {
    expected_caps |= machine::kCommCapCache128;
  }
  expected_caps |= machine::kCommCapFastThreadLocalStorage;
  if (b1c(9)) expected_caps |= machine::kCommCapHasSupplementalSSE3;
  if (e1d(29)) expected_caps |= machine::kCommCap64Bit;
  if (b1c(19)) expected_caps |= machine::kCommCapHasSSE4_1;
  if (b1c(20)) expected_caps |= machine::kCommCapHasSSE4_2;
  if (b1c(25)) expected_caps |= machine::kCommCapHasAES;
  if (logical_cpus == 1) expected_caps |= machine::kCommCapUP;
  expected_caps |= static_cast<uint64_t>(logical_cpus & 0xFFu)
                   << machine::kCommCapNumCpusShift;
  if (b1c(28) && ymm_ok) expected_caps |= machine::kCommCapHasAVX1_0;
  if (b1c(30)) expected_caps |= machine::kCommCapHasRDRAND;
  if (b1c(29)) expected_caps |= machine::kCommCapHasF16C;
  if (b7b(9)) expected_caps |= machine::kCommCapHasENFSTRG;
  if (b1c(12) && ymm_ok) expected_caps |= machine::kCommCapHasFMA;
  if (b7b(5) && ymm_ok) expected_caps |= machine::kCommCapHasAVX2_0;
  if (b7b(3)) expected_caps |= machine::kCommCapHasBMI1;
  if (b7b(8)) expected_caps |= machine::kCommCapHasBMI2;
  if (b7b(11)) expected_caps |= machine::kCommCapHasRTM;
  if (b7b(4)) expected_caps |= machine::kCommCapHasHLE;
  if (b7b(19)) expected_caps |= machine::kCommCapHasADX;
  if (b7b(18)) expected_caps |= machine::kCommCapHasRDSEED;
  if (b7b(14)) expected_caps |= machine::kCommCapHasMPX;
  if (b7b(2)) expected_caps |= machine::kCommCapHasSGX;
  if (b7b(16) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512F;
  if (b7b(28) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512CD;
  if (b7b(17) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512DQ;
  if (b7b(30) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512BW;
  if (b7b(21) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512IFMA;
  if (b7c(1) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512VBMI;
  if (b7b(31) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512VL;
  if (b7c(9) && zmm_ok) expected_caps |= machine::kCommCapHasVAES;
  if (b7c(10) && zmm_ok) expected_caps |= machine::kCommCapHasVPCLMULQDQ;
  if (b7c(11) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512VNNI;
  if (b7c(12) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512BITALG;
  if (b7c(14) && zmm_ok) expected_caps |= machine::kCommCapHasAVX512VPOPCNTDQ;
  check(caps64 == expected_caps,
        "full CommPage capability mask matches independent CPUID probe");

  const machine::MachineInfo& info = machine::machine_info();
  const uint8_t ncpus_field =
      read_commpage<uint8_t>(page, machine::kOffsetNCpus);
  const uint16_t cache_line_field =
      read_commpage<uint16_t>(page, machine::kOffsetCacheLineSize);
  const uint8_t active_field =
      read_commpage<uint8_t>(page, machine::kOffsetActiveCpus);
  const uint8_t physical_field =
      read_commpage<uint8_t>(page, machine::kOffsetPhysicalCpus);
  const uint8_t logical_field =
      read_commpage<uint8_t>(page, machine::kOffsetLogicalCpus);
  const uint8_t clusters_field =
      read_commpage<uint8_t>(page, machine::kOffsetCpuClusters);
  const uint64_t memory_field =
      read_commpage<uint64_t>(page, machine::kOffsetMemorySize);
  const uint32_t cpufamily_field =
      read_commpage<uint32_t>(page, machine::kOffsetCpuFamily);
  const uint8_t kernel_shift =
      read_commpage<uint8_t>(page, machine::kOffsetKernelPageShift);
  const uint8_t user_shift =
      read_commpage<uint8_t>(page, machine::kOffsetUserPageShift64);

  check(ncpus_field == static_cast<uint8_t>(logical_cpus) &&
            logical_field == ncpus_field,
        "CommPage NCPUS and LOGICAL_CPUS match sysconf(_SC_NPROCESSORS_CONF)");
  check(cache_line_field == cache_line && cache_line >= 16 &&
            (cache_line & (cache_line - 1u)) == 0,
        "CommPage cache line size matches host and is power-of-two");
  check(active_field >= 1 && active_field <= ncpus_field &&
            physical_field >= 1 && physical_field <= logical_field,
        "CommPage active/physical/logical CPU counts are consistent");
  check(clusters_field >= 1, "CommPage CPU clusters count is valid");
  check(kernel_shift == 12 && user_shift == 12 &&
            (1u << kernel_shift) == 4096 && (1u << user_shift) == 4096,
        "CommPage kernel/user page shifts are 12 (4 KiB)");

  struct sysinfo host_sysinfo {};
  const bool sysinfo_ok = sysinfo(&host_sysinfo) == 0;
  const uint64_t host_memory =
      sysinfo_ok ? static_cast<uint64_t>(host_sysinfo.totalram) *
                       static_cast<uint64_t>(host_sysinfo.mem_unit)
                 : 0;
  check(memory_field > 0 && memory_field == host_memory &&
            memory_field == info.memory_size,
        "CommPage memory size matches sysinfo total RAM");
  check(cpufamily_field == info.cpufamily && cpufamily_field != 0,
        "CommPage CPUFAMILY matches MachineInfo");

  // ---------------- 3b. NEWTIMEOFDAY wall-clock snapshot (0xD0-0xF0) ------
  const uint64_t ntod_tick =
      read_commpage<uint64_t>(page, machine::kOffsetNewTimeOfDayTick);
  const uint64_t ntod_sec =
      read_commpage<uint64_t>(page, machine::kOffsetNewTimeOfDaySec);
  const uint64_t ntod_frac =
      read_commpage<uint64_t>(page, machine::kOffsetNewTimeOfDayFrac);
  const uint64_t ntod_scale =
      read_commpage<uint64_t>(page, machine::kOffsetNewTimeOfDayScale);
  const uint64_t ntod_valid =
      read_commpage<uint64_t>(page, machine::kOffsetNewTimeOfDayValid);

  check(machine::kOffsetNewTimeOfDayTick == 0xD0 &&
            machine::kOffsetNewTimeOfDaySec == 0xD8 &&
            machine::kOffsetNewTimeOfDayFrac == 0xE0 &&
            machine::kOffsetNewTimeOfDayScale == 0xE8 &&
            machine::kOffsetNewTimeOfDayValid == 0xF0,
        "NEWTIMEOFDAY field offsets are 0xd0/d8/e0/e8/f0");
  check(ntod_scale == machine::kNewTimeOfDayScale && ntod_scale == 18446744073ull,
        "NEWTIMEOFDAY Ticks_scale == 2^64/1e9");
  check(ntod_valid == machine::kNewTimeOfDayValidTicks && ntod_valid != 0 &&
            ntod_valid != ~0ull && ntod_valid <= 10ull * 1000000000ull,
        "NEWTIMEOFDAY validity window is finite (not never-expire)");
  check(ntod_tick != 0, "NEWTIMEOFDAY tick is set");
  check(ntod_sec > 1500000000ull,
        "NEWTIMEOFDAY seconds look like a real wall-clock epoch");
  check(ntod_scale != 0 && (ntod_frac / ntod_scale) < 1000000000ull,
        "NEWTIMEOFDAY fraction encodes less than one second");

  // Wall-clock consistency: extrapolate the stamp to now (seconds:fraction =
  // stamp + scale*(now - tick)) and compare to CLOCK_REALTIME.
  const uint64_t now_tick = machine::clock_now_ns();
  const uint64_t delta_tick = now_tick >= ntod_tick ? now_tick - ntod_tick : 0;
  const u128 total_frac = static_cast<u128>(ntod_frac) +
                          static_cast<u128>(delta_tick) * ntod_scale;
  const uint64_t extra_sec = static_cast<uint64_t>(total_frac >> 64);
  const u128 frac_low = total_frac & ((static_cast<u128>(1) << 64) - 1);
  const uint64_t recon_nsec =
      static_cast<uint64_t>((frac_low * 1000000000ull) >> 64);
  const uint64_t recon_sec = ntod_sec + extra_sec;
  struct timespec wall {};
  const bool wall_ok = clock_gettime(CLOCK_REALTIME, &wall) == 0;
  int64_t wall_diff_ms = 0;
  if (wall_ok) {
    const int64_t recon_ms = static_cast<int64_t>(recon_sec) * 1000 +
                             static_cast<int64_t>(recon_nsec / 1000000ull);
    const int64_t real_ms = static_cast<int64_t>(wall.tv_sec) * 1000 +
                            static_cast<int64_t>(wall.tv_nsec / 1000000ull);
    wall_diff_ms = recon_ms - real_ms;
    if (wall_diff_ms < 0) wall_diff_ms = -wall_diff_ms;
  }
  check(wall_ok && wall_diff_ms <= 200,
        "NEWTIMEOFDAY extrapolation agrees with CLOCK_REALTIME (<=200ms)");

  // Monotonic agreement: the tick shares the monotonic nanosecond timebase.
  const uint64_t mono_now = machine::monotonic_raw_now_ns();
  check(ntod_tick <= mono_now + 1000000ull &&
            mono_now <= ntod_tick + 2000000000ull,
        "NEWTIMEOFDAY tick is on the monotonic nanosecond timebase");


  // ---------------- 4. Timebase fields and clock calibration ---------------
  const uint64_t nt_tsc_base =
      read_commpage<uint64_t>(page, machine::kOffsetNtTscBase);
  const uint32_t nt_scale =
      read_commpage<uint32_t>(page, machine::kOffsetNtScale);
  const uint32_t nt_shift =
      read_commpage<uint32_t>(page, machine::kOffsetNtShift);
  const uint64_t nt_ns_base =
      read_commpage<uint64_t>(page, machine::kOffsetNtNsBase);
  const uint32_t nt_generation =
      read_commpage<uint32_t>(page, machine::kOffsetNtGeneration);
  const uint32_t gtod_generation =
      read_commpage<uint32_t>(page, machine::kOffsetGtodGeneration);
  const machine::ClockCalibration cal = machine::clock_calibration();

  check(nt_tsc_base == cal.tsc_base && nt_scale == cal.nt_scale &&
            nt_shift == cal.nt_shift && nt_ns_base == cal.nt_ns_base &&
            nt_generation == cal.nt_generation &&
            gtod_generation == cal.gtod_generation,
        "CommPage timebase block equals clock calibration snapshot");

  if (e7d(8)) {
    check(cal.tsc_reliable && cal.source == machine::ClockSource::kTsc &&
              cal.tsc_hz > 0 && nt_scale != 0 && nt_generation != 0,
          "invariant TSC host calibrates reliably with valid timebase params");
    if (cal.tsc_reliable) {
      uint32_t expected_shift = 0;
      uint64_t cycles = cal.tsc_hz;
      while (cycles <= 1000000000ULL && expected_shift < 31) {
        cycles <<= 1;
        ++expected_shift;
      }
      const uint32_t expected_scale = static_cast<uint32_t>(
          (static_cast<u128>(1000000000ULL) << 32) / cycles);
      check(nt_shift == expected_shift && nt_scale == expected_scale,
            "nt_shift/nt_scale obey XNU fixed-point timebase derivation");

      const uint64_t ns_start = machine::monotonic_raw_now_ns();
      const uint64_t tsc_start = machine::rdtsc_ordered();
      struct timespec req {};
      req.tv_sec = 0;
      req.tv_nsec = 15000000;
      nanosleep(&req, nullptr);
      const uint64_t tsc_end = machine::rdtsc_ordered();
      const uint64_t ns_end = machine::monotonic_raw_now_ns();
      const uint64_t measured_hz = static_cast<uint64_t>(
          (static_cast<u128>(tsc_end - tsc_start) * 1000000000ULL) /
          (ns_end - ns_start));
      const uint64_t frequency_delta =
          measured_hz > cal.tsc_hz ? measured_hz - cal.tsc_hz
                                   : cal.tsc_hz - measured_hz;
      std::printf("INFO: calibrated TSC=%" PRIu64
                  " Hz independent=%" PRIu64 " Hz\n",
                  cal.tsc_hz, measured_hz);
      check(static_cast<u128>(frequency_delta) * 100 <=
                static_cast<u128>(cal.tsc_hz) * 3,
            "calibrated TSC frequency within 3% of independent measurement");

      const uint64_t tsc_now = machine::rdtsc_ordered();
      const uint64_t delta =
          tsc_now >= nt_tsc_base ? tsc_now - nt_tsc_base : 0;
      const uint64_t formula_ns =
          nt_ns_base + static_cast<uint64_t>(
                           (((static_cast<u128>(delta) << nt_shift) *
                             nt_scale) >>
                            32));
      const uint64_t mono_now = machine::monotonic_raw_now_ns();
      const uint64_t skew = formula_ns > mono_now ? formula_ns - mono_now
                                                  : mono_now - formula_ns;
      std::printf("INFO: CommPage nanotime=%" PRIu64
                  " CLOCK_MONOTONIC_RAW=%" PRIu64 " skew=%" PRIu64 " ns\n",
                  formula_ns, mono_now, skew);
      check(skew <= 5000000ULL,
            "CommPage timebase formula agrees with CLOCK_MONOTONIC_RAW");

      const uint64_t converted = machine::convert_tsc_to_ns(cal, tsc_now);
      const uint64_t conversion_delta =
          converted > formula_ns ? converted - formula_ns
                                 : formula_ns - converted;
      check(conversion_delta <= 1,
            "convert_tsc_to_ns matches CommPage timebase formula");
    }
  } else {
    check(!cal.tsc_reliable && cal.source == machine::ClockSource::kMonotonicRaw &&
              nt_scale == 0 && nt_generation == 0,
          "non-invariant TSC host marks TSC unavailable and uses fallback");
  }

  // ---------------- 5. Sysctl replies and same-source consistency ----------
  machine::SysctlValue value{};
  check(machine::sysctlbyname("hw.machine", value) &&
            value.type == machine::SysctlType::string &&
            std::strcmp(value.as_string(), "x86_64") == 0 &&
            value.size == std::strlen("x86_64") + 1,
        "sysctl hw.machine == \"x86_64\"");
  check(machine::sysctlbyname("hw.cputype", value) &&
            value.type == machine::SysctlType::int32 &&
            value.as_i32() == 0x01000007,
        "sysctl hw.cputype == 0x01000007");
  check(machine::sysctlbyname("hw.cpusubtype", value) &&
            value.type == machine::SysctlType::int32 &&
            static_cast<uint32_t>(value.as_i32()) == info.cpusubtype &&
            (info.cpusubtype == 3u || info.cpusubtype == 8u),
        "sysctl hw.cpusubtype matches MachineInfo (baseline 3 or haswell 8)");
  check(machine::sysctlbyname("hw.pagesize", value) &&
            value.type == machine::SysctlType::int32 &&
            value.as_i32() == 4096,
        "sysctl hw.pagesize == 4096");
  check(machine::sysctlbyname("hw.ncpu", value) &&
            value.as_i64() == static_cast<int64_t>(ncpus_field),
        "sysctl hw.ncpu matches CommPage NCPUS");
  check(machine::sysctlbyname("hw.logicalcpu", value) &&
            value.as_i64() == static_cast<int64_t>(logical_field),
        "sysctl hw.logicalcpu matches CommPage LOGICAL_CPUS");
  check(machine::sysctlbyname("hw.physicalcpu", value) &&
            value.as_i64() == static_cast<int64_t>(physical_field),
        "sysctl hw.physicalcpu matches CommPage PHYSICAL_CPUS");
  check(machine::sysctlbyname("hw.memsize", value) &&
            value.as_u64() == memory_field,
        "sysctl hw.memsize matches CommPage MEMORY_SIZE");
  check(machine::sysctlbyname("hw.cpufamily", value) &&
            static_cast<uint32_t>(value.as_i64()) == cpufamily_field,
        "sysctl hw.cpufamily matches CommPage CPUFAMILY");
  check(machine::sysctlbyname("hw.cachelinesize", value) &&
            value.as_i64() == static_cast<int64_t>(cache_line_field),
        "sysctl hw.cachelinesize matches CommPage CACHE_LINESIZE");
  check(machine::sysctlbyname("hw.byteorder", value) && value.as_i32() == 1234,
        "sysctl hw.byteorder == 1234 (little endian)");

  const int64_t expected_tbfreq = cal.tsc_reliable && cal.tsc_hz != 0
                                      ? static_cast<int64_t>(cal.tsc_hz)
                                      : static_cast<int64_t>(1000000000ULL);
  check(machine::sysctlbyname("hw.tbfrequency", value) &&
            value.as_i64() == expected_tbfreq,
        "sysctl hw.tbfrequency matches calibrated timebase");

  check(machine::sysctlbyname("kern.ostype", value) &&
            value.type == machine::SysctlType::string &&
            std::strcmp(value.as_string(), "Darwin") == 0,
        "sysctl kern.ostype == \"Darwin\"");
  check(machine::sysctlbyname("kern.osrelease", value) &&
            value.type == machine::SysctlType::string &&
            std::strcmp(value.as_string(), machine::kDefaultOsRelease) == 0,
        "sysctl kern.osrelease is populated");
  check(machine::sysctlbyname("kern.osversion", value) &&
            value.type == machine::SysctlType::string &&
            std::strcmp(value.as_string(), machine::kDefaultOsVersion) == 0,
        "sysctl kern.osversion is populated");
  char hostname[256] = {};
  const bool hostname_ok = ::gethostname(hostname, sizeof(hostname) - 1) == 0;
  hostname[sizeof(hostname) - 1] = '\0';
  check(machine::sysctlbyname("kern.hostname", value) && hostname_ok &&
            value.type == machine::SysctlType::string &&
            std::strcmp(value.as_string(), hostname) == 0,
        "sysctl kern.hostname matches gethostname()");

  // hw.optional.* vs independent CPUID and CommPage bits.
  struct OptionalExpect {
    const char* name;
    bool expected;
    uint64_t commpage_bit;
  };
  const OptionalExpect optionals[] = {
      {"hw.optional.floatingpoint", b1d(0), 0},
      {"hw.optional.mmx", b1d(23), machine::kCommCapHasMMX},
      {"hw.optional.sse", b1d(25), machine::kCommCapHasSSE},
      {"hw.optional.sse2", b1d(26), machine::kCommCapHasSSE2},
      {"hw.optional.sse3", b1c(0), machine::kCommCapHasSSE3},
      {"hw.optional.supplementalsse3", b1c(9),
       machine::kCommCapHasSupplementalSSE3},
      {"hw.optional.sse4_1", b1c(19), machine::kCommCapHasSSE4_1},
      {"hw.optional.sse4_2", b1c(20), machine::kCommCapHasSSE4_2},
      {"hw.optional.aes", b1c(25), machine::kCommCapHasAES},
      {"hw.optional.pclmulqdq", b1c(1), 0},
      {"hw.optional.avx1_0", b1c(28) && ymm_ok, machine::kCommCapHasAVX1_0},
      {"hw.optional.avx2_0", b7b(5) && ymm_ok, machine::kCommCapHasAVX2_0},
      {"hw.optional.fma", b1c(12) && ymm_ok, machine::kCommCapHasFMA},
      {"hw.optional.f16c", b1c(29), machine::kCommCapHasF16C},
      {"hw.optional.rdrand", b1c(30), machine::kCommCapHasRDRAND},
      {"hw.optional.fsgsbase", b7b(0), 0},
      {"hw.optional.rdtscp", e1d(27), 0},
      {"hw.optional.invariant_tsc", e7d(8), 0},
      {"hw.optional.la57", b7c(16), 0},
      {"hw.optional.xsave", b1c(26), 0},
      {"hw.optional.osxsave", b1c(27), 0},
      {"hw.optional.avx512f", b7b(16) && zmm_ok,
       machine::kCommCapHasAVX512F},
      {"hw.optional.bmi1", b7b(3), machine::kCommCapHasBMI1},
      {"hw.optional.bmi2", b7b(8), machine::kCommCapHasBMI2},
      {"hw.optional.erms", b7b(9), machine::kCommCapHasENFSTRG},
      {"hw.optional.rdseed", b7b(18), machine::kCommCapHasRDSEED},
      {"hw.optional.adx", b7b(19), machine::kCommCapHasADX},
      {"hw.optional.x86_64", e1d(29), machine::kCommCap64Bit},
  };
  bool optional_ok = true;
  for (const OptionalExpect& entry : optionals) {
    machine::SysctlValue opt{};
    if (!machine::sysctlbyname(entry.name, opt) ||
        opt.type != machine::SysctlType::int32 ||
        (opt.as_i32() != 0) != entry.expected) {
      std::printf("FAIL: %s value=%d expected=%d\n", entry.name,
                  opt.valid() ? opt.as_i32() : -1, entry.expected ? 1 : 0);
      optional_ok = false;
      continue;
    }
    if (entry.commpage_bit != 0) {
      const bool commpage_bit = (caps64 & entry.commpage_bit) != 0;
      if (commpage_bit != (opt.as_i32() != 0)) {
        std::printf("FAIL: %s disagrees with CommPage capability bit\n",
                    entry.name);
        optional_ok = false;
      }
    }
  }
  check(optional_ok,
        "all hw.optional.* entries match independent CPUID and CommPage bits");

  // Classic two-element MIB queries must agree with sysctlbyname.
  struct MibExpect {
    int ctl;
    int id;
    const char* name;
  };
  const MibExpect mibs[] = {
      {machine::kCtlKern, machine::kKernOstype, "kern.ostype"},
      {machine::kCtlKern, machine::kKernOsrelease, "kern.osrelease"},
      {machine::kCtlKern, machine::kKernHostname, "kern.hostname"},
      {machine::kCtlKern, machine::kKernOsversion, "kern.osversion"},
      {machine::kCtlHw, machine::kHwMachine, "hw.machine"},
      {machine::kCtlHw, machine::kHwNcpu, "hw.ncpu"},
      {machine::kCtlHw, machine::kHwPagesize, "hw.pagesize"},
      {machine::kCtlHw, machine::kHwMemsize, "hw.memsize"},
      {machine::kCtlHw, machine::kHwByteorder, "hw.byteorder"},
      {machine::kCtlHw, machine::kHwAvailcpu, "hw.availcpu"},
  };
  bool mib_ok = true;
  for (const MibExpect& entry : mibs) {
    const int mib[2] = {entry.ctl, entry.id};
    machine::SysctlValue via_mib{};
    machine::SysctlValue via_name{};
    if (!machine::sysctl(mib, 2, via_mib) ||
        !machine::sysctlbyname(entry.name, via_name) ||
        !sysctl_equal(via_mib, via_name)) {
      std::printf("FAIL: MIB %d.%d disagrees with %s\n", entry.ctl, entry.id,
                  entry.name);
      mib_ok = false;
    }
  }
  check(mib_ok, "sysctl(MIB) and sysctlbyname agree for core entries");

  machine::SysctlValue missing{};
  const int missing_mib[2] = {99, 99};
  check(!machine::sysctl(missing_mib, 2, missing) && !missing.valid() &&
            !machine::sysctlbyname("hw.no_such_key", missing) &&
            !missing.valid(),
        "unknown sysctl names and MIBs return invalid values");

  // ---------------- 6. Concurrent two-thread clock monotonicity -------------
  run_clock_threads(machine::system_clock(),
                    "2-thread system clock strictly increasing", failures);
  check(machine::system_clock().source() ==
            (cal.tsc_reliable ? machine::ClockSource::kTsc
                              : machine::ClockSource::kMonotonicRaw),
        "system clock source matches calibration");
  machine::MonotonicClock fallback(machine::make_fallback_calibration());
  check(fallback.source() == machine::ClockSource::kMonotonicRaw &&
            !fallback.calibration().tsc_reliable,
        "fallback clock selects CLOCK_MONOTONIC_RAW");
  run_clock_threads(fallback,
                    "2-thread CLOCK_MONOTONIC_RAW fallback strictly increasing",
                    failures);

  const uint64_t sleep_before = machine::clock_now_ns();
  struct timespec sleep_req {};
  sleep_req.tv_sec = 0;
  sleep_req.tv_nsec = 3000000;
  nanosleep(&sleep_req, nullptr);
  const uint64_t sleep_after = machine::clock_now_ns();
  check(sleep_after > sleep_before &&
            sleep_after - sleep_before >= 1000000ULL,
        "clock_now_ns advances by >= 1 ms across a 3 ms sleep");

  // ---------------- 7. Release, recycled mapping, remap --------------------
  machine::CommpageError unmap_error{};
  const machine::CommpageStatus unmap_status =
      machine::unmap_commpage(&unmap_error);
  check(unmap_status == machine::CommpageStatus::ok &&
            unmap_error.status == machine::CommpageStatus::ok &&
            unmap_error.host_errno == 0,
        "unmap_commpage succeeds");
  check(!machine::commpage_mapped() && machine::commpage_base() == nullptr,
        "commpage reports unmapped after release");
  check(!any_mapping_overlaps(machine::kCommpageBase,
                              machine::kCommpageBase +
                                  machine::kCommpageSize),
        "host mapping is recycled after unmap");

  {
    const pid_t child = ::fork();
    bool child_faulted = false;
    if (child == 0) {
      volatile const uint8_t* const unmapped =
          reinterpret_cast<volatile const uint8_t*>(machine::kCommpageBase);
      const uint8_t byte = *unmapped;
      (void)byte;
      ::_exit(0);
    } else if (child > 0) {
      int child_status = 0;
      if (::waitpid(child, &child_status, 0) == child) {
        child_faulted =
            WIFSIGNALED(child_status) && WTERMSIG(child_status) == SIGSEGV;
      }
    }
    check(child_faulted,
          "reading released CommPage address faults with SIGSEGV");
  }

  check(machine::sysctlbyname("hw.machine", value) &&
            std::strcmp(value.as_string(), "x86_64") == 0,
        "sysctl remains available from MachineInfo after CommPage release");

  machine::CommpageError remap_error{};
  check(machine::install_commpage(&remap_error) ==
                machine::CommpageStatus::ok &&
            remap_error.status == machine::CommpageStatus::ok &&
            machine::commpage_mapped(),
        "install_commpage succeeds again after release");
  const uint8_t* const remapped_page = machine::commpage_base();
  check(remapped_page ==
            reinterpret_cast<const uint8_t*>(machine::kCommpageBase),
        "re-mapped CommPage uses exact fixed address");
  if (remapped_page != nullptr) {
    char remapped_signature[16] = {};
    std::memcpy(remapped_signature,
                remapped_page + machine::kOffsetSignature,
                sizeof(remapped_signature));
    check(std::memcmp(remapped_signature, "commpage 64-bit", 15) == 0 &&
              read_commpage<uint16_t>(remapped_page,
                                      machine::kOffsetVersion) == 14,
          "re-mapped CommPage fields are restored identically");
  }

  check(machine::unmap_commpage() == machine::CommpageStatus::ok &&
            !machine::commpage_mapped(),
        "final unmap_commpage releases recycled mapping");
  check(machine::unmap_commpage() == machine::CommpageStatus::ok &&
            !machine::commpage_mapped(),
        "second unmap_commpage is idempotent");
  check(!any_mapping_overlaps(machine::kCommpageBase,
                              machine::kCommpageBase +
                                  machine::kCommpageSize),
        "no CommPage host mapping remains after final release");

  if (failures != 0) {
    std::printf("FAIL: b3_machine_test: %d check(s) failed\n", failures);
    return 1;
  }
  std::printf("PASS: b3_machine_test: all checks passed\n");
  return 0;
}
