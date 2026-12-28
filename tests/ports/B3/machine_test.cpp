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
#include <chrono>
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
namespace api = cider::api;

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

int test_platform_identity_sysctl() {
  int failures = 0;
  auto check = [&](bool condition, const char* label) {
    std::printf("%s %s\n", condition ? "PASS:" : "FAIL:", label);
    if (!condition) ++failures;
  };
  machine::SysctlValue value{};
  const auto str_is = [&](const char* name, const char* want) {
    machine::SysctlValue v{};
    return machine::sysctlbyname(name, v) && v.type == machine::SysctlType::string &&
           v.as_string() != nullptr && std::strcmp(v.as_string(), want) == 0;
  };

  // No profile: original B3 defaults are untouched.
  check(str_is("hw.model", "Cider x86_64"), "no-profile hw.model keeps default");
  check(str_is("hw.product", "Cider x86_64"), "no-profile hw.product keeps default");
  check(str_is("hw.target", "x86_64"), "no-profile hw.target keeps default");
  check(!machine::sysctlbyname("hw.targettype", value),
        "no-profile hw.targettype stays unset");

  machine::set_platform_identity("MacBookPro16,2", "MacBookPro16,2", "Mac");
  check(str_is("hw.model", "MacBookPro16,2"), "profile hw.model == model");
  check(str_is("hw.product", "MacBookPro16,2"), "profile hw.product == product-name");
  check(str_is("hw.target", "MacBookPro16,2"), "profile hw.target == model");
  check(str_is("hw.targettype", "Mac"), "profile hw.targettype == target-type");
  check(str_is("hw.machine", "x86_64"), "profile keeps hw.machine x86_64");

  // Guest children (fork/exec is in-process) inherit the configured values.
  const pid_t child = ::fork();
  bool child_ok = false;
  if (child == 0) {
    ::_exit(str_is("hw.model", "MacBookPro16,2") &&
                    str_is("hw.targettype", "Mac")
                ? 0
                : 1);
  } else if (child > 0) {
    int status = 0;
    if (::waitpid(child, &status, 0) == child) {
      child_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
  }
  check(child_ok, "forked child sees the same configured platform identity");

  // Non-default Intel desktop profile still feeds all product fields.
  machine::set_platform_identity("MacPro7,1", "MacPro7,1", "Mac");
  check(str_is("hw.model", "MacPro7,1"), "desktop profile hw.model == model");
  check(str_is("hw.product", "MacPro7,1"), "desktop profile hw.product == product-name");
  check(str_is("hw.target", "MacPro7,1"), "desktop profile hw.target == model");
  check(str_is("hw.targettype", "Mac"), "desktop profile hw.targettype == target-type");

  // Empty model clears the profile back to the original defaults.
  machine::set_platform_identity("", "", "");
  check(str_is("hw.model", "Cider x86_64"), "cleared profile restores hw.model");
  check(str_is("hw.target", "x86_64"), "cleared profile restores hw.target");
  check(!machine::sysctlbyname("hw.targettype", value),
        "cleared profile unsets hw.targettype");
  if (failures != 0) {
    std::printf("FAIL: platform identity checks: %d failed\n", failures);
  }
  return failures;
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

  failures += test_platform_identity_sysctl();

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
  const bool xmm_ok =
      cpu.osxsave && (cpu.xcr0 & 0x2u) == 0x2u;
  const bool ymm_ok = xmm_ok && (cpu.xcr0 & 0x4u) == 0x4u;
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

  // Independent XNU vector_unit chain from raw CPUID and OS state.
  int vector_unit = 0;
  if (cpu.leaf1_ok) {
    if (b1c(28) && ymm_ok) {
      vector_unit = 9;
    } else if (b1c(20)) {
      vector_unit = 8;
    } else if (b1c(19)) {
      vector_unit = 7;
    } else if (b1c(9)) {
      vector_unit = 6;
    } else if (b1c(0)) {
      vector_unit = 5;
    } else if (b1d(26)) {
      vector_unit = 4;
    } else if (b1d(25)) {
      vector_unit = 3;
    } else if (b1d(23)) {
      vector_unit = 2;
    }
  }
  const bool has_avx = vector_unit >= 9;
  const bool has_avx2 = b7b(5) && has_avx;
  const bool has_avx512f = b7b(16) && has_avx && b7b(5) && zmm_ok;
  const bool has_fma = b1c(12) && has_avx;
  const bool has_f16c = b1c(29) && has_avx;
  const bool has_aes = b1c(25) && vector_unit >= 4;
  const bool has_bmi1 = b7b(3) && xmm_ok;
  const bool has_bmi2 = b7b(8) && xmm_ok;

  std::printf(
      "INFO: CPUID MMX=%d SSE=%d SSE2=%d SSE3=%d SSSE3=%d SSE4.1=%d "
      "SSE4.2=%d AES=%d AVX=%d AVX2=%d FMA=%d RDTSCP=%d invariant_tsc=%d\n",
      b1d(23) ? 1 : 0, b1d(25) ? 1 : 0, b1d(26) ? 1 : 0, b1c(0) ? 1 : 0,
      b1c(9) ? 1 : 0, b1c(19) ? 1 : 0, b1c(20) ? 1 : 0, has_aes ? 1 : 0,
      has_avx ? 1 : 0, has_avx2 ? 1 : 0, has_fma ? 1 : 0, e1d(27) ? 1 : 0,
      e7d(8) ? 1 : 0);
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
  expect_comm_bit("MMX", machine::kCommCapHasMMX, vector_unit >= 2);
  expect_comm_bit("SSE", machine::kCommCapHasSSE, vector_unit >= 3);
  expect_comm_bit("SSE2", machine::kCommCapHasSSE2, vector_unit >= 4);
  expect_comm_bit("SSE3", machine::kCommCapHasSSE3, vector_unit >= 5);
  expect_comm_bit("SSSE3", machine::kCommCapHasSupplementalSSE3,
                  vector_unit >= 6);
  expect_comm_bit("SSE4.1", machine::kCommCapHasSSE4_1, vector_unit >= 7);
  expect_comm_bit("SSE4.2", machine::kCommCapHasSSE4_2, vector_unit >= 8);
  expect_comm_bit("AES", machine::kCommCapHasAES, has_aes);
  expect_comm_bit("AVX", machine::kCommCapHasAVX1_0, has_avx);
  expect_comm_bit("AVX2", machine::kCommCapHasAVX2_0, has_avx2);
  expect_comm_bit("FMA", machine::kCommCapHasFMA, has_fma);
  expect_comm_bit("F16C", machine::kCommCapHasF16C, has_f16c);
  expect_comm_bit("RDRAND", machine::kCommCapHasRDRAND, b1c(30));
  expect_comm_bit("BMI1", machine::kCommCapHasBMI1, has_bmi1);
  expect_comm_bit("BMI2", machine::kCommCapHasBMI2, has_bmi2);
  expect_comm_bit("ENFSTRG", machine::kCommCapHasENFSTRG, b7b(9));
  expect_comm_bit("ADX", machine::kCommCapHasADX, b7b(19));
  expect_comm_bit("RDSEED", machine::kCommCapHasRDSEED, b7b(18));
  expect_comm_bit("64Bit", machine::kCommCap64Bit, e1d(29));
  expect_comm_bit("AVX512F", machine::kCommCapHasAVX512F, has_avx512f);
  // XNU does not support MPX or SGX, so these bits must never be advertised.
  expect_comm_bit("MPX", machine::kCommCapHasMPX, false);
  expect_comm_bit("SGX", machine::kCommCapHasSGX, false);
  check(bit_checks_ok,
        "required CommPage capability bits match independent host CPUID");

  const long logical_long = sysconf(_SC_NPROCESSORS_CONF);
  const uint32_t logical_cpus = logical_long > 0 ? static_cast<uint32_t>(logical_long) : 1u;
  const uint32_t commpage_cpus = logical_cpus > 255u ? 255u : logical_cpus;
  const long cache_line_long = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
  const uint32_t cache_line =
      cache_line_long > 0 ? static_cast<uint32_t>(cache_line_long) : 64u;

  uint64_t expected_caps = 0;
  if (vector_unit >= 2) expected_caps |= machine::kCommCapHasMMX;
  if (vector_unit >= 3) expected_caps |= machine::kCommCapHasSSE;
  if (vector_unit >= 4) expected_caps |= machine::kCommCapHasSSE2;
  if (vector_unit >= 5) expected_caps |= machine::kCommCapHasSSE3;
  if (cache_line == 32) {
    expected_caps |= machine::kCommCapCache32;
  } else if (cache_line == 64) {
    expected_caps |= machine::kCommCapCache64;
  } else if (cache_line == 128) {
    expected_caps |= machine::kCommCapCache128;
  }
  expected_caps |= machine::kCommCapFastThreadLocalStorage;
  if (vector_unit >= 6) expected_caps |= machine::kCommCapHasSupplementalSSE3;
  if (e1d(29)) expected_caps |= machine::kCommCap64Bit;
  if (vector_unit >= 7) expected_caps |= machine::kCommCapHasSSE4_1;
  if (vector_unit >= 8) expected_caps |= machine::kCommCapHasSSE4_2;
  if (has_aes) expected_caps |= machine::kCommCapHasAES;
  if (commpage_cpus == 1) expected_caps |= machine::kCommCapUP;
  expected_caps |= static_cast<uint64_t>(commpage_cpus & 0xFFu)
                   << machine::kCommCapNumCpusShift;
  if (has_avx) expected_caps |= machine::kCommCapHasAVX1_0;
  if (b1c(30)) expected_caps |= machine::kCommCapHasRDRAND;
  if (has_f16c) expected_caps |= machine::kCommCapHasF16C;
  if (b7b(9)) expected_caps |= machine::kCommCapHasENFSTRG;
  if (has_fma) expected_caps |= machine::kCommCapHasFMA;
  if (has_avx2) expected_caps |= machine::kCommCapHasAVX2_0;
  if (has_bmi1) expected_caps |= machine::kCommCapHasBMI1;
  if (has_bmi2) expected_caps |= machine::kCommCapHasBMI2;
  if (b7b(11)) expected_caps |= machine::kCommCapHasRTM;
  if (b7b(4)) expected_caps |= machine::kCommCapHasHLE;
  if (b7b(19)) expected_caps |= machine::kCommCapHasADX;
  if (b7b(18)) expected_caps |= machine::kCommCapHasRDSEED;
  if (has_avx512f) {
    expected_caps |= machine::kCommCapHasAVX512F;
    if (b7b(28)) expected_caps |= machine::kCommCapHasAVX512CD;
    if (b7b(17)) expected_caps |= machine::kCommCapHasAVX512DQ;
    if (b7b(30)) expected_caps |= machine::kCommCapHasAVX512BW;
    if (b7b(21)) expected_caps |= machine::kCommCapHasAVX512IFMA;
    if (b7c(1)) expected_caps |= machine::kCommCapHasAVX512VBMI;
    if (b7b(31)) expected_caps |= machine::kCommCapHasAVX512VL;
    if (b7c(9)) expected_caps |= machine::kCommCapHasVAES;
    if (b7c(10)) expected_caps |= machine::kCommCapHasVPCLMULQDQ;
    if (b7c(11)) expected_caps |= machine::kCommCapHasAVX512VNNI;
    if (b7c(12)) expected_caps |= machine::kCommCapHasAVX512BITALG;
    if (b7c(14)) expected_caps |= machine::kCommCapHasAVX512VPOPCNTDQ;
  }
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

  check(ncpus_field == static_cast<uint8_t>(commpage_cpus) &&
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
  // Non-family-6 hosts publish CPUFAMILY_UNKNOWN (zero). Known Intel
  // models and the fallback are also checked against constants below.
  check(cpufamily_field == info.cpufamily &&
            cpufamily_field == machine::derive_intel_cpufamily(info.family, info.model),
        "CommPage CPUFAMILY matches MachineInfo and the host family mapping");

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

  std::printf("INFO: timebase source=%s tsc_reliable=%d guest_timebase_valid=%d "
              "tsc_hz=%" PRIu64 " shift=%u scale=%u generation=%u\n",
              cal.source == machine::ClockSource::kTsc ? "TSC" : "MONOTONIC_RAW",
              cal.tsc_reliable ? 1 : 0, cal.guest_timebase_valid ? 1 : 0,
              cal.tsc_hz, cal.nt_shift, cal.nt_scale, cal.nt_generation);

  // Host clock-read policy follows the real invariant-TSC capability bit, and is
  // independent of the guest-publishable timebase below.
  if (e7d(8)) {
    check(cal.tsc_reliable && cal.source == machine::ClockSource::kTsc,
          "invariant-TSC host reads its own clock from the TSC");
  } else {
    check(!cal.tsc_reliable &&
              cal.source == machine::ClockSource::kMonotonicRaw,
          "non-invariant host reads its own clock from CLOCK_MONOTONIC_RAW");
  }

  if (cal.guest_timebase_valid) {
    check(nt_scale != 0 && nt_generation != 0 && nt_shift <= 31 &&
              nt_tsc_base != 0 && nt_ns_base != 0,
          "guest timebase published with non-zero generation and valid ratio");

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

    const uint64_t tsc_now = machine::rdtsc_ordered();
    const uint64_t delta = tsc_now >= nt_tsc_base ? tsc_now - nt_tsc_base : 0;
    const uint64_t formula_ns =
        nt_ns_base + static_cast<uint64_t>(
                         (((static_cast<u128>(delta) << nt_shift) * nt_scale) >>
                          32));
    const uint64_t mono_now = machine::monotonic_raw_now_ns();
    const uint64_t skew =
        formula_ns > mono_now ? formula_ns - mono_now : mono_now - formula_ns;
    std::printf("INFO: CommPage nanotime=%" PRIu64
                " CLOCK_MONOTONIC_RAW=%" PRIu64 " skew=%" PRIu64 " ns\n",
                formula_ns, mono_now, skew);
    check(skew <= 5000000ULL,
          "guest timebase formula agrees with CLOCK_MONOTONIC_RAW (<=5ms)");

    const uint64_t converted = machine::convert_tsc_to_ns(cal, tsc_now);
    const uint64_t conversion_delta =
        converted > formula_ns ? converted - formula_ns : formula_ns - converted;
    check(conversion_delta <= 1,
          "convert_tsc_to_ns matches CommPage timebase formula");
  } else {
    check(nt_scale == 0 && nt_generation == 0 && gtod_generation == 0,
          "unstable/absent guest timebase leaves generation and ratio zero");
  }

  // ---------------- 4b. Injected calibration sample groups -----------------
  {
    using machine::TimebaseSampleGroup;
    const uint64_t base_ns = 6000000;
    const uint64_t stable_hz = 2500000000ULL;
    auto make_stable = [&](uint64_t hz) {
      std::array<TimebaseSampleGroup, 5> g{};
      const uint64_t jitter[5] = {0, 300, 150, 600, 450};
      for (int i = 0; i < 5; ++i) {
        g[static_cast<size_t>(i)].ns_delta = base_ns;
        g[static_cast<size_t>(i)].tsc_delta = hz * base_ns / 1000000000ULL + jitter[i];
      }
      return g;
    };

    auto stable = make_stable(stable_hz);
    auto noflag = machine::derive_timebase_from_samples(
        stable.data(), stable.size(), /*tsc_base=*/0x100000000ULL,
        /*ns_base=*/5000000000ULL, /*host_invariant_tsc=*/false);
    check(noflag.guest_timebase_valid && !noflag.tsc_reliable &&
              noflag.source == machine::ClockSource::kMonotonicRaw &&
              noflag.nt_generation != 0 && noflag.nt_scale != 0 &&
              noflag.nt_shift <= 31 && noflag.gtod_generation != 0 &&
              noflag.tsc_base != 0 && noflag.nt_ns_base != 0,
          "missing invariant flag + stable TSC publishes guest timebase only");

    auto normal = machine::derive_timebase_from_samples(
        stable.data(), stable.size(), 0x100000000ULL, 5000000000ULL,
        /*host_invariant_tsc=*/true);
    check(normal.guest_timebase_valid && normal.tsc_reliable &&
              normal.source == machine::ClockSource::kTsc &&
              normal.nt_generation != 0 && normal.nt_scale != 0,
          "normal invariant-TSC samples publish and use the TSC timebase");

    std::array<TimebaseSampleGroup, 5> drift{};
    const uint64_t drift_hz[5] = {1000000000ULL, 1500000000ULL, 2000000000ULL,
                                  2500000000ULL, 3000000000ULL};
    for (int i = 0; i < 5; ++i) {
      drift[static_cast<size_t>(i)].ns_delta = base_ns;
      drift[static_cast<size_t>(i)].tsc_delta =
          drift_hz[i] * base_ns / 1000000000ULL;
    }
    auto drifted = machine::derive_timebase_from_samples(
        drift.data(), drift.size(), 0x100000000ULL, 5000000000ULL, false);
    check(!drifted.guest_timebase_valid && !drifted.tsc_reliable &&
              drifted.nt_generation == 0 && drifted.nt_scale == 0 &&
              drifted.gtod_generation == 0,
          "drifting TSC falls back with no bogus ratio or generation");

    std::array<TimebaseSampleGroup, 5> zero_ns = stable;
    zero_ns[2].ns_delta = 0;
    auto zeroed = machine::derive_timebase_from_samples(
        zero_ns.data(), zero_ns.size(), 0x100000000ULL, 5000000000ULL, false);
    std::array<TimebaseSampleGroup, 5> slow = stable;
    for (auto& g : slow) {
      g.tsc_delta = 1000;  // ~166 kHz, far below kMinTscHz
    }
    auto too_slow = machine::derive_timebase_from_samples(
        slow.data(), slow.size(), 0x100000000ULL, 5000000000ULL, false);
    check(!zeroed.guest_timebase_valid && !too_slow.guest_timebase_valid,
          "zero interval and implausible frequency are rejected");
  }

  // ---------------- 4c. Independent process reads the page (guest formula) --
  if (cal.guest_timebase_valid) {
    const pid_t child = ::fork();
    if (child == 0) {
      const uint8_t* const p = machine::commpage_base();
      if (p == nullptr) ::_exit(10);
      const uint64_t tsc_base =
          read_commpage<uint64_t>(p, machine::kOffsetNtTscBase);
      const uint32_t scale = read_commpage<uint32_t>(p, machine::kOffsetNtScale);
      const uint32_t shift = read_commpage<uint32_t>(p, machine::kOffsetNtShift);
      const uint64_t ns_base =
          read_commpage<uint64_t>(p, machine::kOffsetNtNsBase);
      const uint32_t gen =
          read_commpage<uint32_t>(p, machine::kOffsetNtGeneration);
      if (gen == 0 || scale == 0) ::_exit(11);  // zero generation would spin
      uint64_t prev = 0;
      uint64_t min_err = ~0ull;
      uint64_t max_clean_err = 0;
      uint64_t clean = 0;
      bool ok = true;
      const auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::milliseconds(1300);  // crosses 1s stamp
      while (std::chrono::steady_clock::now() < deadline) {
        const uint32_t g1 =
            read_commpage<uint32_t>(p, machine::kOffsetNtGeneration);
        const uint64_t mono1 = machine::monotonic_raw_now_ns();
        const uint64_t tsc = machine::rdtsc_ordered();
        const uint64_t mono2 = machine::monotonic_raw_now_ns();
        if (g1 != gen) {
          ok = false;
          break;
        }
        const uint64_t d = tsc >= tsc_base ? tsc - tsc_base : 0;
        const uint64_t ns =
            ns_base +
            static_cast<uint64_t>((((static_cast<u128>(d) << shift) * scale) >> 32));
        if (prev != 0 && ns <= prev) {
          ok = false;
          break;
        }
        prev = ns;
        // Only trust samples whose two monotonic reads were not split by a
        // scheduling hiccup; the best-case error bounds the true skew.
        const uint64_t window = mono2 >= mono1 ? mono2 - mono1 : 0;
        const uint64_t mid = mono1 + window / 2;
        const uint64_t err = ns > mid ? ns - mid : mid - ns;
        if (err < min_err) min_err = err;
        if (window <= 200000ULL) {
          if (err > max_clean_err) max_clean_err = err;
          ++clean;
        }
      }
      if (!ok) ::_exit(12);
      if (min_err > 5000000ULL) ::_exit(13);           // true skew too large
      if (clean > 0 && max_clean_err > 5000000ULL) ::_exit(14);  // clean > 5ms
      ::_exit(0);
    } else if (child > 0) {
      int status = 0;
      bool timed_out = false;
      const auto wait_deadline =
          std::chrono::steady_clock::now() + std::chrono::seconds(10);
      while (true) {
        const pid_t w = ::waitpid(child, &status, WNOHANG);
        if (w == child || w < 0) break;
        if (std::chrono::steady_clock::now() >= wait_deadline) {
          ::kill(child, SIGKILL);
          (void)::waitpid(child, &status, 0);
          timed_out = true;
          break;
        }
        const struct timespec nap = {0, 2 * 1000 * 1000};
        ::nanosleep(&nap, nullptr);
      }
      const bool ok =
          !timed_out && WIFEXITED(status) && WEXITSTATUS(status) == 0;
      if (!ok) {
        std::printf("FAIL: guest page loop status=%d timed_out=%d\n",
                    WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                    timed_out ? 1 : 0);
      }
      check(ok,
            "independent process reads page per guest formula: monotonic, "
            "<=5ms, no spin, survives stamp expiry");
    } else {
      check(false, "cannot fork guest page loop process");
    }
  } else {
    std::printf("INFO: no stable guest timebase on this host; page-loop "
                "regression not exercised\n");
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
  check(machine::sysctlbyname("hw.logicalcpu_max", value) &&
            value.as_i64() == static_cast<int64_t>(logical_field) &&
            value.as_i64() == static_cast<int64_t>(info.logical_cpus),
        "sysctl hw.logicalcpu_max matches CommPage LOGICAL_CPUS");
  check(machine::sysctlbyname("hw.logicalcpu", value) &&
            value.as_i64() == static_cast<int64_t>(active_field) &&
            value.as_i64() <= static_cast<int64_t>(logical_field),
        "sysctl hw.logicalcpu matches CommPage ACTIVE_CPUS");
  check(machine::sysctlbyname("hw.activecpu", value) &&
            value.as_i64() == static_cast<int64_t>(active_field),
        "sysctl hw.activecpu matches CommPage ACTIVE_CPUS");
  check(machine::sysctlbyname("hw.physicalcpu_max", value) &&
            value.as_i64() == static_cast<int64_t>(physical_field) &&
            value.as_i64() == static_cast<int64_t>(info.physical_cpus),
        "sysctl hw.physicalcpu_max matches CommPage PHYSICAL_CPUS");
  check(machine::sysctlbyname("hw.physicalcpu", value) &&
            value.as_i64() ==
                static_cast<int64_t>(info.online_physical_cpus) &&
            value.as_i64() >= 1 &&
            value.as_i64() <= static_cast<int64_t>(physical_field) &&
            value.as_i64() <= static_cast<int64_t>(active_field),
        "sysctl hw.physicalcpu matches online physical cores");
  check(machine::sysctlbyname("hw.perflevel0.name", value) &&
            value.type == machine::SysctlType::string &&
            std::strcmp(value.as_string(), "Standard") == 0,
        "sysctl hw.perflevel0.name == Standard (XNU x86 cluster name)");
  check(machine::sysctlbyname("hw.perflevel0.logicalcpu_max", value) &&
            value.as_i64() == static_cast<int64_t>(info.logical_cpus) &&
            machine::sysctlbyname("hw.perflevel0.physicalcpu_max", value) &&
            value.as_i64() == static_cast<int64_t>(info.physical_cpus) &&
            machine::sysctlbyname("hw.perflevel0.cpusperl2", value) &&
            value.as_i64() >= 1 &&
            value.as_i64() <= static_cast<int64_t>(info.logical_cpus) &&
            machine::sysctlbyname("hw.perflevel0.cpusperl3", value) &&
            value.as_i64() >= 1 &&
            value.as_i64() <= static_cast<int64_t>(info.logical_cpus),
        "sysctl hw.perflevel0 topology matches MachineInfo");
  check(machine::sysctlbyname("hw.perflevel0.l1icachesize", value) &&
            value.as_i64() == static_cast<int64_t>(info.l1i_cache_size) &&
            machine::sysctlbyname("hw.perflevel0.l1dcachesize", value) &&
            value.as_i64() == static_cast<int64_t>(info.l1d_cache_size) &&
            machine::sysctlbyname("hw.perflevel0.l2cachesize", value) &&
            value.as_i64() == static_cast<int64_t>(info.l2_cache_size) &&
            machine::sysctlbyname("hw.perflevel0.l3cachesize", value) &&
            value.as_i64() == static_cast<int64_t>(info.l3_cache_size),
        "sysctl hw.perflevel0 cache geometry matches MachineInfo");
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

  // XNU's x86_64 mach timebase is 1:1 with nanosecond ticks at 1 GHz; the
  // raw calibrated TSC rate is not a timebase frequency.
  check(machine::sysctlbyname("hw.tbfrequency", value) &&
            value.as_i64() ==
                static_cast<int64_t>(machine::kGuestTimebaseFrequencyHz),
        "sysctl hw.tbfrequency matches CommPage/mach_timebase 1 GHz timebase");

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
      {"hw.optional.mmx", vector_unit >= 2, machine::kCommCapHasMMX},
      {"hw.optional.sse", vector_unit >= 3, machine::kCommCapHasSSE},
      {"hw.optional.sse2", vector_unit >= 4, machine::kCommCapHasSSE2},
      {"hw.optional.sse3", vector_unit >= 5, machine::kCommCapHasSSE3},
      {"hw.optional.supplementalsse3", vector_unit >= 6,
       machine::kCommCapHasSupplementalSSE3},
      {"hw.optional.sse4_1", vector_unit >= 7, machine::kCommCapHasSSE4_1},
      {"hw.optional.sse4_2", vector_unit >= 8, machine::kCommCapHasSSE4_2},
      {"hw.optional.aes", has_aes, machine::kCommCapHasAES},
      {"hw.optional.pclmulqdq", b1c(1) && vector_unit >= 4, 0},
      {"hw.optional.avx1_0", has_avx, machine::kCommCapHasAVX1_0},
      {"hw.optional.avx2_0", has_avx2, machine::kCommCapHasAVX2_0},
      {"hw.optional.fma", has_fma, machine::kCommCapHasFMA},
      {"hw.optional.f16c", has_f16c, machine::kCommCapHasF16C},
      {"hw.optional.rdrand", b1c(30), machine::kCommCapHasRDRAND},
      {"hw.optional.fsgsbase", b7b(0) && info.features.fsgsbase, 0},
      {"hw.optional.rdtscp", e1d(27), 0},
      {"hw.optional.invariant_tsc", e7d(8), 0},
      {"hw.optional.la57", b7c(16), 0},
      {"hw.optional.xsave", b1c(26), 0},
      {"hw.optional.osxsave", b1c(27), 0},
      {"hw.optional.avx512f", has_avx512f,
       machine::kCommCapHasAVX512F},
      {"hw.optional.avx512cd", has_avx512f && b7b(28),
       machine::kCommCapHasAVX512CD},
      {"hw.optional.avx512dq", has_avx512f && b7b(17),
       machine::kCommCapHasAVX512DQ},
      {"hw.optional.avx512bw", has_avx512f && b7b(30),
       machine::kCommCapHasAVX512BW},
      {"hw.optional.avx512vl", has_avx512f && b7b(31),
       machine::kCommCapHasAVX512VL},
      {"hw.optional.avx512ifma", has_avx512f && b7b(21),
       machine::kCommCapHasAVX512IFMA},
      {"hw.optional.avx512vbmi", has_avx512f && b7c(1),
       machine::kCommCapHasAVX512VBMI},
      {"hw.optional.bmi1", has_bmi1, machine::kCommCapHasBMI1},
      {"hw.optional.bmi2", has_bmi2, machine::kCommCapHasBMI2},
      {"hw.optional.rtm", b7b(11), machine::kCommCapHasRTM},
      {"hw.optional.hle", b7b(4), machine::kCommCapHasHLE},
      {"hw.optional.mpx", false, machine::kCommCapHasMPX},
      {"hw.optional.sgx", false, machine::kCommCapHasSGX},
      {"hw.optional.enfstrg", b7b(9), machine::kCommCapHasENFSTRG},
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
      {machine::kCtlHw, machine::kHwAvailcpu, "hw.activecpu"},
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

  // ---------------- 5b. Restricted CPUID/OS masks (pure translation) ------
  {
    auto full_snapshot = [] {
      machine::CpuIdLeaves l{};
      l.leaf1_valid = true;
      // Family 6, model 0x3C (Haswell), stepping 3.
      l.leaf1_eax = (3u << 0) | (0xCu << 4) | (6u << 8) | (0x3u << 16);
      l.leaf1_edx = (1u << 0) /* FPU */ | (1u << 23) /* MMX */ |
                    (1u << 25) /* SSE */ | (1u << 26) /* SSE2 */;
      l.leaf1_ecx = (1u << 0) /* SSE3 */ | (1u << 1) /* PCLMUL */ |
                    (1u << 9) /* SSSE3 */ | (1u << 12) /* FMA */ |
                    (1u << 19) /* SSE4.1 */ | (1u << 20) /* SSE4.2 */ |
                    (1u << 22) /* MOVBE */ | (1u << 25) /* AES */ |
                    (1u << 26) /* XSAVE */ | (1u << 27) /* OSXSAVE */ |
                    (1u << 28) /* AVX */ | (1u << 29) /* F16C */ |
                    (1u << 30) /* RDRAND */;
      l.leaf7_valid = true;
      l.leaf7_ebx = (1u << 0) /* FSGSBASE */ | (1u << 2) /* SGX */ |
                    (1u << 3) /* BMI1 */ | (1u << 4) /* HLE */ |
                    (1u << 5) /* AVX2 */ | (1u << 8) /* BMI2 */ |
                    (1u << 9) /* ERMS */ | (1u << 11) /* RTM */ |
                    (1u << 14) /* MPX */ | (1u << 16) /* AVX512F */ |
                    (1u << 17) /* AVX512DQ */ | (1u << 18) /* RDSEED */ |
                    (1u << 19) /* ADX */ | (1u << 21) /* AVX512IFMA */ |
                    (1u << 28) /* AVX512CD */ | (1u << 30) /* AVX512BW */ |
                    (1u << 31) /* AVX512VL */;
      l.leaf7_ecx = (1u << 1) /* AVX512VBMI */ | (1u << 9) /* VAES */ |
                    (1u << 10) /* VPCLMULQDQ */ | (1u << 11) /* VNNI */ |
                    (1u << 12) /* BITALG */ | (1u << 14) /* VPOPCNT */ |
                    (1u << 16) /* LA57 */;
      l.ext1_valid = true;
      l.ext1_edx = (1u << 27) /* RDTSCP */ | (1u << 29) /* long mode */;
      l.ext7_valid = true;
      l.ext7_edx = (1u << 8) /* invariant TSC */;
      l.osxsave_enabled = true;
      l.xcr0 = 0x7u;
      l.fsgsbase_usable = true;
      return l;
    };

    const machine::CpuIdLeaves full = full_snapshot();
    const machine::CpuFeatureDerivation base =
        machine::derive_cpu_features(full);
    check(base.features.avx && base.features.avx2 && base.features.fma &&
              base.features.f16c && base.features.bmi1 && base.features.bmi2 &&
              base.features.aes && base.features.pclmul &&
              base.features.sse4_2 && base.features.fsgsbase,
          "full Haswell-class snapshot enables AVX/AVX2/FMA/F16C/BMI/AES");
    check(!base.features.avx512f && !base.features.avx512dq &&
              !base.features.vaes && !base.features.vpclmulqdq,
          "AVX-512/VAES stay off without ZMM XCR0 state");
    check(!base.features.mpx && !base.features.sgx,
          "MPX/SGX are never advertised despite CPUID bits");
    check(api::has_capability(base.cpuid_capabilities,
                              api::CpuCapability::avx512f) &&
              !api::has_capability(base.capabilities,
                                   api::CpuCapability::avx512f) &&
              api::has_capability(base.capabilities, api::CpuCapability::avx) &&
              api::has_capability(base.capabilities, api::CpuCapability::fsgsbase),
          "raw vs effective capability masks separate CPUID from OS state");

    const uint64_t base_caps = machine::derive_commpage_capabilities(
        base.features, 64, 4, false);
    check((base_caps & machine::kCommCapHasAVX1_0) &&
              (base_caps & machine::kCommCapHasAVX2_0) &&
              (base_caps & machine::kCommCapHasFMA) &&
              (base_caps & machine::kCommCapHasF16C) &&
              (base_caps & machine::kCommCapHasBMI1) &&
              (base_caps & machine::kCommCapHasBMI2) &&
              (base_caps & machine::kCommCapHasENFSTRG) &&
              (base_caps & machine::kCommCapCache64) &&
              !(base_caps & machine::kCommCapHasAVX512F) &&
              !(base_caps & machine::kCommCapHasMPX) &&
              !(base_caps & machine::kCommCapHasSGX) &&
              !(base_caps & machine::kCommCapSlow) &&
              !(base_caps & machine::kCommCapUP) &&
              ((base_caps >> machine::kCommCapNumCpusShift) & 0xFFu) == 4,
          "CommPage derivation follows effective flags, cacheline and count");
    const uint64_t capped_caps = machine::derive_commpage_capabilities(
        base.features, 128, 300, true);
    check((capped_caps & machine::kCommCapCache128) &&
              (capped_caps & machine::kCommCapSlow) &&
              !(capped_caps & machine::kCommCapCache64) &&
              ((capped_caps >> machine::kCommCapNumCpusShift) & 0xFFu) == 255,
          "CommPage derivation clamps 8-bit CPU count and sets Slow/UP flags");
    const uint64_t up_caps = machine::derive_commpage_capabilities(
        base.features, 32, 1, false);
    check((up_caps & machine::kCommCapUP) && (up_caps & machine::kCommCapCache32),
          "single-CPU and 32-byte cacheline bits are derived");

    // AVX CPUID bit cleared: the vector chain falls back to SSE4.2 and every
    // AVX-derived instruction must disappear.
    machine::CpuIdLeaves no_avx = full_snapshot();
    no_avx.leaf1_ecx &= ~(1u << 28);
    const machine::CpuFeatureDerivation no_avx_d =
        machine::derive_cpu_features(no_avx);
    check(!no_avx_d.features.avx && !no_avx_d.features.avx2 &&
              !no_avx_d.features.fma && !no_avx_d.features.f16c &&
              !no_avx_d.features.avx512f && no_avx_d.features.sse4_2 &&
              !api::has_capability(no_avx_d.capabilities,
                                   api::CpuCapability::avx),
          "masking AVX clears AVX/AVX2/FMA/F16C/AVX-512");

    // OSXSAVE clear / XCR0 YMM clear: AVX family and BMI disappear while
    // legacy SSE/AES stay; raw CPUID capability still records the hardware.
    machine::CpuIdLeaves no_osxsave = full_snapshot();
    no_osxsave.osxsave_enabled = false;
    no_osxsave.leaf1_ecx &= ~(1u << 27);
    no_osxsave.xcr0 = 0;
    const machine::CpuFeatureDerivation no_osxsave_d =
        machine::derive_cpu_features(no_osxsave);
    check(!no_osxsave_d.features.avx && !no_osxsave_d.features.avx2 &&
              !no_osxsave_d.features.fma && !no_osxsave_d.features.f16c &&
              !no_osxsave_d.features.bmi1 && !no_osxsave_d.features.bmi2 &&
              no_osxsave_d.features.aes && no_osxsave_d.features.sse4_2 &&
              !no_osxsave_d.features.osxsave &&
              api::has_capability(no_osxsave_d.cpuid_capabilities,
                                  api::CpuCapability::avx) &&
              !api::has_capability(no_osxsave_d.capabilities,
                                   api::CpuCapability::avx),
          "OSXSAVE disabled gates AVX family/BMI but not legacy SSE/AES");

    machine::CpuIdLeaves no_xsave = full_snapshot();
    no_xsave.leaf1_ecx &= ~(1u << 26);  // keep OSXSAVE bit set
    const machine::CpuFeatureDerivation no_xsave_d =
        machine::derive_cpu_features(no_xsave);
    check(!no_xsave_d.features.xsave && !no_xsave_d.features.osxsave &&
              !no_xsave_d.features.avx && !no_xsave_d.features.bmi1 &&
              !api::has_capability(no_xsave_d.capabilities,
                                   api::CpuCapability::osxsave),
          "masking XSAVE disables OSXSAVE/AVX even if CPUID OSXSAVE is set");

    machine::CpuIdLeaves no_ymm = full_snapshot();
    no_ymm.xcr0 = 0x3u;  // XMM only, no YMM state
    const machine::CpuFeatureDerivation no_ymm_d =
        machine::derive_cpu_features(no_ymm);
    check(!no_ymm_d.features.avx && !no_ymm_d.features.fma &&
              !no_ymm_d.features.avx2 && !no_ymm_d.features.f16c &&
              no_ymm_d.features.bmi1 && no_ymm_d.features.bmi2,
          "XCR0 without YMM disables AVX family; BMI needs only XMM state");

    // AVX-512 requires both AVX2 and XCR0 opmask/ZMM state, and its
    // subfeatures require AVX-512F.
    machine::CpuIdLeaves zmm = full_snapshot();
    zmm.xcr0 = 0xFFu;
    const machine::CpuFeatureDerivation zmm_d =
        machine::derive_cpu_features(zmm);
    check(zmm_d.features.avx512f && zmm_d.features.avx512cd &&
              zmm_d.features.avx512dq && zmm_d.features.avx512bw &&
              zmm_d.features.avx512vl && zmm_d.features.avx512ifma &&
              zmm_d.features.avx512vbmi && zmm_d.features.avx512vnni &&
              zmm_d.features.avx512bitalg &&
              zmm_d.features.avx512vpopcntdq && zmm_d.features.vaes &&
              zmm_d.features.vpclmulqdq && !zmm_d.features.mpx &&
              !zmm_d.features.sgx,
          "AVX-512 family enables with AVX2 and ZMM XCR0 state");
    machine::CpuIdLeaves no_avx512f = zmm;
    no_avx512f.leaf7_ebx &= ~(1u << 16);
    const machine::CpuFeatureDerivation no_avx512f_d =
        machine::derive_cpu_features(no_avx512f);
    check(!no_avx512f_d.features.avx512f &&
              !no_avx512f_d.features.avx512dq &&
              !no_avx512f_d.features.vaes &&
              !no_avx512f_d.features.vpclmulqdq &&
              no_avx512f_d.features.avx2 && no_avx512f_d.features.fma,
          "AVX-512 subfeatures require AVX-512F");

    // SSE chain closure and XMM-dependent AES/PCLMUL gating.
    machine::CpuIdLeaves closure = full_snapshot();
    closure.leaf1_edx &= ~((1u << 25) | (1u << 26));
    const machine::CpuFeatureDerivation closure_d =
        machine::derive_cpu_features(closure);
    check(closure_d.features.sse && closure_d.features.sse2 &&
              closure_d.features.sse4_2,
          "higher vector unit implies lower SSE/SSE2 bits (XNU chain)");
    machine::CpuIdLeaves no_sse = full_snapshot();
    no_sse.leaf1_edx &= ~((1u << 25) | (1u << 26));
    no_sse.leaf1_ecx &=
        ~((1u << 0) | (1u << 9) | (1u << 19) | (1u << 20) | (1u << 28));
    const machine::CpuFeatureDerivation no_sse_d =
        machine::derive_cpu_features(no_sse);
    check(!no_sse_d.features.sse && !no_sse_d.features.sse2 &&
              !no_sse_d.features.aes && !no_sse_d.features.pclmul &&
              no_sse_d.features.mmx,
          "without any SSE unit, AES/PCLMUL are not advertised");

    machine::CpuIdLeaves no_fsgsbase = full_snapshot();
    no_fsgsbase.fsgsbase_usable = false;
    const machine::CpuFeatureDerivation no_fsgsbase_d =
        machine::derive_cpu_features(no_fsgsbase);
    check(!no_fsgsbase_d.features.fsgsbase &&
              api::has_capability(no_fsgsbase_d.cpuid_capabilities,
                                  api::CpuCapability::fsgsbase) &&
              !api::has_capability(no_fsgsbase_d.capabilities,
                                   api::CpuCapability::fsgsbase),
          "failed rdgsbase probe clears effective FSGSBASE only");

    using namespace cider::arch::x86_64::machine;
    check(derive_intel_cpufamily(6, 0x3C) == 0x10b282dcu &&
              derive_intel_cpufamily(6, 0x9F) == 0x38435547u &&
              derive_intel_cpufamily(6, 0xC5) == 0x1cf8a03eu &&
              derive_intel_cpufamily(0x17, 0x30) == 0u,
          "CPUFAMILY maps known Intel models, Ice Lake 0x9F, fallback and AMD");
    check(kGuestTimebaseFrequencyHz == 1000000000ull,
          "guest timebase frequency constant is 1 GHz");
  }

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
