// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: x86_64 Darwin Commpage and host machine/clock setup.
//
// The Commpage layout constants in commpage.h follow the public XNU
// osfmk/i386/cpu_capabilities.h ABI. This file probes the Linux x86_64 host
// directly through CPUID and standard Linux interfaces, calibrates the TSC
// against CLOCK_MONOTONIC_RAW, and fills the 4 KiB read-only Commpage at
// 0x00007FFFFFE00000 using MAP_FIXED_NOREPLACE.

#include "arch/x86_64/machine/commpage.h"

#include <cpuid.h>
#include <dirent.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>

#include "upstream/machine/machine_abi.h"

namespace cider::arch::x86_64::machine {
namespace {

__extension__ typedef unsigned __int128 u128;

constexpr uint64_t kNsecPerSec = 1000000000ULL;
constexpr uint64_t kSlowTscThreshold = 1000000000ULL;
constexpr uint64_t kMinTscHz = 10000000ULL;
constexpr uint64_t kMaxTscHz = 20000000000ULL;
constexpr int kCalibrationSamples = 5;
constexpr int kMinCalibrationGroups = 3;

// XNU CPUFAMILY_INTEL_* constants from public mach/machine.h. Newer Intel
// model IDs without a distinct public constant map to the latest public
// Intel family constant.
constexpr uint32_t kCpuFamilyUnknown = 0u;
constexpr uint32_t kCpuFamilyIntelPenryn = 0x78ea4fbcu;
constexpr uint32_t kCpuFamilyIntelNehalem = 0x6b5a4cd2u;
constexpr uint32_t kCpuFamilyIntelWestmere = 0x573b5eecu;
constexpr uint32_t kCpuFamilyIntelSandyBridge = 0x5490b78cu;
constexpr uint32_t kCpuFamilyIntelIvyBridge = 0x1f65e835u;
constexpr uint32_t kCpuFamilyIntelHaswell = 0x10b282dcu;
constexpr uint32_t kCpuFamilyIntelBroadwell = 0x582ed09cu;
constexpr uint32_t kCpuFamilyIntelSkylake = 0x37fc219fu;
constexpr uint32_t kCpuFamilyIntelKabyLake = 0x0f817246u;
constexpr uint32_t kCpuFamilyIntelIceLake = 0x38435547u;
constexpr uint32_t kCpuFamilyIntelCometLake = 0x1cf8a03eu;

struct CpuidRegs {
  uint32_t eax = 0;
  uint32_t ebx = 0;
  uint32_t ecx = 0;
  uint32_t edx = 0;
};

bool cpuid_leaf(uint32_t leaf, uint32_t subleaf, CpuidRegs& out) noexcept {
  unsigned int eax = 0;
  unsigned int ebx = 0;
  unsigned int ecx = 0;
  unsigned int edx = 0;
  if (__get_cpuid_count(leaf, subleaf, &eax, &ebx, &ecx, &edx) == 0) {
    return false;
  }
  out.eax = static_cast<uint32_t>(eax);
  out.ebx = static_cast<uint32_t>(ebx);
  out.ecx = static_cast<uint32_t>(ecx);
  out.edx = static_cast<uint32_t>(edx);
  return true;
}

uint64_t read_xcr0() noexcept {
  uint32_t lo = 0;
  uint32_t hi = 0;
  __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0) : "memory");
  return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

sigjmp_buf g_fsgsbase_jmp;
volatile sig_atomic_t g_fsgsbase_fault = 0;

void fsgsbase_signal_handler(int sig) {
  (void)sig;
  g_fsgsbase_fault = 1;
  siglongjmp(g_fsgsbase_jmp, 1);
}

// Preserve the full kernel sigaction (including a custom sa_restorer) across
// the temporary probe handlers; glibc's sigaction() wrapper would otherwise
// restore __restore_rt and clobber the SUD-safe restorer.
struct KernelSigaction {
  void (*handler)(int);
  unsigned long flags;
  void (*restorer)();
  uint64_t mask;
};
static_assert(sizeof(KernelSigaction) == 32, "kernel sigaction layout is 32 bytes");

bool raw_get_sigaction(int sig, KernelSigaction& out) noexcept {
  return ::syscall(SYS_rt_sigaction, sig, nullptr, &out, 8) == 0;
}

bool raw_set_sigaction(int sig, const KernelSigaction& in) noexcept {
  return ::syscall(SYS_rt_sigaction, sig, &in, nullptr, 8) == 0;
}

bool probe_fsgsbase_instruction() noexcept {
  KernelSigaction old_ill {};
  KernelSigaction old_segv {};
  if (!raw_get_sigaction(SIGILL, old_ill)) {
    return false;
  }
  if (!raw_get_sigaction(SIGSEGV, old_segv)) {
    return false;
  }

  struct sigaction action {};
  action.sa_handler = fsgsbase_signal_handler;
  sigemptyset(&action.sa_mask);
  action.sa_flags = 0;

  if (sigaction(SIGILL, &action, nullptr) != 0) {
    return false;
  }
  if (sigaction(SIGSEGV, &action, nullptr) != 0) {
    raw_set_sigaction(SIGILL, old_ill);
    return false;
  }

  g_fsgsbase_fault = 0;
  volatile bool usable = false;
  if (sigsetjmp(g_fsgsbase_jmp, 1) == 0) {
    uint64_t value = 0;
    __asm__ __volatile__("rdgsbase %0" : "=r"(value) :: "memory");
    usable = (g_fsgsbase_fault == 0);
  }

  raw_set_sigaction(SIGILL, old_ill);
  raw_set_sigaction(SIGSEGV, old_segv);
  return usable;
}

struct ProbedCpu {
  uint32_t max_basic_leaf = 0;
  uint32_t max_extended_leaf = 0;
  uint32_t family = 0;
  uint32_t model = 0;
  uint32_t stepping = 0;
  char vendor[16] = {};
  char brand[64] = {};
  CpuFeatureFlags features{};
  api::CpuCapability cpuid_capabilities = api::CpuCapability::none;
  api::CpuCapability capabilities = api::CpuCapability::none;
};

ProbedCpu probe_cpu() noexcept {
  ProbedCpu out{};
  CpuidRegs leaf0{};
  if (!cpuid_leaf(0, 0, leaf0)) {
    return out;
  }
  out.max_basic_leaf = leaf0.eax;

  char vendor[13] = {};
  std::memcpy(vendor + 0, &leaf0.ebx, 4);
  std::memcpy(vendor + 4, &leaf0.edx, 4);
  std::memcpy(vendor + 8, &leaf0.ecx, 4);
  std::memcpy(out.vendor, vendor, sizeof(vendor));

  CpuIdLeaves snapshot{};
  CpuidRegs leaf1{};
  if (out.max_basic_leaf >= 1 && cpuid_leaf(1, 0, leaf1)) {
    snapshot.leaf1_valid = true;
    snapshot.leaf1_eax = leaf1.eax;
    snapshot.leaf1_ecx = leaf1.ecx;
    snapshot.leaf1_edx = leaf1.edx;
    out.stepping = leaf1.eax & 0xFu;
    const uint32_t base_model = (leaf1.eax >> 4) & 0xFu;
    const uint32_t base_family = (leaf1.eax >> 8) & 0xFu;
    const uint32_t ext_model = (leaf1.eax >> 16) & 0xFu;
    const uint32_t ext_family = (leaf1.eax >> 20) & 0xFFu;
    out.family = base_family == 0xFu ? base_family + ext_family : base_family;
    out.model = (out.family == 0x6u || out.family == 0xFu)
                    ? ((ext_model << 4) | base_model)
                    : base_model;
    snapshot.osxsave_enabled = (leaf1.ecx & (1u << 27)) != 0;
    if (snapshot.osxsave_enabled) {
      snapshot.xcr0 = read_xcr0();
    }
  }

  CpuidRegs leaf7{};
  if (out.max_basic_leaf >= 7 && cpuid_leaf(7, 0, leaf7)) {
    snapshot.leaf7_valid = true;
    snapshot.leaf7_ebx = leaf7.ebx;
    snapshot.leaf7_ecx = leaf7.ecx;
  }
  if (snapshot.leaf7_valid && (snapshot.leaf7_ebx & (1u << 0)) != 0) {
    snapshot.fsgsbase_usable = probe_fsgsbase_instruction();
  }

  CpuidRegs ext0{};
  if (cpuid_leaf(0x80000000u, 0, ext0)) {
    out.max_extended_leaf = ext0.eax;
    CpuidRegs ext1{};
    if (out.max_extended_leaf >= 0x80000001u &&
        cpuid_leaf(0x80000001u, 0, ext1)) {
      snapshot.ext1_valid = true;
      snapshot.ext1_edx = ext1.edx;
    }
    if (out.max_extended_leaf >= 0x80000004u) {
      uint32_t words[12] = {};
      for (uint32_t i = 0; i < 3; ++i) {
        CpuidRegs brand_leaf{};
        if (!cpuid_leaf(0x80000002u + i, 0, brand_leaf)) {
          break;
        }
        words[i * 4 + 0] = brand_leaf.eax;
        words[i * 4 + 1] = brand_leaf.ebx;
        words[i * 4 + 2] = brand_leaf.ecx;
        words[i * 4 + 3] = brand_leaf.edx;
      }
      std::memcpy(out.brand, words, 48);
      size_t len = std::strlen(out.brand);
      while (len > 0 && (out.brand[len - 1] == ' ' || out.brand[len - 1] == '\t')) {
        out.brand[--len] = '\0';
      }
    }
    CpuidRegs ext7{};
    if (out.max_extended_leaf >= 0x80000007u &&
        cpuid_leaf(0x80000007u, 0, ext7)) {
      snapshot.ext7_valid = true;
      snapshot.ext7_edx = ext7.edx;
    }
  }

  const CpuFeatureDerivation derived = derive_cpu_features(snapshot);
  out.features = derived.features;
  out.cpuid_capabilities = derived.cpuid_capabilities;
  out.capabilities = derived.capabilities;
  return out;
}

uint32_t detect_logical_cpus() noexcept {
  long configured = sysconf(_SC_NPROCESSORS_CONF);
  if (configured <= 0) {
    configured = sysconf(_SC_NPROCESSORS_ONLN);
  }
  if (configured <= 0) {
    configured = 1;
  }
  return static_cast<uint32_t>(configured);
}

uint32_t detect_active_cpus() noexcept {
  long online = sysconf(_SC_NPROCESSORS_ONLN);
  if (online <= 0) {
    online = sysconf(_SC_NPROCESSORS_CONF);
  }
  if (online <= 0) {
    online = 1;
  }
  return static_cast<uint32_t>(online);
}

bool read_signed_file(const char* path, long long& out) noexcept {
  char buffer[64] = {};
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  const ssize_t count = ::read(fd, buffer, sizeof(buffer) - 1);
  ::close(fd);
  if (count <= 0) {
    return false;
  }
  buffer[count] = '\0';
  char* end = nullptr;
  const long long value = std::strtoll(buffer, &end, 10);
  if (end == buffer) {
    return false;
  }
  out = value;
  return true;
}

bool read_text_file(const char* path, char* out, size_t cap) noexcept {
  if (out == nullptr || cap == 0) {
    return false;
  }
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  const ssize_t count = ::read(fd, out, cap - 1);
  ::close(fd);
  if (count <= 0) {
    return false;
  }
  out[count] = '\0';
  char* end = out + count;
  while (end > out && (end[-1] == '\n' || end[-1] == '\r' ||
                       end[-1] == ' ' || end[-1] == '\t')) {
    *--end = '\0';
  }
  return out[0] != '\0';
}

// Counts the distinct logical CPUs in a Linux cpulist string ("0-3,8,10-11").
uint32_t parse_cpu_list_count(const char* list, uint32_t limit) noexcept {
  if (list == nullptr || limit == 0) {
    return 0;
  }
  std::set<uint32_t> cpus;
  const char* p = list;
  while (*p) {
    while (*p == ' ' || *p == ',' || *p == '\n' || *p == '\t') {
      ++p;
    }
    if (*p == '\0') {
      break;
    }
    char* end = nullptr;
    long a = std::strtol(p, &end, 10);
    if (end == p || a < 0) {
      break;
    }
    p = end;
    long b = a;
    if (*p == '-') {
      b = std::strtol(p + 1, &end, 10);
      if (end == p + 1 || b < a) {
        break;
      }
      p = end;
    }
    const long upper = b < static_cast<long>(limit) ? b : static_cast<long>(limit) - 1;
    for (long c = a; c <= upper && cpus.size() < limit; ++c) {
      cpus.insert(static_cast<uint32_t>(c));
    }
  }
  return static_cast<uint32_t>(cpus.size());
}

struct TopologyCounts {
  uint32_t physical = 1;
  uint32_t online_physical = 1;
  uint32_t packages = 1;
};

TopologyCounts detect_topology(uint32_t logical, uint32_t active) noexcept {
  std::set<uint64_t> cores;
  std::set<uint64_t> online_cores;
  std::set<long long> packages;
  DIR* dir = ::opendir("/sys/devices/system/cpu");
  if (dir != nullptr) {
    while (struct dirent* entry = ::readdir(dir)) {
      if (std::strncmp(entry->d_name, "cpu", 3) != 0 ||
          entry->d_name[3] < '0' || entry->d_name[3] > '9') {
        continue;
      }
      char package_path[320] = {};
      char core_path[320] = {};
      char online_path[320] = {};
      std::snprintf(package_path, sizeof(package_path),
                    "/sys/devices/system/cpu/%s/topology/physical_package_id",
                    entry->d_name);
      std::snprintf(core_path, sizeof(core_path),
                    "/sys/devices/system/cpu/%s/topology/core_id",
                    entry->d_name);
      std::snprintf(online_path, sizeof(online_path),
                    "/sys/devices/system/cpu/%s/online", entry->d_name);
      long long package = 0;
      long long core = 0;
      if (read_signed_file(package_path, package) &&
          read_signed_file(core_path, core)) {
        const uint64_t key =
            (static_cast<uint64_t>(static_cast<uint32_t>(package)) << 32) |
            static_cast<uint32_t>(core);
        cores.insert(key);
        packages.insert(package);
        long long online = 1;
        if (read_signed_file(online_path, online) && online == 0) {
          continue;
        }
        online_cores.insert(key);
      }
    }
    ::closedir(dir);
  }
  TopologyCounts out{};
  const uint32_t max_logical = logical > 0 ? logical : 1;
  const uint32_t max_active = active > 0 ? active : 1;
  out.packages = packages.empty()
                     ? 1u
                     : static_cast<uint32_t>(
                           std::min<size_t>(packages.size(), 0xFFFFu));
  if (cores.empty()) {
    out.physical = max_logical;
    out.online_physical = std::min(max_active, out.physical);
    return out;
  }
  out.physical = static_cast<uint32_t>(
      std::min<uint64_t>(cores.size(), max_logical));
  if (out.physical == 0) {
    out.physical = 1;
  }
  if (online_cores.empty()) {
    out.online_physical = std::min(out.physical, max_active);
  } else {
    out.online_physical = static_cast<uint32_t>(
        std::min<uint64_t>(online_cores.size(),
                           std::min<uint32_t>(out.physical, max_active)));
  }
  if (out.online_physical == 0) {
    out.online_physical = 1;
  }
  return out;
}

// Reads cache sharing for the requested level from cpu0's cache hierarchy.
uint32_t detect_cache_sharing(uint32_t level, uint32_t fallback,
                              uint32_t logical) noexcept {
  DIR* dir = ::opendir("/sys/devices/system/cpu/cpu0/cache");
  if (dir == nullptr) {
    return fallback;
  }
  uint32_t result = fallback;
  while (struct dirent* entry = ::readdir(dir)) {
    if (std::strncmp(entry->d_name, "index", 5) != 0 ||
        entry->d_name[5] < '0' || entry->d_name[5] > '9') {
      continue;
    }
    char level_path[320] = {};
    char type_path[320] = {};
    char shared_path[320] = {};
    std::snprintf(level_path, sizeof(level_path),
                  "/sys/devices/system/cpu/cpu0/cache/%s/level", entry->d_name);
    std::snprintf(type_path, sizeof(type_path),
                  "/sys/devices/system/cpu/cpu0/cache/%s/type", entry->d_name);
    std::snprintf(shared_path, sizeof(shared_path),
                  "/sys/devices/system/cpu/cpu0/cache/%s/shared_cpu_list",
                  entry->d_name);
    long long lvl = 0;
    char type[32] = {};
    char shared[256] = {};
    if (!read_signed_file(level_path, lvl) ||
        static_cast<uint32_t>(lvl) != level ||
        !read_text_file(type_path, type, sizeof(type)) ||
        !read_text_file(shared_path, shared, sizeof(shared))) {
      continue;
    }
    if (level == 1 && std::strcmp(type, "Data") != 0 &&
        std::strcmp(type, "Unified") != 0) {
      continue;
    }
    const uint32_t count = parse_cpu_list_count(shared, logical > 0 ? logical : 1);
    if (count > 0) {
      result = count;
      break;
    }
  }
  ::closedir(dir);
  if (result == 0) {
    result = 1;
  }
  return result > (logical > 0 ? logical : 1) ? (logical > 0 ? logical : 1)
                                              : result;
}

uint16_t detect_cache_line_size() noexcept {
  long line = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
  if (line <= 0) {
    long long raw = 0;
    if (read_signed_file(
            "/sys/devices/system/cpu/cpu0/cache/index0/coherency_line_size",
            raw)) {
      line = static_cast<long>(raw);
    }
  }
  if (line <= 0) {
    // CPUID.1:EBX[15:8] * 8 is the CLFLUSH line size.
    CpuidRegs leaf1{};
    if (cpuid_leaf(1, 0, leaf1)) {
      const uint32_t clflush = (leaf1.ebx >> 8) & 0xFFu;
      line = static_cast<long>(clflush) * 8;
    }
  }
  if (line <= 0 || line > 65535) {
    line = 64;
  }
  return static_cast<uint16_t>(line);
}

uint64_t detect_memory_size() noexcept {
  struct sysinfo info {};
  if (sysinfo(&info) == 0 && info.totalram > 0 && info.mem_unit > 0) {
    return static_cast<uint64_t>(info.totalram) *
           static_cast<uint64_t>(info.mem_unit);
  }
  const long pages = sysconf(_SC_PHYS_PAGES);
  const long page_size = sysconf(_SC_PAGESIZE);
  if (pages > 0 && page_size > 0) {
    return static_cast<uint64_t>(pages) * static_cast<uint64_t>(page_size);
  }
  return 0;
}

void fill_hostname(char (&out)[256]) noexcept {
  if (::gethostname(out, sizeof(out) - 1) != 0) {
    std::snprintf(out, sizeof(out), "cider");
    return;
  }
  out[sizeof(out) - 1] = '\0';
  if (out[0] == '\0') {
    std::snprintf(out, sizeof(out), "cider");
  }
}

uint64_t detect_sysconf_size(int name) noexcept {
  const long value = sysconf(name);
  return value > 0 ? static_cast<uint64_t>(value) : 0;
}

uint64_t build_commpage_capabilities(const MachineInfo& info) noexcept {
  const bool tsc_slow = info.clock.tsc_reliable && info.clock.tsc_hz > 0 &&
                        info.clock.tsc_hz <= kSlowTscThreshold;
  return derive_commpage_capabilities(info.features, info.cache_line_size,
                                      info.logical_cpus, tsc_slow);
}

uint64_t read_tsc_with(bool use_rdtscp) noexcept {
  if (use_rdtscp) {
    uint32_t lo = 0;
    uint32_t hi = 0;
    uint32_t aux = 0;
    __asm__ __volatile__("rdtscp"
                         : "=a"(lo), "=d"(hi), "=c"(aux)
                         :
                         : "memory");
    __asm__ __volatile__("lfence" ::: "memory");
    (void)aux;
    return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
  }
  return rdtsc_ordered();
}

ClockCalibration calibrate_clock_impl(bool invariant_tsc,
                                      bool rdtscp) noexcept {
  // Collect several TSC-vs-monotonic windows regardless of the invariant bit.
  // A preempted window is simply discarded; the derivation below decides whether
  // the remaining samples are stable enough to publish a guest timebase.
  std::array<TimebaseSampleGroup, kCalibrationSamples> groups{};
  size_t count = 0;
  for (int i = 0; i < kCalibrationSamples; ++i) {
    const uint64_t ns_start = monotonic_raw_now_ns();
    const uint64_t tsc_start = read_tsc_with(rdtscp);
    std::this_thread::sleep_for(std::chrono::milliseconds(6));
    const uint64_t tsc_end = read_tsc_with(rdtscp);
    const uint64_t ns_end = monotonic_raw_now_ns();
    if (ns_end <= ns_start || tsc_end <= tsc_start) {
      continue;
    }
    groups[count].tsc_delta = tsc_end - tsc_start;
    groups[count].ns_delta = ns_end - ns_start;
    ++count;
  }
  if (count < static_cast<size_t>(kMinCalibrationGroups)) {
    return make_fallback_calibration();
  }

  // Publish point: sample tsc and the monotonic clock at (as close as possible
  // to) the same instant, then use the midpoint of the two TSC reads.
  const uint64_t tsc_before = read_tsc_with(rdtscp);
  const uint64_t ns_base = monotonic_raw_now_ns();
  const uint64_t tsc_after = read_tsc_with(rdtscp);
  if (tsc_after <= tsc_before || ns_base == 0) {
    return make_fallback_calibration();
  }
  const uint64_t tsc_base = tsc_before + (tsc_after - tsc_before) / 2;
  return derive_timebase_from_samples(groups.data(), count, tsc_base, ns_base,
                                      invariant_tsc);
}

uint64_t parse_cache_size(const char* text) noexcept {
  if (text == nullptr || text[0] == '\0') {
    return 0;
  }
  char* end = nullptr;
  unsigned long long value = std::strtoull(text, &end, 10);
  if (end == text || value == 0) {
    return 0;
  }
  while (*end == ' ' || *end == '\t') {
    ++end;
  }
  switch (*end) {
    case 'K':
    case 'k':
      value *= 1024ULL;
      break;
    case 'M':
    case 'm':
      value *= 1024ULL * 1024ULL;
      break;
    case 'G':
    case 'g':
      value *= 1024ULL * 1024ULL * 1024ULL;
      break;
    default:
      break;
  }
  return static_cast<uint64_t>(value);
}

// Fallback geometry when sysconf(3) does not expose the cache sizes (for
// example under a non-glibc libc or a restricted /proc).
void fill_sysfs_cache_sizes(MachineInfo& info) noexcept {
  DIR* dir = ::opendir("/sys/devices/system/cpu/cpu0/cache");
  if (dir == nullptr) {
    return;
  }
  while (struct dirent* entry = ::readdir(dir)) {
    if (std::strncmp(entry->d_name, "index", 5) != 0 ||
        entry->d_name[5] < '0' || entry->d_name[5] > '9') {
      continue;
    }
    char level_path[320] = {};
    char type_path[320] = {};
    char size_path[320] = {};
    std::snprintf(level_path, sizeof(level_path),
                  "/sys/devices/system/cpu/cpu0/cache/%s/level", entry->d_name);
    std::snprintf(type_path, sizeof(type_path),
                  "/sys/devices/system/cpu/cpu0/cache/%s/type", entry->d_name);
    std::snprintf(size_path, sizeof(size_path),
                  "/sys/devices/system/cpu/cpu0/cache/%s/size", entry->d_name);
    long long level = 0;
    char type[32] = {};
    char size_text[64] = {};
    if (!read_signed_file(level_path, level) ||
        !read_text_file(type_path, type, sizeof(type)) ||
        !read_text_file(size_path, size_text, sizeof(size_text))) {
      continue;
    }
    const uint64_t size = parse_cache_size(size_text);
    if (size == 0) {
      continue;
    }
    if (level == 1 && std::strcmp(type, "Instruction") == 0 &&
        info.l1i_cache_size == 0) {
      info.l1i_cache_size = size;
    } else if (level == 1 && std::strcmp(type, "Data") == 0 &&
               info.l1d_cache_size == 0) {
      info.l1d_cache_size = size;
    } else if (level == 2 && info.l2_cache_size == 0) {
      info.l2_cache_size = size;
    } else if (level == 3 && info.l3_cache_size == 0) {
      info.l3_cache_size = size;
    }
  }
  ::closedir(dir);
}

MachineInfo build_machine_info() noexcept {
  MachineInfo info{};
  ProbedCpu cpu = probe_cpu();
  info.max_basic_leaf = cpu.max_basic_leaf;
  info.max_extended_leaf = cpu.max_extended_leaf;
  info.family = cpu.family;
  info.model = cpu.model;
  info.stepping = cpu.stepping;
  std::memcpy(info.vendor, cpu.vendor, sizeof(info.vendor));
  std::memcpy(info.brand, cpu.brand, sizeof(info.brand));
  info.capabilities = cpu.capabilities;
  info.cpuid_capabilities = cpu.cpuid_capabilities;
  info.features = cpu.features;

  info.logical_cpus = detect_logical_cpus();
  info.active_cpus = std::min(detect_active_cpus(), info.logical_cpus);
  if (info.active_cpus == 0) {
    info.active_cpus = 1;
  }
  const TopologyCounts topology =
      detect_topology(info.logical_cpus, info.active_cpus);
  info.physical_cpus = topology.physical;
  info.online_physical_cpus = topology.online_physical;
  info.packages = topology.packages;
  info.cpu_clusters = 1;
  info.memory_size = detect_memory_size();
  info.cache_line_size = detect_cache_line_size();
  info.l1i_cache_size = detect_sysconf_size(_SC_LEVEL1_ICACHE_SIZE);
  info.l1d_cache_size = detect_sysconf_size(_SC_LEVEL1_DCACHE_SIZE);
  info.l2_cache_size = detect_sysconf_size(_SC_LEVEL2_CACHE_SIZE);
  info.l3_cache_size = detect_sysconf_size(_SC_LEVEL3_CACHE_SIZE);
  if (info.l1i_cache_size == 0 || info.l1d_cache_size == 0 ||
      info.l2_cache_size == 0 || info.l3_cache_size == 0) {
    fill_sysfs_cache_sizes(info);
  }
  const uint32_t threads_per_core =
      info.physical_cpus > 0 && info.logical_cpus >= info.physical_cpus
          ? std::max(1u, info.logical_cpus / info.physical_cpus)
          : 1u;
  info.l1_shared_cpus = detect_cache_sharing(
      1, threads_per_core, info.logical_cpus);
  info.l2_shared_cpus = detect_cache_sharing(2, 1, info.logical_cpus);
  info.l3_shared_cpus =
      detect_cache_sharing(3, info.logical_cpus, info.logical_cpus);
  info.cpufamily = derive_intel_cpufamily(info.family, info.model);
  // Single multi-feature probe decides the reported x86_64 subtype (8 vs 3),
  // the same decision loader_cache uses for the shared-cache slice.
  info.cpusubtype = idroid::machine::guest_cpu_subtype();
  fill_hostname(info.hostname);

  info.clock = calibrate_clock_impl(info.features.invariant_tsc,
                                    info.features.rdtscp);
  info.commpage_capabilities = build_commpage_capabilities(info);
  return info;
}

template <typename T>
void put_value(uint8_t* page, uint32_t offset, T value) noexcept {
  std::memcpy(page + offset, &value, sizeof(value));
}

uint8_t clamp_u8(uint32_t value) noexcept {
  if (value == 0) {
    return 1;
  }
  return value > 0xFFu ? 0xFFu : static_cast<uint8_t>(value);
}

// Guest "mach_absolute_time" in nanoseconds for the NEWTIMEOFDAY snapshot:
// identical timebase to clock_now_ns() (TSC-converted when reliable, else
// CLOCK_MONOTONIC_RAW), so the stamp agrees with what the guest reads back.
uint64_t commpage_tick_now(const MachineInfo& info) noexcept {
  if (info.clock.guest_timebase_valid && info.clock.nt_scale != 0) {
    return convert_tsc_to_ns(info.clock, rdtsc_ordered());
  }
  return monotonic_raw_now_ns();
}

void fill_commpage(uint8_t* page, const MachineInfo& info) noexcept {
  std::memset(page, 0, kCommpageSize);

  static constexpr char kSignature[] = "commpage 64-bit";
  std::memcpy(page + kOffsetSignature, kSignature, sizeof(kSignature) - 1);

  put_value<uint64_t>(page, kOffsetCpuCapabilities64,
                      info.commpage_capabilities);
  put_value<uint16_t>(page, kOffsetVersion, kCommpageVersion);
  put_value<uint32_t>(page, kOffsetCpuCapabilities,
                      static_cast<uint32_t>(info.commpage_capabilities));
  put_value<uint8_t>(page, kOffsetNCpus, clamp_u8(info.logical_cpus));
  put_value<uint16_t>(page, kOffsetCacheLineSize, info.cache_line_size);
  put_value<uint8_t>(page, kOffsetActiveCpus, clamp_u8(info.active_cpus));
  put_value<uint8_t>(page, kOffsetPhysicalCpus, clamp_u8(info.physical_cpus));
  put_value<uint8_t>(page, kOffsetLogicalCpus, clamp_u8(info.logical_cpus));
  put_value<uint8_t>(page, kOffsetCpuClusters, clamp_u8(info.cpu_clusters));
  put_value<uint64_t>(page, kOffsetMemorySize, info.memory_size);
  put_value<uint32_t>(page, kOffsetCpuFamily, info.cpufamily);
  put_value<uint32_t>(page, kOffsetKDebugEnable, 0);
  put_value<uint32_t>(page, kOffsetAtmDiagnosticConfig, 0);
  put_value<uint8_t>(page, kOffsetDtraceDofEnabled, 0);
  put_value<uint8_t>(page, kOffsetKernelPageShift, kCommpagePageShift);
  put_value<uint8_t>(page, kOffsetUserPageShift64, kCommpagePageShift);

  const ClockCalibration& clock = info.clock;
  put_value<uint64_t>(page, kOffsetNtTscBase, clock.tsc_base);
  put_value<uint32_t>(page, kOffsetNtScale, clock.nt_scale);
  put_value<uint32_t>(page, kOffsetNtShift, clock.nt_shift);
  put_value<uint64_t>(page, kOffsetNtNsBase, clock.nt_ns_base);
  put_value<uint32_t>(page, kOffsetNtGeneration, clock.nt_generation);
  put_value<uint32_t>(page, kOffsetGtodGeneration, clock.gtod_generation);
  put_value<uint64_t>(page, kOffsetGtodNsBase, clock.gtod_ns_base);
  put_value<uint64_t>(page, kOffsetGtodSecBase, clock.gtod_sec_base);

  put_value<uint64_t>(page, kOffsetApproxTime, 0);
  put_value<uint8_t>(page, kOffsetApproxTimeSupported, 0);
  put_value<uint64_t>(page, kOffsetDyldFlags, 0);
  put_value<uint32_t>(page, kOffsetMemoryPressure, 0);

  struct timespec realtime {};
  if (clock_gettime(CLOCK_REALTIME, &realtime) == 0) {
    const uint64_t now_wall_us =
        static_cast<uint64_t>(realtime.tv_sec) * 1000000ULL +
        static_cast<uint64_t>(realtime.tv_nsec) / 1000ULL;
    const uint64_t now_mono_us = monotonic_raw_now_ns() / 1000ULL;
    const uint64_t boot_us =
        now_wall_us >= now_mono_us ? now_wall_us - now_mono_us : 0;
    put_value<uint64_t>(page, kOffsetBoottimeUsec, boot_us);
  }

  // _COMM_PAGE_NEWTIMEOFDAY_DATA (0xD0-0xF8): a wall-clock snapshot the guest
  // can extrapolate with mach_absolute_time instead of trapping.  tick is in
  // the guest nanotime base; sec/frac are the wall clock at that tick; scale
  // converts ticks to a 2^64 fraction of a second; valid is a FINITE window so
  // the fast path expires and later host clock corrections are observed.
  {
    const uint64_t scale = kNewTimeOfDayScale;
    const uint64_t tick0 = commpage_tick_now(info);
    struct timespec rt {};
    const bool rt_ok = clock_gettime(CLOCK_REALTIME, &rt) == 0;
    const uint64_t tick1 = commpage_tick_now(info);
    const uint64_t tick = tick0 + (tick1 >= tick0 ? (tick1 - tick0) / 2ULL : 0ULL);
    uint64_t sec = 0;
    uint64_t frac = 0;
    if (rt_ok && rt.tv_sec >= 0 && rt.tv_nsec >= 0) {
      sec = static_cast<uint64_t>(rt.tv_sec);
      frac = static_cast<uint64_t>(rt.tv_nsec) * scale;
    }
    put_value<uint64_t>(page, kOffsetNewTimeOfDayTick, tick);
    put_value<uint64_t>(page, kOffsetNewTimeOfDaySec, sec);
    put_value<uint64_t>(page, kOffsetNewTimeOfDayFrac, frac);
    put_value<uint64_t>(page, kOffsetNewTimeOfDayScale, scale);
    put_value<uint64_t>(page, kOffsetNewTimeOfDayValid, kNewTimeOfDayValidTicks);
  }
}

std::mutex g_commpage_mutex;
std::atomic<bool> g_commpage_mapped{false};

void set_error(CommpageError* error, CommpageStatus status,
               int host_errno) noexcept {
  if (error != nullptr) {
    error->status = status;
    error->host_errno = host_errno;
  }
}

}  // namespace

uint32_t derive_intel_cpufamily(uint32_t family, uint32_t model) noexcept {
  if (family != 6u) {
    return kCpuFamilyUnknown;
  }
  switch (model) {
    case 0x17u:
      return kCpuFamilyIntelPenryn;
    case 0x1Au:
    case 0x1Eu:
    case 0x1Fu:
    case 0x2Eu:
      return kCpuFamilyIntelNehalem;
    case 0x25u:
    case 0x2Cu:
    case 0x2Fu:
      return kCpuFamilyIntelWestmere;
    case 0x2Au:
    case 0x2Du:
      return kCpuFamilyIntelSandyBridge;
    case 0x3Au:
    case 0x3Eu:
      return kCpuFamilyIntelIvyBridge;
    case 0x3Cu:
    case 0x3Fu:
    case 0x45u:
    case 0x46u:
      return kCpuFamilyIntelHaswell;
    case 0x3Du:
    case 0x47u:
    case 0x4Fu:
    case 0x56u:
      return kCpuFamilyIntelBroadwell;
    case 0x4Eu:
    case 0x55u:
    case 0x5Eu:
      return kCpuFamilyIntelSkylake;
    case 0x8Eu:
    case 0x9Eu:
      return kCpuFamilyIntelKabyLake;
    case 0x6Au:
    case 0x6Cu:
    case 0x7Du:
    case 0x7Eu:
    case 0x9Fu:
      return kCpuFamilyIntelIceLake;
    case 0xA5u:
    case 0xA6u:
      return kCpuFamilyIntelCometLake;
    default:
      // Newer Intel models (e.g. Alder/Raptor/Meteor/Arrow/Lunar Lake)
      // have no distinct public CPUFAMILY_INTEL_* constant in the published
      // ABI yet; report the latest public Intel family constant consistently.
      return kCpuFamilyIntelCometLake;
  }
}

CpuFeatureDerivation derive_cpu_features(const CpuIdLeaves& leaves) noexcept {
  CpuFeatureDerivation out{};
  CpuFeatureFlags& f = out.features;
  api::CpuCapability raw = api::CpuCapability::none;

  bool raw_mmx = false;
  bool raw_sse = false;
  bool raw_sse2 = false;
  bool raw_sse3 = false;
  bool raw_ssse3 = false;
  bool raw_sse4_1 = false;
  bool raw_sse4_2 = false;
  bool raw_aes = false;
  bool raw_pclmul = false;
  bool raw_fma = false;
  bool raw_avx = false;
  bool raw_f16c = false;
  bool raw_bmi1 = false;
  bool raw_bmi2 = false;
  bool raw_avx2 = false;
  bool raw_avx512f = false;
  bool raw_avx512cd = false;
  bool raw_avx512dq = false;
  bool raw_avx512bw = false;
  bool raw_avx512ifma = false;
  bool raw_avx512vbmi = false;
  bool raw_avx512vl = false;
  bool raw_vaes = false;
  bool raw_vpclmulqdq = false;
  bool raw_avx512vnni = false;
  bool raw_avx512bitalg = false;
  bool raw_avx512vpopcntdq = false;

  if (leaves.leaf1_valid) {
    const uint32_t ecx = leaves.leaf1_ecx;
    const uint32_t edx = leaves.leaf1_edx;
    f.floatingpoint = (edx & (1u << 0)) != 0;
    raw_mmx = (edx & (1u << 23)) != 0;
    raw_sse = (edx & (1u << 25)) != 0;
    raw_sse2 = (edx & (1u << 26)) != 0;
    raw_sse3 = (ecx & (1u << 0)) != 0;
    raw_pclmul = (ecx & (1u << 1)) != 0;
    raw_ssse3 = (ecx & (1u << 9)) != 0;
    raw_fma = (ecx & (1u << 12)) != 0;
    raw_sse4_1 = (ecx & (1u << 19)) != 0;
    raw_sse4_2 = (ecx & (1u << 20)) != 0;
    raw_aes = (ecx & (1u << 25)) != 0;
    f.xsave = (ecx & (1u << 26)) != 0;
    const bool raw_osxsave = (ecx & (1u << 27)) != 0;
    // OSXSAVE is meaningful only when XSAVE is supported.
    f.osxsave = f.xsave && raw_osxsave;
    raw_avx = (ecx & (1u << 28)) != 0;
    raw_f16c = (ecx & (1u << 29)) != 0;
    f.rdrand = (ecx & (1u << 30)) != 0;

    if (raw_sse2) raw = raw | api::CpuCapability::sse2;
    if (raw_sse3) raw = raw | api::CpuCapability::sse3;
    if (raw_ssse3) raw = raw | api::CpuCapability::ssse3;
    if (raw_sse4_1) raw = raw | api::CpuCapability::sse4_1;
    if (raw_sse4_2) raw = raw | api::CpuCapability::sse4_2;
    if (raw_aes) raw = raw | api::CpuCapability::aes;
    if (raw_pclmul) raw = raw | api::CpuCapability::pclmul;
    if (raw_fma) raw = raw | api::CpuCapability::fma;
    if (f.xsave) raw = raw | api::CpuCapability::xsave;
    if (raw_osxsave) raw = raw | api::CpuCapability::osxsave;
    if (raw_avx) raw = raw | api::CpuCapability::avx;
  }

  if (leaves.leaf7_valid) {
    const uint32_t ebx = leaves.leaf7_ebx;
    const uint32_t ecx = leaves.leaf7_ecx;
    f.fsgsbase_cpuid = (ebx & (1u << 0)) != 0;
    raw_bmi1 = (ebx & (1u << 3)) != 0;
    f.hle = (ebx & (1u << 4)) != 0;
    raw_avx2 = (ebx & (1u << 5)) != 0;
    raw_bmi2 = (ebx & (1u << 8)) != 0;
    f.erms = (ebx & (1u << 9)) != 0;
    f.rtm = (ebx & (1u << 11)) != 0;
    raw_avx512f = (ebx & (1u << 16)) != 0;
    raw_avx512dq = (ebx & (1u << 17)) != 0;
    f.rdseed = (ebx & (1u << 18)) != 0;
    f.adx = (ebx & (1u << 19)) != 0;
    raw_avx512ifma = (ebx & (1u << 21)) != 0;
    raw_avx512cd = (ebx & (1u << 28)) != 0;
    raw_avx512bw = (ebx & (1u << 30)) != 0;
    raw_avx512vl = (ebx & (1u << 31)) != 0;
    raw_avx512vbmi = (ecx & (1u << 1)) != 0;
    raw_vaes = (ecx & (1u << 9)) != 0;
    raw_vpclmulqdq = (ecx & (1u << 10)) != 0;
    raw_avx512vnni = (ecx & (1u << 11)) != 0;
    raw_avx512bitalg = (ecx & (1u << 12)) != 0;
    raw_avx512vpopcntdq = (ecx & (1u << 14)) != 0;
    f.la57 = (ecx & (1u << 16)) != 0;
    // XNU's kernel does not support MPX or SGX, so its Commpage never
    // advertises them even when the CPUID bits are present.
    f.mpx = false;
    f.sgx = false;

    if (f.fsgsbase_cpuid) raw = raw | api::CpuCapability::fsgsbase;
    if (raw_avx2) raw = raw | api::CpuCapability::avx2;
    if (raw_avx512f) raw = raw | api::CpuCapability::avx512f;
    if (f.la57) raw = raw | api::CpuCapability::la57;
  }

  if (leaves.ext1_valid) {
    if ((leaves.ext1_edx & (1u << 27)) != 0) {
      f.rdtscp = true;
      raw = raw | api::CpuCapability::rdtscp;
    }
    if ((leaves.ext1_edx & (1u << 29)) != 0) {
      f.long_mode = true;
    }
  }
  if (leaves.ext7_valid && (leaves.ext7_edx & (1u << 8)) != 0) {
    f.invariant_tsc = true;
    raw = raw | api::CpuCapability::invariant_tsc;
  }
  out.cpuid_capabilities = raw;

  // OS-enabled vector state.  OSXSAVE must be present in the CPUID leaf as
  // well as in the snapshot: a masked leaf cannot enable XGETBV.
  const bool osxsave =
      leaves.leaf1_valid && leaves.osxsave_enabled &&
      (leaves.leaf1_ecx & (1u << 26)) != 0 &&
      (leaves.leaf1_ecx & (1u << 27)) != 0;
  const bool xmm_state_ok = osxsave && (leaves.xcr0 & 0x2u) == 0x2u;
  const bool ymm_state_ok = xmm_state_ok && (leaves.xcr0 & 0x4u) == 0x4u;
  const bool zmm_state_ok = ymm_state_ok && (leaves.xcr0 & 0xE0u) == 0xE0u;

  // XNU's vector_unit chain: a higher unit implies all lower ones.
  int vector_unit = 0;
  if (leaves.leaf1_valid) {
    if (raw_avx && ymm_state_ok) {
      vector_unit = 9;
    } else if (raw_sse4_2) {
      vector_unit = 8;
    } else if (raw_sse4_1) {
      vector_unit = 7;
    } else if (raw_ssse3) {
      vector_unit = 6;
    } else if (raw_sse3) {
      vector_unit = 5;
    } else if (raw_sse2) {
      vector_unit = 4;
    } else if (raw_sse) {
      vector_unit = 3;
    } else if (raw_mmx) {
      vector_unit = 2;
    }
  }
  f.mmx = vector_unit >= 2;
  f.sse = vector_unit >= 3;
  f.sse2 = vector_unit >= 4;
  f.sse3 = vector_unit >= 5;
  f.ssse3 = vector_unit >= 6;
  f.sse4_1 = vector_unit >= 7;
  f.sse4_2 = vector_unit >= 8;
  f.avx = vector_unit >= 9;

  // Instructions using XMM registers require the OS to have enabled SSE
  // state; the x86_64 Linux ABI always enables it, but a restricted mask can
  // still remove the SSE2 unit.
  f.aes = raw_aes && vector_unit >= 4;
  f.pclmul = raw_pclmul && vector_unit >= 4;
  f.fma = raw_fma && vector_unit >= 9;
  f.avx2 = raw_avx2 && vector_unit >= 9;
  f.f16c = raw_f16c && vector_unit >= 9;
  // BMI1/BMI2 are VEX encoded: they #UD without OSXSAVE and XCR0 XMM state.
  f.bmi1 = raw_bmi1 && xmm_state_ok;
  f.bmi2 = raw_bmi2 && xmm_state_ok;

  f.avx512f = raw_avx512f && vector_unit >= 9 && raw_avx2 && zmm_state_ok;
  const bool avx512_ok = f.avx512f;
  f.avx512cd = raw_avx512cd && avx512_ok;
  f.avx512dq = raw_avx512dq && avx512_ok;
  f.avx512bw = raw_avx512bw && avx512_ok;
  f.avx512ifma = raw_avx512ifma && avx512_ok;
  f.avx512vbmi = raw_avx512vbmi && avx512_ok;
  f.avx512vl = raw_avx512vl && avx512_ok;
  f.vaes = raw_vaes && avx512_ok;
  f.vpclmulqdq = raw_vpclmulqdq && avx512_ok;
  f.avx512vnni = raw_avx512vnni && avx512_ok;
  f.avx512bitalg = raw_avx512bitalg && avx512_ok;
  f.avx512vpopcntdq = raw_avx512vpopcntdq && avx512_ok;

  f.fsgsbase = f.fsgsbase_cpuid && leaves.fsgsbase_usable;

  api::CpuCapability effective = api::CpuCapability::none;
  if (f.sse2) effective = effective | api::CpuCapability::sse2;
  if (f.sse3) effective = effective | api::CpuCapability::sse3;
  if (f.ssse3) effective = effective | api::CpuCapability::ssse3;
  if (f.sse4_1) effective = effective | api::CpuCapability::sse4_1;
  if (f.sse4_2) effective = effective | api::CpuCapability::sse4_2;
  if (f.aes) effective = effective | api::CpuCapability::aes;
  if (f.pclmul) effective = effective | api::CpuCapability::pclmul;
  if (f.fma) effective = effective | api::CpuCapability::fma;
  if (f.avx) effective = effective | api::CpuCapability::avx;
  if (f.avx2) effective = effective | api::CpuCapability::avx2;
  if (f.xsave) effective = effective | api::CpuCapability::xsave;
  if (f.osxsave) effective = effective | api::CpuCapability::osxsave;
  if (f.fsgsbase) effective = effective | api::CpuCapability::fsgsbase;
  if (f.rdtscp) effective = effective | api::CpuCapability::rdtscp;
  if (f.invariant_tsc) effective = effective | api::CpuCapability::invariant_tsc;
  if (f.la57) effective = effective | api::CpuCapability::la57;
  if (f.avx512f) effective = effective | api::CpuCapability::avx512f;
  out.capabilities = effective;
  return out;
}

uint64_t derive_commpage_capabilities(const CpuFeatureFlags& f,
                                      uint16_t cache_line_size,
                                      uint32_t logical_cpus,
                                      bool tsc_slow) noexcept {
  uint64_t bits = 0;
  if (f.mmx) bits |= kCommCapHasMMX;
  if (f.sse) bits |= kCommCapHasSSE;
  if (f.sse2) bits |= kCommCapHasSSE2;
  if (f.sse3) bits |= kCommCapHasSSE3;
  if (cache_line_size == 32) {
    bits |= kCommCapCache32;
  } else if (cache_line_size == 64) {
    bits |= kCommCapCache64;
  } else if (cache_line_size == 128) {
    bits |= kCommCapCache128;
  }
  bits |= kCommCapFastThreadLocalStorage;
  if (f.ssse3) bits |= kCommCapHasSupplementalSSE3;
  if (f.long_mode) bits |= kCommCap64Bit;
  if (f.sse4_1) bits |= kCommCapHasSSE4_1;
  if (f.sse4_2) bits |= kCommCapHasSSE4_2;
  if (f.aes) bits |= kCommCapHasAES;
  if (tsc_slow) bits |= kCommCapSlow;
  if (logical_cpus == 1) bits |= kCommCapUP;
  bits |= static_cast<uint64_t>(std::min<uint32_t>(logical_cpus, 0xFFu))
          << kCommCapNumCpusShift;
  if (f.avx) bits |= kCommCapHasAVX1_0;
  if (f.rdrand) bits |= kCommCapHasRDRAND;
  if (f.f16c) bits |= kCommCapHasF16C;
  if (f.erms) bits |= kCommCapHasENFSTRG;
  if (f.fma) bits |= kCommCapHasFMA;
  if (f.avx2) bits |= kCommCapHasAVX2_0;
  if (f.bmi1) bits |= kCommCapHasBMI1;
  if (f.bmi2) bits |= kCommCapHasBMI2;
  if (f.rtm) bits |= kCommCapHasRTM;
  if (f.hle) bits |= kCommCapHasHLE;
  if (f.rdseed) bits |= kCommCapHasRDSEED;
  if (f.adx) bits |= kCommCapHasADX;
  // MPX/SGX are deliberately absent: XNU's kernel does not support them.
  if (f.avx512f) bits |= kCommCapHasAVX512F;
  if (f.avx512cd) bits |= kCommCapHasAVX512CD;
  if (f.avx512dq) bits |= kCommCapHasAVX512DQ;
  if (f.avx512bw) bits |= kCommCapHasAVX512BW;
  if (f.avx512ifma) bits |= kCommCapHasAVX512IFMA;
  if (f.avx512vbmi) bits |= kCommCapHasAVX512VBMI;
  if (f.avx512vl) bits |= kCommCapHasAVX512VL;
  if (f.vaes) bits |= kCommCapHasVAES;
  if (f.vpclmulqdq) bits |= kCommCapHasVPCLMULQDQ;
  if (f.avx512vnni) bits |= kCommCapHasAVX512VNNI;
  if (f.avx512bitalg) bits |= kCommCapHasAVX512BITALG;
  if (f.avx512vpopcntdq) bits |= kCommCapHasAVX512VPOPCNTDQ;
  return bits;
}

const MachineInfo& machine_info() noexcept {
  static const MachineInfo info = build_machine_info();
  return info;
}

uint64_t rdtsc_ordered() noexcept {
  uint32_t lo = 0;
  uint32_t hi = 0;
  __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
  return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

uint64_t monotonic_raw_now_ns() noexcept {
  struct timespec ts {};
  if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
      return 0;
    }
  }
  if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
    return 0;
  }
  return static_cast<uint64_t>(ts.tv_sec) * kNsecPerSec +
         static_cast<uint64_t>(ts.tv_nsec);
}

ClockCalibration make_fallback_calibration() noexcept {
  ClockCalibration calibration{};
  calibration.tsc_reliable = false;
  calibration.guest_timebase_valid = false;
  calibration.source = ClockSource::kMonotonicRaw;
  calibration.tsc_hz = 0;
  calibration.tsc_base = 0;
  calibration.nt_scale = 0;
  calibration.nt_shift = 0;
  calibration.nt_ns_base = 0;
  calibration.nt_generation = 0;
  calibration.gtod_generation = 0;
  calibration.gtod_ns_base = 0;
  calibration.gtod_sec_base = 0;
  return calibration;
}

ClockCalibration derive_timebase_from_samples(
    const TimebaseSampleGroup* groups, size_t group_count, uint64_t tsc_base,
    uint64_t ns_base, bool host_invariant_tsc) noexcept {
  ClockCalibration calibration = make_fallback_calibration();
  if (groups == nullptr || group_count < static_cast<size_t>(kMinCalibrationGroups) ||
      group_count > 8 || tsc_base == 0 || ns_base == 0) {
    return calibration;
  }

  std::array<uint64_t, 8> hz{};
  for (size_t i = 0; i < group_count; ++i) {
    const uint64_t tsc_delta = groups[i].tsc_delta;
    const uint64_t ns_delta = groups[i].ns_delta;
    if (tsc_delta == 0 || ns_delta == 0) {
      return calibration;  // non-positive interval: reject the whole batch
    }
    const uint64_t value = static_cast<uint64_t>(
        (static_cast<u128>(tsc_delta) * kNsecPerSec) / ns_delta);
    if (value < kMinTscHz || value > kMaxTscHz) {
      return calibration;  // implausible frequency
    }
    hz[i] = value;
  }
  std::sort(hz.begin(), hz.begin() + static_cast<std::ptrdiff_t>(group_count));

  const uint64_t median = hz[group_count / 2];
  if (median == 0) {
    return calibration;
  }
  // Trim one outlier on each side when there are enough groups, so a single
  // preempted window cannot force a needless fallback on an otherwise stable TSC.
  const uint64_t low = (group_count >= 5) ? hz[1] : hz[0];
  const uint64_t high = (group_count >= 5) ? hz[group_count - 2] : hz[group_count - 1];
  if (high < low ||
      static_cast<u128>(high - low) * 100u > static_cast<u128>(median) * 2u) {
    return calibration;  // drifting / unstable TSC
  }

  // XNU fixed-point timebase: shift the measured frequency above the slow-TSC
  // threshold so the 32-bit scale cannot overflow, then
  // scale = 2^32 * 1e9 / (hz << shift).
  uint32_t shift = 0;
  uint64_t cycles = median;
  while (cycles <= kSlowTscThreshold && shift < 31) {
    ++shift;
    cycles <<= 1;
  }
  const uint64_t scale64 = static_cast<uint64_t>(
      (static_cast<u128>(kNsecPerSec) << 32) / cycles);
  if (scale64 == 0 || scale64 > 0xFFFFFFFFULL) {
    return calibration;  // multiply/shift would overflow the published ABI
  }

  calibration.guest_timebase_valid = true;
  calibration.tsc_hz = median;
  calibration.tsc_base = tsc_base;
  calibration.nt_scale = static_cast<uint32_t>(scale64);
  calibration.nt_shift = shift;
  calibration.nt_ns_base = ns_base;
  calibration.nt_generation = 1;
  calibration.gtod_generation = 1;
  calibration.gtod_ns_base = ns_base;
  calibration.gtod_sec_base = 0;
  if (host_invariant_tsc) {
    calibration.tsc_reliable = true;
    calibration.source = ClockSource::kTsc;
  } else {
    // Host keeps reading CLOCK_MONOTONIC_RAW; only the guest timebase is
    // published from the guest-visible TSC.
    calibration.tsc_reliable = false;
    calibration.source = ClockSource::kMonotonicRaw;
  }
  return calibration;
}

ClockCalibration calibrate_clock() noexcept {
  return machine_info().clock;
}

uint64_t convert_tsc_to_ns(const ClockCalibration& calibration,
                           uint64_t tsc) noexcept {
  if (!calibration.guest_timebase_valid || calibration.nt_scale == 0) {
    return 0;
  }
  if (tsc <= calibration.tsc_base) {
    return calibration.nt_ns_base;
  }
  const uint64_t delta = tsc - calibration.tsc_base;
  const u128 scaled =
      (static_cast<u128>(delta) << calibration.nt_shift) *
      static_cast<u128>(calibration.nt_scale);
  return calibration.nt_ns_base + static_cast<uint64_t>(scaled >> 32);
}

MonotonicClock::MonotonicClock(const ClockCalibration& calibration) noexcept
    : calibration_(calibration) {
  source_ = (calibration_.tsc_reliable && calibration_.nt_scale != 0)
                ? ClockSource::kTsc
                : ClockSource::kMonotonicRaw;
}

uint64_t MonotonicClock::now_ns() noexcept {
  const uint64_t raw =
      source_ == ClockSource::kTsc
          ? convert_tsc_to_ns(calibration_, rdtsc_ordered())
          : monotonic_raw_now_ns();
  uint64_t previous = last_ns_.load(std::memory_order_relaxed);
  for (;;) {
    uint64_t candidate = raw;
    if (candidate == 0 || candidate <= previous) {
      candidate = previous + 1;
    }
    if (last_ns_.compare_exchange_weak(previous, candidate,
                                       std::memory_order_acq_rel,
                                       std::memory_order_relaxed)) {
      return candidate;
    }
  }
}

const ClockCalibration& clock_calibration() noexcept {
  return machine_info().clock;
}

MonotonicClock& system_clock() noexcept {
  static MonotonicClock clock(machine_info().clock);
  return clock;
}

uint64_t clock_now_ns() noexcept {
  return system_clock().now_ns();
}

bool tsc_clock_reliable() noexcept {
  return machine_info().clock.tsc_reliable;
}

CommpageStatus install_commpage(CommpageError* error) noexcept {
  std::lock_guard<std::mutex> lock(g_commpage_mutex);
  if (g_commpage_mapped.load(std::memory_order_acquire)) {
    set_error(error, CommpageStatus::ok, 0);
    return CommpageStatus::ok;
  }

  const MachineInfo& info = machine_info();
  void* const target = reinterpret_cast<void*>(kCommpageBase);
  void* const mapped = ::mmap(target, kCommpageSize, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                              -1, 0);
  if (mapped == MAP_FAILED) {
    const int err = errno;
    const CommpageStatus status = (err == EEXIST)
                                      ? CommpageStatus::address_conflict
                                      : CommpageStatus::map_failed;
    set_error(error, status, err);
    return status;
  }
  if (mapped != target) {
    const int err = EEXIST;
    ::munmap(mapped, kCommpageSize);
    set_error(error, CommpageStatus::map_failed, err);
    return CommpageStatus::map_failed;
  }

  uint8_t* const page = static_cast<uint8_t*>(mapped);
  fill_commpage(page, info);
  if (::mprotect(page, kCommpageSize, PROT_READ) != 0) {
    const int err = errno;
    ::munmap(page, kCommpageSize);
    set_error(error, CommpageStatus::protect_failed, err);
    return CommpageStatus::protect_failed;
  }

  g_commpage_mapped.store(true, std::memory_order_release);
  set_error(error, CommpageStatus::ok, 0);
  return CommpageStatus::ok;
}

CommpageStatus unmap_commpage(CommpageError* error) noexcept {
  std::lock_guard<std::mutex> lock(g_commpage_mutex);
  if (!g_commpage_mapped.load(std::memory_order_acquire)) {
    set_error(error, CommpageStatus::ok, 0);
    return CommpageStatus::ok;
  }
  if (::munmap(reinterpret_cast<void*>(kCommpageBase), kCommpageSize) != 0) {
    const int err = errno;
    set_error(error, CommpageStatus::unmap_failed, err);
    return CommpageStatus::unmap_failed;
  }
  g_commpage_mapped.store(false, std::memory_order_release);
  set_error(error, CommpageStatus::ok, 0);
  return CommpageStatus::ok;
}

bool commpage_mapped() noexcept {
  return g_commpage_mapped.load(std::memory_order_acquire);
}

const uint8_t* commpage_base() noexcept {
  if (!g_commpage_mapped.load(std::memory_order_acquire)) {
    return nullptr;
  }
  return reinterpret_cast<const uint8_t*>(kCommpageBase);
}

}  // namespace cider::arch::x86_64::machine
