// SPDX-License-Identifier: GPL-3.0-or-later
//
// K4 unit tests: x86_64 machine/commpage/sysctl integration with B3.

#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

#include "arch/x86_64/machine/commpage.h"
#include "arch/x86_64/machine/sysctl.h"
#include "commpage.h"
#include "upstream/machine/machine_abi.h"
#include "upstream/machine/machine_diag.h"
#include "upstream/machine/sysctl_bridge.h"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using cider::arch::x86_64::machine::SysctlType;
using cider::arch::x86_64::machine::SysctlValue;

void test_machine_abi() {
  using namespace idroid::machine;
  check(kCpuType == 0x01000007u, "CPU_TYPE_X86_64");
  check(kCpuSubtype == 3u, "CPU_SUBTYPE_X86_64_ALL");
  check(kCpuSubtypeX86_64All == 3u && kCpuSubtypeX86_64H == 8u,
        "x86_64 subtype constants 3 / 8");
  check(guest_cpu_subtype() == (host_is_haswell() ? kCpuSubtypeX86_64H
                                                   : kCpuSubtypeX86_64All),
        "guest_cpu_subtype derives from host_is_haswell");
  check(guest_cpu_subtype() == 3u || guest_cpu_subtype() == 8u,
        "guest_cpu_subtype is 3 or 8");
  check(kGuestPageSize == 4096u, "guest page size 4096");
  check(kGuestPageShift == 12u, "guest page shift 12");
  check(kKibPerGuestPage == 4u, "KiB per guest page 4");
  check(kTimebaseNumer == 1 && kTimebaseDenom == 1, "1:1 nanosecond timebase");
  check(kFrequency == 1000000000ull, "1 GHz frequency");
}

// CPU subtype reporting consistency. Every guest-facing source must agree with
// the single runtime source machine::guest_cpu_subtype(), which follows the
// host capability (x86_64h/8 on a full Haswell host, baseline/3 otherwise).
// kernel/mig.cpp routes HOST_BASIC_INFO / HOST_PREFERRED_USER_ARCH /
// PROCESSOR_BASIC_INFO through cpu_subtype_reported() which calls this same
// source, so it must match hw.cpusubtype and the commpage MachineInfo.
void test_cpu_subtype_reporting() {
  using namespace idroid::machine;
  const bool haswell = host_is_haswell();
  const uint32_t want = haswell ? kCpuSubtypeX86_64H : kCpuSubtypeX86_64All;
  std::printf("k4_cpu_subtype: host_is_haswell=%d guest_cpu_subtype=%u\n",
              haswell ? 1 : 0, guest_cpu_subtype());
  check(want == kCpuSubtypeX86_64All || want == kCpuSubtypeX86_64H,
        "capability branch yields 3 (baseline) or 8 (Haswell)");
  check(guest_cpu_subtype() == want,
        "reported subtype matches host capability branch");
  check(guest_cpu_subtype() ==
            (haswell ? kCpuSubtypeX86_64H : kCpuSubtypeX86_64All),
        "reported subtype tracks capability, never a fixed constant");
  const SysctlResult r = sysctlbyname("hw.cpusubtype");
  check(r.kind == SysctlKind::kI32 &&
            static_cast<uint32_t>(r.number) == guest_cpu_subtype(),
        "hw.cpusubtype agrees with capability branch");
}

void test_haswell_subset() {
  using namespace idroid::machine;
  constexpr uint32_t kHaswellLeaf1 =
      (1u << 12) | (1u << 20) | (1u << 22) | (1u << 23) | (1u << 26) |
      (1u << 27) | (1u << 28);
  constexpr uint32_t kHaswellLeaf7 = (1u << 3) | (1u << 5) | (1u << 8);
  constexpr uint32_t kHaswellExt1 = (1u << 5);
  check(haswell_feature_subset(kHaswellLeaf1, kHaswellLeaf7, kHaswellExt1,
                               0x6u),
        "Haswell subset accepts full feature mask with XMM/YMM state");
  check(!haswell_feature_subset(kHaswellLeaf1 & ~(1u << 20), kHaswellLeaf7,
                                kHaswellExt1, 0x6u),
        "Haswell subset rejects missing SSE4.2");
  check(!haswell_feature_subset(kHaswellLeaf1 & ~(1u << 23), kHaswellLeaf7,
                                kHaswellExt1, 0x6u),
        "Haswell subset rejects missing POPCNT");
  check(!haswell_feature_subset(kHaswellLeaf1 & ~(1u << 22), kHaswellLeaf7,
                                kHaswellExt1, 0x6u),
        "Haswell subset rejects missing MOVBE");
  check(!haswell_feature_subset(kHaswellLeaf1, kHaswellLeaf7 & ~(1u << 3),
                                kHaswellExt1, 0x6u) &&
            !haswell_feature_subset(kHaswellLeaf1, kHaswellLeaf7 & ~(1u << 5),
                                    kHaswellExt1, 0x6u) &&
            !haswell_feature_subset(kHaswellLeaf1, kHaswellLeaf7 & ~(1u << 8),
                                    kHaswellExt1, 0x6u),
        "Haswell subset rejects missing BMI1/AVX2/BMI2");
  check(!haswell_feature_subset(kHaswellLeaf1, kHaswellLeaf7,
                                kHaswellExt1 & ~(1u << 5), 0x6u),
        "Haswell subset rejects missing LZCNT");
  check(!haswell_feature_subset(kHaswellLeaf1, kHaswellLeaf7, kHaswellExt1,
                                0x2u) &&
            !haswell_feature_subset(kHaswellLeaf1, kHaswellLeaf7, kHaswellExt1,
                                    0x4u) &&
            !haswell_feature_subset(kHaswellLeaf1 & ~(1u << 27),
                                    kHaswellLeaf7, kHaswellExt1, 0x6u) &&
            !haswell_feature_subset(kHaswellLeaf1 & ~(1u << 26),
                                    kHaswellLeaf7, kHaswellExt1, 0x6u),
        "Haswell subset rejects missing OSXSAVE/XSAVE/XMM/YMM state");
}

void test_commpage_constants() {
  check(idroid::commpage::kTimebaseNumer == 1, "commpage numer 1");
  check(idroid::commpage::kTimebaseDenom == 1, "commpage denom 1");
  check(idroid::commpage::kFrequency == 1000000000ull, "commpage frequency 1e9");
  check(idroid::commpage::frequency() == 1000000000ull,
        "commpage::frequency() == 1e9");
  check(idroid::commpage::host_frequency() == 1000000000ull,
        "commpage::host_frequency() == 1e9");
  check(idroid::commpage::reported_frequency() == 1000000000ull,
        "commpage::reported_frequency() == 1e9");
  check(idroid::commpage::frequency() ==
            cider::arch::x86_64::machine::kGuestTimebaseFrequencyHz,
        "commpage frequency matches guest timebase constant");
}

void test_commpage_clock() {
  const uint64_t t0 = idroid::commpage::absolute_time();
  std::this_thread::sleep_for(std::chrono::milliseconds(2));
  const uint64_t t1 = idroid::commpage::absolute_time();
  check(t0 > 0 && t1 > t0, "absolute_time advances in nanoseconds");
  check(t1 - t0 >= 1000000ull, "absolute_time delta >= 1 ms in ns");

  const uint64_t b3 = cider::arch::x86_64::machine::clock_now_ns();
  const uint64_t us = idroid::commpage::absolute_time();
  check(us >= b3 && us - b3 < 100000000ull,
        "absolute_time matches B3 clock_now_ns");
}

void test_commpage_install() {
  using namespace cider::arch::x86_64::machine;
  idroid::commpage::install();
  check(commpage_mapped(), "B3 commpage mapped after install");
  const uint8_t* base = commpage_base();
  check(base == reinterpret_cast<const uint8_t*>(kCommpageBase),
        "commpage base is B3 kCommpageBase");
  if (base != nullptr) {
    check(std::memcmp(base + kOffsetSignature, "commpage 64-bit", 15) == 0,
          "commpage signature");
    uint16_t version = 0;
    std::memcpy(&version, base + kOffsetVersion, sizeof version);
    check(version == kCommpageVersion, "commpage version 14");
    uint8_t user_shift = 0;
    std::memcpy(&user_shift, base + kOffsetUserPageShift64, sizeof user_shift);
    check(user_shift == 12, "commpage user page shift 12");
    uint64_t caps = 0;
    std::memcpy(&caps, base + kOffsetCpuCapabilities64, sizeof caps);
    check(caps != 0, "commpage capabilities populated");
  }
  // Idempotent second install must not fail or remap.
  idroid::commpage::install();
  check(commpage_mapped() && commpage_base() == base, "install is idempotent");
}

void test_quiescent_tick() {
  idroid::commpage::install();
  const uint64_t before = idroid::commpage::quiescent_counter();
  std::this_thread::sleep_for(std::chrono::milliseconds(8));
  idroid::commpage::quiescent_tick();
  const uint64_t after = idroid::commpage::quiescent_counter();
  check(after == before + 1, "quiescent_tick advances after interval");
  // Immediate second call is paced: no further step yet.
  idroid::commpage::quiescent_tick();
  check(idroid::commpage::quiescent_counter() == after,
        "quiescent_tick is paced");
}

void test_sysctl_bridge() {
  using namespace idroid::machine;
  {
    const SysctlResult r = sysctlbyname("hw.machine");
    check(r.kind == SysctlKind::kString && r.string != nullptr &&
              std::strcmp(r.string, "x86_64") == 0,
          "bridge hw.machine == x86_64");
    check(r.size == 7, "bridge hw.machine size includes NUL");
  }
  {
    const SysctlResult r = sysctlbyname("hw.cputype");
    check(r.kind == SysctlKind::kI32 && r.number == 0x01000007,
          "bridge hw.cputype == 0x01000007");
  }
  {
    const SysctlResult r = sysctlbyname("hw.cpusubtype");
    check(r.kind == SysctlKind::kI32 &&
              static_cast<uint32_t>(r.number) == idroid::machine::guest_cpu_subtype(),
          "bridge hw.cpusubtype == guest_cpu_subtype()");
  }
  {
    const SysctlResult r = sysctlbyname("hw.pagesize");
    check(r.kind == SysctlKind::kI32 && r.number == 4096,
          "bridge hw.pagesize == 4096 (int32)");
  }
  {
    const SysctlResult r = sysctlbyname("hw.pagesize32");
    check(r.kind == SysctlKind::kI64 && r.number == 4096,
          "bridge hw.pagesize32 == 4096");
  }
  {
    const SysctlResult r = sysctlbyname("hw.optional.x86_64");
    check(r.kind == SysctlKind::kI32 && r.number == 1,
          "bridge hw.optional.x86_64 == 1");
  }
  {
    // ARM-only optional names are not present in B3.
    const SysctlResult r = sysctlbyname("hw.optional.arm64");
    check(r.kind == SysctlKind::kNone, "bridge does not claim arm64");
  }
  // Every B3 hw.optional.* entry must agree through the bridge.
  static const char* const kOptionalNames[] = {
      "hw.optional.floatingpoint", "hw.optional.mmx",
      "hw.optional.sse",           "hw.optional.sse2",
      "hw.optional.sse3",          "hw.optional.supplementalsse3",
      "hw.optional.sse4_1",        "hw.optional.sse4_2",
      "hw.optional.x86_64",        "hw.optional.aes",
      "hw.optional.pclmulqdq",     "hw.optional.avx1_0",
      "hw.optional.avx2_0",        "hw.optional.fma",
      "hw.optional.f16c",          "hw.optional.rdrand",
      "hw.optional.fsgsbase",      "hw.optional.rdtscp",
      "hw.optional.invariant_tsc", "hw.optional.la57",
      "hw.optional.xsave",         "hw.optional.osxsave",
      "hw.optional.avx512f",       "hw.optional.avx512cd",
      "hw.optional.avx512dq",      "hw.optional.avx512bw",
      "hw.optional.avx512vl",      "hw.optional.avx512ifma",
      "hw.optional.avx512vbmi",    "hw.optional.bmi1",
      "hw.optional.bmi2",          "hw.optional.rtm",
      "hw.optional.hle",           "hw.optional.mpx",
      "hw.optional.sgx",           "hw.optional.enfstrg",
      "hw.optional.erms",          "hw.optional.rdseed",
      "hw.optional.adx",
  };
  bool all_match = true;
  for (const char* name : kOptionalNames) {
    SysctlValue b3{};
    const bool b3_ok =
        cider::arch::x86_64::machine::sysctlbyname(name, b3);
    const SysctlResult r = sysctlbyname(name);
    if (!b3_ok || b3.type != SysctlType::int32 ||
        r.kind != SysctlKind::kI32 || r.number != b3.i32) {
      std::fprintf(stderr, "mismatch for %s\n", name);
      all_match = false;
    }
  }
  check(all_match, "bridge hw.optional.* matches B3");
  {
    const SysctlResult r = sysctlbyname("hw.tbfrequency");
    check(r.kind == SysctlKind::kI64 &&
              r.number == static_cast<int64_t>(
                              cider::arch::x86_64::machine::
                                  kGuestTimebaseFrequencyHz),
          "bridge hw.tbfrequency == 1 GHz timebase");
  }
  {
    const SysctlResult name = sysctlbyname("hw.perflevel0.name");
    const SysctlResult logical = sysctlbyname("hw.perflevel0.logicalcpu_max");
    const SysctlResult phys = sysctlbyname("hw.perflevel0.physicalcpu_max");
    const SysctlResult l2 = sysctlbyname("hw.perflevel0.cpusperl2");
    check(name.kind == SysctlKind::kString && name.string != nullptr &&
              std::strcmp(name.string, "Standard") == 0 &&
              logical.kind == SysctlKind::kI32 && logical.number >= 1 &&
              phys.kind == SysctlKind::kI32 && phys.number >= 1 &&
              l2.kind == SysctlKind::kI32 && l2.number >= 1,
          "bridge hw.perflevel0 exposes XNU Standard topology");
  }
  // Unknown name is reported as kNone.
  check(sysctlbyname("hw.no_such_key").kind == SysctlKind::kNone,
        "bridge unknown sysctl is kNone");
  check(sysctlbyname("hw.machine", 0).kind == SysctlKind::kNone,
        "bridge rejects empty name");
}

}  // namespace

int main() {
  test_machine_abi();
  test_haswell_subset();
  test_cpu_subtype_reporting();
  test_commpage_constants();
  test_commpage_clock();
  test_commpage_install();
  test_quiescent_tick();
  test_sysctl_bridge();
  if (g_failures != 0) {
    std::fprintf(stderr, "k4_machine_test: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("k4_machine_test: all checks passed\n");
  return 0;
}
