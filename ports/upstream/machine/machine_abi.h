// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel integration: x86_64 guest machine ABI values.
//
// Single source for the architecture constants the patched upstream kernel files
// (mig.cpp, bsd_sysctl.cpp) expose to the guest.  The values match B3's machine
// snapshot (ports/arch/x86_64/machine) and XNU's x86_64 ABI.
//
// The guest x86_64 CPU subtype is decided by ONE multi-feature probe
// (host_is_haswell) shared by the shared-cache slice selection (loader_cache)
// and the machine/commpage/sysctl snapshot, so an x86_64h cache and the reported
// CPU_SUBTYPE_X86_64_H never disagree.  Reference: Apfelkern
// kernel/loader.cpp:776-795 host_is_haswell()/guest_cpu_subtype() (GPL-3.0),
// extended here with the OSXSAVE XCR0 XMM/YMM state check required by the
// fusion plan.

#pragma once

#include <cstdint>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

namespace idroid::machine {

// Darwin CPU_TYPE_X86_64.
inline constexpr uint32_t kCpuType = 0x01000007u;

// CPU_SUBTYPE_X86_64_ALL (baseline) and CPU_SUBTYPE_X86_64_H (Haswell / AVX2).
inline constexpr uint32_t kCpuSubtypeX86_64All = 3u;
inline constexpr uint32_t kCpuSubtypeX86_64H = 8u;

// Baseline subtype constant for constexpr consumers (kernel/mig.cpp reports
// HOST_BASIC_INFO from this).  Runtime-reported subtype (commpage/sysctl) uses
// guest_cpu_subtype() below so the decision tracks the actual host.
inline constexpr uint32_t kCpuSubtype = kCpuSubtypeX86_64All;

// Pure translation of the XNU CPUID_X86_64_H_FEATURE_SUBSET decision:
//   leaf1: FMA (12), SSE4.2 (20), MOVBE (22), POPCNT (23), XSAVE (26),
//          OSXSAVE (27), AVX (28)
//   leaf7: BMI1 (3), AVX2 (5), BMI2 (8)
//   ext1 : LZCNT/ABM (5)
// The OS also has to have enabled XMM and YMM state (XCR0 bits 1 and 2), or
// the x86_64h code could fault on its first AVX instruction.
inline bool haswell_feature_subset(uint32_t leaf1_ecx, uint32_t leaf7_ebx,
                                  uint32_t ext1_ecx, uint64_t xcr0) noexcept {
  constexpr uint32_t kLeaf1 =
      (1u << 12) /* FMA */ | (1u << 20) /* SSE4.2 */ |
      (1u << 22) /* MOVBE */ | (1u << 23) /* POPCNT */ |
      (1u << 26) /* XSAVE */ | (1u << 27) /* OSXSAVE */ |
      (1u << 28) /* AVX */;
  constexpr uint32_t kLeaf7 =
      (1u << 3) /* BMI1 */ | (1u << 5) /* AVX2 */ | (1u << 8) /* BMI2 */;
  if ((leaf1_ecx & kLeaf1) != kLeaf1) return false;
  if ((leaf7_ebx & kLeaf7) != kLeaf7) return false;
  if ((ext1_ecx & (1u << 5)) == 0) return false;  // LZCNT
  return (xcr0 & 0x6u) == 0x6u;                   // XMM + YMM state
}

// True when the host exposes the complete Haswell feature set that Apple's
// x86_64h code is built for, with the OS having enabled XMM/YMM state.
inline bool host_is_haswell() noexcept {
#if defined(__x86_64__) || defined(__i386__)
  unsigned a = 0, b = 0, c = 0, d = 0;
  if (__get_cpuid(1, &a, &b, &c, &d) == 0) return false;
  const uint32_t leaf1_ecx = static_cast<uint32_t>(c);

  unsigned a7 = 0, b7 = 0, c7 = 0, d7 = 0;
  if (__get_cpuid_count(7, 0, &a7, &b7, &c7, &d7) == 0) return false;
  const uint32_t leaf7_ebx = static_cast<uint32_t>(b7);

  unsigned a8 = 0, b8 = 0, c8 = 0, d8 = 0;
  if (__get_cpuid(0x80000001u, &a8, &b8, &c8, &d8) == 0) return false;
  const uint32_t ext1_ecx = static_cast<uint32_t>(c8);

  uint64_t xcr0 = 0;
  if ((leaf1_ecx & (1u << 27)) != 0) {  // XGETBV is safe only with OSXSAVE
    uint32_t xcr0_lo = 0, xcr0_hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0) : "memory");
    xcr0 = (static_cast<uint64_t>(xcr0_hi) << 32) | xcr0_lo;
  }
  return haswell_feature_subset(leaf1_ecx, leaf7_ebx, ext1_ecx, xcr0);
#else
  return false;
#endif
}

// CPU subtype the guest should report for this host: CPU_SUBTYPE_X86_64_H (8)
// when the full Haswell feature set is usable, otherwise the baseline (3).
inline uint32_t guest_cpu_subtype() noexcept {
  return host_is_haswell() ? kCpuSubtypeX86_64H : kCpuSubtypeX86_64All;
}

// Intel guest pages are 4 KiB, unlike the 16 KiB arm64 pages.
inline constexpr uint32_t kGuestPageSize = 4096u;
inline constexpr uint32_t kGuestPageShift = 12u;

// /proc/meminfo reports KiB; one 4 KiB guest page is 4 KiB.
inline constexpr uint32_t kKibPerGuestPage = kGuestPageSize / 1024u;

// Unified nanosecond timebase exported by idroid::commpage on x86_64.
inline constexpr uint64_t kTimebaseNumer = 1;
inline constexpr uint64_t kTimebaseDenom = 1;
inline constexpr uint64_t kFrequency = 1000000000ull;

}  // namespace idroid::machine
