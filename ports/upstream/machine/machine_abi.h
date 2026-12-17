// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel integration: x86_64 guest machine ABI values.
//
// Single source for the architecture constants the patched upstream kernel files
// (mig.cpp, bsd_sysctl.cpp) expose to the guest.  The values match B3's machine
// snapshot (ports/arch/x86_64/machine) and XNU's x86_64 ABI.

#pragma once

#include <cstdint>

namespace idroid::machine {

// Darwin CPU_TYPE_X86_64 / CPU_SUBTYPE_X86_64_ALL.
inline constexpr uint32_t kCpuType = 0x01000007u;
inline constexpr uint32_t kCpuSubtype = 3u;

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
