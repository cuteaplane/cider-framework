// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "platform_clock.h"

namespace cider::api {

// Library/loader-proven execution ABI identity. This describes the selected
// Mach-O slice and its page/timebase ABI; it does not claim a particular
// Apple device, CPUID feature, PAC implementation or security entitlement.
// Native CPU subtype selection still follows the native loader's host probe.
struct GuestMachineProfile {
  ArchSlice arch_slice = ArchSlice::unknown;
  uint32_t darwin_cpu_type = 0;
  uint32_t darwin_cpu_subtype = 0;
  uint32_t page_size = 0;
  ClockProfile clock{};
  const char* arch_name = nullptr;  // static descriptive string, not serialized

  constexpr bool valid() const noexcept {
    return arch_slice != ArchSlice::unknown && darwin_cpu_type && page_size &&
           clock.valid() && arch_name;
  }
};

inline constexpr GuestMachineProfile guest_machine_profile(ArchSlice slice) noexcept {
  switch (slice) {
    case ArchSlice::x86_64:
      return {slice, 0x01000007u, 3, 4096, guest_clock_profile(slice), "x86_64"};
    case ArchSlice::x86_64h:
      return {slice, 0x01000007u, 8, 4096, guest_clock_profile(slice), "x86_64h"};
    case ArchSlice::arm64:
      return {slice, 0x0100000cu, 0, 16384, guest_clock_profile(slice), "arm64"};
    case ArchSlice::arm64e:
      return {slice, 0x0100000cu, 2, 16384, guest_clock_profile(slice), "arm64e"};
    default:
      return {};
  }
}

static_assert(guest_machine_profile(ArchSlice::x86_64h).page_size == kGuestPageSize);
static_assert(guest_machine_profile(ArchSlice::arm64e).darwin_cpu_subtype == 2);
static_assert(guest_machine_profile(ArchSlice::arm64).page_size == 16384);

}  // namespace cider::api
