// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "cpu.h"

#include <cstdint>

namespace cider::api {

// ikernel units currently compile against a nanosecond internal timebase.
// Guest-visible clocks are independent ABI profiles; never substitute one
// domain's absolute deadline or duration into another without conversion.
inline constexpr uint32_t kPlatformClockContractVersion = 1;
inline constexpr uint64_t kInternalFrequencyHz = 1'000'000'000ULL;

struct ClockProfile {
  uint32_t contract_version = kPlatformClockContractVersion;
  ArchSlice arch_slice = ArchSlice::unknown;
  uint64_t frequency_hz = 0;
  uint32_t numer = 0;   // nanoseconds = ticks * numer / denom
  uint32_t denom = 0;

  constexpr bool valid() const noexcept {
    return contract_version == kPlatformClockContractVersion &&
           arch_slice != ArchSlice::unknown && numer && denom && frequency_hz &&
           frequency_hz <= kInternalFrequencyHz &&
           frequency_hz * numer == kInternalFrequencyHz * denom;
  }
};

inline constexpr ClockProfile kX86Clock{
    .arch_slice = ArchSlice::x86_64, .frequency_hz = kInternalFrequencyHz,
    .numer = 1, .denom = 1};
inline constexpr ClockProfile kArm64Clock{
    .arch_slice = ArchSlice::arm64, .frequency_hz = 24'000'000,
    .numer = 125, .denom = 3};

inline constexpr ClockProfile guest_clock_profile(ArchSlice arch) noexcept {
  switch (arch) {
    case ArchSlice::x86_64: case ArchSlice::x86_64h: {
      auto profile = kX86Clock;
      profile.arch_slice = arch;
      return profile;
    }
    case ArchSlice::arm64: case ArchSlice::arm64e: {
      auto profile = kArm64Clock;
      profile.arch_slice = arch;
      return profile;
    }
    default: return {};
  }
}

namespace clock_detail {
__extension__ typedef unsigned __int128 Wide;
inline constexpr uint64_t saturate(Wide value) noexcept {
  return value > UINT64_MAX ? UINT64_MAX : static_cast<uint64_t>(value);
}
}  // namespace clock_detail

// Pure integer conversions. Invalid profile => 0 (callers must validate the
// profile before accepting a guest clock). Saturation avoids a distant
// deadline wrapping into a short wait.
inline constexpr uint64_t ns_to_ticks(uint64_t ns, ClockProfile p) noexcept {
  using namespace clock_detail;
  return p.valid() ? saturate(static_cast<Wide>(ns) * p.denom / p.numer) : 0;
}
inline constexpr uint64_t ticks_to_ns(uint64_t ticks, ClockProfile p) noexcept {
  using namespace clock_detail;
  return p.valid() ? saturate(static_cast<Wide>(ticks) * p.numer / p.denom) : 0;
}
// Round wait durations upward: never intentionally expire a sub-nanosecond
// fractional deadline early.
inline constexpr uint64_t ticks_to_ns_ceil(uint64_t ticks, ClockProfile p) noexcept {
  using namespace clock_detail;
  return p.valid() ? saturate((static_cast<Wide>(ticks) * p.numer + p.denom - 1) /
                              p.denom) : 0;
}

static_assert(kArm64Clock.valid() && kX86Clock.valid());
static_assert(ns_to_ticks(1'000'000'000, kArm64Clock) == 24'000'000);
static_assert(ticks_to_ns(24'000'000, kArm64Clock) == 1'000'000'000);
static_assert(ticks_to_ns(UINT64_MAX, kArm64Clock) == UINT64_MAX);

}  // namespace cider::api
