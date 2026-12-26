// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/image/image.h"

#include <array>
#include <cstdint>

namespace cider::unrosetta2 {

inline constexpr uint64_t kCommpageReadOnlyBase = 0x0000'000F'FFFF'4000ULL;
inline constexpr uint64_t kCommpageReadWriteBase = 0x0000'000F'FFFF'C000ULL;

// The 16 KiB ARM64 Darwin commpage v3. The user counter is the 24 MHz
// monotonic guest view of the shared platform clock, not host nanoseconds.
// Both guest pages receive the same initial image; time fields that need
// ongoing updates remain disabled until the runner implements them.
std::array<std::byte, kPageSize> build_commpage();

}  // namespace cider::unrosetta2
