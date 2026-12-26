// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_machine.h"

namespace cider::arch::arm64 {

// Translated guest placement policy, not a host VA or native x86 profile.
// Parsed image addresses may lie below the anonymous allocation floor.
inline constexpr uint64_t kGuestAddressLimit = uint64_t{1} << 39;
inline constexpr uint64_t kMinimumAddress = uint64_t{1} << 32;
inline constexpr uint64_t kPageSize = api::guest_machine_profile(api::ArchSlice::arm64).page_size;

}  // namespace cider::arch::arm64
