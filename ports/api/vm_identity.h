// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "vm.h"

namespace cider::api {

// Optional lifetime query beside the stable V1 sparse-region ABI. Unlike a
// region's address-based ID, this opaque host-only value identifies an
// existing backing lifetime. It is never passed to the guest or interpreted
// as an address. Zero means unavailable, including permissions/invalid range.
// Callers still compare guest address + identity and revalidate access at a
// stopped guest boundary; a successful query is not a memory reservation.
struct MappingLifetime {
  uint64_t epoch = 0;
  constexpr explicit operator bool() const noexcept { return epoch != 0; }
  constexpr bool operator==(const MappingLifetime&) const = default;
};

template<class Memory>
concept MappingLifetimeProvider = requires(const Memory& memory, uint64_t address,
                                           uint64_t length, MemoryProtection access) {
  { memory.mapping_lifetime(address, length, access) } -> std::same_as<MappingLifetime>;
};

}  // namespace cider::api
