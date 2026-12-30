// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

#include <algorithm>
#include <string_view>
#include <utility>

namespace cider::unrosetta2::profile {

// Stopped Guest only. Keep the actual mapping, even if Window::eligible
// rejects it. Never dereference host storage or normalize a tagged address.
using Target = std::pair<std::string_view, const Mapping*>;

inline Target target(const Guest& guest, uint64_t va, unsigned width, Access access) {
  constexpr auto limit = arch::arm64::kGuestAddressLimit;
  if (!guest.memory_consistent()) return {"inconsistent", nullptr};
  if (va >> 56) return {"tagged", nullptr};
  if (!width || va > limit - width) return {"outside", nullptr};
  const auto& maps = guest.mappings;
  const auto m = std::lower_bound(maps.begin(), maps.end(), va,
      [](const Mapping& item, uint64_t address) { return item.end <= address; });
  if (m == maps.end() || m->begin > va) return {"gap", nullptr};
  if (m->end - va < width) return {"split", nullptr};
  if (!m->host || !m->epoch || m->end > limit || (m->begin | m->end) % kPageSize)
    return {"invalid", nullptr};
  if (!(m->protection & access)) return {"denied", nullptr};
  if (m->local_alias) return {m->external ? "external-alias" : "alias", &*m};
  if (m->shared) return {m->external ? "external-shared" : "shared", &*m};
  if (m->object_id != m->epoch) return {"other-id", &*m};
  return {m->external ? "direct" : "anon", &*m};
}

// Cache is an address envelope, not proof of a particular file or image.
inline const char* region(const Guest& guest, const Mapping& m, uint64_t sp) {
  if (m.begin <= sp && sp < m.end) return "sp";
  constexpr auto limit = arch::arm64::kGuestAddressLimit;
  if (guest.cache_base && guest.cache_base < limit && guest.cache_size &&
      guest.cache_size <= limit - guest.cache_base) {
    const auto end = guest.cache_base + guest.cache_size;
    if (m.begin >= guest.cache_base && m.end <= end) return "cache";
    if (m.begin < end && m.end > guest.cache_base) return "partial";
  }
  return "other";
}

}  // namespace cider::unrosetta2::profile
