// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_memory.h"

#include <algorithm>

namespace cider::unrosetta2::native {

Borrow borrow(const Guest& guest, uint64_t tagged, uint64_t size, Access access) {
  constexpr auto limit = arch::arm64::kGuestAddressLimit;
  const uint64_t va = tagged & 0x00ffffffffffffffULL;  // Same TBI as Dynarmic.
  if (!guest.memory_consistent() || !size || va >= limit || size > limit - va ||
      (access != Read && access != Write))
    return {};
  const auto& maps = guest.mappings;
  auto it = std::lower_bound(maps.begin(), maps.end(), va,
                             [](const Mapping& m, uint64_t v) { return m.end <= v; });
  // Check Guest::translate's single-mapping contract and the additional
  // backing restrictions from the same record, with just one lookup.
  if (it == maps.end() || it->begin > va || size > it->end - va || !it->host ||
      !(it->protection & access) || it->shared || it->external || !it->epoch || !it->object_id ||
      (it->protection & Execute) || it->object_offset > UINT64_MAX - (va - it->begin))
    return {};
  const auto offset = it->object_offset + (va - it->begin);
  if (size > UINT64_MAX - offset) return {};
  return {it->host + (va - it->begin), it->object_id, offset, size,
          bool(it->protection & Write)};
}

MoveWindow move_window(const Guest& guest, uint64_t start, uint64_t dst,
                       uint64_t next_src, uint64_t count) {
  constexpr uint64_t limit = arch::arm64::kGuestAddressLimit;
  constexpr uint64_t mask = 0x00ffffffffffffffULL;
  if (dst < start || dst - start > limit - 64) return {};
  const uint64_t prefix = dst - start;
  if (count > limit - prefix - 64 || (next_src & mask) < prefix + 32) return {};
  const uint64_t length = prefix + count + 64;
  return {borrow(guest, next_src - prefix - 32, length, Read),
          borrow(guest, start, length, Write), prefix};
}

bool Borrow::overlaps(const Borrow& other) const {
  auto intersects = [&](uint64_t a, uint64_t b) {
    return a <= b ? b - a < size : a - b < other.size;
  };
  return (object == other.object && intersects(offset, other.offset)) ||
         intersects(reinterpret_cast<uintptr_t>(host), reinterpret_cast<uintptr_t>(other.host));
}

}  // namespace cider::unrosetta2::native
