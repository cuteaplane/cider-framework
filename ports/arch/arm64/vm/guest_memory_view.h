// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory.h"
#include "arch/arm64/exec/backend.h"

#include <algorithm>

namespace cider::unrosetta2 {

namespace vm_detail {

// Readers may share a stopped Guest. Keep hints local to the host thread,
// never cache a backing pointer or epoch, and validate even a matching page:
// a split, exec or another Guest can put a different record at the same index.
// The caller still checks VM consistency, backing and permissions. Access
// only selects an instruction or data hint, never grants access.
inline const Mapping* find_mapping(const std::vector<Mapping>& mappings, uint64_t address,
                                   uint32_t access) noexcept {
  struct Hint { uint64_t page; size_t index; };
  static thread_local Hint hints[2][16]{};
  const uint64_t page = address / kPageSize;
  auto& hint = hints[(access & Execute) != 0][(page ^ (page >> 4) ^ (page >> 8)) & 15];
  if (hint.page == page && hint.index < mappings.size()) {
    const auto& m = mappings[hint.index];
    if (m.begin <= address && address < m.end) return &m;
  }
  const auto it = std::lower_bound(mappings.begin(), mappings.end(), address,
      [](const Mapping& m, uint64_t a) { return m.end <= a; });
  if (it == mappings.end() || it->begin > address) return nullptr;
  hint = {page, static_cast<size_t>(it - mappings.begin())};
  return &*it;
}

}  // namespace vm_detail

// Borrowed at a stopped/serialized guest boundary only. The caller must
// finish all prepared copies before resuming a CPU or changing its mappings.
inline api::GuestMemoryView guest_memory_view(const Guest& guest) {
  static_assert(Read == static_cast<uint32_t>(api::MemoryProtection::read));
  static_assert(Write == static_cast<uint32_t>(api::MemoryProtection::write));
  return {&guest, [](const void* ctx, uint64_t addr, size_t limit, api::MemoryProtection mode)
              -> api::GuestSpan {
    if (!limit || (mode != api::MemoryProtection::read && mode != api::MemoryProtection::write))
      return {};
    const auto& g = *static_cast<const Guest*>(ctx);
    if (!g.memory_consistent()) return {};
    const auto access = static_cast<uint32_t>(mode);
    const auto* m = vm_detail::find_mapping(g.mappings, addr, access);
    if (!m || !m->host || (m->protection & access) != access) return {};
    return {m->host + (addr - m->begin), std::min<uint64_t>(limit, m->end - addr)};
  }};
}

}  // namespace cider::unrosetta2
