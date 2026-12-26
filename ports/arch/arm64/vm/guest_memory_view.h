// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory.h"
#include "arch/arm64/exec/backend.h"

#include <algorithm>

namespace cider::unrosetta2 {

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
    auto it = std::lower_bound(g.mappings.begin(), g.mappings.end(), addr,
        [](const Mapping& m, uint64_t a) { return m.end <= a; });
    if (it == g.mappings.end() || addr < it->begin || addr >= it->end || !it->host) return {};
    const size_t count = std::min<uint64_t>(limit, it->end - addr);
    auto* host = g.translate(addr, count, static_cast<uint32_t>(mode));
    return host ? api::GuestSpan{host, count} : api::GuestSpan{};
  }};
}

}  // namespace cider::unrosetta2
