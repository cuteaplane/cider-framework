// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

#include <algorithm>
#include <sys/mman.h>
#include <unistd.h>

namespace cider::unrosetta2::vm_detail {

inline constexpr size_t kResidencyBatch = 256;

// Only query the backing of a validated mapping, never the numerical guest VA.
// A fault in any host subpage counts once, even on a guest PROT_NONE page.
inline bool mapped_residency(const Mapping& m, uint64_t start, size_t pages,
                             uint8_t* out) noexcept {
  if (!m.host || start < m.begin || start >= m.end || (start % kPageSize) ||
      !pages || pages > kResidencyBatch || pages > (m.end - start) / kPageSize)
    return false;
  const size_t host_page = ::getpagesize();
  unsigned char host[kResidencyBatch * 4];
  const size_t per = kPageSize / host_page;
  if (kPageSize % host_page || per > sizeof(host) / pages) return false;
  if (::mincore(m.host + (start - m.begin), pages * kPageSize, host)) return false;
  for (size_t i = 0; i < pages; ++i) {
    const auto* first = host + i * per;
    out[i] = std::any_of(first, first + per, [](unsigned char v) { return v & 1; });
  }
  return true;
}

}  // namespace cider::unrosetta2::vm_detail
