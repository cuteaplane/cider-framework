// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "image.h"

#include <span>

namespace cider::api {

// Form the half-open mapped extent without address wrap. The caller still
// decides which address-space ceiling, page alignment and empty-range rule
// is appropriate; a successful zero-length extent is allowed here. On
// failure out stays unchanged. GuestRange::overlaps handles empty ranges.
[[nodiscard]] constexpr bool checked_image_range(uint64_t address, uint64_t size,
                                                 uint64_t limit, GuestRange& out) noexcept {
  if (address > limit || size > limit - address) return false;
  out = {address, address + size};
  return true;
}

// Derive only these three flags from an existing ImageSegment descriptor.
// Callers preserve all other flags (e.g. file-format-specific metadata).
[[nodiscard]] constexpr uint32_t derived_segment_flags(const ImageSegment& segment) noexcept {
  uint32_t flags = 0;
  if (segment.vmsize > segment.file_size) flags |= kSegmentFlagZeroFill;
  if (has_protection(segment.initial_protection, MemoryProtection::read) &&
      !has_protection(segment.initial_protection, MemoryProtection::write))
    flags |= kSegmentFlagReadOnly;
  if (has_protection(segment.initial_protection, MemoryProtection::execute))
    flags |= kSegmentFlagExecutable;
  return flags;
}

struct ImageEntryGeometry {
  uint64_t alignment;
  uint64_t instruction_bytes;
  bool require_file_backing;
};

// Classify the entry within already validated, non-overlapping image
// segments. Returning ok is only a geometric/execute-permission check;
// it does NOT authorize the file or replace format, signature, mapping or
// runtime entry validation. Native variable-length and ARM fixed-width
// instruction checks differ, so the caller supplies that geometry.
// Outside all segments returns no_entry; inside an unsuitable segment
// returns non_executable_entry. Subtraction avoids wrapping guest addresses.
[[nodiscard]] constexpr ImageStatus classify_image_entry(
    std::span<const ImageSegment> segments, uint64_t entry,
    ImageEntryGeometry geometry) noexcept {
  if (!geometry.alignment || !geometry.instruction_bytes) return ImageStatus::invalid_argument;
  for (const auto& seg : segments) {
    if (entry < seg.vm_addr || entry - seg.vm_addr >= seg.vmsize) continue;
    const uint64_t offset = entry - seg.vm_addr;
    if (!has_protection(seg.initial_protection, MemoryProtection::execute) ||
        entry % geometry.alignment ||
        geometry.instruction_bytes > seg.vmsize - offset ||
        (geometry.require_file_backing &&
         (offset > seg.file_size || geometry.instruction_bytes > seg.file_size - offset)))
      return ImageStatus::non_executable_entry;
    return ImageStatus::ok;
  }
  return ImageStatus::no_entry;
}

}  // namespace cider::api
