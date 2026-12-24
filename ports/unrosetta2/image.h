// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: UnRosetta2 thin static arm64 Mach-O image model.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace cider::unrosetta2 {

inline constexpr uint64_t kPageSize = 16384;

struct Segment {
  uint64_t address = 0;
  uint64_t size = 0;
  uint32_t protection = 0;
  std::span<const std::byte> data;
};

struct Image {
  uint64_t entry = 0;
  std::vector<Segment> segments;
};

// Parses a thin little-endian static arm64 MH_EXECUTE image in the UnRosetta2
// profile. Segment::protection holds the segment's initial VM_PROT bits
// (read=1, write=2, execute=4) and Segment::data aliases `file`. The optional
// unbacked, no-permission __PAGEZERO segment is validated but omitted from
// `segments`. On failure `image` is empty and `error` describes the rejection.
bool parse_image(std::span<const std::byte> file, Image& image,
                 std::string& error);

}  // namespace cider::unrosetta2
