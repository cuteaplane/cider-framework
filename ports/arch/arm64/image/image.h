// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: UnRosetta2 ARM64 Mach-O image model.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace cider::unrosetta2 {

struct InputFile;

inline constexpr uint64_t kPageSize = 16384;

struct Segment {
  uint64_t address = 0;
  uint64_t size = 0;
  uint32_t protection = 0;
  std::span<const std::byte> data;
  int fd = -1;
  uint64_t offset = 0;
  uint32_t max_protection = 0;
};

enum class Role { Static, Main, Dyld };

struct DyldInfo {
  uint64_t address = 0;
  uint64_t size = 0;
};

struct Image {
  uint64_t header = 0;
  bool arm64e = false;
  uint64_t entry = 0;
  std::vector<Segment> segments;
  DyldInfo dyld_info{};  // slid __all_image_info in the standalone dylinker
};

// Parses a little-endian arm64 Mach-O image for the requested role. `Static`
// preserves the legacy thin MH_EXECUTE profile (generic ARM64 only, no FAT and
// no dynamic commands). `Main` and `Dyld` accept thin or FAT/FAT64 input,
// preferring arm64e over generic ARM64, and validate their respective entry,
// dylinker identity and file type. Segment::protection/max_protection hold the
// initial/maximum VM_PROT bits (read=1, write=2, execute=4), Segment::data
// aliases `file.bytes`, and Segment::offset is the absolute file offset
// (including any FAT slice). `image.header` is the mapped header segment
// address, `image.entry` is the mapped entry point and `image.arm64e` records
// the selected CPU subtype. The unbacked, no-permission __PAGEZERO segment is
// validated but omitted from `segments`; zero-vmsize metadata segments are
// omitted as well since they reserve no VM range. On failure `image` is empty
// and `error` describes the rejection.
bool parse_image(const InputFile& file, Role role, Image& image,
                 std::string& error);

}  // namespace cider::unrosetta2
