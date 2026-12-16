// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B2 (loader): Mach-O FAT / FAT_64 slice parsing and
// x86_64 slice selection.
//
// Supported universal header forms (magic read big-endian from the file):
//   FAT_MAGIC    = 0xcafebabe  (fields big-endian, 20-byte fat_arch entries)
//   FAT_CIGAM    = 0xbebafeca  (fields little-endian / byte-swapped, 20-byte)
//   FAT_MAGIC_64 = 0xcafebabf  (fields big-endian, 32-byte fat_arch_64 entries)
//   FAT_CIGAM_64 = 0xbfbafeca  (fields little-endian / byte-swapped, 32-byte)
//
// Selection policy: based on the supplied CpuProfile, prefer an x86_64h slice
// (Haswell / AVX2) when permitted, otherwise fall back to a generic x86_64
// slice. Arm64-only universals, unsupported CPU subtypes, out-of-bounds slices
// and arithmetic overflows are rejected with an explicit ImageStatus.

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "api/cpu.h"
#include "api/image.h"

namespace cider::image {

inline constexpr uint32_t kMachMagic64 = 0xfeedfacfu;
inline constexpr uint32_t kMachCigam64 = 0xcffaedfeu;
inline constexpr uint32_t kFatMagic = 0xcafebabeu;
inline constexpr uint32_t kFatCigam = 0xbebafecau;
inline constexpr uint32_t kFatMagic64 = 0xcafebabfu;
inline constexpr uint32_t kFatCigam64 = 0xbfbafecau;

inline constexpr uint32_t kCpuTypeX86_64 = 0x01000007u;
inline constexpr uint32_t kCpuTypeArm64 = 0x0100000cu;
inline constexpr uint32_t kCpuSubtypeX86_64All = 3u;
inline constexpr uint32_t kCpuSubtypeX86_64H = 8u;
inline constexpr uint32_t kCpuSubtypeMask = 0x00ffffffu;

// Error detail for the FAT parser. `slice_index` identifies the offending
// fat_arch entry when applicable, and `detail` carries a magic, offset, size
// or cputype depending on the failure.
struct FatError {
  cider::api::ImageStatus status = cider::api::ImageStatus::ok;
  uint32_t slice_index = 0;
  int32_t reserved = 0;
  uint64_t detail = 0;
};
static_assert(sizeof(FatError) == 24, "FatError layout changed");

// One validated slice descriptor from a FAT/FAT_64 header.
struct FatSlice {
  uint32_t cputype = 0;
  uint32_t cpusubtype = 0;
  cider::api::ArchSlice arch_slice = cider::api::ArchSlice::unknown;
  uint8_t is_fat64 = 0;
  uint8_t swapped = 0;  // true for FAT_CIGAM / FAT_CIGAM_64
  uint16_t reserved0 = 0;
  uint32_t align = 0;
  uint32_t reserved1 = 0;
  uint64_t offset = 0;
  uint64_t size = 0;
};
static_assert(sizeof(FatSlice) == 40, "FatSlice layout changed");

// A selected slice view into the caller-owned buffer. `data` points inside the
// original input buffer at `offset` and is valid for `size` bytes.
struct SelectedSlice {
  const uint8_t* data = nullptr;
  uint64_t offset = 0;
  uint64_t size = 0;
  uint32_t cputype = 0;
  uint32_t cpusubtype = 0;
  cider::api::ArchSlice arch_slice = cider::api::ArchSlice::unknown;
  uint8_t from_fat = 0;
  uint8_t is_fat64 = 0;
  uint16_t reserved0 = 0;
};
static_assert(sizeof(SelectedSlice) == 40, "SelectedSlice layout changed");

// True when the four leading bytes are one of the supported FAT magics.
bool is_fat_magic(const uint8_t* bytes, std::size_t size) noexcept;

// Returns true when the profile permits execution of x86_64h (Haswell/AVX2)
// slices. An explicit x86_64h profile always permits it; an explicit x86_64
// profile requires AVX2 in `capabilities`; an unspecified (unknown) profile
// prefers x86_64h when available. Arm profiles always return false.
bool cpu_prefers_x86_64h(const cider::api::CpuProfile& profile) noexcept;

// Parse and validate a FAT/FAT_64 header and all slice descriptors. Only
// structural metadata is validated here (magic, table bounds, slice bounds and
// overflow); slice contents are validated at selection time.
cider::api::ImageStatus parse_fat(const uint8_t* bytes, std::size_t size,
                                  std::vector<FatSlice>& out,
                                  FatError* error = nullptr);

// Parse a FAT/FAT_64 container and select an x86_64 slice according to the
// profile policy above. Validates that the chosen slice's Mach-O header is a
// little-endian 64-bit Mach-O matching the fat_arch entry.
cider::api::ImageStatus select_fat_slice(const uint8_t* bytes, std::size_t size,
                                         const cider::api::CpuProfile& cpu,
                                         SelectedSlice& out,
                                         FatError* error = nullptr);

// Accept either a thin little-endian MH_MAGIC_64 x86_64 image or a FAT/FAT_64
// universal container and return the selected slice view.
cider::api::ImageStatus select_x86_64_slice(const uint8_t* bytes, std::size_t size,
                                            const cider::api::CpuProfile& cpu,
                                            SelectedSlice& out,
                                            FatError* error = nullptr);

// Human-readable names used by diagnostics/tests.
const char* arch_slice_name(cider::api::ArchSlice slice) noexcept;
const char* image_status_name(cider::api::ImageStatus status) noexcept;

}  // namespace cider::image
