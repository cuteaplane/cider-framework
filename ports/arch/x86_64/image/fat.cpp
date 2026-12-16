// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B2 (loader): Mach-O FAT / FAT_64 parsing and
// x86_64/x86_64h slice selection.

#include "arch/x86_64/image/fat.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace cider::image {

namespace {

using cider::api::ArchSlice;
using cider::api::ImageStatus;

constexpr uint64_t kFatHeaderSize = 8;
constexpr uint64_t kFatArch32Size = 20;
constexpr uint64_t kFatArch64Size = 32;
constexpr uint64_t kMachHeader64Size = 32;

uint32_t read_u32(const uint8_t* p, bool little_endian) {
  if (little_endian) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
  }
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t read_u64(const uint8_t* p, bool little_endian) {
  if (little_endian) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) {
      value |= static_cast<uint64_t>(p[i]) << (8u * i);
    }
    return value;
  }
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value = (value << 8) | static_cast<uint64_t>(p[i]);
  }
  return value;
}

ImageStatus fail(FatError* error, ImageStatus status, uint32_t slice_index,
                 uint64_t detail) {
  if (error != nullptr) {
    error->status = status;
    error->slice_index = slice_index;
    error->detail = detail;
  }
  return status;
}

ArchSlice arch_from_cpu(uint32_t cputype, uint32_t cpusubtype) {
  const uint32_t subtype = cpusubtype & kCpuSubtypeMask;
  if (cputype == kCpuTypeX86_64) {
    if (subtype == kCpuSubtypeX86_64H) {
      return ArchSlice::x86_64h;
    }
    if (subtype == kCpuSubtypeX86_64All) {
      return ArchSlice::x86_64;
    }
    return ArchSlice::unknown;
  }
  if (cputype == kCpuTypeArm64) {
    if (subtype == 2u) {
      return ArchSlice::arm64e;
    }
    if (subtype == 0u || subtype == 1u) {
      return ArchSlice::arm64;
    }
    return ArchSlice::unknown;
  }
  return ArchSlice::unknown;
}

enum class FatKind : uint8_t {
  none = 0,
  fat32_be = 1,
  fat32_le = 2,
  fat64_be = 3,
  fat64_le = 4,
};

FatKind classify_magic(uint32_t be_magic) {
  switch (be_magic) {
    case kFatMagic:
      return FatKind::fat32_be;
    case kFatCigam:
      return FatKind::fat32_le;
    case kFatMagic64:
      return FatKind::fat64_be;
    case kFatCigam64:
      return FatKind::fat64_le;
    default:
      return FatKind::none;
  }
}

ImageStatus validate_macho_slice_header(const uint8_t* slice, uint64_t slice_size,
                                        uint32_t expected_cputype,
                                        uint32_t expected_cpusubtype,
                                        ArchSlice expected_arch,
                                        FatError* error, uint32_t slice_index) {
  if (slice_size < kMachHeader64Size) {
    return fail(error, ImageStatus::truncated, slice_index, slice_size);
  }
  const uint32_t magic = read_u32(slice, true);
  if (magic != kMachMagic64) {
    return fail(error, ImageStatus::unsupported_arch, slice_index, magic);
  }
  const uint32_t cputype = read_u32(slice + 4, true);
  const uint32_t cpusubtype = read_u32(slice + 8, true);
  if (cputype != kCpuTypeX86_64 || cputype != expected_cputype) {
    return fail(error, ImageStatus::unsupported_arch, slice_index, cputype);
  }
  const ArchSlice actual = arch_from_cpu(cputype, cpusubtype);
  if (actual != expected_arch ||
      (cpusubtype & kCpuSubtypeMask) != (expected_cpusubtype & kCpuSubtypeMask)) {
    return fail(error, ImageStatus::unsupported_slice, slice_index, cpusubtype);
  }
  return ImageStatus::ok;
}

ImageStatus select_with_policy(const std::vector<FatSlice>& slices,
                               const uint8_t* bytes, std::size_t size,
                               const cider::api::CpuProfile& cpu,
                               SelectedSlice& out, FatError* error) {
  if (cpu.arch_slice == ArchSlice::arm64 || cpu.arch_slice == ArchSlice::arm64e) {
    return fail(error, ImageStatus::unsupported_arch, 0,
                static_cast<uint64_t>(cpu.arch_slice));
  }

  const bool prefer_h = cpu_prefers_x86_64h(cpu);
  int64_t h_index = -1;
  int64_t x64_index = -1;
  int64_t arm_index = -1;
  for (std::size_t i = 0; i < slices.size(); ++i) {
    const FatSlice& slice = slices[i];
    if (slice.arch_slice == ArchSlice::x86_64h) {
      if (h_index < 0) {
        h_index = static_cast<int64_t>(i);
      }
    } else if (slice.arch_slice == ArchSlice::x86_64) {
      if (x64_index < 0) {
        x64_index = static_cast<int64_t>(i);
      }
    } else if (slice.arch_slice == ArchSlice::arm64 ||
               slice.arch_slice == ArchSlice::arm64e) {
      if (arm_index < 0) {
        arm_index = static_cast<int64_t>(i);
      }
    }
  }

  int64_t chosen = -1;
  if (prefer_h && h_index >= 0) {
    chosen = h_index;
  } else if (x64_index >= 0) {
    chosen = x64_index;
  } else if (h_index >= 0) {
    // An x86_64h-only universal cannot run on a profile that lacks x86_64h
    // support; do not silently select it.
    return fail(error, ImageStatus::unsupported_slice, static_cast<uint32_t>(h_index),
                static_cast<uint64_t>(ArchSlice::x86_64h));
  } else if (arm_index >= 0) {
    return fail(error, ImageStatus::unsupported_arch, static_cast<uint32_t>(arm_index),
                slices[static_cast<std::size_t>(arm_index)].cputype);
  } else {
    return fail(error, ImageStatus::unsupported_slice, 0,
                slices.empty() ? 0 : slices[0].cputype);
  }

  const FatSlice& slice = slices[static_cast<std::size_t>(chosen)];
  if (slice.offset > static_cast<uint64_t>(size) ||
      slice.size > static_cast<uint64_t>(size) - slice.offset) {
    return fail(error, ImageStatus::bounds_violation, static_cast<uint32_t>(chosen),
                slice.offset);
  }
  const ImageStatus header_status = validate_macho_slice_header(
      bytes + static_cast<std::size_t>(slice.offset), slice.size, slice.cputype,
      slice.cpusubtype, slice.arch_slice, error, static_cast<uint32_t>(chosen));
  if (header_status != ImageStatus::ok) {
    return header_status;
  }

  out = SelectedSlice{};
  out.data = bytes + static_cast<std::size_t>(slice.offset);
  out.offset = slice.offset;
  out.size = slice.size;
  out.cputype = slice.cputype;
  out.cpusubtype = slice.cpusubtype;
  out.arch_slice = slice.arch_slice;
  out.from_fat = 1;
  out.is_fat64 = slice.is_fat64;
  return ImageStatus::ok;
}

}  // namespace

bool is_fat_magic(const uint8_t* bytes, std::size_t size) noexcept {
  if (bytes == nullptr || size < 4) {
    return false;
  }
  return classify_magic(read_u32(bytes, false)) != FatKind::none;
}

bool cpu_prefers_x86_64h(const cider::api::CpuProfile& profile) noexcept {
  switch (profile.arch_slice) {
    case ArchSlice::x86_64h:
      return true;
    case ArchSlice::x86_64:
      return cider::api::has_capability(profile.capabilities,
                                        cider::api::CpuCapability::avx2);
    case ArchSlice::unknown:
      // Unspecified profile: follow the loader preference for x86_64h and
      // fall back to x86_64 only when no x86_64h slice exists.
      return true;
    case ArchSlice::arm64:
    case ArchSlice::arm64e:
      return false;
  }
  return false;
}

ImageStatus parse_fat(const uint8_t* bytes, std::size_t size,
                      std::vector<FatSlice>& out, FatError* error) {
  if (error != nullptr) {
    *error = FatError{};
  }
  out.clear();

  if (bytes == nullptr) {
    return fail(error, ImageStatus::invalid_argument, 0, 0);
  }
  if (size < kFatHeaderSize) {
    return fail(error, ImageStatus::truncated, 0, size);
  }

  const uint32_t be_magic = read_u32(bytes, false);
  const FatKind kind = classify_magic(be_magic);
  if (kind == FatKind::none) {
    return fail(error, ImageStatus::invalid_argument, 0, be_magic);
  }
  const bool fat64 = kind == FatKind::fat64_be || kind == FatKind::fat64_le;
  const bool little_endian = kind == FatKind::fat32_le || kind == FatKind::fat64_le;
  const uint64_t entsize = fat64 ? kFatArch64Size : kFatArch32Size;

  const uint32_t nfat_arch = read_u32(bytes + 4, little_endian);
  if (nfat_arch == 0) {
    return fail(error, ImageStatus::invalid_argument, 0, 0);
  }
  if (static_cast<uint64_t>(nfat_arch) >
      (static_cast<uint64_t>(size) - kFatHeaderSize) / entsize) {
    return fail(error, ImageStatus::truncated, 0, nfat_arch);
  }
  const uint64_t table_end =
      kFatHeaderSize + static_cast<uint64_t>(nfat_arch) * entsize;
  if (table_end > static_cast<uint64_t>(size)) {
    return fail(error, ImageStatus::truncated, 0, table_end);
  }

  out.reserve(nfat_arch);
  for (uint32_t i = 0; i < nfat_arch; ++i) {
    const uint8_t* entry = bytes + kFatHeaderSize + static_cast<std::size_t>(i) * entsize;
    FatSlice slice{};
    slice.is_fat64 = fat64 ? 1 : 0;
    slice.swapped = little_endian ? 1 : 0;
    slice.cputype = read_u32(entry + 0, little_endian);
    slice.cpusubtype = read_u32(entry + 4, little_endian);
    if (fat64) {
      slice.offset = read_u64(entry + 8, little_endian);
      slice.size = read_u64(entry + 16, little_endian);
      slice.align = read_u32(entry + 24, little_endian);
      slice.reserved1 = read_u32(entry + 28, little_endian);
      // The spec reserves this field; reject a non-zero reserved word as a
      // malformed FAT_64 table.
      if (slice.reserved1 != 0) {
        return fail(error, ImageStatus::invalid_argument, i, slice.reserved1);
      }
    } else {
      slice.offset = read_u32(entry + 8, little_endian);
      slice.size = read_u32(entry + 12, little_endian);
      slice.align = read_u32(entry + 16, little_endian);
    }
    slice.arch_slice = arch_from_cpu(slice.cputype, slice.cpusubtype);
    if (slice.align > 63u) {
      return fail(error, ImageStatus::invalid_argument, i, slice.align);
    }

    // Explicit overflow check plus half-open [offset, offset + size) bounds.
    if (slice.size > std::numeric_limits<uint64_t>::max() - slice.offset) {
      return fail(error, ImageStatus::bounds_violation, i, slice.offset);
    }
    if (slice.offset > static_cast<uint64_t>(size) ||
        slice.size > static_cast<uint64_t>(size) - slice.offset) {
      return fail(error, ImageStatus::bounds_violation, i, slice.offset);
    }
    if (slice.size < kMachHeader64Size) {
      return fail(error, ImageStatus::bounds_violation, i, slice.size);
    }
    if (slice.offset < table_end) {
      return fail(error, ImageStatus::invalid_argument, i, slice.offset);
    }
    out.push_back(slice);
  }
  return ImageStatus::ok;
}

ImageStatus select_fat_slice(const uint8_t* bytes, std::size_t size,
                             const cider::api::CpuProfile& cpu,
                             SelectedSlice& out, FatError* error) {
  if (error != nullptr) {
    *error = FatError{};
  }
  out = SelectedSlice{};

  std::vector<FatSlice> slices;
  const ImageStatus parse_status = parse_fat(bytes, size, slices, error);
  if (parse_status != ImageStatus::ok) {
    return parse_status;
  }
  return select_with_policy(slices, bytes, size, cpu, out, error);
}

ImageStatus select_x86_64_slice(const uint8_t* bytes, std::size_t size,
                                const cider::api::CpuProfile& cpu,
                                SelectedSlice& out, FatError* error) {
  if (error != nullptr) {
    *error = FatError{};
  }
  out = SelectedSlice{};

  if (bytes == nullptr) {
    return fail(error, ImageStatus::invalid_argument, 0, 0);
  }
  if (size < 4) {
    return fail(error, ImageStatus::truncated, 0, size);
  }
  if (is_fat_magic(bytes, size)) {
    return select_fat_slice(bytes, size, cpu, out, error);
  }

  if (cpu.arch_slice == ArchSlice::arm64 || cpu.arch_slice == ArchSlice::arm64e) {
    return fail(error, ImageStatus::unsupported_arch, 0,
                static_cast<uint64_t>(cpu.arch_slice));
  }

  const uint32_t le_magic = read_u32(bytes, true);
  if (le_magic != kMachMagic64) {
    return fail(error, ImageStatus::unsupported_arch, 0, le_magic);
  }
  if (size < kMachHeader64Size) {
    return fail(error, ImageStatus::truncated, 0, size);
  }
  const uint32_t cputype = read_u32(bytes + 4, true);
  const uint32_t cpusubtype = read_u32(bytes + 8, true);
  if (cputype != kCpuTypeX86_64) {
    return fail(error, ImageStatus::unsupported_arch, 0, cputype);
  }
  const ArchSlice slice = arch_from_cpu(cputype, cpusubtype);
  if (slice != ArchSlice::x86_64 && slice != ArchSlice::x86_64h) {
    return fail(error, ImageStatus::unsupported_arch, 0, cpusubtype);
  }
  if (slice == ArchSlice::x86_64h && !cpu_prefers_x86_64h(cpu)) {
    return fail(error, ImageStatus::unsupported_slice, 0,
                static_cast<uint64_t>(slice));
  }

  out = SelectedSlice{};
  out.data = bytes;
  out.offset = 0;
  out.size = size;
  out.cputype = cputype;
  out.cpusubtype = cpusubtype;
  out.arch_slice = slice;
  out.from_fat = 0;
  out.is_fat64 = 0;
  return ImageStatus::ok;
}

const char* arch_slice_name(ArchSlice slice) noexcept {
  switch (slice) {
    case ArchSlice::unknown:
      return "unknown";
    case ArchSlice::x86_64:
      return "x86_64";
    case ArchSlice::x86_64h:
      return "x86_64h";
    case ArchSlice::arm64:
      return "arm64";
    case ArchSlice::arm64e:
      return "arm64e";
  }
  return "unknown";
}

const char* image_status_name(ImageStatus status) noexcept {
  switch (status) {
    case ImageStatus::ok:
      return "ok";
    case ImageStatus::invalid_argument:
      return "invalid_argument";
    case ImageStatus::truncated:
      return "truncated";
    case ImageStatus::unsupported_arch:
      return "unsupported_arch";
    case ImageStatus::unsupported_slice:
      return "unsupported_slice";
    case ImageStatus::unsupported_interpreter:
      return "unsupported_interpreter";
    case ImageStatus::bounds_violation:
      return "bounds_violation";
    case ImageStatus::segment_overlap:
      return "segment_overlap";
    case ImageStatus::misaligned_segment:
      return "misaligned_segment";
    case ImageStatus::no_entry:
      return "no_entry";
    case ImageStatus::non_executable_entry:
      return "non_executable_entry";
    case ImageStatus::invalid_zero_fill:
      return "invalid_zero_fill";
    case ImageStatus::too_many_segments:
      return "too_many_segments";
    case ImageStatus::stack_invalid:
      return "stack_invalid";
    case ImageStatus::host_error:
      return "host_error";
  }
  return "unknown";
}

}  // namespace cider::image
