// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: x86_64 Mach-O image parsing.
//
// This translation unit parses a thin, little-endian, 64-bit Mach-O image held
// in memory into the fields of cider::api::ImagePlan (segments, entry rip,
// architecture slice and plan flags). Semantic validation of the produced plan
// (alignment, overlap, zero-fill consistency, entry executability and stack)
// lives in plan.cpp. The initial guest stack is built by stack.cpp.
//
// Module API (declared identically in macho.cpp, plan.cpp, stack.cpp and the
// A5 test; no shared header is created because the Phase 1A ownership contract
// limits this module to macho.cpp, plan.cpp, stack.cpp and CMakeLists.txt):
//
//   namespace cider::image {
//     struct ImageError { api::ImageStatus status; uint32_t command;
//                         int32_t reserved; uint64_t detail; };
//     struct StackSpec { ... };
//     struct BuildOptions { StackSpec stack; uint8_t* stack_backing;
//                           uint64_t stack_backing_size; };
//     api::ImageStatus parse_macho(const uint8_t*, size_t, api::ImagePlan&,
//                                  ImageError* = nullptr);
//     api::ImageStatus validate_image_plan(api::ImagePlan&,
//                                          ImageError* = nullptr);
//     api::ImageStatus build_initial_stack(const StackSpec&, uint8_t*, size_t,
//                                          api::ImageStack&,
//                                          ImageError* = nullptr);
//     api::ImageStatus build_image_plan(const uint8_t*, size_t,
//                                       const BuildOptions&, api::ImagePlan&,
//                                       ImageError* = nullptr);
//   }

#include <cstddef>
#include <cstdint>

#include "api/image.h"

namespace cider::image {

struct ImageError {
  cider::api::ImageStatus status = cider::api::ImageStatus::ok;
  uint32_t command = 0;
  int32_t reserved = 0;
  uint64_t detail = 0;
};
static_assert(sizeof(ImageError) == 24, "ImageError layout changed");

struct StackSpec {
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t guard_size = 4096;
  uint32_t argc = 0;
  uint32_t envc = 0;
  uint32_t apple_count = 0;
  uint32_t reserved = 0;
  const char* const* argv = nullptr;
  const char* const* envp = nullptr;
  const char* const* apple = nullptr;
};
static_assert(sizeof(StackSpec) == 64, "StackSpec layout changed");

struct BuildOptions {
  StackSpec stack{};
  uint8_t* stack_backing = nullptr;
  uint64_t stack_backing_size = 0;
};
static_assert(sizeof(BuildOptions) == 80, "BuildOptions layout changed");

cider::api::ImageStatus parse_macho(const uint8_t* bytes, std::size_t size,
                                    cider::api::ImagePlan& out,
                                    ImageError* error = nullptr);
cider::api::ImageStatus validate_image_plan(cider::api::ImagePlan& plan,
                                            ImageError* error = nullptr);
cider::api::ImageStatus build_initial_stack(const StackSpec& spec, uint8_t* backing,
                                            std::size_t backing_size,
                                            cider::api::ImageStack& out,
                                            ImageError* error = nullptr);
cider::api::ImageStatus build_image_plan(const uint8_t* bytes, std::size_t size,
                                         const BuildOptions& options,
                                         cider::api::ImagePlan& out,
                                         ImageError* error = nullptr);

namespace {

using cider::api::ArchSlice;
using cider::api::ImagePlan;
using cider::api::ImageSegment;
using cider::api::ImageStatus;
using cider::api::MemoryProtection;

constexpr uint64_t kMachHeader64Size = 32;
constexpr uint64_t kSegmentCommand64Size = 72;
constexpr uint64_t kSection64Size = 80;
constexpr uint64_t kThreadState64Bytes = 21 * 8;
constexpr uint64_t kRipOffsetInThreadState = 16 * 8;
constexpr uint64_t kUnixThreadStateOffset = 16;
constexpr uint64_t kUnixThreadStateCount = 42;

constexpr uint32_t kMachMagic64 = 0xfeedfacfu;
[[maybe_unused]] constexpr uint32_t kMachCigam64 = 0xcffaedfeu;
constexpr uint32_t kFatMagicLe = 0xbebafecau;   // bytes CA FE BA BE (FAT_MAGIC)
constexpr uint32_t kFatCigamLe = 0xcafebabeu;   // bytes BE BA FE CA (FAT_CIGAM)
constexpr uint32_t kCpuTypeX86_64 = 0x01000007u;
constexpr uint32_t kCpuSubtypeX86_64All = 3u;
constexpr uint32_t kCpuSubtypeX86_64H = 8u;
constexpr uint32_t kCpuSubtypeMask = 0x00ffffffu;
constexpr uint32_t kMhExecute = 2u;
constexpr uint32_t kMhPie = 0x00200000u;

constexpr uint32_t kLcSegment = 0x01u;
constexpr uint32_t kLcUnixThread = 0x05u;
constexpr uint32_t kLcLoadDylib = 0x0cu;
constexpr uint32_t kLcLoadDylinker = 0x0eu;
constexpr uint32_t kLcLoadWeakDylib = 0x80000018u;
constexpr uint32_t kLcReexportDylib = 0x8000001fu;
constexpr uint32_t kLcLazyLoadDylib = 0x20u;
constexpr uint32_t kLcLoadUpwardDylib = 0x80000023u;
constexpr uint32_t kLcSegment64 = 0x19u;

constexpr uint32_t kX86ThreadState64 = 4u;
constexpr uint32_t kVmProtMask = 0x7u;

uint32_t read_u32_le(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_u64_le(const uint8_t* p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(p[i]) << (8u * i);
  }
  return value;
}

ImageStatus fail(ImageError* error, ImageStatus status, uint32_t command,
                 uint64_t detail) {
  if (error != nullptr) {
    error->status = status;
    error->command = command;
    error->detail = detail;
  }
  return status;
}

bool is_dynamic_load_command(uint32_t cmd) {
  switch (cmd) {
    case kLcLoadDylinker:
    case kLcLoadDylib:
    case kLcLoadWeakDylib:
    case kLcReexportDylib:
    case kLcLazyLoadDylib:
    case kLcLoadUpwardDylib:
      return true;
    default:
      return false;
  }
}

}  // namespace

ImageStatus parse_macho(const uint8_t* bytes, std::size_t size, ImagePlan& out,
                        ImageError* error) {
  if (error != nullptr) {
    *error = ImageError{};
  }
  out = ImagePlan{};
  out.contract_version = cider::api::kImageContractVersion;

  if (bytes == nullptr) {
    return fail(error, ImageStatus::invalid_argument, 0, 0);
  }
  if (size < 4) {
    return fail(error, ImageStatus::truncated, 0, size);
  }

  const uint32_t magic = read_u32_le(bytes);
  if (magic == kFatMagicLe || magic == kFatCigamLe) {
    return fail(error, ImageStatus::unsupported_slice, 0, magic);
  }
  if (magic != kMachMagic64) {
    // Includes MH_CIGAM_64 (big-endian) and arbitrary non-Mach-O magic.
    return fail(error, ImageStatus::unsupported_arch, 0, magic);
  }
  if (size < kMachHeader64Size) {
    return fail(error, ImageStatus::truncated, 0, size);
  }

  const uint32_t cputype = read_u32_le(bytes + 4);
  if (cputype != kCpuTypeX86_64) {
    return fail(error, ImageStatus::unsupported_arch, 0, cputype);
  }
  const uint32_t cpusubtype = read_u32_le(bytes + 8) & kCpuSubtypeMask;
  if (cpusubtype == kCpuSubtypeX86_64H) {
    out.arch_slice = ArchSlice::x86_64h;
  } else if (cpusubtype == kCpuSubtypeX86_64All) {
    out.arch_slice = ArchSlice::x86_64;
  } else {
    return fail(error, ImageStatus::unsupported_arch, 0, cpusubtype);
  }

  const uint32_t filetype = read_u32_le(bytes + 12);
  if (filetype != kMhExecute) {
    return fail(error, ImageStatus::unsupported_slice, 0, filetype);
  }

  const uint32_t ncmds = read_u32_le(bytes + 16);
  const uint32_t sizeofcmds = read_u32_le(bytes + 20);
  const uint32_t header_flags = read_u32_le(bytes + 24);
  // bytes + 28 is the reserved header word.

  const uint64_t table_end = kMachHeader64Size + static_cast<uint64_t>(sizeofcmds);
  if (table_end > static_cast<uint64_t>(size)) {
    return fail(error, ImageStatus::truncated, 0, sizeofcmds);
  }
  if (static_cast<uint64_t>(ncmds) > static_cast<uint64_t>(sizeofcmds) / 8ull) {
    return fail(error, ImageStatus::invalid_argument, 0, ncmds);
  }

  out.flags = cider::api::kImagePlanFlagStatic;
  if ((header_flags & kMhPie) != 0) {
    out.flags |= cider::api::kImagePlanFlagPie;
  }
  out.segment_count = 0;
  out.cache_dependency_count = 0;

  uint64_t offset = 0;
  bool has_entry = false;
  bool has_zero_fill = false;
  uint64_t entry_rip = 0;

  for (uint32_t i = 0; i < ncmds; ++i) {
    if (sizeofcmds - offset < 8) {
      return fail(error, ImageStatus::truncated, 0, offset);
    }
    const uint8_t* cmd_ptr = bytes + kMachHeader64Size + offset;
    const uint32_t cmd = read_u32_le(cmd_ptr);
    const uint32_t cmdsize = read_u32_le(cmd_ptr + 4);
    if (cmdsize < 8 || (cmdsize & 7u) != 0) {
      return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
    }
    if (static_cast<uint64_t>(cmdsize) > static_cast<uint64_t>(sizeofcmds) - offset) {
      return fail(error, ImageStatus::truncated, cmd, offset);
    }

    switch (cmd) {
      case kLcSegment64: {
        if (cmdsize < kSegmentCommand64Size) {
          return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
        }
        const uint64_t nsects = read_u32_le(cmd_ptr + 64);
        if (nsects > (static_cast<uint64_t>(cmdsize) - kSegmentCommand64Size) /
                        kSection64Size) {
          return fail(error, ImageStatus::invalid_argument, cmd, nsects);
        }
        const uint64_t vmaddr = read_u64_le(cmd_ptr + 24);
        const uint64_t vmsize = read_u64_le(cmd_ptr + 32);
        const uint64_t fileoff = read_u64_le(cmd_ptr + 40);
        const uint64_t filesize = read_u64_le(cmd_ptr + 48);
        const uint32_t maxprot = read_u32_le(cmd_ptr + 56);
        const uint32_t initprot = read_u32_le(cmd_ptr + 60);
        const uint32_t segment_flags = read_u32_le(cmd_ptr + 68);

        if ((maxprot & ~kVmProtMask) != 0 || (initprot & ~kVmProtMask) != 0 ||
            (initprot & ~maxprot) != 0) {
          return fail(error, ImageStatus::invalid_argument, cmd, out.segment_count);
        }
        const bool file_bounds_ok =
            fileoff <= static_cast<uint64_t>(size) &&
            filesize <= static_cast<uint64_t>(size) - fileoff;
        if (!file_bounds_ok) {
          return fail(error, ImageStatus::bounds_violation, cmd, out.segment_count);
        }
        if (vmsize > UINT64_MAX - vmaddr) {
          return fail(error, ImageStatus::bounds_violation, cmd, out.segment_count);
        }
        if (out.segment_count >= cider::api::kImageMaxSegments) {
          return fail(error, ImageStatus::too_many_segments, cmd, out.segment_count);
        }

        ImageSegment seg{};
        seg.contract_version = cider::api::kImageContractVersion;
        seg.vm_addr = vmaddr;
        seg.vmsize = vmsize;
        seg.file_offset = fileoff;
        seg.file_size = filesize;
        seg.initial_protection = static_cast<MemoryProtection>(initprot & kVmProtMask);
        seg.maximum_protection = static_cast<MemoryProtection>(maxprot & kVmProtMask);
        seg.segment_index = static_cast<uint16_t>(out.segment_count);
        uint32_t seg_flags = cider::api::kSegmentFlagNone;
        if (vmsize > filesize) {
          seg_flags |= cider::api::kSegmentFlagZeroFill;
          has_zero_fill = true;
        }
        if (cider::api::has_protection(seg.initial_protection, MemoryProtection::read) &&
            !cider::api::has_protection(seg.initial_protection,
                                        MemoryProtection::write)) {
          seg_flags |= cider::api::kSegmentFlagReadOnly;
        }
        if (cider::api::has_protection(seg.initial_protection,
                                       MemoryProtection::execute)) {
          seg_flags |= cider::api::kSegmentFlagExecutable;
        }
        if ((segment_flags & 0x8u) != 0) {  // SG_PROTECTED_VERSION_1
          seg_flags |= cider::api::kSegmentFlagProtected;
        }
        seg.flags = seg_flags;
        out.segments[out.segment_count++] = seg;
        break;
      }
      case kLcUnixThread: {
        if (cmdsize < kUnixThreadStateOffset + 8) {
          return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
        }
        const uint32_t flavor = read_u32_le(cmd_ptr + 8);
        const uint32_t count = read_u32_le(cmd_ptr + 12);
        if (flavor != kX86ThreadState64 || count != kUnixThreadStateCount ||
            static_cast<uint64_t>(cmdsize) <
                kUnixThreadStateOffset + kThreadState64Bytes) {
          return fail(error, ImageStatus::invalid_argument, cmd, flavor);
        }
        if (has_entry) {
          return fail(error, ImageStatus::invalid_argument, cmd, 1);
        }
        entry_rip = read_u64_le(cmd_ptr + kUnixThreadStateOffset +
                                kRipOffsetInThreadState);
        has_entry = true;
        break;
      }
      case kLcSegment:
        // 32-bit segment command in a 64-bit Mach-O is malformed.
        return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
      default:
        if (is_dynamic_load_command(cmd)) {
          return fail(error, ImageStatus::unsupported_interpreter, cmd, i);
        }
        // Other load commands (LC_UUID, LC_BUILD_VERSION, LC_SYMTAB, ...) do
        // not affect the Phase 1A static load plan and are skipped.
        break;
    }
    offset += cmdsize;
  }

  if (!has_entry) {
    return fail(error, ImageStatus::no_entry, 0, 0);
  }
  if (has_zero_fill) {
    out.flags |= cider::api::kImagePlanFlagHasZeroFill;
  }
  out.entry_rip = entry_rip;
  return ImageStatus::ok;
}

}  // namespace cider::image
