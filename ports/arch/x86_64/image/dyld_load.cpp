// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B2 (loader): dynamic x86_64 Mach-O parsing and dyld
// launch plan construction.

#include "dyld_load.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>

#include "fat.h"

namespace cider::image {

namespace {

using cider::api::ArchSlice;
using cider::api::ImageSegment;
using cider::api::ImageStack;
using cider::api::ImageStatus;
using cider::api::MemoryProtection;

constexpr uint64_t kMachHeader64Size = 32;
constexpr uint64_t kSegmentCommand64Size = 72;
constexpr uint64_t kSection64Size = 80;
constexpr uint64_t kDylinkerCommandHeaderSize = 12;
constexpr uint64_t kDylibCommandHeaderSize = 24;
constexpr uint64_t kEntryPointCommandSize = 24;
constexpr uint32_t kVmProtMask = 0x7u;
constexpr uint32_t kMhExecute = 2u;
constexpr uint32_t kMhPie = 0x00200000u;
constexpr uint64_t kPageSize = cider::api::kGuestPageSize;
constexpr uint64_t kRedZone = 128;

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

void write_u64_le(uint8_t* p, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    p[i] = static_cast<uint8_t>(value >> (8u * i));
  }
}

ImageStatus fail(DynamicLoadError* error, ImageStatus status, uint32_t command,
                 uint64_t detail) {
  if (error != nullptr) {
    error->status = status;
    error->command = command;
    error->detail = detail;
  }
  return status;
}

// Reads a bounded, NUL-terminated lc_str at `cmd_ptr + offset`. Rejects offsets
// before the command-specific fixed header, offsets outside cmdsize, missing
// terminators, empty strings and over-long paths.
ImageStatus read_lc_string(const uint8_t* cmd_ptr, uint32_t cmdsize,
                           uint32_t min_offset, char* dst, std::size_t dst_size,
                           DynamicLoadError* error, uint32_t command) {
  if (cmdsize < min_offset) {
    return fail(error, ImageStatus::invalid_argument, command, cmdsize);
  }
  const uint32_t name_offset = read_u32_le(cmd_ptr + 8);
  if (name_offset < min_offset || name_offset >= cmdsize) {
    return fail(error, ImageStatus::invalid_argument, command, name_offset);
  }
  const uint8_t* start = cmd_ptr + name_offset;
  const uint64_t avail = static_cast<uint64_t>(cmdsize) - name_offset;
  uint64_t len = 0;
  while (len < avail && start[len] != 0) {
    ++len;
  }
  if (len == avail) {
    return fail(error, ImageStatus::invalid_argument, command, cmdsize);
  }
  if (len == 0) {
    return fail(error, ImageStatus::invalid_argument, command, 0);
  }
  if (len + 1 > dst_size || dst_size > static_cast<std::size_t>(kDynamicPathMax)) {
    return fail(error, ImageStatus::bounds_violation, command, len);
  }
  if (dst != nullptr) {
    std::memcpy(dst, start, static_cast<std::size_t>(len));
    dst[len] = '\0';
  }
  return ImageStatus::ok;
}

bool is_known_dylib_command(uint32_t cmd, DylibKind* kind) {
  switch (cmd) {
    case kLcLoadDylib:
      *kind = DylibKind::normal;
      return true;
    case kLcLoadWeakDylib:
      *kind = DylibKind::weak;
      return true;
    case kLcReexportDylib:
      *kind = DylibKind::reexport;
      return true;
    case kLcLazyLoadDylib:
      *kind = DylibKind::lazy;
      return true;
    case kLcLoadUpwardDylib:
      *kind = DylibKind::upward;
      return true;
    default:
      return false;
  }
}

bool segment_contains(const ImageSegment& seg, uint64_t address) {
  if (seg.vmsize == 0) {
    return false;
  }
  return address >= seg.vm_addr && address - seg.vm_addr < seg.vmsize;
}

ImageStatus validate_segments_and_entry(DynamicLoadPlan& plan,
                                        DynamicLoadError* error) {
  bool has_zero_fill = false;
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    const ImageSegment& seg = plan.segments[i];
    if (!cider::api::is_valid_protection(seg.initial_protection) ||
        !cider::api::is_valid_protection(seg.maximum_protection)) {
      return fail(error, ImageStatus::invalid_argument, 0, i);
    }
    if ((static_cast<uint32_t>(seg.initial_protection) &
         ~static_cast<uint32_t>(seg.maximum_protection)) != 0) {
      return fail(error, ImageStatus::invalid_argument, 0, i);
    }
    if ((seg.vm_addr & (kPageSize - 1)) != 0 ||
        (seg.vmsize & (kPageSize - 1)) != 0 ||
        (seg.file_size > 0 && (seg.file_offset & (kPageSize - 1)) != 0)) {
      return fail(error, ImageStatus::misaligned_segment, 0, i);
    }
    if (seg.file_size > seg.vmsize) {
      return fail(error, ImageStatus::invalid_zero_fill, 0, i);
    }
    if (seg.vmsize > std::numeric_limits<uint64_t>::max() - seg.vm_addr) {
      return fail(error, ImageStatus::bounds_violation, 0, i);
    }
    const bool zero_fill = seg.vmsize > seg.file_size;
    const bool zero_fill_flag = (seg.flags & cider::api::kSegmentFlagZeroFill) != 0;
    if (zero_fill != zero_fill_flag) {
      return fail(error, ImageStatus::invalid_zero_fill, 0, i);
    }
    if (zero_fill) {
      has_zero_fill = true;
    }
    if (seg.vmsize > 0) {
      const uint64_t seg_end = seg.vm_addr + seg.vmsize;
      for (uint32_t j = 0; j < i; ++j) {
        const ImageSegment& prev = plan.segments[j];
        if (prev.vmsize == 0) {
          continue;
        }
        const uint64_t prev_end = prev.vm_addr + prev.vmsize;
        if (seg.vm_addr < prev_end && prev.vm_addr < seg_end) {
          return fail(error, ImageStatus::segment_overlap, 0, i);
        }
      }
    }
  }
  if (has_zero_fill) {
    plan.flags |= kDynamicFlagHasZeroFill;
  } else {
    plan.flags &= ~kDynamicFlagHasZeroFill;
  }

  if (plan.mach_header_addr == 0) {
    // A segment holding the mach_header_64 must start at a mapped address.
    return fail(error, ImageStatus::invalid_argument, 0, 0);
  }

  uint64_t entry_rip = 0;
  if ((plan.flags & kDynamicFlagHasMain) != 0) {
    if (plan.entryoff > std::numeric_limits<uint64_t>::max() - plan.mach_header_addr) {
      return fail(error, ImageStatus::bounds_violation, kLcMain, plan.entryoff);
    }
    entry_rip = plan.mach_header_addr + plan.entryoff;
  } else {
    return fail(error, ImageStatus::no_entry, 0, 0);
  }
  if (entry_rip == 0) {
    return fail(error, ImageStatus::no_entry, 0, 0);
  }

  bool in_segment = false;
  bool executable = false;
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    const ImageSegment& seg = plan.segments[i];
    if (!segment_contains(seg, entry_rip)) {
      continue;
    }
    in_segment = true;
    if (cider::api::has_protection(seg.initial_protection,
                                   MemoryProtection::execute)) {
      executable = true;
    }
  }
  if (!in_segment || !executable) {
    return fail(error, ImageStatus::non_executable_entry, 0, entry_rip);
  }
  plan.entry_rip = entry_rip;
  return ImageStatus::ok;
}

}  // namespace

ImageStatus set_executable_path(DynamicLoadPlan& plan, const char* executable_path,
                                DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  if (executable_path == nullptr) {
    return fail(error, ImageStatus::invalid_argument, 0, 0);
  }
  const std::size_t len = std::strlen(executable_path);
  if (len == 0) {
    return fail(error, ImageStatus::invalid_argument, 0, 0);
  }
  if (len >= kDynamicPathMax) {
    return fail(error, ImageStatus::bounds_violation, 0, len);
  }
  const uint64_t entry_len = kDynamicApplePrefixLen + static_cast<uint64_t>(len);
  if (entry_len + 1 > kDynamicAppleEntryMax) {
    return fail(error, ImageStatus::bounds_violation, 0, entry_len);
  }
  std::memcpy(plan.executable_path, executable_path, len);
  plan.executable_path[len] = '\0';
  static constexpr char kPrefix[] = "executable_path=";
  std::memcpy(plan.apple_executable_path, kPrefix, kDynamicApplePrefixLen);
  std::memcpy(plan.apple_executable_path + kDynamicApplePrefixLen, executable_path,
              len);
  plan.apple_executable_path[kDynamicApplePrefixLen + len] = '\0';
  return ImageStatus::ok;
}

ImageStatus parse_dynamic_macho(const uint8_t* bytes, std::size_t size,
                                const cider::api::CpuProfile& cpu,
                                const char* executable_path, DynamicLoadPlan& out,
                                DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  out = DynamicLoadPlan{};
  out.contract_version = kDynamicLoadPlanVersion;

  SelectedSlice slice{};
  FatError fat_error{};
  const ImageStatus slice_status =
      select_x86_64_slice(bytes, size, cpu, slice, &fat_error);
  if (slice_status != ImageStatus::ok) {
    return fail(error, slice_status, 0, fat_error.detail);
  }
  out.arch_slice = slice.arch_slice;
  out.selected_from_fat = slice.from_fat;
  out.slice_offset = slice.offset;
  out.slice_size = slice.size;

  const uint8_t* s = slice.data;
  const uint64_t slice_size = slice.size;
  if (slice_size < kMachHeader64Size) {
    return fail(error, ImageStatus::truncated, 0, slice_size);
  }
  const uint32_t filetype = read_u32_le(s + 12);
  if (filetype != kMhExecute) {
    return fail(error, ImageStatus::unsupported_slice, 0, filetype);
  }
  const uint32_t ncmds = read_u32_le(s + 16);
  const uint32_t sizeofcmds = read_u32_le(s + 20);
  const uint32_t header_flags = read_u32_le(s + 24);

  const uint64_t table_end = kMachHeader64Size + static_cast<uint64_t>(sizeofcmds);
  if (table_end > slice_size) {
    return fail(error, ImageStatus::truncated, 0, sizeofcmds);
  }
  if (static_cast<uint64_t>(ncmds) > static_cast<uint64_t>(sizeofcmds) / 8ull) {
    return fail(error, ImageStatus::invalid_argument, 0, ncmds);
  }
  if ((header_flags & kMhPie) != 0) {
    out.flags |= kDynamicFlagPie;
  }

  bool has_main = false;
  bool has_dylinker = false;
  bool has_dylib = false;
  bool has_header_segment = false;
  uint32_t header_segment_index = 0;

  uint64_t offset = 0;
  for (uint32_t i = 0; i < ncmds; ++i) {
    if (static_cast<uint64_t>(sizeofcmds) - offset < 8) {
      return fail(error, ImageStatus::truncated, 0, offset);
    }
    const uint8_t* cmd_ptr = s + kMachHeader64Size + offset;
    const uint32_t cmd = read_u32_le(cmd_ptr);
    const uint32_t cmdsize = read_u32_le(cmd_ptr + 4);
    if (cmdsize < 8 || (cmdsize & 7u) != 0) {
      return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
    }
    if (static_cast<uint64_t>(cmdsize) >
        static_cast<uint64_t>(sizeofcmds) - offset) {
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
        if (fileoff > slice_size || filesize > slice_size - fileoff) {
          return fail(error, ImageStatus::bounds_violation, cmd, out.segment_count);
        }
        if (vmsize > std::numeric_limits<uint64_t>::max() - vmaddr) {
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
        }
        if (cider::api::has_protection(seg.initial_protection,
                                       MemoryProtection::read) &&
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

        if (fileoff == 0 && filesize > 0) {
          if (has_header_segment) {
            return fail(error, ImageStatus::invalid_argument, cmd, out.segment_count);
          }
          if (filesize < kMachHeader64Size || vmsize < kMachHeader64Size) {
            return fail(error, ImageStatus::truncated, cmd, filesize);
          }
          has_header_segment = true;
          header_segment_index = out.segment_count;
          out.mach_header_addr = vmaddr;
        }
        out.segments[out.segment_count++] = seg;
        break;
      }
      case kLcMain: {
        if (cmdsize < kEntryPointCommandSize) {
          return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
        }
        if (has_main) {
          return fail(error, ImageStatus::invalid_argument, cmd, 1);
        }
        has_main = true;
        out.entryoff = read_u64_le(cmd_ptr + 8);
        out.main_stack_size = read_u64_le(cmd_ptr + 16);
        out.flags |= kDynamicFlagHasMain;
        break;
      }
      case kLcUnixThread: {
        // Dynamic executables use LC_MAIN. Reject LC_UNIXTHREAD instead of
        // silently mixing static and dynamic entry conventions.
        return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
      }
      case kLcLoadDylinker: {
        if (has_dylinker) {
          return fail(error, ImageStatus::invalid_argument, cmd, 1);
        }
        char path[kDynamicPathMax] = {};
        const ImageStatus status = read_lc_string(
            cmd_ptr, cmdsize, static_cast<uint32_t>(kDylinkerCommandHeaderSize),
            path, sizeof(path), error, cmd);
        if (status != ImageStatus::ok) {
          return status;
        }
        if (path[0] != '/') {
          return fail(error, ImageStatus::invalid_argument, cmd, 0);
        }
        has_dylinker = true;
        out.flags |= kDynamicFlagHasDylinker;
        std::memcpy(out.dylinker_path, path, sizeof(path));
        break;
      }
      case kLcLoadDylib:
      case kLcLoadWeakDylib:
      case kLcReexportDylib:
      case kLcLazyLoadDylib:
      case kLcLoadUpwardDylib: {
        if (cmdsize < kDylibCommandHeaderSize) {
          return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
        }
        DylibKind kind = DylibKind::normal;
        (void)is_known_dylib_command(cmd, &kind);
        if (out.dylib_count >= kDynamicMaxDylibs) {
          return fail(error, ImageStatus::bounds_violation, cmd, out.dylib_count);
        }
        DylibRef ref{};
        ref.kind = kind;
        ref.load_command = cmd;
        const ImageStatus status = read_lc_string(
            cmd_ptr, cmdsize, static_cast<uint32_t>(kDylibCommandHeaderSize),
            ref.path, sizeof(ref.path), error, cmd);
        if (status != ImageStatus::ok) {
          return status;
        }
        ref.timestamp = read_u32_le(cmd_ptr + 12);
        ref.current_version = read_u32_le(cmd_ptr + 16);
        ref.compatibility_version = read_u32_le(cmd_ptr + 20);
        out.dylibs[out.dylib_count++] = ref;
        has_dylib = true;
        break;
      }
      case kLcSegment:
        // 32-bit segment command in a 64-bit Mach-O is malformed.
        return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
      default:
        // Metadata commands (LC_UUID, LC_BUILD_VERSION, LC_SYMTAB,
        // LC_DYLD_INFO*, LC_CODE_SIGNATURE, LC_FUNCTION_STARTS, ...) are not
        // needed for the load plan and are skipped after cmdsize validation.
        break;
    }
    offset += cmdsize;
  }

  if (out.segment_count == 0 || !has_header_segment) {
    return fail(error, ImageStatus::invalid_argument, 0, out.segment_count);
  }
  if (!has_dylinker) {
    return fail(error, ImageStatus::invalid_argument, kLcLoadDylinker, 2);
  }
  if (!has_main) {
    return fail(error, ImageStatus::no_entry, 0, 0);
  }
  if (has_dylib) {
    out.flags |= kDynamicFlagHasDylibs;
  }
  (void)header_segment_index;

  const ImageStatus validation = validate_segments_and_entry(out, error);
  if (validation != ImageStatus::ok) {
    return validation;
  }

  if (executable_path != nullptr) {
    const ImageStatus path_status = set_executable_path(out, executable_path, error);
    if (path_status != ImageStatus::ok) {
      return path_status;
    }
  }
  return ImageStatus::ok;
}

ImageStatus build_dynamic_stack(const DynamicLoadPlan& plan,
                                const DynamicStackSpec& spec, uint8_t* backing,
                                std::size_t backing_size, ImageStack& out,
                                DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  out = ImageStack{};

  auto stack_fail = [&](uint64_t detail) -> ImageStatus {
    return fail(error, ImageStatus::stack_invalid, 0, detail);
  };

  if (plan.contract_version != kDynamicLoadPlanVersion) {
    return stack_fail(0);
  }
  std::size_t apple_entry_len = 0;
  while (apple_entry_len < kDynamicAppleEntryMax &&
         plan.apple_executable_path[apple_entry_len] != '\0') {
    ++apple_entry_len;
  }
  if (apple_entry_len == 0 || apple_entry_len >= kDynamicAppleEntryMax) {
    return stack_fail(20);
  }

  if ((spec.base & (kPageSize - 1)) != 0) {
    return stack_fail(1);
  }
  if (spec.base == 0) {
    return stack_fail(2);
  }
  if (spec.size == 0 || (spec.size & (kPageSize - 1)) != 0) {
    return stack_fail(3);
  }
  if ((spec.guard_size & (kPageSize - 1)) != 0) {
    return stack_fail(4);
  }
  if (spec.base < spec.guard_size) {
    return stack_fail(5);
  }
  if (spec.size > std::numeric_limits<uint64_t>::max() - spec.base) {
    return stack_fail(6);
  }
  if (spec.size > static_cast<uint64_t>(SIZE_MAX)) {
    return stack_fail(7);
  }
  if (backing == nullptr) {
    return stack_fail(8);
  }
  if (static_cast<uint64_t>(backing_size) < spec.size) {
    return stack_fail(9);
  }
  if ((spec.argc > 0 && spec.argv == nullptr) ||
      (spec.envc > 0 && spec.envp == nullptr) ||
      (spec.apple_count > 0 && spec.apple == nullptr)) {
    return stack_fail(10);
  }
  // The pointer table alone must fit inside the stack mapping; reject an
  // absurd apple_count before reserving memory for the temporary list.
  const uint64_t minimum_words = static_cast<uint64_t>(spec.apple_count) + 5ull;
  if (minimum_words > spec.size / 8ull) {
    return stack_fail(14);
  }

  std::vector<const char*> apple_entries;
  apple_entries.reserve(static_cast<std::size_t>(spec.apple_count) + 1);
  apple_entries.push_back(plan.apple_executable_path);
  for (uint32_t i = 0; i < spec.apple_count; ++i) {
    if (spec.apple[i] == nullptr) {
      return stack_fail(10);
    }
    apple_entries.push_back(spec.apple[i]);
  }

  uint64_t total_strings = 0;
  auto accumulate = [&](const char* text) -> bool {
    if (text == nullptr) {
      return false;
    }
    const uint64_t len = static_cast<uint64_t>(std::strlen(text));
    if (len == std::numeric_limits<uint64_t>::max()) {
      return false;
    }
    const uint64_t nbytes = len + 1;
    if (nbytes > std::numeric_limits<uint64_t>::max() - total_strings) {
      return false;
    }
    total_strings += nbytes;
    return true;
  };
  for (uint32_t i = 0; i < spec.argc; ++i) {
    if (!accumulate(spec.argv[i])) {
      return stack_fail(11);
    }
  }
  for (uint32_t i = 0; i < spec.envc; ++i) {
    if (!accumulate(spec.envp[i])) {
      return stack_fail(11);
    }
  }
  for (const char* entry : apple_entries) {
    if (!accumulate(entry)) {
      return stack_fail(11);
    }
  }

  const uint64_t apple_total = static_cast<uint64_t>(apple_entries.size());
  const uint64_t words = 1ull + static_cast<uint64_t>(spec.argc) + 1ull +
                         static_cast<uint64_t>(spec.envc) + 1ull + apple_total +
                         1ull;
  if (words > std::numeric_limits<uint64_t>::max() / 8ull) {
    return stack_fail(12);
  }
  const uint64_t table_bytes = words * 8ull;
  const uint64_t top = spec.base + spec.size;

  if (total_strings > spec.size) {
    return stack_fail(13);
  }
  const uint64_t after_strings = top - total_strings;
  const uint64_t avail = after_strings - spec.base;
  if (table_bytes > avail) {
    return stack_fail(14);
  }
  const uint64_t raw_table = after_strings - table_bytes;
  const uint64_t table_addr = raw_table & ~uint64_t(15);
  if (table_addr < spec.base) {
    return stack_fail(15);
  }
  if (table_addr - spec.base < kRedZone) {
    return stack_fail(16);
  }
  if (top - table_addr < 8) {
    return stack_fail(17);
  }

  // Mirrors A5 stack.cpp: initialize the whole guest stack range to zero.
  std::memset(backing, 0, static_cast<std::size_t>(spec.size));

  uint64_t sp = top;
  auto push_string = [&](const char* text, uint64_t slot_addr) {
    const std::size_t len = std::strlen(text);
    const uint64_t nbytes = static_cast<uint64_t>(len) + 1;
    sp -= nbytes;
    const uint64_t off = sp - spec.base;
    std::memcpy(backing + static_cast<std::size_t>(off), text, len);
    backing[static_cast<std::size_t>(off + len)] = 0;
    const uint64_t slot_off = slot_addr - spec.base;
    write_u64_le(backing + static_cast<std::size_t>(slot_off), sp);
  };

  uint64_t slot = table_addr;
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base),
               static_cast<uint64_t>(spec.argc));
  slot += 8;
  for (uint32_t i = 0; i < spec.argc; ++i) {
    push_string(spec.argv[i], slot);
    slot += 8;
  }
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base), 0);
  slot += 8;
  for (uint32_t i = 0; i < spec.envc; ++i) {
    push_string(spec.envp[i], slot);
    slot += 8;
  }
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base), 0);
  slot += 8;
  for (const char* entry : apple_entries) {
    push_string(entry, slot);
    slot += 8;
  }
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base), 0);
  slot += 8;

  out.contract_version = cider::api::kImageContractVersion;
  out.flags = cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill;
  out.base = spec.base;
  out.size = spec.size;
  out.guard_size = spec.guard_size;
  out.initial_rsp = table_addr;
  out.reserved0 = 0;
  return ImageStatus::ok;
}

ImageStatus build_dynamic_load_plan(const uint8_t* bytes, std::size_t size,
                                    const cider::api::CpuProfile& cpu,
                                    const DynamicBuildOptions& options,
                                    DynamicLoadPlan& out,
                                    DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  out = DynamicLoadPlan{};
  if (options.stack_backing_size >
      static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
    return fail(error, ImageStatus::stack_invalid, 0, 0);
  }
  ImageStatus status =
      parse_dynamic_macho(bytes, size, cpu, options.executable_path, out, error);
  if (status != ImageStatus::ok) {
    return status;
  }
  ImageStack stack{};
  status = build_dynamic_stack(out, options.stack, options.stack_backing,
                               static_cast<std::size_t>(options.stack_backing_size),
                               stack, error);
  if (status != ImageStatus::ok) {
    return status;
  }
  if (options.stack.apple_count == std::numeric_limits<uint32_t>::max()) {
    return fail(error, ImageStatus::stack_invalid, 0, 21);
  }
  out.stack = stack;
  out.apple_count = 1u + options.stack.apple_count;
  return ImageStatus::ok;
}

DyldEntryHandoff make_dyld_entry_handoff(const DynamicLoadPlan& plan) noexcept {
  DyldEntryHandoff handoff{};
  handoff.main_mach_header = plan.mach_header_addr;
  handoff.entryoff = plan.entryoff;
  handoff.entry_rip = plan.entry_rip;
  handoff.main_stack_size = plan.main_stack_size;
  handoff.initial_rsp = plan.stack.initial_rsp;
  handoff.stack_base = plan.stack.base;
  handoff.stack_size = plan.stack.size;
  handoff.apple_count = plan.apple_count;
  std::memcpy(handoff.dylinker_path, plan.dylinker_path,
              sizeof(handoff.dylinker_path));
  std::memcpy(handoff.apple_executable_path, plan.apple_executable_path,
              sizeof(handoff.apple_executable_path));
  return handoff;
}

// ---------------------------------------------------------------------------
// MH_DYLINKER parsing + slide (Phase 1B D1)
// ---------------------------------------------------------------------------

ImageStatus parse_dyld_linker(const uint8_t* bytes, std::size_t size,
                              const cider::api::CpuProfile& cpu,
                              DyldLinkerPlan& out,
                              DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  out = DyldLinkerPlan{};
  out.contract_version = kDyldLinkerPlanVersion;

  SelectedSlice slice{};
  FatError fat_error{};
  const ImageStatus slice_status =
      select_x86_64_slice(bytes, size, cpu, slice, &fat_error);
  if (slice_status != ImageStatus::ok) {
    return fail(error, slice_status, 0, fat_error.detail);
  }
  out.arch_slice = slice.arch_slice;
  out.selected_from_fat = slice.from_fat;
  out.slice_offset = slice.offset;
  out.slice_size = slice.size;

  const uint8_t* s = slice.data;
  const uint64_t slice_size = slice.size;
  if (slice_size < kMachHeader64Size) {
    return fail(error, ImageStatus::truncated, 0, slice_size);
  }
  if (read_u32_le(s) != 0xfeedfacfu) {
    return fail(error, ImageStatus::unsupported_arch, 0, read_u32_le(s));
  }
  const uint32_t filetype = read_u32_le(s + 12);
  if (filetype != kMachFileTypeDylinker) {
    return fail(error, ImageStatus::unsupported_slice, 0, filetype);
  }
  const uint32_t ncmds = read_u32_le(s + 16);
  const uint32_t sizeofcmds = read_u32_le(s + 20);
  const uint64_t table_end = kMachHeader64Size + static_cast<uint64_t>(sizeofcmds);
  if (table_end > slice_size) {
    return fail(error, ImageStatus::truncated, 0, sizeofcmds);
  }
  if (static_cast<uint64_t>(ncmds) > static_cast<uint64_t>(sizeofcmds) / 8ull) {
    return fail(error, ImageStatus::invalid_argument, 0, ncmds);
  }

  bool has_header_segment = false;
  bool has_entry = false;
  bool has_id_dylinker = false;
  uint32_t exec_thread_flavor = 0;
  uint32_t exec_thread_count = 0;
  uint64_t exec_thread_rip = 0;

  uint64_t offset = 0;
  for (uint32_t i = 0; i < ncmds; ++i) {
    if (static_cast<uint64_t>(sizeofcmds) - offset < 8) {
      return fail(error, ImageStatus::truncated, 0, offset);
    }
    const uint8_t* cmd_ptr = s + kMachHeader64Size + offset;
    const uint32_t cmd = read_u32_le(cmd_ptr);
    const uint32_t cmdsize = read_u32_le(cmd_ptr + 4);
    if (cmdsize < 8 || (cmdsize & 7u) != 0) {
      return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
    }
    if (static_cast<uint64_t>(cmdsize) >
        static_cast<uint64_t>(sizeofcmds) - offset) {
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
          return fail(error, ImageStatus::invalid_argument, cmd,
                      out.segment_count);
        }
        if (fileoff > slice_size || filesize > slice_size - fileoff) {
          return fail(error, ImageStatus::bounds_violation, cmd,
                      out.segment_count);
        }
        if (vmsize > std::numeric_limits<uint64_t>::max() - vmaddr) {
          return fail(error, ImageStatus::bounds_violation, cmd,
                      out.segment_count);
        }
        if (out.segment_count >= cider::api::kImageMaxSegments) {
          return fail(error, ImageStatus::too_many_segments, cmd,
                      out.segment_count);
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
        }
        if (cider::api::has_protection(seg.initial_protection,
                                       MemoryProtection::read) &&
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
        if (fileoff == 0 && filesize > 0) {
          if (has_header_segment) {
            return fail(error, ImageStatus::invalid_argument, cmd,
                        out.segment_count);
          }
          if (filesize < kMachHeader64Size || vmsize < kMachHeader64Size) {
            return fail(error, ImageStatus::truncated, cmd, filesize);
          }
          has_header_segment = true;
          out.mach_header_addr = vmaddr;
        }
        out.segments[out.segment_count++] = seg;
        break;
      }
      case 0x05u: {  // LC_UNIXTHREAD
        if (has_entry) {
          return fail(error, ImageStatus::invalid_argument, cmd, 1);
        }
        if (cmdsize < 16u + static_cast<uint32_t>(kX86ThreadState64Bytes)) {
          return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
        }
        exec_thread_flavor = read_u32_le(cmd_ptr + 8);
        exec_thread_count = read_u32_le(cmd_ptr + 12);
        if (exec_thread_flavor != kX86ThreadState64Flavor ||
            exec_thread_count != kX86ThreadState64Count) {
          return fail(error, ImageStatus::unsupported_slice, cmd,
                      exec_thread_flavor);
        }
        exec_thread_rip =
            read_u64_le(cmd_ptr + 16u + kX86ThreadState64RipOffset);
        has_entry = true;
        break;
      }
      case kLcIdDylinker: {  // LC_ID_DYLINKER
        if (has_id_dylinker) {
          return fail(error, ImageStatus::invalid_argument, cmd, 1);
        }
        char id_path[kDynamicPathMax] = {};
        const ImageStatus id_status =
            read_lc_string(cmd_ptr, cmdsize, 12u, id_path, sizeof(id_path),
                           error, cmd);
        if (id_status != ImageStatus::ok) {
          return id_status;
        }
        if (id_path[0] != '/') {
          return fail(error, ImageStatus::invalid_argument, cmd, 0);
        }
        std::memcpy(out.id_path, id_path, sizeof(id_path));
        out.flags |= kDyldLinkerFlagHasId;
        has_id_dylinker = true;
        break;
      }
      case kLcSegment:
        return fail(error, ImageStatus::invalid_argument, cmd, cmdsize);
      default:
        break;
    }
    offset += cmdsize;
  }

  if (out.segment_count == 0 || !has_header_segment) {
    return fail(error, ImageStatus::invalid_argument, 0, out.segment_count);
  }
  if (!has_entry) {
    return fail(error, ImageStatus::no_entry, 0, 0);
  }
  out.thread_flavor = exec_thread_flavor;
  out.thread_count = exec_thread_count;
  out.raw_entry_rip = exec_thread_rip;
  out.entry_rip = exec_thread_rip;
  out.raw_mach_header_addr = out.mach_header_addr;

  // Validate segment alignment, zero-fill flags, overlap and entry permission.
  for (uint32_t i = 0; i < out.segment_count; ++i) {
    const ImageSegment& seg = out.segments[i];
    if (!cider::api::is_valid_protection(seg.initial_protection) ||
        !cider::api::is_valid_protection(seg.maximum_protection) ||
        (static_cast<uint32_t>(seg.initial_protection) &
         ~static_cast<uint32_t>(seg.maximum_protection)) != 0) {
      return fail(error, ImageStatus::invalid_argument, 0, i);
    }
    if ((seg.vm_addr & (kPageSize - 1)) != 0 ||
        (seg.vmsize & (kPageSize - 1)) != 0 ||
        (seg.file_size > 0 && (seg.file_offset & (kPageSize - 1)) != 0)) {
      return fail(error, ImageStatus::misaligned_segment, 0, i);
    }
    if (seg.file_size > seg.vmsize) {
      return fail(error, ImageStatus::invalid_zero_fill, 0, i);
    }
    if (seg.vmsize > std::numeric_limits<uint64_t>::max() - seg.vm_addr) {
      return fail(error, ImageStatus::bounds_violation, 0, i);
    }
    if (seg.vmsize > 0) {
      const uint64_t seg_end = seg.vm_addr + seg.vmsize;
      for (uint32_t j = 0; j < i; ++j) {
        const ImageSegment& prev = out.segments[j];
        if (prev.vmsize == 0) continue;
        const uint64_t prev_end = prev.vm_addr + prev.vmsize;
        if (seg.vm_addr < prev_end && prev.vm_addr < seg_end) {
          return fail(error, ImageStatus::segment_overlap, 0, i);
        }
      }
    }
  }
  bool entry_in_exec = false;
  for (uint32_t i = 0; i < out.segment_count; ++i) {
    const ImageSegment& seg = out.segments[i];
    if (seg.vmsize > 0 && out.entry_rip >= seg.vm_addr &&
        out.entry_rip - seg.vm_addr < seg.vmsize) {
      if (!cider::api::has_protection(seg.initial_protection,
                                      MemoryProtection::execute)) {
        return fail(error, ImageStatus::non_executable_entry, 0, out.entry_rip);
      }
      entry_in_exec = true;
      break;
    }
  }
  if (!entry_in_exec) {
    return fail(error, ImageStatus::no_entry, 0, out.entry_rip);
  }
  return ImageStatus::ok;
}

ImageStatus apply_dyld_slide(DyldLinkerPlan& plan, uint64_t slide,
                             DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  if (plan.contract_version != kDyldLinkerPlanVersion) {
    return fail(error, ImageStatus::invalid_argument, 0, plan.contract_version);
  }
  if (slide < plan.slide) {
    return fail(error, ImageStatus::bounds_violation, 0, slide);
  }
  const uint64_t delta = slide - plan.slide;
  if (delta == 0) {
    return ImageStatus::ok;
  }
  if (plan.raw_mach_header_addr >
      std::numeric_limits<uint64_t>::max() - slide) {
    return fail(error, ImageStatus::bounds_violation, 0, slide);
  }
  if (plan.raw_entry_rip > std::numeric_limits<uint64_t>::max() - slide) {
    return fail(error, ImageStatus::bounds_violation, 0, slide);
  }
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    ImageSegment& seg = plan.segments[i];
    if (seg.vm_addr > std::numeric_limits<uint64_t>::max() - slide ||
        seg.vmsize >
            std::numeric_limits<uint64_t>::max() - slide - seg.vm_addr) {
      return fail(error, ImageStatus::bounds_violation, 0, i);
    }
  }
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    plan.segments[i].vm_addr += delta;
  }
  plan.mach_header_addr += delta;
  plan.entry_rip += delta;
  plan.slide = slide;

  // Re-validate entry location after shifting.
  bool entry_in_exec = false;
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    const ImageSegment& seg = plan.segments[i];
    if (seg.vmsize > 0 && plan.entry_rip >= seg.vm_addr &&
        plan.entry_rip - seg.vm_addr < seg.vmsize) {
      if (!cider::api::has_protection(seg.initial_protection,
                                      MemoryProtection::execute)) {
        return fail(error, ImageStatus::non_executable_entry, 0, plan.entry_rip);
      }
      entry_in_exec = true;
      break;
    }
  }
  if (!entry_in_exec) {
    return fail(error, ImageStatus::no_entry, 0, plan.entry_rip);
  }
  return ImageStatus::ok;
}

}  // namespace cider::image
