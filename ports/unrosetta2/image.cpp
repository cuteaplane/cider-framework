// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: UnRosetta2 thin static arm64 Mach-O image parser.
//
// Supported profile: thin little-endian MH_MAGIC_64, CPU type ARM64
// (0x0100000c) with generic subtype 0, MH_EXECUTE, LC_SEGMENT_64 commands and
// exactly one LC_UNIXTHREAD carrying ARM_THREAD_STATE64 (flavor 6, count 68).
// Every other load command, including dynamic ones and LC_MAIN, is rejected.

#include "unrosetta2/image.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace cider::unrosetta2 {
namespace {

constexpr uint64_t kMachHeader64Size = 32;
constexpr uint64_t kSegmentCommand64Size = 72;
constexpr uint64_t kSection64Size = 80;
constexpr uint64_t kUnixThreadCommandSize = 16;
constexpr uint32_t kArmThreadState64Flavor = 6;
constexpr uint32_t kArmThreadState64Count = 68;
constexpr uint64_t kArmThreadState64Size =
    static_cast<uint64_t>(kArmThreadState64Count) * 4;
constexpr uint64_t kArmThreadState64PcOffset = 32 * 8;
constexpr uint64_t kUnixThreadMinSize =
    kUnixThreadCommandSize + kArmThreadState64Size;

constexpr uint32_t kMachMagic64 = 0xfeedfacfu;
constexpr uint32_t kMachCigam64 = 0xcffaedfeu;
constexpr uint32_t kMachMagic32 = 0xfeedfaceu;
constexpr uint32_t kMachCigam32 = 0xcefaedfeu;
constexpr uint32_t kCpuTypeArm64 = 0x0100000cu;
constexpr uint32_t kCpuSubtypeArm64All = 0u;
constexpr uint32_t kCpuSubtypeArm64e = 2u;
constexpr uint32_t kCpuSubtypeMask = 0x00ffffffu;
constexpr uint32_t kMhExecute = 2u;

constexpr uint32_t kLcUnixThread = 0x05u;
constexpr uint32_t kLcSegment64 = 0x19u;

constexpr uint32_t kVmProtMask = 0x7u;
constexpr uint32_t kVmProtExecute = 0x4u;

constexpr uint64_t kMaxMappedBytes = 64ull * 1024ull * 1024ull;  // 64 MiB
constexpr uint64_t kMaxPageZeroSize = 4ull * 1024ull * 1024ull * 1024ull;
constexpr uint64_t kMaxSegments = 128;

uint32_t read_u32(const std::byte* p) {
  return static_cast<uint32_t>(std::to_integer<uint8_t>(p[0])) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[1])) << 8) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[2])) << 16) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[3])) << 24);
}

uint64_t read_u64(const std::byte* p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(std::to_integer<uint8_t>(p[i])) << (8u * i);
  }
  return value;
}

std::string to_hex(uint64_t value) {
  static constexpr char kDigits[] = "0123456789abcdef";
  char digits[16];
  size_t count = 0;
  do {
    digits[count++] = kDigits[value & 0xfu];
    value >>= 4;
  } while (value != 0);
  std::string out;
  out.reserve(2 + count);
  out += "0x";
  while (count != 0) {
    out.push_back(digits[--count]);
  }
  return out;
}

std::string read_segment_name(const std::byte* field) {
  size_t length = 0;
  while (length < 16 && std::to_integer<uint8_t>(field[length]) != 0) {
    ++length;
  }
  std::string name;
  name.resize(length);
  for (size_t i = 0; i < length; ++i) {
    name[i] = static_cast<char>(std::to_integer<uint8_t>(field[i]));
  }
  return name;
}

bool is_fat_magic(uint32_t magic) {
  // FAT_MAGIC/FAT_MAGIC_64 in either byte order.
  return magic == 0xbebafecau || magic == 0xcafebabeu ||
         magic == 0xbfbafecau || magic == 0xcafebabfu;
}

const char* dynamic_command_name(uint32_t cmd) {
  switch (cmd) {
    case 0x0cu:
      return "LC_LOAD_DYLIB";
    case 0x0du:
      return "LC_ID_DYLIB";
    case 0x0eu:
      return "LC_LOAD_DYLINKER";
    case 0x0fu:
      return "LC_ID_DYLINKER";
    case 0x20u:
      return "LC_LAZY_LOAD_DYLIB";
    case 0x22u:
      return "LC_DYLD_INFO";
    case 0x27u:
      return "LC_DYLD_ENVIRONMENT";
    case 0x80000018u:
      return "LC_LOAD_WEAK_DYLIB";
    case 0x8000001cu:
      return "LC_RPATH";
    case 0x8000001fu:
      return "LC_REEXPORT_DYLIB";
    case 0x80000022u:
      return "LC_DYLD_INFO_ONLY";
    case 0x80000023u:
      return "LC_LOAD_UPWARD_DYLIB";
    case 0x80000028u:
      return "LC_MAIN";
    case 0x80000033u:
      return "LC_DYLD_EXPORTS_TRIE";
    case 0x80000034u:
      return "LC_DYLD_CHAINED_FIXUPS";
    default:
      return nullptr;
  }
}

bool fail(std::string& error, std::string message) {
  error = std::move(message);
  return false;
}

struct VmRange {
  uint64_t begin = 0;
  uint64_t end = 0;
  std::string label;
};

}  // namespace

bool parse_image(std::span<const std::byte> file, Image& image,
                 std::string& error) {
  image = Image{};
  error.clear();

  if (file.size() < 4) {
    return fail(error, "truncated Mach-O image (" +
                           std::to_string(file.size()) + " bytes)");
  }
  const uint32_t magic = read_u32(file.data());
  if (magic != kMachMagic64) {
    if (is_fat_magic(magic)) {
      return fail(error, "fat Mach-O images are not supported");
    }
    if (magic == kMachCigam64) {
      return fail(error, "big-endian Mach-O images are not supported");
    }
    if (magic == kMachMagic32 || magic == kMachCigam32) {
      return fail(error, "32-bit Mach-O images are not supported");
    }
    return fail(error, "unsupported Mach-O magic " + to_hex(magic));
  }
  if (file.size() < kMachHeader64Size) {
    return fail(error, "truncated Mach-O header (" +
                           std::to_string(file.size()) + " bytes, need " +
                           std::to_string(kMachHeader64Size) + ")");
  }

  const uint64_t file_bytes = static_cast<uint64_t>(file.size());
  const uint32_t cputype = read_u32(file.data() + 4);
  if (cputype != kCpuTypeArm64) {
    return fail(error, "unsupported CPU type " + to_hex(cputype) +
                           " (expected " + to_hex(kCpuTypeArm64) + ")");
  }
  const uint32_t cpusubtype = read_u32(file.data() + 8);
  if (cpusubtype != kCpuSubtypeArm64All) {
    if ((cpusubtype & kCpuSubtypeMask) == kCpuSubtypeArm64e) {
      return fail(error, "arm64e CPU subtype is not supported "
                         "(expected generic ARM64 subtype 0)");
    }
    return fail(error, "unsupported CPU subtype " + to_hex(cpusubtype) +
                           " (expected generic ARM64 subtype 0)");
  }
  const uint32_t filetype = read_u32(file.data() + 12);
  if (filetype != kMhExecute) {
    return fail(error, "unsupported Mach-O file type " +
                           std::to_string(filetype) +
                           " (expected MH_EXECUTE " +
                           std::to_string(kMhExecute) + ")");
  }

  const uint32_t ncmds = read_u32(file.data() + 16);
  const uint32_t sizeofcmds = read_u32(file.data() + 20);
  if ((sizeofcmds & 7u) != 0) {
    return fail(error, "sizeofcmds " + std::to_string(sizeofcmds) +
                           " is not 8-byte aligned");
  }
  if (ncmds > sizeofcmds / 8u) {
    return fail(error, "ncmds " + std::to_string(ncmds) +
                           " cannot fit in sizeofcmds " +
                           std::to_string(sizeofcmds));
  }
  const uint64_t table_end =
      kMachHeader64Size + static_cast<uint64_t>(sizeofcmds);
  if (table_end > file_bytes) {
    return fail(error, "load command table ends at " + to_hex(table_end) +
                           " past file length " + to_hex(file_bytes));
  }

  Image parsed;
  std::vector<VmRange> ranges;
  uint64_t table_offset = 0;
  uint64_t mapped_bytes = 0;
  uint64_t segment_count = 0;
  uint64_t entry = 0;
  bool has_thread = false;
  bool has_pagezero = false;

  for (uint32_t i = 0; i < ncmds; ++i) {
    if (static_cast<uint64_t>(sizeofcmds) - table_offset < 8) {
      return fail(error, "load command #" + std::to_string(i) +
                             " header exceeds sizeofcmds");
    }
    const std::byte* cmd_ptr =
        file.data() + kMachHeader64Size + table_offset;
    const uint32_t cmd = read_u32(cmd_ptr);
    const uint32_t cmdsize = read_u32(cmd_ptr + 4);
    if (cmdsize < 8 || (cmdsize & 7u) != 0) {
      return fail(error, "load command #" + std::to_string(i) +
                             " has invalid size " + std::to_string(cmdsize));
    }
    if (static_cast<uint64_t>(cmdsize) >
        static_cast<uint64_t>(sizeofcmds) - table_offset) {
      return fail(error, "load command #" + std::to_string(i) +
                             " size " + std::to_string(cmdsize) +
                             " exceeds load command table");
    }

    if (cmd == kLcSegment64) {
      if (cmdsize < kSegmentCommand64Size) {
        return fail(error, "LC_SEGMENT_64 command #" + std::to_string(i) +
                               " is too small (" + std::to_string(cmdsize) +
                               " bytes)");
      }
      const uint32_t nsects = read_u32(cmd_ptr + 64);
      if (static_cast<uint64_t>(nsects) >
          (static_cast<uint64_t>(cmdsize) - kSegmentCommand64Size) /
              kSection64Size) {
        return fail(error, "LC_SEGMENT_64 command #" + std::to_string(i) +
                               " has " + std::to_string(nsects) +
                               " sections that do not fit in cmdsize " +
                               std::to_string(cmdsize));
      }
      if (segment_count >= kMaxSegments) {
        return fail(error, "too many segments (limit " +
                               std::to_string(kMaxSegments) + ")");
      }
      ++segment_count;

      const std::string name = read_segment_name(cmd_ptr + 8);
      const std::string label =
          "segment #" + std::to_string(i) + " (" + name + ")";
      const uint64_t vmaddr = read_u64(cmd_ptr + 24);
      const uint64_t vmsize = read_u64(cmd_ptr + 32);
      const uint64_t fileoff = read_u64(cmd_ptr + 40);
      const uint64_t filesize = read_u64(cmd_ptr + 48);
      const uint32_t maxprot = read_u32(cmd_ptr + 56);
      const uint32_t initprot = read_u32(cmd_ptr + 60);

      if (vmaddr % kPageSize != 0 || vmsize % kPageSize != 0) {
        return fail(error, label + " virtual range is not 16 KiB aligned "
                                   "(vmaddr " +
                               to_hex(vmaddr) + ", vmsize " + to_hex(vmsize) +
                               ")");
      }
      if (vmsize > std::numeric_limits<uint64_t>::max() - vmaddr) {
        return fail(error, label +
                               " virtual range overflows 64-bit address space");
      }
      if (filesize > vmsize) {
        return fail(error, label + " filesize " + to_hex(filesize) +
                               " exceeds vmsize " + to_hex(vmsize));
      }
      if (filesize != 0 && fileoff % kPageSize != 0) {
        return fail(error, label + " fileoff " + to_hex(fileoff) +
                               " is not 16 KiB aligned");
      }
      if (fileoff > file_bytes || filesize > file_bytes - fileoff) {
        return fail(error, label + " file range (fileoff " + to_hex(fileoff) +
                               ", filesize " + to_hex(filesize) +
                               ") exceeds file length " + to_hex(file_bytes));
      }
      if ((maxprot & ~kVmProtMask) != 0 ||
          (initprot & ~kVmProtMask) != 0) {
        return fail(error, label + " has invalid protection bits (maxprot " +
                               to_hex(maxprot) + ", initprot " +
                               to_hex(initprot) + ")");
      }
      if ((initprot & ~maxprot) != 0) {
        return fail(error, label + " initprot " + to_hex(initprot) +
                               " exceeds maxprot " + to_hex(maxprot));
      }

      const bool is_pagezero = name == "__PAGEZERO";
      if (is_pagezero) {
        if (has_pagezero) {
          return fail(error, "duplicate __PAGEZERO segment");
        }
        has_pagezero = true;
        if (vmaddr != 0) {
          return fail(error, "__PAGEZERO must start at address 0");
        }
        if (fileoff != 0 || filesize != 0) {
          return fail(error, "__PAGEZERO must be unbacked "
                             "(fileoff 0, filesize 0)");
        }
        if (maxprot != 0 || initprot != 0) {
          return fail(error, "__PAGEZERO must have no permissions");
        }
        if (nsects != 0) {
          return fail(error, "__PAGEZERO must not declare sections");
        }
        if (vmsize > kMaxPageZeroSize) {
          return fail(error, "__PAGEZERO vmsize " + to_hex(vmsize) +
                                 " exceeds 4 GiB limit");
        }
      } else {
        if (vmsize > kMaxMappedBytes - mapped_bytes) {
          return fail(error, "mapped VM bytes exceed 64 MiB limit at " +
                                 label);
        }
        mapped_bytes += vmsize;
      }

      const uint64_t end = vmaddr + vmsize;
      if (vmsize != 0) {
        for (const VmRange& prior : ranges) {
          if (vmaddr < prior.end && prior.begin < end) {
            return fail(error, label + " overlaps " + prior.label);
          }
        }
        ranges.push_back(VmRange{vmaddr, end, label});
      }

      if (!is_pagezero) {
        Segment segment;
        segment.address = vmaddr;
        segment.size = vmsize;
        segment.protection = initprot;
        segment.data = file.subspan(static_cast<size_t>(fileoff),
                                    static_cast<size_t>(filesize));
        parsed.segments.push_back(segment);
      }
    } else if (cmd == kLcUnixThread) {
      if (cmdsize < kUnixThreadCommandSize) {
        return fail(error, "LC_UNIXTHREAD command #" + std::to_string(i) +
                               " is too small (" + std::to_string(cmdsize) +
                               " bytes)");
      }
      const uint32_t flavor = read_u32(cmd_ptr + 8);
      const uint32_t count = read_u32(cmd_ptr + 12);
      if (flavor != kArmThreadState64Flavor ||
          count != kArmThreadState64Count) {
        return fail(error, "LC_UNIXTHREAD command #" + std::to_string(i) +
                               " must be ARM_THREAD_STATE64 (flavor 6, "
                               "count 68), got flavor " +
                               std::to_string(flavor) + " count " +
                               std::to_string(count));
      }
      if (cmdsize < kUnixThreadMinSize) {
        return fail(error, "LC_UNIXTHREAD command #" + std::to_string(i) +
                               " is truncated (" + std::to_string(cmdsize) +
                               " bytes, need at least " +
                               std::to_string(kUnixThreadMinSize) + ")");
      }
      if (has_thread) {
        return fail(error, "multiple LC_UNIXTHREAD commands");
      }
      entry =
          read_u64(cmd_ptr + kUnixThreadCommandSize + kArmThreadState64PcOffset);
      has_thread = true;
    } else {
      if (const char* dynamic = dynamic_command_name(cmd);
          dynamic != nullptr) {
        return fail(error, std::string("unsupported dynamic load command ") +
                               dynamic + " (" + to_hex(cmd) + ")");
      }
      return fail(error, "unsupported load command " + to_hex(cmd) +
                             " in command #" + std::to_string(i));
    }

    table_offset += cmdsize;
  }

  if (table_offset != sizeofcmds) {
    return fail(error, "load commands consume " +
                           std::to_string(table_offset) +
                           " bytes but sizeofcmds is " +
                           std::to_string(sizeofcmds));
  }
  if (!has_thread) {
    return fail(error, "missing LC_UNIXTHREAD entry point");
  }
  if ((entry & 3ull) != 0) {
    return fail(error, "entry point " + to_hex(entry) +
                           " is not 4-byte aligned");
  }

  const Segment* entry_segment = nullptr;
  for (const Segment& segment : parsed.segments) {
    if (segment.size != 0 && entry >= segment.address &&
        entry - segment.address < segment.size) {
      entry_segment = &segment;
      break;
    }
  }
  if (entry_segment == nullptr) {
    return fail(error, "entry point " + to_hex(entry) +
                           " is outside mapped segments");
  }
  if ((entry_segment->protection & kVmProtExecute) == 0) {
    return fail(error, "entry point " + to_hex(entry) +
                           " is not in an executable segment");
  }
  const uint64_t entry_offset = entry - entry_segment->address;
  const uint64_t backed =
      static_cast<uint64_t>(entry_segment->data.size());
  if (entry_offset > backed || backed - entry_offset < 4) {
    return fail(error, "entry point " + to_hex(entry) +
                           " is not in file-backed executable data");
  }

  parsed.entry = entry;
  image = std::move(parsed);
  return true;
}

}  // namespace cider::unrosetta2
