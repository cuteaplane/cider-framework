// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: UnRosetta2 arm64 Mach-O image parser.
//
// Static role: thin little-endian MH_MAGIC_64, generic ARM64 subtype 0,
// MH_EXECUTE, LC_SEGMENT_64 and exactly one LC_UNIXTHREAD (ARM_THREAD_STATE64,
// flavor 6, count 68); every other load command is rejected.
//
// Dynamic roles (Main and Dyld): thin or FAT/FAT64, arm64e preferred over
// generic ARM64, MH_EXECUTE with LC_LOAD_DYLINKER /usr/lib/dyld and LC_MAIN or
// LC_UNIXTHREAD (Main), or MH_DYLINKER with LC_ID_DYLINKER /usr/lib/dyld and
// LC_UNIXTHREAD (Dyld). Dyld linked at 0 is relocated to 0x104000000.

#include "image.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "host/linux/image/guest_input.h"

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
constexpr uint64_t kDylinkerCommandHeaderSize = 12;
constexpr uint64_t kEntryPointCommandSize = 24;

constexpr uint32_t kMachMagic64 = 0xfeedfacfu;
constexpr uint32_t kMachCigam64 = 0xcffaedfeu;
constexpr uint32_t kMachMagic32 = 0xfeedfaceu;
constexpr uint32_t kMachCigam32 = 0xcefaedfeu;
constexpr uint32_t kCpuTypeArm64 = 0x0100000cu;
constexpr uint32_t kCpuSubtypeArm64All = 0u;
constexpr uint32_t kCpuSubtypeArm64e = 2u;
constexpr uint32_t kCpuSubtypeMask = 0x00ffffffu;
constexpr uint32_t kMhExecute = 2u;
constexpr uint32_t kMhDylinker = 7u;

constexpr uint32_t kLcSegment = 0x01u;
constexpr uint32_t kLcUnixThread = 0x05u;
constexpr uint32_t kLcLoadDylinker = 0x0eu;
constexpr uint32_t kLcIdDylinker = 0x0fu;
constexpr uint32_t kLcSegment64 = 0x19u;
constexpr uint32_t kLcMain = 0x80000028u;

constexpr uint32_t kVmProtMask = 0x7u;
constexpr uint32_t kVmProtExecute = 0x4u;

constexpr uint64_t kMaxMappedBytes = 64ull * 1024ull * 1024ull;  // 64 MiB
constexpr uint64_t kGuestAddressLimit = uint64_t{1} << 39;       // ARM64 user VA
constexpr uint64_t kMaxPageZeroSize = 4ull * 1024ull * 1024ull * 1024ull;
constexpr uint64_t kMaxSegments = 128;
constexpr uint64_t kDyldLoadBase = 0x104000000ull;

constexpr uint64_t kFatHeaderSize = 8;
constexpr uint64_t kFatArch32Size = 20;
constexpr uint64_t kFatArch64Size = 32;
constexpr uint32_t kFatMaxAlign = 63;

constexpr std::string_view kDyldPath = "/usr/lib/dyld";

uint32_t read_u32(const std::byte* p) {
  return static_cast<uint32_t>(std::to_integer<uint8_t>(p[0])) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[1])) << 8) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[2])) << 16) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[3])) << 24);
}

uint32_t read_u32_be(const std::byte* p) {
  return (static_cast<uint32_t>(std::to_integer<uint8_t>(p[0])) << 24) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[1])) << 16) |
         (static_cast<uint32_t>(std::to_integer<uint8_t>(p[2])) << 8) |
         static_cast<uint32_t>(std::to_integer<uint8_t>(p[3]));
}

uint64_t read_u64(const std::byte* p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(std::to_integer<uint8_t>(p[i])) << (8u * i);
  }
  return value;
}

uint64_t read_u64_be(const std::byte* p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value = (value << 8) |
            static_cast<uint64_t>(std::to_integer<uint8_t>(p[i]));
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

std::string command_label(const char* name, uint32_t index) {
  return std::string(name) + " command #" + std::to_string(index);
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

bool read_lc_path(const std::byte* cmd_ptr, uint32_t cmdsize,
                  std::string_view& path, const std::string& label,
                  std::string& error) {
  if (cmdsize < kDylinkerCommandHeaderSize) {
    return fail(error, label + " is too small (" +
                           std::to_string(cmdsize) + " bytes)");
  }
  const uint32_t name_offset = read_u32(cmd_ptr + 8);
  if (name_offset < kDylinkerCommandHeaderSize || name_offset >= cmdsize) {
    return fail(error, label + " has invalid name offset " +
                           std::to_string(name_offset));
  }
  const std::byte* start = cmd_ptr + name_offset;
  const uint64_t available = static_cast<uint64_t>(cmdsize) - name_offset;
  uint64_t length = 0;
  while (length < available &&
         std::to_integer<uint8_t>(start[length]) != 0) {
    ++length;
  }
  if (length == available) {
    return fail(error, label + " name is not NUL-terminated");
  }
  if (length == 0) {
    return fail(error, label + " name is empty");
  }
  path = std::string_view(reinterpret_cast<const char*>(start),
                          static_cast<size_t>(length));
  return true;
}

struct FatSelection {
  uint64_t offset = 0;
  uint64_t size = 0;
  uint32_t subtype = 0;
};

bool select_fat_slice(std::span<const std::byte> bytes, FatSelection& out,
                      std::string& error) {
  const uint64_t file_size = static_cast<uint64_t>(bytes.size());
  if (file_size < kFatHeaderSize) {
    return fail(error, "truncated fat Mach-O header (" +
                           std::to_string(file_size) + " bytes)");
  }
  bool fat64 = false;
  bool little_endian = false;
  switch (read_u32(bytes.data())) {
    case 0xbebafecau:  // FAT_MAGIC (big-endian fields)
      break;
    case 0xcafebabeu:  // FAT_CIGAM (little-endian fields)
      little_endian = true;
      break;
    case 0xbfbafecau:  // FAT_MAGIC_64 (big-endian fields)
      fat64 = true;
      break;
    case 0xcafebabfu:  // FAT_CIGAM_64 (little-endian fields)
      fat64 = true;
      little_endian = true;
      break;
    default:
      return fail(error, "unsupported fat Mach-O magic");
  }
  auto fat_u32 = [little_endian](const std::byte* p) -> uint32_t {
    return little_endian ? read_u32(p) : read_u32_be(p);
  };
  auto fat_u64 = [little_endian](const std::byte* p) -> uint64_t {
    return little_endian ? read_u64(p) : read_u64_be(p);
  };

  const uint32_t nfat_arch = fat_u32(bytes.data() + 4);
  if (nfat_arch == 0) {
    return fail(error, "fat Mach-O has no architecture slices");
  }
  const uint64_t entry_size = fat64 ? kFatArch64Size : kFatArch32Size;
  if (static_cast<uint64_t>(nfat_arch) >
      (file_size - kFatHeaderSize) / entry_size) {
    return fail(error, "truncated fat architecture table (" +
                           std::to_string(nfat_arch) + " slices)");
  }
  const uint64_t table_end =
      kFatHeaderSize + static_cast<uint64_t>(nfat_arch) * entry_size;

  FatSelection chosen;
  bool found_arm64e = false;
  bool found_arm64 = false;
  for (uint32_t i = 0; i < nfat_arch; ++i) {
    const size_t entry_offset = static_cast<size_t>(
        kFatHeaderSize + static_cast<uint64_t>(i) * entry_size);
    const std::byte* entry = bytes.data() + entry_offset;
    const uint32_t cputype = fat_u32(entry);
    const uint32_t cpusubtype = fat_u32(entry + 4);
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t align = 0;
    if (fat64) {
      if (fat_u32(entry + 28) != 0) {
        return fail(error, "fat slice #" + std::to_string(i) +
                               " has a non-zero reserved field");
      }
      offset = fat_u64(entry + 8);
      size = fat_u64(entry + 16);
      align = fat_u32(entry + 24);
    } else {
      offset = fat_u32(entry + 8);
      size = fat_u32(entry + 12);
      align = fat_u32(entry + 16);
    }
    if (align > kFatMaxAlign) {
      return fail(error, "fat slice #" + std::to_string(i) +
                             " has invalid alignment " +
                             std::to_string(align));
    }
    if (offset > file_size || size > file_size - offset) {
      return fail(error, "fat slice #" + std::to_string(i) +
                             " exceeds file bounds");
    }
    if (offset < table_end) {
      return fail(error, "fat slice #" + std::to_string(i) +
                             " overlaps the architecture table");
    }
    if (size < kMachHeader64Size) {
      return fail(error, "fat slice #" + std::to_string(i) +
                             " is too small (" + std::to_string(size) +
                             " bytes)");
    }
    if (cputype != kCpuTypeArm64) {
      continue;
    }
    const uint32_t subtype = cpusubtype & kCpuSubtypeMask;
    if (subtype == kCpuSubtypeArm64e) {
      if (!found_arm64e) {
        chosen = FatSelection{offset, size, subtype};
        found_arm64e = true;
      }
    } else if (subtype == kCpuSubtypeArm64All) {
      if (!found_arm64 && !found_arm64e) {
        chosen = FatSelection{offset, size, subtype};
      }
      found_arm64 = true;
    }
  }
  if (!found_arm64e && !found_arm64) {
    return fail(error, "fat Mach-O has no ARM64e or ARM64 slice");
  }
  out = chosen;
  return true;
}

struct VmRange {
  uint64_t begin = 0;
  uint64_t end = 0;
  std::string label;
};

}  // namespace

bool parse_image(const InputFile& file, Role role, Image& image,
                 std::string& error) {
  image = Image{};
  error.clear();

  const std::span<const std::byte> original = file.bytes;
  if (original.size() < 4) {
    return fail(error, "truncated Mach-O image (" +
                           std::to_string(original.size()) + " bytes)");
  }
  const uint32_t magic = read_u32(original.data());
  std::span<const std::byte> bytes = original;
  uint64_t slice_offset = 0;
  bool from_fat = false;
  uint32_t fat_subtype = 0;
  if (is_fat_magic(magic)) {
    if (role == Role::Static) {
      return fail(error, "fat Mach-O images are not supported");
    }
    FatSelection selection;
    if (!select_fat_slice(original, selection, error)) {
      return false;
    }
    slice_offset = selection.offset;
    fat_subtype = selection.subtype;
    from_fat = true;
    bytes = original.subspan(static_cast<size_t>(slice_offset),
                             static_cast<size_t>(selection.size));
  }

  if (bytes.size() < 4) {
    return fail(error, "truncated Mach-O image (" +
                           std::to_string(bytes.size()) + " bytes)");
  }
  const uint32_t thin_magic = read_u32(bytes.data());
  if (thin_magic != kMachMagic64) {
    if (is_fat_magic(thin_magic)) {
      return fail(error, "nested fat Mach-O images are not supported");
    }
    if (thin_magic == kMachCigam64) {
      return fail(error, "big-endian Mach-O images are not supported");
    }
    if (thin_magic == kMachMagic32 || thin_magic == kMachCigam32) {
      return fail(error, "32-bit Mach-O images are not supported");
    }
    return fail(error, "unsupported Mach-O magic " + to_hex(thin_magic));
  }
  if (bytes.size() < kMachHeader64Size) {
    return fail(error, "truncated Mach-O header (" +
                           std::to_string(bytes.size()) + " bytes, need " +
                           std::to_string(kMachHeader64Size) + ")");
  }

  const uint64_t file_bytes = static_cast<uint64_t>(bytes.size());
  const uint32_t cputype = read_u32(bytes.data() + 4);
  if (cputype != kCpuTypeArm64) {
    return fail(error, "unsupported CPU type " + to_hex(cputype) +
                           " (expected " + to_hex(kCpuTypeArm64) + ")");
  }
  const uint32_t cpusubtype = read_u32(bytes.data() + 8);
  bool arm64e = false;
  if (role == Role::Static) {
    if (cpusubtype != kCpuSubtypeArm64All) {
      if ((cpusubtype & kCpuSubtypeMask) == kCpuSubtypeArm64e) {
        return fail(error, "arm64e CPU subtype is not supported "
                           "(expected generic ARM64 subtype 0)");
      }
      return fail(error, "unsupported CPU subtype " + to_hex(cpusubtype) +
                             " (expected generic ARM64 subtype 0)");
    }
  } else {
    const uint32_t masked = cpusubtype & kCpuSubtypeMask;
    if (masked == kCpuSubtypeArm64e) {
      arm64e = true;
    } else if (masked == kCpuSubtypeArm64All) {
      arm64e = false;
    } else {
      return fail(error, "unsupported CPU subtype " + to_hex(cpusubtype) +
                             " (expected generic ARM64 subtype 0 or arm64e "
                             "subtype 2)");
    }
    if (from_fat && masked != fat_subtype) {
      return fail(error, "fat slice CPU subtype " + to_hex(cpusubtype) +
                             " does not match its architecture entry");
    }
  }
  const uint32_t filetype = read_u32(bytes.data() + 12);
  const uint32_t expected_filetype =
      role == Role::Dyld ? kMhDylinker : kMhExecute;
  if (filetype != expected_filetype) {
    if (role == Role::Static) {
      return fail(error, "unsupported Mach-O file type " +
                             std::to_string(filetype) +
                             " (expected MH_EXECUTE " +
                             std::to_string(kMhExecute) + ")");
    }
    const char* expected_name =
        role == Role::Dyld ? "MH_DYLINKER" : "MH_EXECUTE";
    return fail(error, "unsupported Mach-O file type " +
                           std::to_string(filetype) + " (expected " +
                           expected_name + " " +
                           std::to_string(expected_filetype) + ")");
  }

  const uint32_t ncmds = read_u32(bytes.data() + 16);
  const uint32_t sizeofcmds = read_u32(bytes.data() + 20);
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
  parsed.arm64e = arm64e;
  std::vector<VmRange> ranges;
  uint64_t table_offset = 0;
  uint64_t mapped_bytes = 0;
  uint64_t segment_count = 0;
  uint64_t thread_pc = 0;
  bool has_thread = false;
  bool has_pagezero = false;
  bool has_header_segment = false;
  uint64_t header_address = 0;
  bool has_main_command = false;
  uint64_t main_entryoff = 0;
  bool has_load_dylinker = false;
  bool has_id_dylinker = false;

  for (uint32_t i = 0; i < ncmds; ++i) {
    if (static_cast<uint64_t>(sizeofcmds) - table_offset < 8) {
      return fail(error, "load command #" + std::to_string(i) +
                             " header exceeds sizeofcmds");
    }
    const std::byte* cmd_ptr =
        bytes.data() + kMachHeader64Size + table_offset;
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
      } else if (role == Role::Static) {
        if (vmsize > kMaxMappedBytes - mapped_bytes) {
          return fail(error, "mapped VM bytes exceed 64 MiB limit at " +
                                 label);
        }
        mapped_bytes += vmsize;
      } else {
        if (vmsize > kGuestAddressLimit - mapped_bytes) {
          return fail(error, "mapped VM bytes exceed 512 GiB limit at " +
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

      // As for native dyld, malformed optional metadata must neither reject
      // the image nor publish an address outside the containing data segment.
      if (role == Role::Dyld && !parsed.dyld_info.size &&
          (name == "__DATA" || name == "__DATA_DIRTY")) {
        for (uint32_t j = 0; j < nsects; ++j) {
          const auto* sect = cmd_ptr + kSegmentCommand64Size + j * kSection64Size;
          if (std::memcmp(sect, "__all_image_info", 16) ||
              std::memcmp(sect + 16, cmd_ptr + 8, 16)) continue;
          const uint64_t addr = read_u64(sect + 32), size = read_u64(sect + 40);
          if (!size || addr < vmaddr || addr >= end || size > end - addr) continue;
          parsed.dyld_info = {addr, size};
          break;
        }
      }

      if (fileoff == 0 && filesize > 0) {
        if (role != Role::Static) {
          if (has_header_segment) {
            return fail(error, "multiple Mach-O header segments");
          }
          if (filesize < kMachHeader64Size ||
              vmsize < kMachHeader64Size) {
            return fail(error, label +
                                   " is too small to hold the Mach-O header");
          }
          has_header_segment = true;
          header_address = vmaddr;
        } else if (!has_header_segment) {
          has_header_segment = true;
          header_address = vmaddr;
        }
      }

      // Zero-vmsize segments (__CGPreLoginApp, __RESTRICT) carry metadata
      // only; they reserve no guest VM range and are not mapped by XNU.
      if (!is_pagezero && vmsize != 0) {
        Segment segment;
        segment.address = vmaddr;
        segment.size = vmsize;
        segment.protection = initprot;
        segment.data = bytes.subspan(static_cast<size_t>(fileoff),
                                     static_cast<size_t>(filesize));
        segment.fd = file.fd;
        segment.offset = slice_offset + fileoff;
        segment.max_protection = maxprot;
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
      thread_pc =
          read_u64(cmd_ptr + kUnixThreadCommandSize + kArmThreadState64PcOffset);
      has_thread = true;
    } else if (role != Role::Static && cmd == kLcLoadDylinker) {
      const std::string label = command_label("LC_LOAD_DYLINKER", i);
      if (has_load_dylinker) {
        return fail(error, "multiple LC_LOAD_DYLINKER commands");
      }
      std::string_view path;
      if (!read_lc_path(cmd_ptr, cmdsize, path, label, error)) {
        return false;
      }
      if (role == Role::Main && path != kDyldPath) {
        return fail(error, label + " path must be " + std::string(kDyldPath));
      }
      has_load_dylinker = true;
    } else if (role != Role::Static && cmd == kLcIdDylinker) {
      const std::string label = command_label("LC_ID_DYLINKER", i);
      if (has_id_dylinker) {
        return fail(error, "multiple LC_ID_DYLINKER commands");
      }
      std::string_view path;
      if (!read_lc_path(cmd_ptr, cmdsize, path, label, error)) {
        return false;
      }
      if (role == Role::Dyld && path != kDyldPath) {
        return fail(error, label + " path must be " + std::string(kDyldPath));
      }
      has_id_dylinker = true;
    } else if (role != Role::Static && cmd == kLcMain) {
      if (cmdsize < kEntryPointCommandSize) {
        return fail(error, "LC_MAIN command #" + std::to_string(i) +
                               " is too small (" + std::to_string(cmdsize) +
                               " bytes)");
      }
      if (has_main_command) {
        return fail(error, "multiple LC_MAIN commands");
      }
      main_entryoff = read_u64(cmd_ptr + 8);
      has_main_command = true;
    } else {
      if (role == Role::Static) {
        if (const char* dynamic = dynamic_command_name(cmd);
            dynamic != nullptr) {
          return fail(error, std::string("unsupported dynamic load command ") +
                                 dynamic + " (" + to_hex(cmd) + ")");
        }
        return fail(error, "unsupported load command " + to_hex(cmd) +
                               " in command #" + std::to_string(i));
      }
      if (cmd == kLcSegment) {
        return fail(error, "unsupported 32-bit LC_SEGMENT (" + to_hex(cmd) +
                               ") in command #" + std::to_string(i));
      }
    }

    table_offset += cmdsize;
  }

  if (table_offset != sizeofcmds) {
    return fail(error, "load commands consume " +
                           std::to_string(table_offset) +
                           " bytes but sizeofcmds is " +
                           std::to_string(sizeofcmds));
  }

  if (role != Role::Static) {
    if (!has_header_segment) {
      return fail(error, "missing Mach-O header segment (fileoff 0)");
    }
    if (role == Role::Main && !has_load_dylinker) {
      return fail(error, "missing LC_LOAD_DYLINKER command");
    }
    if (role == Role::Dyld && !has_id_dylinker) {
      return fail(error, "missing LC_ID_DYLINKER command");
    }
  }

  uint64_t entry = 0;
  uint64_t slide = 0;
  if (role == Role::Static) {
    if (!has_thread) {
      return fail(error, "missing LC_UNIXTHREAD entry point");
    }
    entry = thread_pc;
  } else if (role == Role::Main) {
    if (header_address == 0) {
      return fail(error, "main Mach-O header segment cannot be mapped at "
                         "address 0");
    }
    if (has_main_command) {
      if (main_entryoff >
          std::numeric_limits<uint64_t>::max() - header_address) {
        return fail(error, "LC_MAIN entryoff overflows entry address");
      }
      entry = header_address + main_entryoff;
    } else if (has_thread) {
      entry = thread_pc;
    } else {
      return fail(error, "missing LC_MAIN or LC_UNIXTHREAD entry point");
    }
  } else {
    if (!has_thread) {
      return fail(error, "missing LC_UNIXTHREAD entry point");
    }
    entry = thread_pc;
    if (header_address == 0) {
      slide = kDyldLoadBase;
    }
  }

  if (slide != 0) {
    if (header_address > std::numeric_limits<uint64_t>::max() - slide) {
      return fail(error, "dyld header slide overflows address space");
    }
    for (Segment& segment : parsed.segments) {
      if (segment.address > std::numeric_limits<uint64_t>::max() - slide) {
        return fail(error, "dyld segment slide overflows address space");
      }
      const uint64_t shifted = segment.address + slide;
      if (shifted > std::numeric_limits<uint64_t>::max() - segment.size) {
        return fail(error, "dyld segment slide overflows address space");
      }
      segment.address = shifted;
    }
    if (entry > std::numeric_limits<uint64_t>::max() - slide) {
      return fail(error, "dyld entry slide overflows address space");
    }
    entry += slide;
    header_address += slide;
    if (parsed.dyld_info.size) parsed.dyld_info.address += slide;
  }
  parsed.header = header_address;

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
