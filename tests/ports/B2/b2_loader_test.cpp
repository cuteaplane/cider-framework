// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B2 (loader) synthetic in-memory unit tests.
//
// Covers:
//  - FAT_MAGIC/FAT_CIGAM and FAT_MAGIC_64/FAT_CIGAM_64 parsing and selection
//  - CpuProfile policy: prefer x86_64h (Haswell/AVX2), fall back to x86_64
//  - arm64-only rejection, thin images, slice bounds/overflow/truncation errors
//  - Dynamic Mach-O parsing: LC_SEGMENT_64, LC_MAIN, LC_LOAD_DYLINKER,
//    LC_LOAD_DYLIB, metadata skipping, segment/entry validation
//  - Malformed/truncated/out-of-bounds dylinker, dylib and segment rejection
//  - Darwin initial stack layout, apple[] executable_path= construction and
//    byte-for-byte equivalence with A5 build_initial_stack alignment rules.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "api/cpu.h"
#include "api/image.h"
#include "arch/x86_64/image/dyld_load.h"
#include "arch/x86_64/image/fat.h"

// A5 module API declarations (token-identical to tests/ports/A5/image_test.cpp)
// so we can prove byte-for-byte stack equivalence against stack.cpp.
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

cider::api::ImageStatus build_initial_stack(const StackSpec& spec, uint8_t* backing,
                                            std::size_t backing_size,
                                            cider::api::ImageStack& out,
                                            ImageError* error = nullptr);

}  // namespace cider::image

namespace {

using cider::api::ArchSlice;
using cider::api::CpuCapability;
using cider::api::CpuProfile;
using cider::api::ImageSegment;
using cider::api::ImageStack;
using cider::api::ImageStatus;
using cider::api::MemoryProtection;

using cider::image::build_dynamic_load_plan;
using cider::image::build_dynamic_stack;
using cider::image::build_initial_stack;
using cider::image::DynamicBuildOptions;
using cider::image::DynamicLoadError;
using cider::image::DynamicLoadPlan;
using cider::image::DynamicStackSpec;
using cider::image::DyldEntryHandoff;
using cider::image::DylibKind;
using cider::image::FatError;
using cider::image::FatSlice;
using cider::image::make_dyld_entry_handoff;
using cider::image::parse_dynamic_macho;
using cider::image::parse_fat;
using cider::image::SelectedSlice;
using cider::image::select_fat_slice;
using cider::image::select_x86_64_slice;
using cider::image::set_executable_path;
using cider::image::StackSpec;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                           \
  do {                                                                        \
    ++g_checks;                                                               \
    if (!(cond)) {                                                            \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
    }                                                                         \
  } while (0)

#define CHECK_STATUS(expr, expected)                                          \
  do {                                                                        \
    ++g_checks;                                                               \
    const ImageStatus _st = (expr);                                           \
    if (_st != (expected)) {                                                  \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s status=%d(%s) expected=%d(%s)\n",  \
                   __FILE__, __LINE__, #expr, static_cast<int>(_st),          \
                   cider::image::image_status_name(_st),                      \
                   static_cast<int>(expected),                                \
                   cider::image::image_status_name(expected));                \
    }                                                                         \
  } while (0)

// ---------------------------------------------------------------------------
// Little-endian / big-endian byte helpers
// ---------------------------------------------------------------------------

void put_u32_le(std::vector<uint8_t>& buf, std::size_t off, uint32_t value) {
  buf[off + 0] = static_cast<uint8_t>(value);
  buf[off + 1] = static_cast<uint8_t>(value >> 8);
  buf[off + 2] = static_cast<uint8_t>(value >> 16);
  buf[off + 3] = static_cast<uint8_t>(value >> 24);
}

void put_u64_le(std::vector<uint8_t>& buf, std::size_t off, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    buf[off + i] = static_cast<uint8_t>(value >> (8u * i));
  }
}

void put_u32_be(std::vector<uint8_t>& buf, std::size_t off, uint32_t value) {
  buf[off + 0] = static_cast<uint8_t>(value >> 24);
  buf[off + 1] = static_cast<uint8_t>(value >> 16);
  buf[off + 2] = static_cast<uint8_t>(value >> 8);
  buf[off + 3] = static_cast<uint8_t>(value);
}

void put_u64_be(std::vector<uint8_t>& buf, std::size_t off, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    buf[off + i] = static_cast<uint8_t>(value >> (8u * (7u - i)));
  }
}

std::size_t align_up(std::size_t value, std::size_t alignment) {
  return (value + alignment - 1) & ~(alignment - 1);
}

// ---------------------------------------------------------------------------
// Synthetic Mach-O dynamic executable builder
// ---------------------------------------------------------------------------

constexpr uint32_t kFatMagicValue = 0xcafebabeu;
constexpr uint32_t kFatCigamValue = 0xbebafecau;
constexpr uint32_t kFatMagic64Value = 0xcafebabfu;
constexpr uint32_t kFatCigam64Value = 0xbfbafecau;
constexpr uint32_t kMachMagic64Value = 0xfeedfacfu;
constexpr uint32_t kCpuTypeX86_64 = 0x01000007u;
constexpr uint32_t kCpuTypeArm64 = 0x0100000cu;
constexpr uint32_t kSubX86All = 3u;
constexpr uint32_t kSubX86H = 8u;
constexpr uint32_t kMhExecute = 2u;
constexpr uint32_t kMhPie = 0x00200000u;
constexpr uint32_t kProtRead = 1u;
constexpr uint32_t kProtWrite = 2u;
constexpr uint32_t kProtExec = 4u;
constexpr uint32_t kProtRx = kProtRead | kProtExec;
constexpr uint32_t kProtRw = kProtRead | kProtWrite;
constexpr uint32_t kLcUuid = 0x1bu;
constexpr uint32_t kLcBuildVersion = 0x32u;
constexpr uint32_t kLcLoadDylibCmd = 0x0cu;
constexpr uint32_t kLcLoadDylinkerCmd = 0x0eu;
constexpr uint32_t kLcSegment64Cmd = 0x19u;
constexpr uint32_t kLcMainCmd = 0x80000028u;

struct SegSpec {
  std::string name;
  uint64_t vmaddr = 0;
  uint64_t vmsize = 0;
  uint64_t fileoff = 0;
  uint64_t filesize = 0;
  uint32_t maxprot = 0;
  uint32_t initprot = 0;
  uint32_t nsects = 0;
  uint32_t flags = 0;  // LC_SEGMENT_64 segment flags (e.g. 0x8 SG_PROTECTED_VERSION_1)
};

struct DynSpec {
  uint32_t magic = kMachMagic64Value;
  uint32_t cputype = kCpuTypeX86_64;
  uint32_t cpusubtype = kSubX86All;
  uint32_t filetype = kMhExecute;
  uint32_t header_flags = kMhPie;
  std::vector<SegSpec> segments;
  bool include_main = true;
  uint64_t entryoff = 0xf00;
  uint64_t stacksize = 0x800000;
  bool include_dylinker = true;
  std::string dylinker = "/usr/lib/dyld";
  std::vector<std::string> dylibs;
  std::vector<std::vector<uint8_t>> extra_commands;
  std::size_t file_size = 0x4000;

  DynSpec() {
    segments = {
        {"__PAGEZERO", 0, 0x100000000ull, 0, 0, 0, 0, 0},
        {"__TEXT", 0x100000000ull, 0x2000, 0, 0x1000, kProtRx, kProtRx, 0},
        {"__DATA", 0x100002000ull, 0x2000, 0x1000, 0x1000, kProtRw, kProtRw, 0},
    };
    dylibs = {"/usr/lib/libSystem.B.dylib"};
  }
};

struct BuiltMachO {
  std::vector<uint8_t> bytes;
  struct CmdSpan {
    uint32_t cmd = 0;
    std::size_t offset = 0;  // relative to start of Mach-O
    std::size_t size = 0;
  };
  std::vector<CmdSpan> commands;
  std::vector<std::size_t> segment_offsets;
  std::size_t lc_main_offset = 0;
  std::size_t lc_dylinker_offset = 0;
  std::size_t lc_dylib_offset = 0;
  std::size_t ncmds = 0;
  std::size_t sizeofcmds = 0;
};

std::vector<uint8_t> make_segment64_cmd(const SegSpec& seg) {
  const std::size_t size = 72u + static_cast<std::size_t>(seg.nsects) * 80u;
  std::vector<uint8_t> cmd(size, 0);
  put_u32_le(cmd, 0, kLcSegment64Cmd);
  put_u32_le(cmd, 4, static_cast<uint32_t>(size));
  const std::size_t n = std::min<std::size_t>(seg.name.size(), 15);
  std::memcpy(&cmd[8], seg.name.data(), n);
  put_u64_le(cmd, 24, seg.vmaddr);
  put_u64_le(cmd, 32, seg.vmsize);
  put_u64_le(cmd, 40, seg.fileoff);
  put_u64_le(cmd, 48, seg.filesize);
  put_u32_le(cmd, 56, seg.maxprot);
  put_u32_le(cmd, 60, seg.initprot);
  put_u32_le(cmd, 64, seg.nsects);
  put_u32_le(cmd, 68, seg.flags);
  return cmd;
}

std::vector<uint8_t> make_main_cmd(uint64_t entryoff, uint64_t stacksize) {
  std::vector<uint8_t> cmd(24, 0);
  put_u32_le(cmd, 0, kLcMainCmd);
  put_u32_le(cmd, 4, 24);
  put_u64_le(cmd, 8, entryoff);
  put_u64_le(cmd, 16, stacksize);
  return cmd;
}

std::vector<uint8_t> make_dylinker_cmd(const std::string& path) {
  const std::size_t raw = 12u + path.size() + 1u;
  const std::size_t size = align_up(raw, 8u);
  std::vector<uint8_t> cmd(size, 0);
  put_u32_le(cmd, 0, kLcLoadDylinkerCmd);
  put_u32_le(cmd, 4, static_cast<uint32_t>(size));
  put_u32_le(cmd, 8, 12);
  std::memcpy(&cmd[12], path.data(), path.size());
  return cmd;
}

std::vector<uint8_t> make_dylib_cmd(uint32_t cmd_id, const std::string& path,
                                    uint32_t timestamp = 0x11111111u,
                                    uint32_t current = 0x00010203u,
                                    uint32_t compat = 0x00000100u) {
  const std::size_t raw = 24u + path.size() + 1u;
  const std::size_t size = align_up(raw, 8u);
  std::vector<uint8_t> cmd(size, 0);
  put_u32_le(cmd, 0, cmd_id);
  put_u32_le(cmd, 4, static_cast<uint32_t>(size));
  put_u32_le(cmd, 8, 24);
  put_u32_le(cmd, 12, timestamp);
  put_u32_le(cmd, 16, current);
  put_u32_le(cmd, 20, compat);
  std::memcpy(&cmd[24], path.data(), path.size());
  return cmd;
}

BuiltMachO build_dyn_macho(const DynSpec& spec) {
  BuiltMachO out;
  std::vector<uint8_t> cmds;
  auto append = [&](uint32_t cmd_id, const std::vector<uint8_t>& cmd) -> std::size_t {
    const std::size_t off = 32u + cmds.size();
    cmds.insert(cmds.end(), cmd.begin(), cmd.end());
    out.commands.push_back({cmd_id, off, cmd.size()});
    return off;
  };

  for (const SegSpec& seg : spec.segments) {
    const std::size_t off = append(kLcSegment64Cmd, make_segment64_cmd(seg));
    out.segment_offsets.push_back(off);
  }
  if (spec.include_main) {
    out.lc_main_offset = append(kLcMainCmd, make_main_cmd(spec.entryoff, spec.stacksize));
  }
  if (spec.include_dylinker) {
    out.lc_dylinker_offset = append(kLcLoadDylinkerCmd, make_dylinker_cmd(spec.dylinker));
  }
  for (const std::string& dylib : spec.dylibs) {
    const std::size_t off = append(kLcLoadDylibCmd, make_dylib_cmd(kLcLoadDylibCmd, dylib));
    if (out.lc_dylib_offset == 0) {
      out.lc_dylib_offset = off;
    }
  }
  for (const std::vector<uint8_t>& extra : spec.extra_commands) {
    uint32_t cmd_id = 0;
    if (extra.size() >= 4) {
      cmd_id = static_cast<uint32_t>(extra[0]) | (static_cast<uint32_t>(extra[1]) << 8) |
               (static_cast<uint32_t>(extra[2]) << 16) |
               (static_cast<uint32_t>(extra[3]) << 24);
    }
    append(cmd_id, extra);
  }

  out.ncmds = out.commands.size();
  out.sizeofcmds = cmds.size();
  std::size_t total = spec.file_size;
  if (total < 32u + cmds.size()) {
    total = align_up(32u + cmds.size(), 0x1000);
  }
  out.bytes.assign(total, 0);
  put_u32_le(out.bytes, 0, spec.magic);
  put_u32_le(out.bytes, 4, spec.cputype);
  put_u32_le(out.bytes, 8, spec.cpusubtype);
  put_u32_le(out.bytes, 12, spec.filetype);
  put_u32_le(out.bytes, 16, static_cast<uint32_t>(out.ncmds));
  put_u32_le(out.bytes, 20, static_cast<uint32_t>(out.sizeofcmds));
  put_u32_le(out.bytes, 24, spec.header_flags);
  put_u32_le(out.bytes, 28, 0);
  std::memcpy(&out.bytes[32], cmds.data(), cmds.size());
  return out;
}

std::vector<uint8_t> make_thin_x86(uint32_t cpusubtype = kSubX86All) {
  DynSpec spec;
  spec.cpusubtype = cpusubtype;
  return build_dyn_macho(spec).bytes;
}

// ---------------------------------------------------------------------------
// FAT / FAT_64 builder
// ---------------------------------------------------------------------------

enum class FatFormat {
  fat32_be = 0,  // FAT_MAGIC, big-endian fields (20B entries)
  fat32_le = 1,  // FAT_CIGAM, byte-swapped/little-endian fields (20B entries)
  fat64_be = 2,  // FAT_MAGIC_64, big-endian fields (32B entries)
  fat64_le = 3,  // FAT_CIGAM_64, byte-swapped/little-endian fields (32B entries)
};

struct FatEntrySpec {
  uint32_t cputype = kCpuTypeX86_64;
  uint32_t cpusubtype = kSubX86All;
  uint32_t align = 12;
  uint32_t reserved = 0;
  bool auto_offset = true;
  uint64_t offset = 0;
  bool auto_size = true;
  uint64_t size = 0;
  std::vector<uint8_t> data;
};

struct FatPlacement {
  uint64_t offset = 0;
  uint64_t size = 0;
};

std::vector<uint8_t> build_fat(FatFormat fmt, const std::vector<FatEntrySpec>& entries,
                               std::size_t total_size_override = 0) {
  const bool fat64 = fmt == FatFormat::fat64_be || fmt == FatFormat::fat64_le;
  const bool little = fmt == FatFormat::fat32_le || fmt == FatFormat::fat64_le;
  const std::size_t entsize = fat64 ? 32u : 20u;

  std::vector<FatPlacement> placements(entries.size());
  uint64_t cursor = 0x1000;
  uint64_t max_needed = 0x1000;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    const FatEntrySpec& e = entries[i];
    placements[i].offset = e.auto_offset ? cursor : e.offset;
    placements[i].size = e.auto_size ? static_cast<uint64_t>(e.data.size()) : e.size;
    if (e.auto_offset) {
      if (placements[i].offset + placements[i].size <= (1ull << 30)) {
        cursor = align_up(static_cast<std::size_t>(placements[i].offset +
                                                   placements[i].size),
                          0x1000);
      }
    }
    if (!e.data.empty() && placements[i].offset <= (1ull << 30) &&
        placements[i].offset + e.data.size() <= (1ull << 30)) {
      max_needed = std::max(max_needed,
                            placements[i].offset + static_cast<uint64_t>(e.data.size()));
    } else {
      max_needed = std::max(max_needed, placements[i].offset + placements[i].size);
    }
  }
  std::size_t total = total_size_override != 0
                          ? total_size_override
                          : static_cast<std::size_t>(std::max<uint64_t>(max_needed, cursor));
  if (total < 8 + entries.size() * entsize) {
    total = 8 + entries.size() * entsize;
  }
  std::vector<uint8_t> out(total, 0);

  uint32_t magic = kFatMagicValue;
  if (fmt == FatFormat::fat32_le) {
    magic = kFatCigamValue;
  } else if (fmt == FatFormat::fat64_be) {
    magic = kFatMagic64Value;
  } else if (fmt == FatFormat::fat64_le) {
    magic = kFatCigam64Value;
  }
  put_u32_be(out, 0, magic);
  if (little) {
    put_u32_le(out, 4, static_cast<uint32_t>(entries.size()));
  } else {
    put_u32_be(out, 4, static_cast<uint32_t>(entries.size()));
  }

  for (std::size_t i = 0; i < entries.size(); ++i) {
    const FatEntrySpec& e = entries[i];
    const FatPlacement& p = placements[i];
    const std::size_t base = 8 + i * entsize;
    auto w32 = [&](std::size_t off, uint32_t v) {
      if (little) {
        put_u32_le(out, off, v);
      } else {
        put_u32_be(out, off, v);
      }
    };
    auto w64 = [&](std::size_t off, uint64_t v) {
      if (little) {
        put_u64_le(out, off, v);
      } else {
        put_u64_be(out, off, v);
      }
    };
    w32(base + 0, e.cputype);
    w32(base + 4, e.cpusubtype);
    if (fat64) {
      w64(base + 8, p.offset);
      w64(base + 16, p.size);
      w32(base + 24, e.align);
      w32(base + 28, e.reserved);
    } else {
      w32(base + 8, static_cast<uint32_t>(p.offset));
      w32(base + 12, static_cast<uint32_t>(p.size));
      w32(base + 16, e.align);
    }
    if (!e.data.empty() && p.offset <= total &&
        e.data.size() <= total - static_cast<std::size_t>(p.offset)) {
      std::memcpy(&out[static_cast<std::size_t>(p.offset)], e.data.data(),
                  e.data.size());
    }
  }
  return out;
}

FatEntrySpec fat_entry_for(uint32_t cputype, uint32_t cpusubtype,
                           std::vector<uint8_t> data = {}) {
  FatEntrySpec e;
  e.cputype = cputype;
  e.cpusubtype = cpusubtype;
  e.data = std::move(data);
  return e;
}

CpuProfile profile_for(ArchSlice slice, CpuCapability caps = CpuCapability::none) {
  CpuProfile profile{};
  profile.arch_slice = slice;
  profile.capabilities = caps;
  return profile;
}

std::vector<uint8_t> make_arm64_slice() {
  DynSpec spec;
  spec.cputype = kCpuTypeArm64;
  spec.cpusubtype = 0;
  return build_dyn_macho(spec).bytes;
}

// ---------------------------------------------------------------------------
// Stack inspection helpers
// ---------------------------------------------------------------------------

uint64_t stack_load_u64(const std::vector<uint8_t>& buf, uint64_t base,
                        uint64_t addr) {
  const std::size_t off = static_cast<std::size_t>(addr - base);
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(buf.at(off + i)) << (8u * i);
  }
  return value;
}

bool stack_read_cstr(const std::vector<uint8_t>& buf, uint64_t base, uint64_t addr,
                     std::string& out) {
  if (addr < base) {
    return false;
  }
  const uint64_t off = addr - base;
  if (off >= static_cast<uint64_t>(buf.size())) {
    return false;
  }
  std::string s;
  for (std::size_t i = static_cast<std::size_t>(off); i < buf.size(); ++i) {
    const char c = static_cast<char>(buf[i]);
    if (c == '\0') {
      out = s;
      return true;
    }
    s.push_back(c);
    if (s.size() > 4096) {
      return false;
    }
  }
  return false;
}

bool stack_all_zero(const std::vector<uint8_t>& buf, uint64_t base, uint64_t addr,
                    uint64_t len) {
  if (addr < base || len > static_cast<uint64_t>(buf.size())) {
    return false;
  }
  const uint64_t off = addr - base;
  if (off > static_cast<uint64_t>(buf.size()) - len) {
    return false;
  }
  for (uint64_t i = 0; i < len; ++i) {
    if (buf[static_cast<std::size_t>(off + i)] != 0) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Tests: FAT / FAT_64 selection
// ---------------------------------------------------------------------------

void test_fat_selection_all_formats() {
  const std::vector<uint8_t> x86 = make_thin_x86(kSubX86All);
  const std::vector<uint8_t> x86h = make_thin_x86(kSubX86H);
  const std::vector<uint8_t> arm = make_arm64_slice();

  for (FatFormat fmt : {FatFormat::fat32_be, FatFormat::fat32_le, FatFormat::fat64_be,
                        FatFormat::fat64_le}) {
    std::vector<FatEntrySpec> entries;
    entries.push_back(fat_entry_for(kCpuTypeArm64, 0, arm));
    entries.push_back(fat_entry_for(kCpuTypeX86_64, kSubX86All, x86));
    entries.push_back(fat_entry_for(kCpuTypeX86_64, kSubX86H, x86h));
    auto fat = build_fat(fmt, entries);

    // parse_fat sees all three slices with correct offsets/sizes/archs.
    std::vector<FatSlice> slices;
    FatError ferr{};
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &ferr), ImageStatus::ok);
    CHECK(ferr.status == ImageStatus::ok);
    CHECK(slices.size() == 3);
    const bool is_fat64 = fmt == FatFormat::fat64_be || fmt == FatFormat::fat64_le;
    const bool swapped = fmt == FatFormat::fat32_le || fmt == FatFormat::fat64_le;
    CHECK(slices[0].arch_slice == ArchSlice::arm64);
    CHECK(slices[1].arch_slice == ArchSlice::x86_64);
    CHECK(slices[2].arch_slice == ArchSlice::x86_64h);
    for (const FatSlice& slice : slices) {
      CHECK(slice.is_fat64 == (is_fat64 ? 1 : 0));
      CHECK(slice.swapped == (swapped ? 1 : 0));
      CHECK(slice.size >= 32);
    }
    CHECK(slices[1].offset == 0x5000);
    CHECK(slices[1].size == x86.size());
    CHECK(slices[2].offset == 0x9000);
    CHECK(slices[2].size == x86h.size());

    // Explicit x86_64h profile: prefer x86_64h even though x86_64 appears first.
    SelectedSlice selected{};
    auto profile_h = profile_for(ArchSlice::x86_64h);
    CHECK_STATUS(select_x86_64_slice(fat.data(), fat.size(), profile_h, selected, &ferr),
                 ImageStatus::ok);
    CHECK(selected.arch_slice == ArchSlice::x86_64h);
    CHECK(selected.offset == slices[2].offset);
    CHECK(selected.size == slices[2].size);
    CHECK(selected.data == fat.data() + selected.offset);
    CHECK(selected.from_fat == 1);
    CHECK(selected.is_fat64 == (is_fat64 ? 1 : 0));
    CHECK(std::memcmp(selected.data, x86h.data(), x86h.size()) == 0);

    // Generic x86_64 profile without AVX2: do not select x86_64h.
    auto profile_x64 = profile_for(ArchSlice::x86_64);
    CHECK_STATUS(select_fat_slice(fat.data(), fat.size(), profile_x64, selected, &ferr),
                 ImageStatus::ok);
    CHECK(selected.arch_slice == ArchSlice::x86_64);
    CHECK(selected.offset == slices[1].offset);
    CHECK(selected.size == slices[1].size);

    // x86_64 profile with AVX2 capabilities: prefer x86_64h.
    auto profile_x64_avx2 =
        profile_for(ArchSlice::x86_64, CpuCapability::sse4_2 | CpuCapability::avx |
                                           CpuCapability::avx2);
    CHECK_STATUS(select_fat_slice(fat.data(), fat.size(), profile_x64_avx2, selected,
                                  &ferr),
                 ImageStatus::ok);
    CHECK(selected.arch_slice == ArchSlice::x86_64h);

    // Unspecified profile: loader preference picks x86_64h when present.
    auto profile_unknown = profile_for(ArchSlice::unknown);
    CHECK_STATUS(select_fat_slice(fat.data(), fat.size(), profile_unknown, selected,
                                  &ferr),
                 ImageStatus::ok);
    CHECK(selected.arch_slice == ArchSlice::x86_64h);
  }
}

void test_fat_fallback_and_rejections() {
  const std::vector<uint8_t> x86 = make_thin_x86(kSubX86All);
  const std::vector<uint8_t> x86h = make_thin_x86(kSubX86H);
  const std::vector<uint8_t> arm = make_arm64_slice();
  FatError err{};
  SelectedSlice selected{};

  // Only x86_64: x86_64h profile falls back to x86_64.
  for (FatFormat fmt : {FatFormat::fat32_be, FatFormat::fat64_be}) {
    auto fat = build_fat(fmt, {fat_entry_for(kCpuTypeX86_64, kSubX86All, x86),
                               fat_entry_for(kCpuTypeArm64, 0, arm)});
    CHECK_STATUS(select_x86_64_slice(fat.data(), fat.size(),
                                     profile_for(ArchSlice::x86_64h), selected, &err),
                 ImageStatus::ok);
    CHECK(selected.arch_slice == ArchSlice::x86_64);
    CHECK(selected.offset == 0x1000);
  }

  // Only x86_64h: generic x86_64 profile must reject (cannot run Haswell code).
  {
    auto fat = build_fat(FatFormat::fat32_be,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86H, x86h)});
    CHECK_STATUS(select_x86_64_slice(fat.data(), fat.size(),
                                     profile_for(ArchSlice::x86_64), selected, &err),
                 ImageStatus::unsupported_slice);
    CHECK(err.status == ImageStatus::unsupported_slice);
  }

  // arm64-only FAT and FAT_64 explicitly rejected.
  for (FatFormat fmt : {FatFormat::fat32_be, FatFormat::fat32_le, FatFormat::fat64_be,
                        FatFormat::fat64_le}) {
    auto fat = build_fat(fmt, {fat_entry_for(kCpuTypeArm64, 0, arm)});
    CHECK_STATUS(select_x86_64_slice(fat.data(), fat.size(),
                                     profile_for(ArchSlice::x86_64h), selected, &err),
                 ImageStatus::unsupported_arch);
    CHECK(err.status == ImageStatus::unsupported_arch);
    CHECK(selected.data == nullptr);
  }

  // Arm profile rejects even an x86_64 FAT.
  {
    auto fat = build_fat(FatFormat::fat32_be,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86All, x86)});
    CHECK_STATUS(select_x86_64_slice(fat.data(), fat.size(),
                                     profile_for(ArchSlice::arm64), selected, &err),
                 ImageStatus::unsupported_arch);
  }

  // Thin Mach-O handling.
  CHECK_STATUS(select_x86_64_slice(x86.data(), x86.size(),
                                   profile_for(ArchSlice::x86_64), selected, &err),
               ImageStatus::ok);
  CHECK(selected.arch_slice == ArchSlice::x86_64);
  CHECK(selected.from_fat == 0);
  CHECK(selected.data == x86.data());
  CHECK(selected.size == x86.size());

  CHECK_STATUS(select_x86_64_slice(x86h.data(), x86h.size(),
                                   profile_for(ArchSlice::x86_64h), selected, &err),
               ImageStatus::ok);
  CHECK(selected.arch_slice == ArchSlice::x86_64h);

  CHECK_STATUS(select_x86_64_slice(x86h.data(), x86h.size(),
                                   profile_for(ArchSlice::x86_64), selected, &err),
               ImageStatus::unsupported_slice);

  // Thin arm64 and x86_64h cputype with wrong subtype.
  {
    auto arm_bytes = make_arm64_slice();
    CHECK_STATUS(select_x86_64_slice(arm_bytes.data(), arm_bytes.size(),
                                     profile_for(ArchSlice::x86_64), selected, &err),
                 ImageStatus::unsupported_arch);
  }
  {
    std::vector<uint8_t> bad_sub = x86;
    put_u32_le(bad_sub, 8, 7);  // unknown x86_64 subtype
    CHECK_STATUS(select_x86_64_slice(bad_sub.data(), bad_sub.size(),
                                     profile_for(ArchSlice::x86_64), selected, &err),
                 ImageStatus::unsupported_arch);
  }
}

void test_fat_bounds_and_malformed() {
  const std::vector<uint8_t> x86 = make_thin_x86(kSubX86All);
  std::vector<FatSlice> slices;
  FatError err{};
  SelectedSlice selected{};

  CHECK_STATUS(parse_fat(nullptr, 0, slices, &err), ImageStatus::invalid_argument);
  CHECK_STATUS(parse_fat(nullptr, 64, slices, &err), ImageStatus::invalid_argument);
  CHECK_STATUS(parse_fat(x86.data(), 0, slices, &err), ImageStatus::truncated);
  CHECK_STATUS(parse_fat(x86.data(), 4, slices, &err), ImageStatus::truncated);
  CHECK_STATUS(parse_fat(x86.data(), 7, slices, &err), ImageStatus::truncated);
  CHECK_STATUS(parse_fat(x86.data(), x86.size(), slices, &err),
               ImageStatus::invalid_argument);  // not FAT magic

  CHECK_STATUS(select_x86_64_slice(nullptr, 0, profile_for(ArchSlice::x86_64), selected,
                                   &err),
               ImageStatus::invalid_argument);
  CHECK_STATUS(select_x86_64_slice(x86.data(), 3, profile_for(ArchSlice::x86_64),
                                   selected, &err),
               ImageStatus::truncated);
  CHECK_STATUS(select_x86_64_slice(x86.data(), 20, profile_for(ArchSlice::x86_64),
                                   selected, &err),
               ImageStatus::truncated);
  CHECK_STATUS(select_x86_64_slice(nullptr, 100, profile_for(ArchSlice::x86_64),
                                   selected, &err),
               ImageStatus::invalid_argument);

  // nfat_arch == 0.
  {
    auto fat = build_fat(FatFormat::fat32_be,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86All, x86)});
    put_u32_be(fat, 4, 0);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::invalid_argument);
  }
  // nfat_arch huge / table extends beyond buffer.
  {
    auto fat = build_fat(FatFormat::fat32_be,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86All, x86)});
    put_u32_be(fat, 4, 0xffffffffu);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::truncated);
  }
  {
    auto fat = build_fat(FatFormat::fat64_be,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86All, x86)});
    CHECK(fat.size() > 40);
    CHECK_STATUS(parse_fat(fat.data(), 20, slices, &err), ImageStatus::truncated);
  }
  // Swapped-header truncation as well.
  {
    auto fat = build_fat(FatFormat::fat32_le,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86All, x86)});
    CHECK_STATUS(parse_fat(fat.data(), 20, slices, &err), ImageStatus::truncated);
  }

  // Slice offset/size out of file bounds (FAT and FAT_64).
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All, x86);
    e.offset = 0x8000;
    e.auto_offset = false;
    auto fat = build_fat(FatFormat::fat32_be, {e}, 0x2000);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::bounds_violation);
  }
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All, x86);
    e.size = 0x2000;
    e.auto_size = false;
    auto fat = build_fat(FatFormat::fat32_be, {e}, 0x2000);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::bounds_violation);
  }
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All, x86);
    e.offset = 0xfffffffffffffff0ull;
    e.size = 0x20;
    e.auto_offset = false;
    e.auto_size = false;
    auto fat = build_fat(FatFormat::fat64_be, {e}, 0x2000);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::bounds_violation);
  }
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All, x86);
    e.offset = 0x8000;
    e.auto_offset = false;
    auto fat = build_fat(FatFormat::fat64_le, {e}, 0x2000);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::bounds_violation);
  }
  // Slice size smaller than mach_header_64.
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All, x86);
    e.size = 16;
    e.auto_size = false;
    auto fat = build_fat(FatFormat::fat32_be, {e}, 0x2000);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::bounds_violation);
  }
  // Slice overlapping the FAT header table.
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All);
    e.offset = 8;
    e.auto_offset = false;
    e.size = 0x100;
    e.auto_size = false;
    auto fat = build_fat(FatFormat::fat32_be, {e}, 0x2000);
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::invalid_argument);
  }
  // Bad align and non-zero reserved word.
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All, x86);
    e.align = 64;
    auto fat = build_fat(FatFormat::fat32_be, {e});
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::invalid_argument);
  }
  {
    FatEntrySpec e = fat_entry_for(kCpuTypeX86_64, kSubX86All, x86);
    e.reserved = 1;
    auto fat = build_fat(FatFormat::fat64_be, {e});
    CHECK_STATUS(parse_fat(fat.data(), fat.size(), slices, &err),
                 ImageStatus::invalid_argument);
  }
  // Corrupt inner Mach-O header in the selected slice.
  {
    std::vector<uint8_t> garbage(0x1000, 0);
    auto fat = build_fat(FatFormat::fat32_be,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86All, garbage)});
    CHECK_STATUS(select_x86_64_slice(fat.data(), fat.size(),
                                     profile_for(ArchSlice::x86_64), selected, &err),
                 ImageStatus::unsupported_arch);
  }
  // FAT says x86_64 but inner Mach-O header says x86_64h.
  {
    auto h = make_thin_x86(kSubX86H);
    auto fat = build_fat(FatFormat::fat32_be,
                         {fat_entry_for(kCpuTypeX86_64, kSubX86All, h)});
    CHECK_STATUS(select_x86_64_slice(fat.data(), fat.size(),
                                     profile_for(ArchSlice::x86_64), selected, &err),
                 ImageStatus::unsupported_slice);
  }
}

// ---------------------------------------------------------------------------
// Tests: dynamic Mach-O parsing
// ---------------------------------------------------------------------------

void test_dynamic_parse_basic() {
  DynSpec spec;
  spec.dylibs = {"/usr/lib/libSystem.B.dylib", "/usr/lib/libc++.1.dylib"};
  // Add LC_UUID (24B) and LC_BUILD_VERSION (24B) metadata commands that must
  // be skipped without error.
  {
    std::vector<uint8_t> uuid(24, 0);
    put_u32_le(uuid, 0, kLcUuid);
    put_u32_le(uuid, 4, 24);
    for (int i = 0; i < 16; ++i) {
      uuid[8 + i] = static_cast<uint8_t>(0xa0 + i);
    }
    spec.extra_commands.push_back(uuid);
    std::vector<uint8_t> build(24, 0);
    put_u32_le(build, 0, kLcBuildVersion);
    put_u32_le(build, 4, 24);
    put_u32_le(build, 8, 1);       // platform macOS
    put_u32_le(build, 12, 0x000d0000u);
    put_u32_le(build, 16, 0x000f0000u);
    spec.extra_commands.push_back(build);
  }
  BuiltMachO macho = build_dyn_macho(spec);
  CHECK(macho.bytes.size() == spec.file_size);

  auto profile = profile_for(ArchSlice::x86_64);
  DynamicLoadPlan plan{};
  DynamicLoadError err{};
  CHECK_STATUS(parse_dynamic_macho(macho.bytes.data(), macho.bytes.size(), profile,
                                   "/bin/sh", plan, &err),
               ImageStatus::ok);
  CHECK(err.status == ImageStatus::ok);
  CHECK(plan.contract_version == cider::image::kDynamicLoadPlanVersion);
  CHECK(plan.arch_slice == ArchSlice::x86_64);
  CHECK(plan.selected_from_fat == 0);
  CHECK(plan.slice_offset == 0);
  CHECK(plan.slice_size == macho.bytes.size());
  CHECK(plan.flags == (cider::image::kDynamicFlagHasMain |
                       cider::image::kDynamicFlagHasDylinker |
                       cider::image::kDynamicFlagPie |
                       cider::image::kDynamicFlagHasZeroFill |
                       cider::image::kDynamicFlagHasDylibs));
  CHECK((plan.flags & cider::api::kImagePlanFlagStatic) == 0);

  CHECK(plan.mach_header_addr == 0x100000000ull);
  CHECK(plan.entryoff == 0xf00ull);
  CHECK(plan.entry_rip == 0x100000f00ull);
  CHECK(plan.main_stack_size == 0x800000ull);
  CHECK(std::strcmp(plan.dylinker_path, "/usr/lib/dyld") == 0);
  CHECK(std::strcmp(plan.executable_path, "/bin/sh") == 0);
  CHECK(std::strcmp(plan.apple_executable_path, "executable_path=/bin/sh") == 0);

  CHECK(plan.dylib_count == 2);
  CHECK(plan.dylibs[0].kind == DylibKind::normal);
  CHECK(std::strcmp(plan.dylibs[0].path, "/usr/lib/libSystem.B.dylib") == 0);
  CHECK(plan.dylibs[0].load_command == kLcLoadDylibCmd);
  CHECK(plan.dylibs[0].timestamp == 0x11111111u);
  CHECK(plan.dylibs[0].current_version == 0x00010203u);
  CHECK(plan.dylibs[0].compatibility_version == 0x00000100u);
  CHECK(plan.dylibs[1].kind == DylibKind::normal);
  CHECK(std::strcmp(plan.dylibs[1].path, "/usr/lib/libc++.1.dylib") == 0);

  CHECK(plan.segment_count == 3);
  const ImageSegment& zero = plan.segments[0];
  CHECK(zero.segment_index == 0);
  CHECK(zero.vm_addr == 0);
  CHECK(zero.vmsize == 0x100000000ull);
  CHECK(zero.file_size == 0);
  CHECK(zero.initial_protection == MemoryProtection::none);
  CHECK(zero.flags == cider::api::kSegmentFlagZeroFill);

  const ImageSegment& text = plan.segments[1];
  CHECK(text.segment_index == 1);
  CHECK(text.vm_addr == 0x100000000ull);
  CHECK(text.vmsize == 0x2000);
  CHECK(text.file_offset == 0);
  CHECK(text.file_size == 0x1000);
  CHECK(text.initial_protection == (MemoryProtection::read | MemoryProtection::execute));
  CHECK(text.maximum_protection == text.initial_protection);
  CHECK(text.flags == (cider::api::kSegmentFlagZeroFill |
                       cider::api::kSegmentFlagReadOnly |
                       cider::api::kSegmentFlagExecutable));
  CHECK(text.contract_version == cider::api::kImageContractVersion);

  const ImageSegment& data = plan.segments[2];
  CHECK(data.segment_index == 2);
  CHECK(data.vm_addr == 0x100002000ull);
  CHECK(data.vmsize == 0x2000);
  CHECK(data.file_offset == 0x1000);
  CHECK(data.file_size == 0x1000);
  CHECK(data.initial_protection == (MemoryProtection::read | MemoryProtection::write));
  CHECK(data.flags == cider::api::kSegmentFlagZeroFill);

  CHECK(plan.stack.initial_rsp == 0);
  CHECK(plan.apple_count == 0);
  DyldEntryHandoff handoff = make_dyld_entry_handoff(plan);
  CHECK(handoff.main_mach_header == 0x100000000ull);
  CHECK(handoff.entryoff == 0xf00ull);
  CHECK(handoff.entry_rip == 0x100000f00ull);
  CHECK(handoff.main_stack_size == 0x800000ull);
  CHECK(handoff.initial_rsp == 0);
  CHECK(handoff.stack_base == 0);
  CHECK(handoff.stack_size == 0);
  CHECK(std::strcmp(handoff.dylinker_path, "/usr/lib/dyld") == 0);
  CHECK(std::strcmp(handoff.apple_executable_path, "executable_path=/bin/sh") == 0);

  // Null executable_path is allowed for metadata-only parse.
  DynamicLoadPlan no_path_plan{};
  CHECK_STATUS(parse_dynamic_macho(macho.bytes.data(), macho.bytes.size(), profile,
                                   nullptr, no_path_plan, &err),
               ImageStatus::ok);
  CHECK(no_path_plan.executable_path[0] == '\0');
  CHECK(no_path_plan.apple_executable_path[0] == '\0');

  // Weak dylib command kind and metadata timestamp/version fields.
  {
    DynSpec weak_spec;
    weak_spec.dylibs.clear();
    weak_spec.extra_commands.push_back(make_dylib_cmd(
        cider::image::kLcLoadWeakDylib, "/usr/lib/libweak.dylib", 7, 0x20000, 0x10000));
    BuiltMachO weak = build_dyn_macho(weak_spec);
    DynamicLoadPlan weak_plan{};
    CHECK_STATUS(parse_dynamic_macho(weak.bytes.data(), weak.bytes.size(), profile,
                                     "/bin/weak", weak_plan, &err),
                 ImageStatus::ok);
    CHECK(weak_plan.dylib_count == 1);
    CHECK(weak_plan.dylibs[0].kind == DylibKind::weak);
    CHECK(std::strcmp(weak_plan.dylibs[0].path, "/usr/lib/libweak.dylib") == 0);
    CHECK(weak_plan.dylibs[0].timestamp == 7);
  }
}

void test_dynamic_protected_segment_flag() {
  DynSpec spec;
  spec.segments[1].flags = 0x8;  // __TEXT: SG_PROTECTED_VERSION_1
  BuiltMachO macho = build_dyn_macho(spec);
  auto profile = profile_for(ArchSlice::x86_64);
  DynamicLoadPlan plan{};
  DynamicLoadError err{};
  CHECK_STATUS(parse_dynamic_macho(macho.bytes.data(), macho.bytes.size(), profile,
                                   "/bin/protected", plan, &err),
               ImageStatus::ok);
  CHECK(plan.segment_count == 3);
  CHECK((plan.segments[1].flags & cider::api::kSegmentFlagProtected) != 0);
  CHECK((plan.segments[2].flags & cider::api::kSegmentFlagProtected) == 0);
  CHECK(plan.segments[1].flags ==
        (cider::api::kSegmentFlagZeroFill | cider::api::kSegmentFlagReadOnly |
         cider::api::kSegmentFlagExecutable | cider::api::kSegmentFlagProtected));
}

void test_dynamic_fat_selection_integration() {
  const std::vector<uint8_t> x86 = make_thin_x86(kSubX86All);
  std::vector<uint8_t> x86h = make_thin_x86(kSubX86H);
  // Distinguish x86_64h slice with a different entryoff so we can observe the
  // selected slice in the plan.
  {
    DynSpec hspec;
    hspec.cpusubtype = kSubX86H;
    hspec.entryoff = 0xe00;
    x86h = build_dyn_macho(hspec).bytes;
  }
  const std::vector<uint8_t> arm = make_arm64_slice();
  std::vector<FatEntrySpec> entries;
  entries.push_back(fat_entry_for(kCpuTypeArm64, 0, arm));
  entries.push_back(fat_entry_for(kCpuTypeX86_64, kSubX86All, x86));
  entries.push_back(fat_entry_for(kCpuTypeX86_64, kSubX86H, x86h));
  auto fat = build_fat(FatFormat::fat32_le, entries);

  DynamicLoadPlan plan{};
  DynamicLoadError err{};
  CHECK_STATUS(parse_dynamic_macho(fat.data(), fat.size(), profile_for(ArchSlice::x86_64),
                                   "/bin/fat", plan, &err),
               ImageStatus::ok);
  CHECK(plan.arch_slice == ArchSlice::x86_64);
  CHECK(plan.selected_from_fat == 1);
  CHECK(plan.slice_offset == 0x5000);
  CHECK(plan.slice_size == x86.size());
  CHECK(plan.entryoff == 0xf00);
  CHECK(plan.entry_rip == 0x100000f00ull);

  DynamicLoadPlan hplan{};
  CHECK_STATUS(parse_dynamic_macho(fat.data(), fat.size(),
                                   profile_for(ArchSlice::x86_64h), "/bin/fat",
                                   hplan, &err),
               ImageStatus::ok);
  CHECK(hplan.arch_slice == ArchSlice::x86_64h);
  CHECK(hplan.selected_from_fat == 1);
  CHECK(hplan.slice_offset == 0x9000);
  CHECK(hplan.slice_size == x86h.size());
  CHECK(hplan.entryoff == 0xe00);
  CHECK(hplan.entry_rip == 0x100000e00ull);

  // arm64-only FAT is rejected by the dynamic parser too.
  auto arm_fat =
      build_fat(FatFormat::fat64_be, {fat_entry_for(kCpuTypeArm64, 0, arm)});
  CHECK_STATUS(parse_dynamic_macho(arm_fat.data(), arm_fat.size(),
                                   profile_for(ArchSlice::x86_64h), "/bin/arm", plan,
                                   &err),
               ImageStatus::unsupported_arch);
}

void test_dynamic_rejections() {
  const auto profile = profile_for(ArchSlice::x86_64);
  DynamicLoadPlan plan{};
  DynamicLoadError err{};

  // Null / truncated inputs.
  CHECK_STATUS(parse_dynamic_macho(nullptr, 0, profile, "/bin/x", plan, &err),
               ImageStatus::invalid_argument);
  {
    BuiltMachO good = build_dyn_macho(DynSpec{});
    std::vector<uint8_t> short_hdr(good.bytes.begin(), good.bytes.begin() + 20);
    CHECK_STATUS(parse_dynamic_macho(short_hdr.data(), short_hdr.size(), profile,
                                     "/bin/x", plan, &err),
                 ImageStatus::truncated);
    std::vector<uint8_t> short_cmds(good.bytes.begin(), good.bytes.begin() + 64);
    CHECK_STATUS(parse_dynamic_macho(short_cmds.data(), short_cmds.size(), profile,
                                     "/bin/x", plan, &err),
                 ImageStatus::truncated);
  }
  // Wrong filetype.
  {
    DynSpec spec;
    spec.filetype = 6;  // MH_DYLIB
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::unsupported_slice);
  }
  // Thin arm64.
  {
    auto arm = make_arm64_slice();
    CHECK_STATUS(parse_dynamic_macho(arm.data(), arm.size(), profile, "/bin/x", plan,
                                     &err),
                 ImageStatus::unsupported_arch);
  }
  // Header sizeofcmds huge and ncmds inconsistent.
  {
    BuiltMachO m = build_dyn_macho(DynSpec{});
    put_u32_le(m.bytes, 20, 0xffffffffu);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::truncated);
  }
  {
    BuiltMachO m = build_dyn_macho(DynSpec{});
    put_u32_le(m.bytes, 16, 1000);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  // Malformed command sizes.
  {
    BuiltMachO m = build_dyn_macho(DynSpec{});
    put_u32_le(m.bytes, 32 + 4, 0);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    BuiltMachO m = build_dyn_macho(DynSpec{});
    put_u32_le(m.bytes, 32 + 4, 12);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    BuiltMachO m = build_dyn_macho(DynSpec{});
    put_u32_le(m.bytes, 32 + 4, 0x8000);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::truncated);
  }
  {
    BuiltMachO m = build_dyn_macho(DynSpec{});
    // First command segment nsects way too large for the 72-byte command.
    put_u32_le(m.bytes, m.segment_offsets[0] + 64, 1000);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  // 32-bit LC_SEGMENT in 64-bit image.
  {
    DynSpec spec;
    spec.extra_commands.push_back(std::vector<uint8_t>{0x01, 0x00, 0x00, 0x00,
                                                       0x08, 0x00, 0x00, 0x00});
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }

  // Missing / duplicate LC_MAIN.
  {
    DynSpec spec;
    spec.include_main = false;
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::no_entry);
  }
  {
    DynSpec spec;
    spec.extra_commands.push_back(make_main_cmd(0xf00, 0x1000));
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    DynSpec spec;
    std::vector<uint8_t> bad_main(16, 0);  // cmdsize < 24
    put_u32_le(bad_main, 0, kLcMainCmd);
    put_u32_le(bad_main, 4, 16);
    spec.include_main = false;
    spec.extra_commands.push_back(bad_main);
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  // Duplicate entry: LC_MAIN + LC_UNIXTHREAD.
  {
    DynSpec spec;
    std::vector<uint8_t> thread(184, 0);
    put_u32_le(thread, 0, cider::image::kLcUnixThread);
    put_u32_le(thread, 4, 184);
    put_u32_le(thread, 8, 4);
    put_u32_le(thread, 12, 42);
    put_u64_le(thread, 16 + 16 * 8, 0x100000f00ull);
    spec.extra_commands.push_back(thread);
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  // LC_UNIXTHREAD without LC_MAIN is not a dynamic (dyld LC_MAIN) image.
  {
    DynSpec spec;
    spec.include_main = false;
    std::vector<uint8_t> thread(184, 0);
    put_u32_le(thread, 0, cider::image::kLcUnixThread);
    put_u32_le(thread, 4, 184);
    put_u32_le(thread, 8, 4);
    put_u32_le(thread, 12, 42);
    put_u64_le(thread, 16 + 16 * 8, 0x100000f00ull);
    spec.extra_commands.push_back(thread);
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }

  // Missing / duplicate LC_LOAD_DYLINKER.
  {
    DynSpec spec;
    spec.include_dylinker = false;
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    DynSpec spec;
    spec.extra_commands.push_back(make_dylinker_cmd("/usr/lib/dyld"));
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }

  // Malformed LC_LOAD_DYLINKER commands.
  auto parse_with_raw_dylinker = [&](std::vector<uint8_t> raw) -> ImageStatus {
    DynSpec spec;
    spec.include_dylinker = false;
    spec.extra_commands.push_back(std::move(raw));
    BuiltMachO m = build_dyn_macho(spec);
    DynamicLoadPlan p{};
    DynamicLoadError e{};
    const ImageStatus st =
        parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x", p, &e);
    if (st != ImageStatus::ok) {
      CHECK(e.status == st);
    }
    return st;
  };
  {
    // cmdsize < 12.
    std::vector<uint8_t> c(8, 0);
    put_u32_le(c, 0, kLcLoadDylinkerCmd);
    put_u32_le(c, 4, 8);
    CHECK_STATUS(parse_with_raw_dylinker(c), ImageStatus::invalid_argument);
  }
  {
    // name offset < 12.
    std::vector<uint8_t> c(32, 0);
    put_u32_le(c, 0, kLcLoadDylinkerCmd);
    put_u32_le(c, 4, 32);
    put_u32_le(c, 8, 8);
    std::memcpy(&c[12], "/usr/lib/dyld", 13);
    CHECK_STATUS(parse_with_raw_dylinker(c), ImageStatus::invalid_argument);
  }
  {
    // name offset beyond cmdsize.
    std::vector<uint8_t> c(32, 0);
    put_u32_le(c, 0, kLcLoadDylinkerCmd);
    put_u32_le(c, 4, 32);
    put_u32_le(c, 8, 64);
    CHECK_STATUS(parse_with_raw_dylinker(c), ImageStatus::invalid_argument);
  }
  {
    // No NUL terminator inside cmdsize.
    std::vector<uint8_t> c(32, 'x');
    put_u32_le(c, 0, kLcLoadDylinkerCmd);
    put_u32_le(c, 4, 32);
    put_u32_le(c, 8, 12);
    for (std::size_t i = 12; i < 32; ++i) {
      c[i] = 'x';
    }
    CHECK_STATUS(parse_with_raw_dylinker(c), ImageStatus::invalid_argument);
  }
  {
    // Empty dylinker path.
    std::vector<uint8_t> c(16, 0);
    put_u32_le(c, 0, kLcLoadDylinkerCmd);
    put_u32_le(c, 4, 16);
    put_u32_le(c, 8, 12);
    CHECK_STATUS(parse_with_raw_dylinker(c), ImageStatus::invalid_argument);
  }
  {
    // Relative path.
    std::vector<uint8_t> c = make_dylinker_cmd("usr/lib/dyld");
    CHECK_STATUS(parse_with_raw_dylinker(c), ImageStatus::invalid_argument);
  }
  {
    // Over-long path (> kDynamicPathMax - 1).
    std::string long_path = "/";
    long_path.append(600, 'a');
    std::vector<uint8_t> c = make_dylinker_cmd(long_path);
    CHECK_STATUS(parse_with_raw_dylinker(c), ImageStatus::bounds_violation);
  }

  // Malformed LC_LOAD_DYLIB commands.
  {
    DynSpec spec;
    spec.dylibs.clear();
    std::vector<uint8_t> c(16, 0);  // cmdsize < 24
    put_u32_le(c, 0, kLcLoadDylibCmd);
    put_u32_le(c, 4, 16);
    spec.extra_commands.push_back(c);
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    DynSpec spec;
    spec.dylibs.clear();
    std::vector<uint8_t> c = make_dylib_cmd(kLcLoadDylibCmd, "/usr/lib/libx.dylib");
    put_u32_le(c, 8, 16);  // name offset < 24
    spec.extra_commands.push_back(c);
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    DynSpec spec;
    spec.dylibs.clear();
    std::vector<uint8_t> c(40, 'y');
    put_u32_le(c, 0, kLcLoadDylibCmd);
    put_u32_le(c, 4, 40);
    put_u32_le(c, 8, 24);
    // No NUL in payload.
    spec.extra_commands.push_back(c);
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    DynSpec spec;
    spec.dylibs.clear();
    std::vector<uint8_t> c(32, 0);  // empty path
    put_u32_le(c, 0, kLcLoadDylibCmd);
    put_u32_le(c, 4, 32);
    put_u32_le(c, 8, 24);
    spec.extra_commands.push_back(c);
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    // Too many dylibs: one past the plan's table bound (kDynamicMaxDylibs).
    DynSpec spec;
    spec.dylibs.clear();
    for (uint32_t i = 0; i <= cider::image::kDynamicMaxDylibs; ++i) {
      spec.dylibs.push_back("/usr/lib/lib" + std::to_string(i) + ".dylib");
    }
    spec.file_size = 0x10000;
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::bounds_violation);
  }

  // Segment validation errors.
  {
    DynSpec spec;
    spec.segments[2].fileoff = 0x9000;  // beyond slice
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::bounds_violation);
  }
  {
    DynSpec spec;
    spec.segments[2].fileoff = 0xfffffffffffffff0ull;
    spec.segments[2].filesize = 0x100;
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::bounds_violation);
  }
  {
    DynSpec spec;
    spec.segments[1].vmaddr = 0xfffffffffffff000ull;
    spec.segments[1].vmsize = 0x2000;
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::bounds_violation);
  }
  {
    DynSpec spec;
    spec.segments[2].vmsize = 0x2000;
    spec.segments[2].filesize = 0x3000;
    spec.file_size = 0x8000;
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_zero_fill);
  }
  {
    DynSpec spec;
    spec.segments[2].vmaddr += 0x100;  // misaligned vmaddr
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::misaligned_segment);
  }
  {
    DynSpec spec;
    spec.segments[2].vmaddr = spec.segments[1].vmaddr;  // overlap
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::segment_overlap);
  }
  {
    DynSpec spec;
    spec.segments[2].maxprot = 0x10;  // invalid protection bit
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    // No segment with fileoff==0 & filesize>0 (no mach_header segment).
    DynSpec spec;
    spec.segments.erase(spec.segments.begin() + 1);  // drop __TEXT
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::invalid_argument);
  }
  {
    // 65 segments: too many.
    DynSpec spec;
    spec.segments.clear();
    spec.segments.push_back({"__TEXT", 0x100000000ull, 0x2000, 0, 0x1000, kProtRx,
                             kProtRx, 0});
    for (int i = 1; i < 65; ++i) {
      spec.segments.push_back({"S" + std::to_string(i),
                               0x100000000ull + static_cast<uint64_t>(i) * 0x2000ull,
                               0x1000, 0, 0, kProtRw, kProtRw, 0});
    }
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::too_many_segments);
  }

  // Entry validation.
  {
    DynSpec spec;
    spec.entryoff = 0x2000;  // lands in non-executable __DATA
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::non_executable_entry);
  }
  {
    DynSpec spec;
    spec.entryoff = 0x9000;  // outside every segment
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::non_executable_entry);
  }
  {
    DynSpec spec;
    spec.entryoff = 0xffffffffffffffffull;  // + base overflows
    BuiltMachO m = build_dyn_macho(spec);
    CHECK_STATUS(parse_dynamic_macho(m.bytes.data(), m.bytes.size(), profile, "/bin/x",
                                     plan, &err),
                 ImageStatus::bounds_violation);
  }
}

// ---------------------------------------------------------------------------
// Tests: initial stack layout, apple executable_path and A5 equivalence
// ---------------------------------------------------------------------------

void test_dynamic_stack_and_a5_equivalence() {
  BuiltMachO macho = build_dyn_macho(DynSpec{});
  const auto profile = profile_for(ArchSlice::x86_64);
  DynamicLoadPlan plan{};
  DynamicLoadError err{};
  CHECK_STATUS(parse_dynamic_macho(macho.bytes.data(), macho.bytes.size(), profile,
                                   "/bin/hello", plan, &err),
               ImageStatus::ok);

  const uint64_t base = 0x7fff00000000ull;
  const uint64_t size = 0x400000ull;
  const uint64_t guard = 0x1000ull;
  const char* argv[] = {"hello", "alpha", "beta gamma"};
  const char* envp[] = {"PATH=/bin", "LANG=C"};
  const char* extra_apple[] = {"ptr_munge=0x1234", "main_stack=0x1,0x2,0x3,0x4"};

  DynamicStackSpec spec{};
  spec.base = base;
  spec.size = size;
  spec.guard_size = guard;
  spec.argc = 3;
  spec.envc = 2;
  spec.apple_count = 2;
  spec.argv = argv;
  spec.envp = envp;
  spec.apple = extra_apple;

  std::vector<uint8_t> backing(static_cast<std::size_t>(size), 0xAA);
  ImageStack stack{};
  CHECK_STATUS(build_dynamic_stack(plan, spec, backing.data(), backing.size(), stack,
                                   &err),
               ImageStatus::ok);
  CHECK(err.status == ImageStatus::ok);
  CHECK(stack.contract_version == cider::api::kImageContractVersion);
  CHECK(stack.flags ==
        (cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill));
  CHECK(stack.base == base);
  CHECK(stack.size == size);
  CHECK(stack.guard_size == guard);
  CHECK(stack.reserved0 == 0);
  const uint64_t rsp = stack.initial_rsp;
  CHECK((rsp & 15ull) == 0);
  CHECK(rsp >= base + 128);
  CHECK(rsp < base + size);

  const uint64_t apple_total = 3;  // executable_path= + 2 extra
  const uint64_t words = 1 + 3 + 1 + 2 + 1 + apple_total + 1;
  CHECK(rsp + words * 8 <= base + size);
  uint64_t slot = rsp;
  CHECK(stack_load_u64(backing, base, slot) == 3);
  slot += 8;
  std::string text;
  for (const char* expected : argv) {
    const uint64_t p = stack_load_u64(backing, base, slot);
    CHECK(p >= base && p < base + size);
    CHECK(stack_read_cstr(backing, base, p, text));
    CHECK(text == expected);
    slot += 8;
  }
  CHECK(stack_load_u64(backing, base, slot) == 0);
  slot += 8;
  for (const char* expected : envp) {
    const uint64_t p = stack_load_u64(backing, base, slot);
    CHECK(p >= base && p < base + size);
    CHECK(stack_read_cstr(backing, base, p, text));
    CHECK(text == expected);
    slot += 8;
  }
  CHECK(stack_load_u64(backing, base, slot) == 0);
  slot += 8;
  {
    const uint64_t p = stack_load_u64(backing, base, slot);
    CHECK(p >= base && p < base + size);
    CHECK(stack_read_cstr(backing, base, p, text));
    CHECK(text == "executable_path=/bin/hello");
    slot += 8;
  }
  for (const char* expected : extra_apple) {
    const uint64_t p = stack_load_u64(backing, base, slot);
    CHECK(p >= base && p < base + size);
    CHECK(stack_read_cstr(backing, base, p, text));
    CHECK(text == expected);
    slot += 8;
  }
  CHECK(stack_load_u64(backing, base, slot) == 0);
  slot += 8;

  // Red zone and untouched lower stack were zero-filled.
  CHECK(stack_all_zero(backing, base, rsp - 128, 128));
  CHECK(stack_all_zero(backing, base, base, rsp - base));

  // Byte-for-byte equivalence with A5 build_initial_stack when apple[] is
  // passed explicitly with executable_path= first.
  StackSpec a5_spec{};
  a5_spec.base = base;
  a5_spec.size = size;
  a5_spec.guard_size = guard;
  a5_spec.argc = 3;
  a5_spec.envc = 2;
  a5_spec.apple_count = 3;
  a5_spec.argv = argv;
  a5_spec.envp = envp;
  const char* a5_apple[] = {plan.apple_executable_path, "ptr_munge=0x1234",
                            "main_stack=0x1,0x2,0x3,0x4"};
  a5_spec.apple = a5_apple;
  std::vector<uint8_t> a5_backing(static_cast<std::size_t>(size), 0xAA);
  ImageStack a5_stack{};
  cider::image::ImageError a5_err{};
  CHECK_STATUS(build_initial_stack(a5_spec, a5_backing.data(), a5_backing.size(),
                                  a5_stack, &a5_err),
               ImageStatus::ok);
  CHECK(a5_err.status == ImageStatus::ok);
  CHECK(a5_stack.base == stack.base);
  CHECK(a5_stack.size == stack.size);
  CHECK(a5_stack.guard_size == stack.guard_size);
  CHECK(a5_stack.initial_rsp == stack.initial_rsp);
  CHECK(a5_stack.flags == stack.flags);
  CHECK(a5_backing == backing);

  // Convenience build_dynamic_load_plan populates stack + apple_count and the
  // dyld handoff snapshot.
  DynamicBuildOptions options{};
  options.executable_path = "/bin/hello";
  options.stack = spec;
  std::vector<uint8_t> conv_backing(static_cast<std::size_t>(size), 0x55);
  options.stack_backing = conv_backing.data();
  options.stack_backing_size = conv_backing.size();
  DynamicLoadPlan full_plan{};
  CHECK_STATUS(build_dynamic_load_plan(macho.bytes.data(), macho.bytes.size(), profile,
                                       options, full_plan, &err),
               ImageStatus::ok);
  CHECK(full_plan.segment_count == 3);
  CHECK(full_plan.dylib_count == 1);
  CHECK(full_plan.apple_count == 3);
  CHECK(full_plan.stack.initial_rsp == stack.initial_rsp);
  CHECK(full_plan.stack.base == base);
  CHECK(full_plan.stack.size == size);
  CHECK(conv_backing == backing);

  DyldEntryHandoff handoff = make_dyld_entry_handoff(full_plan);
  CHECK(handoff.main_mach_header == 0x100000000ull);
  CHECK(handoff.entryoff == 0xf00);
  CHECK(handoff.entry_rip == 0x100000f00ull);
  CHECK(handoff.main_stack_size == 0x800000ull);
  CHECK(handoff.initial_rsp == stack.initial_rsp);
  CHECK(handoff.stack_base == base);
  CHECK(handoff.stack_size == size);
  CHECK(handoff.apple_count == 3);
  CHECK(std::strcmp(handoff.dylinker_path, "/usr/lib/dyld") == 0);
  CHECK(std::strcmp(handoff.apple_executable_path, "executable_path=/bin/hello") == 0);

  // Zero argc/envc and no extra apple entries still lays out apple[0].
  {
    DynamicStackSpec empty_spec{};
    empty_spec.base = 0x100000000ull;
    empty_spec.size = 0x10000ull;
    empty_spec.guard_size = 0x1000;
    std::vector<uint8_t> b(static_cast<std::size_t>(empty_spec.size), 0x33);
    ImageStack st{};
    CHECK_STATUS(build_dynamic_stack(plan, empty_spec, b.data(), b.size(), st, &err),
                 ImageStatus::ok);
    CHECK((st.initial_rsp & 15ull) == 0);
    CHECK(stack_load_u64(b, empty_spec.base, st.initial_rsp) == 0);
    CHECK(stack_load_u64(b, empty_spec.base, st.initial_rsp + 8) == 0);
    CHECK(stack_load_u64(b, empty_spec.base, st.initial_rsp + 16) == 0);
    const uint64_t p = stack_load_u64(b, empty_spec.base, st.initial_rsp + 24);
    CHECK(stack_read_cstr(b, empty_spec.base, p, text));
    CHECK(text == "executable_path=/bin/hello");
    CHECK(stack_load_u64(b, empty_spec.base, st.initial_rsp + 32) == 0);
    CHECK(stack_all_zero(b, empty_spec.base, st.initial_rsp - 128, 128));
  }
}

void test_executable_path_and_stack_errors() {
  DynamicLoadPlan plan{};
  DynamicLoadError err{};
  CHECK_STATUS(set_executable_path(plan, "/usr/bin/env", &err), ImageStatus::ok);
  CHECK(std::strcmp(plan.executable_path, "/usr/bin/env") == 0);
  CHECK(std::strcmp(plan.apple_executable_path, "executable_path=/usr/bin/env") == 0);
  CHECK_STATUS(set_executable_path(plan, nullptr, &err), ImageStatus::invalid_argument);
  CHECK_STATUS(set_executable_path(plan, "", &err), ImageStatus::invalid_argument);
  std::string long_path = "/";
  long_path.append(600, 'z');
  CHECK_STATUS(set_executable_path(plan, long_path.c_str(), &err),
               ImageStatus::bounds_violation);

  BuiltMachO macho = build_dyn_macho(DynSpec{});
  const auto profile = profile_for(ArchSlice::x86_64);
  DynamicLoadPlan no_path{};
  CHECK_STATUS(parse_dynamic_macho(macho.bytes.data(), macho.bytes.size(), profile,
                                   nullptr, no_path, &err),
               ImageStatus::ok);
  DynamicStackSpec spec{};
  spec.base = 0x100000000ull;
  spec.size = 0x10000ull;
  spec.guard_size = 0x1000;
  std::vector<uint8_t> backing(0x10000, 0);
  ImageStack st{};
  // No executable_path set: stack builder must reject.
  CHECK_STATUS(build_dynamic_stack(no_path, spec, backing.data(), backing.size(), st,
                                   &err),
               ImageStatus::stack_invalid);
  CHECK(err.status == ImageStatus::stack_invalid);

  DynamicLoadPlan plan2{};
  CHECK_STATUS(parse_dynamic_macho(macho.bytes.data(), macho.bytes.size(), profile,
                                   "/bin/app", plan2, &err),
               ImageStatus::ok);
  CHECK_STATUS(build_dynamic_stack(plan2, spec, nullptr, backing.size(), st, &err),
               ImageStatus::stack_invalid);
  CHECK_STATUS(build_dynamic_stack(plan2, spec, backing.data(), 0x100, st, &err),
               ImageStatus::stack_invalid);
  // Misaligned base / zero size / guard smaller than base rules.
  DynamicStackSpec bad = spec;
  bad.base += 0x100;
  CHECK_STATUS(build_dynamic_stack(plan2, bad, backing.data(), backing.size(), st, &err),
               ImageStatus::stack_invalid);
  bad = spec;
  bad.size = 0;
  CHECK_STATUS(build_dynamic_stack(plan2, bad, backing.data(), backing.size(), st, &err),
               ImageStatus::stack_invalid);
  bad = spec;
  bad.base = 0x1000;
  bad.guard_size = 0x2000;
  CHECK_STATUS(build_dynamic_stack(plan2, bad, backing.data(), backing.size(), st, &err),
               ImageStatus::stack_invalid);
  // Too little room for the 128-byte red zone (or the table/string budget).
  bad = spec;
  bad.size = 0x1000;
  std::vector<uint8_t> small(0x1000, 0);
  std::string big_arg(0xf80, 'A');
  const char* big_arg_ptrs[] = {big_arg.c_str()};
  bad.argc = 1;
  bad.argv = big_arg_ptrs;
  CHECK_STATUS(build_dynamic_stack(plan2, bad, small.data(), small.size(), st, &err),
               ImageStatus::stack_invalid);

  // build_dynamic_load_plan with missing path fails on stack setup.
  DynamicBuildOptions options{};
  options.executable_path = nullptr;
  options.stack = spec;
  options.stack_backing = backing.data();
  options.stack_backing_size = backing.size();
  DynamicLoadPlan out{};
  CHECK_STATUS(build_dynamic_load_plan(macho.bytes.data(), macho.bytes.size(), profile,
                                       options, out, &err),
               ImageStatus::stack_invalid);
}

}  // namespace

// A real Intel executable links far more than 64 dylibs: loginwindow.app's
// x86_64 slice carries 69 LC_LOAD_DYLIB plus 1 LC_LOAD_WEAK_DYLIB (70 total).
// The parser must accept that and record every entry instead of failing with a
// bounds violation on the dylib table.
void test_many_dylibs() {
  DynSpec spec;
  spec.dylibs.clear();
  for (int i = 0; i < 70; ++i) {
    char path[64];
    std::snprintf(path, sizeof path, "/usr/lib/libExample%02d.dylib", i);
    spec.dylibs.push_back(path);
  }
  spec.file_size = 0x8000;  // room for the 70 dylib commands
  BuiltMachO macho = build_dyn_macho(spec);
  auto profile = profile_for(ArchSlice::x86_64);
  DynamicLoadPlan plan{};
  DynamicLoadError err{};
  CHECK_STATUS(parse_dynamic_macho(macho.bytes.data(), macho.bytes.size(), profile, "/bin/sh",
                                   plan, &err),
               ImageStatus::ok);
  CHECK(plan.dylib_count == 70);
  CHECK(std::strcmp(plan.dylibs[0].path, "/usr/lib/libExample00.dylib") == 0);
  CHECK(std::strcmp(plan.dylibs[69].path, "/usr/lib/libExample69.dylib") == 0);
}

int main() {
  test_fat_selection_all_formats();
  test_fat_fallback_and_rejections();
  test_fat_bounds_and_malformed();
  test_dynamic_parse_basic();
  test_dynamic_protected_segment_flag();
  test_dynamic_fat_selection_integration();
  test_dynamic_rejections();
  test_dynamic_stack_and_a5_equivalence();
  test_executable_path_and_stack_errors();
  test_many_dylibs();

  if (g_failures != 0) {
    std::fprintf(stderr, "b2_loader_test: %d/%d checks FAILED\n", g_failures,
                 g_checks);
    return 1;
  }
  std::printf("b2_loader_test: all %d checks passed\n", g_checks);
  return 0;
}
