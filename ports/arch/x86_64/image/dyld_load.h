// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B2 (loader): dynamic x86_64 Mach-O parsing and dyld
// launch plan construction.
//
// A dynamic executable carries LC_SEGMENT_64 load commands, LC_MAIN for its
// entry point (entryoff relative to the mapped mach_header_64) and
// LC_LOAD_DYLINKER (typically /usr/lib/dyld). LC_LOAD_DYLIB entries are
// collected for dependency/image-list bookkeeping.
//
// The module accepts thin Mach-O images or FAT/FAT_64 universals (selection via
// select_x86_64_slice from fat.h) and emits a DynamicLoadPlan. The plan records
// the main image mach_header_64 address, segments, LC_MAIN entry, dylinker
// path, dylibs, the "executable_path=<path>" apple[] string and a Darwin
// initial stack built with the exact A5 alignment/layout rules (16-byte aligned
// initial_rsp, >=128-byte SysV red zone, strings at the top of the stack).

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "api/cpu.h"
#include "api/image.h"

namespace cider::image {

inline constexpr uint32_t kDynamicLoadPlanVersion = 1;
// The plan keeps one DylibRef per LC_LOAD_DYLIB (and weak/reexport/lazy/upward)
// entry for diagnostics; dyld itself resolves libraries from the shared cache at
// run time, so nothing consumes this table. Real Intel executables link far more
// than the old 64-entry bound: loginwindow.app's x86_64 slice has 69
// LC_LOAD_DYLIB plus 1 LC_LOAD_WEAK_DYLIB, which the 64-entry table rejected as a
// bounds violation (ENOEXEC). 256 covers the desktop/daemon set with headroom.
inline constexpr uint32_t kDynamicMaxDylibs = 256;
inline constexpr uint32_t kDynamicPathMax = 512;
inline constexpr uint32_t kDynamicAppleEntryMax = 640;  // "executable_path=" + path + NUL
inline constexpr uint32_t kDynamicApplePrefixLen = 16;  // strlen("executable_path=")

inline constexpr uint32_t kDynamicFlagNone = 0;
inline constexpr uint32_t kDynamicFlagPie = cider::api::kImagePlanFlagPie;
inline constexpr uint32_t kDynamicFlagHasZeroFill = cider::api::kImagePlanFlagHasZeroFill;
inline constexpr uint32_t kDynamicFlagHasMain = 1u << 3;
inline constexpr uint32_t kDynamicFlagHasDylinker = 1u << 4;
inline constexpr uint32_t kDynamicFlagHasDylibs = 1u << 5;

inline constexpr uint32_t kLcSegment = 0x01u;
inline constexpr uint32_t kLcUnixThread = 0x05u;
inline constexpr uint32_t kLcLoadDylib = 0x0cu;
inline constexpr uint32_t kLcLoadDylinker = 0x0eu;
inline constexpr uint32_t kLcSegment64 = 0x19u;
inline constexpr uint32_t kLcLoadWeakDylib = 0x80000018u;
inline constexpr uint32_t kLcReexportDylib = 0x8000001fu;
inline constexpr uint32_t kLcLazyLoadDylib = 0x20u;
inline constexpr uint32_t kLcLoadUpwardDylib = 0x80000023u;
inline constexpr uint32_t kLcMain = 0x80000028u;

enum class DylibKind : uint8_t {
  normal = 0,
  weak = 1,
  reexport = 2,
  lazy = 3,
  upward = 4,
};

// One LC_LOAD_DYLIB (or weak/reexport/lazy/upward) entry.
struct DylibRef {
  DylibKind kind = DylibKind::normal;
  uint8_t reserved0[3] = {};
  uint32_t load_command = 0;
  uint32_t timestamp = 0;
  uint32_t current_version = 0;
  uint32_t compatibility_version = 0;
  char path[kDynamicPathMax] = {};
};

struct DynamicLoadError {
  cider::api::ImageStatus status = cider::api::ImageStatus::ok;
  uint32_t command = 0;
  int32_t reserved = 0;
  uint64_t detail = 0;
};
static_assert(sizeof(DynamicLoadError) == 24, "DynamicLoadError layout changed");

// Result of parsing a dynamic Mach-O executable (no stack backing required).
struct DynamicLoadPlan {
  static constexpr uint32_t kVersion = kDynamicLoadPlanVersion;
  static constexpr uint32_t kMaxSegments = cider::api::kImageMaxSegments;
  static constexpr uint32_t kMaxDylibs = kDynamicMaxDylibs;

  uint32_t contract_version = kDynamicLoadPlanVersion;
  cider::api::ArchSlice arch_slice = cider::api::ArchSlice::unknown;
  uint8_t selected_from_fat = 0;
  uint16_t reserved0 = 0;
  uint32_t flags = kDynamicFlagNone;
  uint32_t segment_count = 0;
  uint32_t dylib_count = 0;

  uint64_t slice_offset = 0;
  uint64_t slice_size = 0;
  uint64_t mach_header_addr = 0;  // mapped address of main mach_header_64 (__TEXT vmaddr)
  uint64_t entryoff = 0;          // LC_MAIN entryoff (relative to mach_header_addr)
  uint64_t entry_rip = 0;         // mach_header_addr + entryoff
  uint64_t main_stack_size = 0;   // LC_MAIN stacksize hint

  char dylinker_path[kDynamicPathMax] = {};
  char executable_path[kDynamicPathMax] = {};
  char apple_executable_path[kDynamicAppleEntryMax] = {};

  cider::api::ImageStack stack{};
  uint32_t apple_count = 0;  // 1 (executable_path=) + extra apple entries after stack build
  uint32_t reserved1 = 0;

  std::array<cider::api::ImageSegment, kMaxSegments> segments{};
  std::array<DylibRef, kMaxDylibs> dylibs{};
};

// Geometry/arguments for the Darwin initial stack. The layout and validation
// mirror A5's StackSpec/build_initial_stack exactly; apple[] automatically gets
// the plan's "executable_path=<path>" entry first, followed by any extra_apple.
struct DynamicStackSpec {
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t guard_size = 4096;
  uint32_t argc = 0;
  uint32_t envc = 0;
  uint32_t apple_count = 0;  // extra apple entries (not counting executable_path=)
  uint32_t reserved = 0;
  const char* const* argv = nullptr;
  const char* const* envp = nullptr;
  const char* const* apple = nullptr;
};

struct DynamicBuildOptions {
  const char* executable_path = nullptr;
  DynamicStackSpec stack{};
  uint8_t* stack_backing = nullptr;
  uint64_t stack_backing_size = 0;
};

// Information handed from the loader to the dyld entry path.
struct DyldEntryHandoff {
  uint64_t main_mach_header = 0;
  uint64_t entryoff = 0;
  uint64_t entry_rip = 0;
  uint64_t main_stack_size = 0;
  uint64_t initial_rsp = 0;
  uint64_t stack_base = 0;
  uint64_t stack_size = 0;
  uint64_t apple_count = 0;
  char dylinker_path[kDynamicPathMax] = {};
  char apple_executable_path[kDynamicAppleEntryMax] = {};
};

// Parse a dynamic x86_64 Mach-O (thin or FAT/FAT_64) selected for `cpu`.
// Requires LC_MAIN and LC_LOAD_DYLINKER; collects LC_SEGMENT_64 segments and
// LC_LOAD_DYLIB dependencies. When `executable_path` is non-null it must be a
// valid non-empty path and populates executable_path/apple_executable_path.
cider::api::ImageStatus parse_dynamic_macho(const uint8_t* bytes, std::size_t size,
                                            const cider::api::CpuProfile& cpu,
                                            const char* executable_path,
                                            DynamicLoadPlan& out,
                                            DynamicLoadError* error = nullptr);

// Populate plan.executable_path and plan.apple_executable_path
// ("executable_path=<path>"). Rejects null/empty/over-long paths.
cider::api::ImageStatus set_executable_path(DynamicLoadPlan& plan,
                                            const char* executable_path,
                                            DynamicLoadError* error = nullptr);

// Build the Darwin initial stack using the A5 layout/alignment rules:
//   [argc][argv...][NULL][envp...][NULL][executable_path=...][extra apple...][NULL]
// Strings sit at the top of the stack, initial_rsp is 16-byte aligned, and at
// least 128 bytes of SysV red zone remain below initial_rsp.
cider::api::ImageStatus build_dynamic_stack(const DynamicLoadPlan& plan,
                                            const DynamicStackSpec& spec,
                                            uint8_t* backing,
                                            std::size_t backing_size,
                                            cider::api::ImageStack& out,
                                            DynamicLoadError* error = nullptr);

// Convenience path: parse the image, set executable_path, and build the stack.
cider::api::ImageStatus build_dynamic_load_plan(const uint8_t* bytes,
                                                std::size_t size,
                                                const cider::api::CpuProfile& cpu,
                                                const DynamicBuildOptions& options,
                                                DynamicLoadPlan& out,
                                                DynamicLoadError* error = nullptr);

// Snapshot the dyld handoff fields from a completed plan.
DyldEntryHandoff make_dyld_entry_handoff(const DynamicLoadPlan& plan) noexcept;

// ---------------------------------------------------------------------------
// On-disk MH_DYLINKER (/usr/lib/dyld) bootstrap parsing (Phase 1B dyld D1).
// ---------------------------------------------------------------------------
inline constexpr uint32_t kDyldLinkerPlanVersion = 1;
inline constexpr uint32_t kMachFileTypeDylinker = 7;
inline constexpr uint32_t kLcIdDylinker = 0x0fu;
inline constexpr uint32_t kX86ThreadState64Flavor = 4;
inline constexpr uint32_t kX86ThreadState64Count = 42;
inline constexpr uint64_t kX86ThreadState64Bytes = 21 * 8;
inline constexpr uint64_t kX86ThreadState64RipOffset = 16 * 8;
inline constexpr uint32_t kDyldLinkerFlagHasId = 1u << 0;

// Parsed on-disk MH_DYLINKER image. Segments carry the raw file vmaddrs until
// apply_dyld_slide() shifts every vm_addr and entry_rip by a uniform slide.
struct DyldLinkerPlan {
  static constexpr uint32_t kVersion = kDyldLinkerPlanVersion;
  static constexpr uint32_t kMaxSegments = cider::api::kImageMaxSegments;

  uint32_t contract_version = kDyldLinkerPlanVersion;
  cider::api::ArchSlice arch_slice = cider::api::ArchSlice::unknown;
  uint8_t selected_from_fat = 0;
  uint16_t reserved0 = 0;
  uint32_t segment_count = 0;
  uint32_t thread_flavor = 0;
  uint32_t thread_count = 0;
  uint32_t flags = 0;
  uint32_t reserved1 = 0;
  uint64_t slice_offset = 0;
  uint64_t slice_size = 0;
  uint64_t mach_header_addr = 0;      // current (slid) dyld_mh
  uint64_t entry_rip = 0;             // current (slid) start_rip
  uint64_t slide = 0;
  uint64_t raw_mach_header_addr = 0;  // as parsed (pre-slide)
  uint64_t raw_entry_rip = 0;         // as parsed (pre-slide)
  char id_path[kDynamicPathMax] = {};
  std::array<cider::api::ImageSegment, kMaxSegments> segments{};
};
static_assert(sizeof(DyldLinkerPlan) <= 8192, "DyldLinkerPlan grew unexpectedly");

// Parse an MH_DYLINKER image (thin or FAT/FAT_64 x86_64 slice). Requires a
// header segment (fileoff 0), valid page-aligned segments and exactly one
// LC_UNIXTHREAD x86_THREAD_STATE64 (flavor 4, count 42) entry inside an
// executable segment. LC_ID_DYLINKER, when present, is stored in id_path.
cider::api::ImageStatus parse_dyld_linker(const uint8_t* bytes, std::size_t size,
                                          const cider::api::CpuProfile& cpu,
                                          DyldLinkerPlan& out,
                                          DynamicLoadError* error = nullptr);

// Uniformly shift every mapped segment vm_addr, mach_header_addr and entry_rip
// by `slide` (absolute total slide; may be called with 0 for linked-in-place
// images). Re-validates overflow and entry-inside-executable constraints.
cider::api::ImageStatus apply_dyld_slide(DyldLinkerPlan& plan, uint64_t slide,
                                         DynamicLoadError* error = nullptr);

}  // namespace cider::image
