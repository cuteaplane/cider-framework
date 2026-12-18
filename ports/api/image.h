// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A contract: executable image plan.
//
// ImagePlan describes segments, permissions, entry rip, initial stack and
// cache dependencies. It owns only fixed-size inline descriptors; backing
// file/shared-cache bytes remain owned by the loader/caller. All address
// ranges are half-open [start, end) in the guest address space.

#pragma once

#include <array>
#include <cstdint>

#include "cpu.h"
#include "vm.h"

namespace cider::api {

inline constexpr uint32_t kImageContractVersion = 1;
inline constexpr uint32_t kImageMaxSegments = 64;
inline constexpr uint32_t kImageMaxCacheDependencies = 32;

enum class ImageStatus : int32_t {
  ok = 0,
  invalid_argument = 1,
  truncated = 2,
  unsupported_arch = 3,
  unsupported_slice = 4,
  unsupported_interpreter = 5,  // e.g. LC_LOAD_DYLINKER in Phase 1A
  bounds_violation = 6,
  segment_overlap = 7,
  misaligned_segment = 8,
  no_entry = 9,
  non_executable_entry = 10,
  invalid_zero_fill = 11,
  too_many_segments = 12,
  stack_invalid = 13,
  host_error = 14,
};

inline constexpr uint32_t kSegmentFlagNone = 0;
inline constexpr uint32_t kSegmentFlagZeroFill = 1u << 0;
inline constexpr uint32_t kSegmentFlagSharedCache = 1u << 1;
inline constexpr uint32_t kSegmentFlagReadOnly = 1u << 2;
inline constexpr uint32_t kSegmentFlagExecutable = 1u << 3;
// LC_SEGMENT_64's SG_PROTECTED_VERSION_1 (0x8): segment file pages after
// APPLE_UNPROTECTED_HEADER_SIZE (3 pages) are transformed by DSMOS
// (Blowfish-CBC on current XNU; see ports/dsmos).
inline constexpr uint32_t kSegmentFlagProtected = 1u << 4;

// One Mach-O segment mapped as [vm_addr, vm_addr + vmsize).
// Bytes [file_offset, file_offset + file_size) come from the image file;
// bytes [file_size, vmsize) are zero-filled.
struct ImageSegment {
  static constexpr uint32_t kVersion = kImageContractVersion;

  uint32_t contract_version = kImageContractVersion;
  uint32_t flags = kSegmentFlagNone;
  MemoryProtection initial_protection = MemoryProtection::none;
  MemoryProtection maximum_protection = MemoryProtection::none;
  uint16_t segment_index = 0;
  uint16_t reserved0 = 0;
  uint64_t vm_addr = 0;
  uint64_t vmsize = 0;
  uint64_t file_offset = 0;
  uint64_t file_size = 0;

  constexpr uint64_t vm_end() const noexcept { return vm_addr + vmsize; }
};

inline constexpr uint32_t kStackFlagNone = 0;
inline constexpr uint32_t kStackFlagGuardBelow = 1u << 0;
inline constexpr uint32_t kStackFlagZeroFill = 1u << 1;

// Initial guest stack mapping [base, base + size), with guard_size bytes
// reserved immediately below base. initial_rsp is 16-byte aligned and must
// leave the SysV red zone available (Phase 1A).
struct ImageStack {
  static constexpr uint32_t kVersion = kImageContractVersion;

  uint32_t contract_version = kImageContractVersion;
  uint32_t flags = kStackFlagGuardBelow | kStackFlagZeroFill;
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t guard_size = 0;
  uint64_t initial_rsp = 0;
  uint64_t reserved0 = 0;

  constexpr uint64_t top() const noexcept { return base + size; }
};

enum class CacheDependencyKind : uint8_t {
  none = 0,
  shared_cache_text = 1,
  shared_cache_data = 2,
  dyld = 3,
};

// Immutable shared-cache or dyld range required by the image.
// [base, base + size) must be checked before mapping; uuid_lo/uuid_hi carry
// the expected LC_UUID words for cross-build validation.
struct CacheDependency {
  static constexpr uint32_t kVersion = kImageContractVersion;

  uint32_t contract_version = kImageContractVersion;
  CacheDependencyKind kind = CacheDependencyKind::none;
  uint8_t reserved0[3] = {};
  uint32_t flags = 0;
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t uuid_lo = 0;
  uint64_t uuid_hi = 0;

  constexpr uint64_t end() const noexcept { return base + size; }
};

inline constexpr uint32_t kImagePlanFlagNone = 0;
inline constexpr uint32_t kImagePlanFlagStatic = 1u << 0;      // no dynamic interpreter
inline constexpr uint32_t kImagePlanFlagPie = 1u << 1;
inline constexpr uint32_t kImagePlanFlagHasZeroFill = 1u << 2;

struct ImagePlan {
  static constexpr uint32_t kVersion = kImageContractVersion;
  static constexpr uint32_t kMaxSegments = kImageMaxSegments;
  static constexpr uint32_t kMaxCacheDependencies = kImageMaxCacheDependencies;

  uint32_t contract_version = kImageContractVersion;
  ArchSlice arch_slice = ArchSlice::unknown;
  uint8_t reserved0 = 0;
  uint16_t reserved1 = 0;
  uint32_t flags = kImagePlanFlagNone;
  uint32_t segment_count = 0;
  uint32_t cache_dependency_count = 0;
  uint64_t entry_rip = 0;
  ImageStack stack{};
  std::array<ImageSegment, kImageMaxSegments> segments{};
  std::array<CacheDependency, kImageMaxCacheDependencies> cache_dependencies{};
};

static_assert(sizeof(ImageSegment) == 56, "ImageSegment layout changed without version bump");
static_assert(sizeof(ImageStack) == 48, "ImageStack layout changed without version bump");
static_assert(sizeof(CacheDependency) == 48, "CacheDependency layout changed without version bump");
static_assert(sizeof(ImagePlan) == 5200, "ImagePlan layout changed without version bump");

}  // namespace cider::api
