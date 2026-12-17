// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B1 (cache): x86_64 dyld_shared_cache parser and
// sparse mapping plan generator.
//
// Parses the public dyld_cache_header (552 bytes) and its mapping tables
// (dyld_cache_mapping_info 32B and dyld_cache_mapping_and_slide_info 56B),
// subcache entries (dyld_subcache_entry 56B with 32B fileSuffix), and builds
// a sparse segment mapping plan that maps 1:1 onto an A4 vm atomic
// ReserveBatchRequest. Only x86_64 / x86_64h dyld_v1 caches are accepted;
// unknown cache versions and arm64/arm64e caches are rejected explicitly.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "api/cpu.h"
#include "api/vm.h"

namespace cider::cache {

inline constexpr uint32_t kDscContractVersion = 1;

// Public dyld_cache_header / dyld_cache_format.h layout constants (verified
// against tools/fwprep/intel_inventory.go and the public dyld headers).
inline constexpr uint32_t kDscHeaderSize = 552;
inline constexpr uint32_t kDscMappingInfoSize = 32;
inline constexpr uint32_t kDscMappingAndSlideInfoSize = 56;
inline constexpr uint32_t kDscSubcacheEntrySize = 56;

// Header field offsets used by the parser.
inline constexpr uint32_t kDscOffsetMappingOffset = 16;          // 0x10
inline constexpr uint32_t kDscOffsetMappingCount = 20;           // 0x14
inline constexpr uint32_t kDscOffsetDyldBaseAddress = 32;        // 0x20
inline constexpr uint32_t kDscOffsetCodeSigOffset = 40;          // 0x28
inline constexpr uint32_t kDscOffsetCodeSigSize = 48;            // 0x30
inline constexpr uint32_t kDscOffsetUuid = 88;                   // 0x58
inline constexpr uint32_t kDscOffsetCacheType = 104;             // 0x68
inline constexpr uint32_t kDscOffsetDyldInCacheMH = 120;         // 0x78
inline constexpr uint32_t kDscOffsetDyldInCacheEntry = 128;      // 0x80
inline constexpr uint32_t kDscOffsetPlatform = 216;              // 0xD8
inline constexpr uint32_t kDscOffsetFormatVersion = 220;         // 0xDC
inline constexpr uint32_t kDscOffsetSharedRegionStart = 224;     // 0xE0
inline constexpr uint32_t kDscOffsetSharedRegionSize = 232;      // 0xE8
inline constexpr uint32_t kDscOffsetMaxSlide = 240;              // 0xF0
inline constexpr uint32_t kDscOffsetMappingWithSlideOffset = 312;  // 0x138
inline constexpr uint32_t kDscOffsetMappingWithSlideCount = 316;   // 0x13C
inline constexpr uint32_t kDscOffsetSubcacheArray = 392;         // 0x188
inline constexpr uint32_t kDscOffsetSubcacheCount = 396;         // 0x18C
inline constexpr uint32_t kDscOffsetSymbolFileUuid = 400;        // 0x190
inline constexpr uint32_t kDscOffsetImagesOffset = 448;          // 0x1C0
inline constexpr uint32_t kDscOffsetImagesCount = 452;           // 0x1C4
inline constexpr uint32_t kDscOffsetCacheSubType = 456;          // 0x1C8
inline constexpr uint32_t kDscOffsetDynamicDataOffset = 496;     // 0x1F0
inline constexpr uint32_t kDscOffsetDynamicDataMaxSize = 504;    // 0x1F8

inline constexpr uint32_t kDscMaxMappings = 4096;
inline constexpr uint32_t kDscMaxSubcaches = 64;
// x86_64 user address space is [0, 1 << 47) (same bound as A4 Linux vm).
inline constexpr uint64_t kDscGuestAddressSpaceEnd = uint64_t{1} << 47;
// A4 reserve_batch admits at most this many requests in one atomic batch.
inline constexpr uint32_t kDscMaxPlanEntries = cider::api::kMaxReserveBatch;

using Uuid = std::array<uint8_t, 16>;

enum class DscStatus : int32_t {
  ok = 0,
  invalid_argument = 1,
  truncated = 2,
  invalid_magic = 3,
  unsupported_version = 4,
  unsupported_arch = 5,
  bounds_violation = 6,
  misaligned = 7,
  segment_overlap = 8,
  invalid_mapping = 9,
  invalid_subcache = 10,
  missing_subcache = 11,
  uuid_mismatch = 12,
  address_violation = 13,
  too_many_mappings = 14,
  plan_too_large = 15,
  io_error = 16,
  file_not_found = 17,
};

// Diagnostic detail for a failed parse or plan build. `index` is the offending
// mapping/subcache index when applicable, `offset`/`size` carry the offending
// file offset, guest address, size or count.
struct DscError {
  DscStatus status = DscStatus::ok;
  uint32_t index = 0;
  uint64_t offset = 0;
  uint64_t size = 0;
};

// One dyld_cache_mapping_info entry (32 bytes in the file).
struct DscMapping {
  uint64_t vm_addr = 0;
  uint64_t vm_size = 0;
  uint64_t file_offset = 0;
  cider::api::MemoryProtection initial_protection = cider::api::MemoryProtection::none;
  cider::api::MemoryProtection maximum_protection = cider::api::MemoryProtection::none;
};

// One dyld_cache_mapping_and_slide_info entry (56 bytes in the file).
struct DscSlideMapping {
  uint64_t vm_addr = 0;
  uint64_t vm_size = 0;
  uint64_t file_offset = 0;
  uint64_t slide_info_offset = 0;
  uint64_t slide_info_size = 0;
  uint64_t flags = 0;
  cider::api::MemoryProtection initial_protection = cider::api::MemoryProtection::none;
  cider::api::MemoryProtection maximum_protection = cider::api::MemoryProtection::none;
};

// One dyld_subcache_entry (56 bytes: uuid[16], vmOffset u64, fileSuffix[32]).
struct DscSubcacheEntry {
  Uuid uuid{};
  uint64_t vm_offset = 0;
  std::string file_suffix;  // validated ASCII suffix starting with '.'
};

struct DscHeader {
  std::array<uint8_t, 16> magic_bytes{};
  cider::api::ArchSlice arch_slice = cider::api::ArchSlice::unknown;
  Uuid uuid{};
  Uuid symbol_file_uuid{};
  bool has_symbol_file_uuid = false;

  uint32_t mapping_offset = 0;
  uint32_t mapping_count = 0;
  uint32_t mapping_with_slide_offset = 0;
  uint32_t mapping_with_slide_count = 0;
  uint64_t code_signature_offset = 0;
  uint64_t code_signature_size = 0;
  uint64_t dyld_base_address = 0;
  uint64_t cache_type = 0;
  uint64_t dyld_in_cache_mh = 0;
  uint64_t dyld_in_cache_entry = 0;
  uint64_t shared_region_start = 0;
  uint64_t shared_region_size = 0;
  uint64_t max_slide = 0;
  uint32_t platform = 0;
  uint32_t format_version_word = 0;
  uint8_t format_version = 0;
  uint32_t subcache_array_offset = 0;
  uint32_t subcache_array_count = 0;
  uint32_t images_offset = 0;
  uint32_t images_count = 0;
  uint32_t cache_sub_type = 0;
  // Trailing dynamic data region (dyld_cache_header dynamicDataOffset /
  // dynamicDataMaxSize, x86_64 macOS caches): offset is relative to the
  // shared region start; 0 means the cache declares no dynamic region.
  uint64_t dynamic_data_offset = 0;
  uint64_t dynamic_data_max_size = 0;
};

// A parsed cache file (main cache or one subcache), without file I/O state.
struct DscCacheFile {
  uint32_t contract_version = kDscContractVersion;
  DscHeader header{};
  uint64_t file_size = 0;
  std::vector<DscMapping> mappings;
  std::vector<DscSlideMapping> slide_mappings;
  std::vector<DscSubcacheEntry> subcache_entries;
  std::string path;  // filesystem path when parsed from disk
};

struct DscSubcache {
  DscSubcacheEntry entry{};
  DscHeader header{};
  uint64_t file_size = 0;
  std::vector<DscMapping> mappings;
  std::vector<DscSlideMapping> slide_mappings;
  bool loaded = false;
  std::string path;  // filesystem path when loaded from disk
};

// Main cache plus every declared (and symbol companion) subcache.
struct DscSharedCache {
  uint32_t contract_version = kDscContractVersion;
  DscCacheFile main{};
  std::vector<DscSubcache> subcaches;
};

// One sparse segment of the mapping plan. Ranges are half-open [start, end),
// 4096-byte aligned, non-overlapping and sorted ascending by start in a plan.
struct DscMappingPlanEntry {
  cider::api::GuestRange range{};
  uint64_t file_offset = 0;
  uint64_t file_size = 0;
  uint64_t slide_info_offset = 0;
  uint64_t slide_info_size = 0;
  uint64_t mapping_flags = 0;
  cider::api::MemoryProtection initial_protection = cider::api::MemoryProtection::none;
  cider::api::MemoryProtection maximum_protection = cider::api::MemoryProtection::none;
  uint32_t source_index = 0;  // 0 = main cache, i + 1 = subcaches[i]
  uint32_t reserved0 = 0;
  std::string file_suffix;    // empty for main cache, e.g. ".01", ".symbols"
};

// Sparse mapping plan sized for one A4 ReserveBatchRequest.
struct DscMappingPlan {
  uint32_t contract_version = kDscContractVersion;
  cider::api::ArchSlice arch_slice = cider::api::ArchSlice::unknown;
  uint32_t entry_count = 0;
  uint64_t shared_region_start = 0;
  uint64_t shared_region_size = 0;
  Uuid main_uuid{};
  Uuid symbol_file_uuid{};
  bool has_symbol_file_uuid = false;
  uint64_t dyld_in_cache_mh = 0;
  uint64_t dyld_in_cache_entry = 0;
  std::array<DscMappingPlanEntry, kDscMaxPlanEntries> entries{};
};

bool is_zero_uuid(const Uuid& uuid) noexcept;
std::string format_uuid(const Uuid& uuid);
const char* status_name(DscStatus status) noexcept;

// Parse and validate the 552-byte public dyld_cache_header held in memory.
// `size` is the supplied buffer size (at least kDscHeaderSize). File-offset
// dependent bounds (mapping tables, subcache array, code signature) are
// validated by parse_mappings, parse_subcache_array and parse_cache_bytes.
DscStatus parse_header(const uint8_t* bytes, std::size_t size, DscHeader& out,
                       DscError* error = nullptr);

// Parse and validate both mapping tables (32-byte mapping and 56-byte
// mappingAndSlide) from an in-memory cache image.
DscStatus parse_mappings(const DscHeader& header, const uint8_t* bytes,
                         std::size_t size, std::vector<DscMapping>& mappings,
                         std::vector<DscSlideMapping>& slide_mappings,
                         DscError* error = nullptr);

// Parse and validate the 56-byte subcache entry array from an in-memory image.
DscStatus parse_subcache_array(const DscHeader& header, const uint8_t* bytes,
                               std::size_t size,
                               std::vector<DscSubcacheEntry>& out,
                               DscError* error = nullptr);

// Parse one cache file from memory (header + both mapping tables + subcache
// declarations). No subcache files are opened.
DscStatus parse_cache_bytes(const uint8_t* bytes, std::size_t size,
                            DscCacheFile& out, DscError* error = nullptr);

// Parse one cache file from disk using pread (header and tables only).
DscStatus parse_cache_file(const std::string& path, DscCacheFile& out,
                           DscError* error = nullptr);

// Load the main cache and every declared subcache (plus a companion .symbols
// file when symbolFileUUID is set but not covered by the array). Enforces
// main/subcache UUID agreement and cross-file sparse mapping validity.
DscStatus load_shared_cache(const std::string& main_path, DscSharedCache& out,
                            DscError* error = nullptr);

// Build the sparse mapping plan from a loaded cache. Prefers mappingAndSlide
// entries when present, otherwise the mapping table. Validates 4 KiB
// alignment, file/guest bounds, shared region membership, non-overlap and the
// 64-entry atomic batch limit.
DscStatus build_mapping_plan(const DscSharedCache& cache,
                             DscMappingPlan& out,
                             DscError* error = nullptr);

// Convenience: load main+subcaches and build their sparse mapping plan.
DscStatus load_shared_cache_plan(const std::string& main_path,
                                 DscSharedCache& out_cache,
                                 DscMappingPlan& out_plan,
                                 DscError* error = nullptr);

// Validate a standalone plan (alignment, bounds, protections, overlap, size).
DscStatus validate_mapping_plan(const DscMappingPlan& plan,
                                DscError* error = nullptr);

// Convert a validated plan into one A4 atomic ReserveBatchRequest.
DscStatus to_reserve_batch_request(const DscMappingPlan& plan,
                                   cider::api::ReserveBatchRequest& out,
                                   DscError* error = nullptr);

}  // namespace cider::cache
