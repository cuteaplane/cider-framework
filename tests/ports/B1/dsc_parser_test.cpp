// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B1 (cache) unit tests.
//
// Exercises synthetic in-memory and temporary-file dyld_shared_cache images:
// valid x86_64 and x86_64h families (main + subcaches + .symbols), header
// field extraction (UUID, mapping/mappingAndSlide, 56-byte fileSuffix
// subcaches, symbolFileUUID, sharedRegion*, dyldInCacheMH/Entry), sparse plan
// generation and A4 ReserveBatchRequest conversion; rejects bad magic/version/
// arch, mapping/file bounds and alignment violations, missing subcaches,
// UUID mismatches, malformed subcache arrays and overlapping segments.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#include "arch/x86_64/cache/dsc_parser.h"

#ifdef CIDER_B1_HAVE_VM
#include "api/vm.h"
#include "host/linux/vm/layout.h"
#endif

namespace {

using cider::api::ArchSlice;
using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::cache::DscCacheFile;
using cider::cache::DscError;
using cider::cache::DscHeader;
using cider::cache::DscMappingPlan;
using cider::cache::DscMappingPlanEntry;
using cider::cache::DscSharedCache;
using cider::cache::DscStatus;
using cider::cache::DscSubcacheEntry;
using cider::cache::Uuid;

int g_checks = 0;
int g_failures = 0;

#define REQUIRE(cond)                                                         \
  do {                                                                        \
    ++g_checks;                                                               \
    if (!(cond)) {                                                            \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
      return false;                                                           \
    }                                                                         \
  } while (0)

#define REQUIRE_STATUS(expr, expected)                                        \
  do {                                                                        \
    ++g_checks;                                                               \
    const DscStatus status_ = (expr);                                         \
    if (status_ != (expected)) {                                              \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s status=%s expected=%s\n",          \
                   __FILE__, __LINE__, #expr, status_name(status_),           \
                   status_name(expected));                                    \
      return false;                                                           \
    }                                                                         \
  } while (0)

constexpr uint32_t kHeaderSize = cider::cache::kDscHeaderSize;
constexpr uint32_t kMappingTableOffset = 552;
constexpr uint32_t kSlideTableOffset = 704;
constexpr uint32_t kSubcacheTableOffset = 1024;
constexpr uint32_t kMappingInfoSize = 32;
constexpr uint32_t kSlideInfoSize = 56;
constexpr uint32_t kSubcacheEntrySize = 56;
constexpr uint64_t kPage = cider::api::kGuestPageSize;

struct TempDir {
  std::string path;
  TempDir() {
    std::error_code ec;
    const auto base = std::filesystem::temp_directory_path(ec);
    if (ec) {
      return;
    }
    const uint64_t stamp = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    for (int attempt = 0; attempt < 100; ++attempt) {
      const auto candidate =
          base / ("cider_b1_cache_test_" + std::to_string(stamp) + "_" +
                  std::to_string(attempt));
      if (std::filesystem::create_directory(candidate, ec)) {
        path = candidate.string();
        return;
      }
    }
  }
  ~TempDir() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  }
};

void put_u32(std::vector<uint8_t>& buf, std::size_t off, uint32_t value) {
  buf[off + 0] = static_cast<uint8_t>(value & 0xffu);
  buf[off + 1] = static_cast<uint8_t>((value >> 8) & 0xffu);
  buf[off + 2] = static_cast<uint8_t>((value >> 16) & 0xffu);
  buf[off + 3] = static_cast<uint8_t>((value >> 24) & 0xffu);
}

void put_u64(std::vector<uint8_t>& buf, std::size_t off, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    buf[off + i] = static_cast<uint8_t>((value >> (8u * i)) & 0xffu);
  }
}

void put_bytes(std::vector<uint8_t>& buf, std::size_t off, const void* data,
               std::size_t size) {
  if (size != 0) {
    std::memcpy(buf.data() + off, data, size);
  }
}

void put_uuid(std::vector<uint8_t>& buf, std::size_t off, const Uuid& uuid) {
  put_bytes(buf, off, uuid.data(), uuid.size());
}

Uuid make_uuid(uint8_t seed) {
  Uuid uuid{};
  for (std::size_t i = 0; i < uuid.size(); ++i) {
    uuid[i] = static_cast<uint8_t>((seed + i * 17u) & 0xffu);
  }
  if (cider::cache::is_zero_uuid(uuid)) {
    uuid[0] = 1;
  }
  return uuid;
}

bool write_bytes(const std::string& path, const std::vector<uint8_t>& bytes) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) {
    return false;
  }
  if (!bytes.empty()) {
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
  }
  return static_cast<bool>(out);
}

struct MappingSpec {
  uint64_t vm_addr = 0;
  uint64_t vm_size = 0;
  uint64_t file_offset = 0;
  uint32_t max_prot = 7;
  uint32_t init_prot = 5;
};

struct SlideMappingSpec {
  MappingSpec mapping{};
  uint64_t slide_offset = 0;
  uint64_t slide_size = 0;
  uint64_t flags = 0;
};

struct SubcacheSpec {
  Uuid uuid{};
  uint64_t vm_offset = 0;
  std::string suffix;
};

struct CacheSpec {
  std::string magic = "dyld_v1  x86_64";
  Uuid uuid{};
  Uuid symbol_uuid{};
  uint64_t shared_region_start = 0;
  uint64_t shared_region_size = 0;
  uint64_t dyld_in_cache_mh = 0;
  uint64_t dyld_in_cache_entry = 0;
  uint32_t platform = 1;
  uint32_t cache_type = 2;
  uint32_t format_version = 19;
  uint32_t cache_sub_type = 1;
  std::vector<MappingSpec> mappings;
  std::vector<SlideMappingSpec> slide_mappings;
  std::vector<SubcacheSpec> subcaches;
};

std::vector<uint8_t> build_cache_file(const CacheSpec& spec,
                                       uint64_t min_size = 1024) {
  const bool has_mappings = !spec.mappings.empty();
  const bool has_slides = !spec.slide_mappings.empty();
  const bool has_subcaches = !spec.subcaches.empty();

  uint64_t required = std::max<uint64_t>(kHeaderSize, min_size);
  if (has_mappings) {
    required = std::max<uint64_t>(
        required,
        static_cast<uint64_t>(kMappingTableOffset) +
            spec.mappings.size() * kMappingInfoSize);
  }
  if (has_slides) {
    required = std::max<uint64_t>(
        required,
        static_cast<uint64_t>(kSlideTableOffset) +
            spec.slide_mappings.size() * kSlideInfoSize);
  }
  if (has_subcaches) {
    required = std::max<uint64_t>(
        required,
        static_cast<uint64_t>(kSubcacheTableOffset) +
            spec.subcaches.size() * kSubcacheEntrySize);
  }
  for (const MappingSpec& m : spec.mappings) {
    required = std::max<uint64_t>(required, m.file_offset + m.vm_size);
  }
  for (const SlideMappingSpec& s : spec.slide_mappings) {
    required = std::max<uint64_t>(
        required, s.mapping.file_offset + s.mapping.vm_size);
    if (s.slide_size > 0) {
      required = std::max<uint64_t>(required, s.slide_offset + s.slide_size);
    }
  }

  std::vector<uint8_t> buf(static_cast<std::size_t>(required), 0);
  const std::size_t magic_len = std::min<std::size_t>(spec.magic.size(), 16);
  put_bytes(buf, 0, spec.magic.data(), magic_len);

  put_u32(buf, cider::cache::kDscOffsetMappingOffset, kMappingTableOffset);
  put_u32(buf, cider::cache::kDscOffsetMappingCount,
          static_cast<uint32_t>(spec.mappings.size()));
  put_u32(buf, cider::cache::kDscOffsetMappingWithSlideOffset,
          has_slides ? kSlideTableOffset : 0);
  put_u32(buf, cider::cache::kDscOffsetMappingWithSlideCount,
          static_cast<uint32_t>(spec.slide_mappings.size()));
  put_u32(buf, cider::cache::kDscOffsetSubcacheArray,
          has_subcaches ? kSubcacheTableOffset : 0);
  put_u32(buf, cider::cache::kDscOffsetSubcacheCount,
          static_cast<uint32_t>(spec.subcaches.size()));
  put_u64(buf, cider::cache::kDscOffsetSharedRegionStart,
          spec.shared_region_start);
  put_u64(buf, cider::cache::kDscOffsetSharedRegionSize,
          spec.shared_region_size);
  put_u64(buf, cider::cache::kDscOffsetDyldInCacheMH, spec.dyld_in_cache_mh);
  put_u64(buf, cider::cache::kDscOffsetDyldInCacheEntry,
          spec.dyld_in_cache_entry);
  put_u64(buf, cider::cache::kDscOffsetCacheType, spec.cache_type);
  put_u32(buf, cider::cache::kDscOffsetPlatform, spec.platform);
  put_u32(buf, cider::cache::kDscOffsetFormatVersion, spec.format_version);
  put_u32(buf, cider::cache::kDscOffsetCacheSubType, spec.cache_sub_type);
  put_uuid(buf, cider::cache::kDscOffsetUuid, spec.uuid);
  put_uuid(buf, cider::cache::kDscOffsetSymbolFileUuid, spec.symbol_uuid);

  for (std::size_t i = 0; i < spec.mappings.size(); ++i) {
    const std::size_t off =
        kMappingTableOffset + i * static_cast<std::size_t>(kMappingInfoSize);
    put_u64(buf, off + 0, spec.mappings[i].vm_addr);
    put_u64(buf, off + 8, spec.mappings[i].vm_size);
    put_u64(buf, off + 16, spec.mappings[i].file_offset);
    put_u32(buf, off + 24, spec.mappings[i].max_prot);
    put_u32(buf, off + 28, spec.mappings[i].init_prot);
  }
  for (std::size_t i = 0; i < spec.slide_mappings.size(); ++i) {
    const std::size_t off =
        kSlideTableOffset + i * static_cast<std::size_t>(kSlideInfoSize);
    const SlideMappingSpec& s = spec.slide_mappings[i];
    put_u64(buf, off + 0, s.mapping.vm_addr);
    put_u64(buf, off + 8, s.mapping.vm_size);
    put_u64(buf, off + 16, s.mapping.file_offset);
    put_u64(buf, off + 24, s.slide_offset);
    put_u64(buf, off + 32, s.slide_size);
    put_u64(buf, off + 40, s.flags);
    put_u32(buf, off + 48, s.mapping.max_prot);
    put_u32(buf, off + 52, s.mapping.init_prot);
  }
  for (std::size_t i = 0; i < spec.subcaches.size(); ++i) {
    const std::size_t off =
        kSubcacheTableOffset + i * static_cast<std::size_t>(kSubcacheEntrySize);
    const SubcacheSpec& s = spec.subcaches[i];
    put_uuid(buf, off + 0, s.uuid);
    put_u64(buf, off + 16, s.vm_offset);
    const std::size_t suffix_len = std::min<std::size_t>(s.suffix.size(), 32);
    put_bytes(buf, off + 24, s.suffix.data(), suffix_len);
  }
  return buf;
}

CacheSpec minimal_cache_spec() {
  CacheSpec spec;
  spec.magic = "dyld_v1  x86_64";
  spec.uuid = make_uuid(0x41);
  spec.shared_region_start = 0x420000000000ull;
  spec.shared_region_size = 0x100000ull;
  spec.mappings.push_back(
      MappingSpec{spec.shared_region_start, 0x1000, 0x1000, 7, 5});
  return spec;
}

bool test_uuid_helpers() {
  Uuid zero{};
  REQUIRE(cider::cache::is_zero_uuid(zero));
  Uuid one = zero;
  one[7] = 0x42;
  REQUIRE(!cider::cache::is_zero_uuid(one));

  Uuid raw{};
  for (std::size_t i = 0; i < raw.size(); ++i) {
    raw[i] = static_cast<uint8_t>(i * 0x11u);
  }
  REQUIRE(cider::cache::format_uuid(raw) ==
          "00112233-4455-6677-8899-aabbccddeeff");
  REQUIRE(std::string(cider::cache::status_name(DscStatus::ok)) == "ok");
  REQUIRE(std::string(cider::cache::status_name(DscStatus::segment_overlap)) ==
          "segment_overlap");
  return true;
}

bool test_valid_x86_64_dual_subcache() {
  TempDir dir;
  REQUIRE(!dir.path.empty());
  constexpr uint64_t kBase = 0x420000000000ull;
  constexpr uint64_t kRegion = 0x20000ull;
  const Uuid main_uuid = make_uuid(0x11);
  const Uuid sub_uuid = make_uuid(0x22);
  const Uuid symbols_uuid = make_uuid(0x33);
  const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
  const std::string sub_path = main_path + ".01";
  const std::string symbols_path = main_path + ".symbols";

  CacheSpec main_spec;
  main_spec.magic = "dyld_v1  x86_64";
  main_spec.uuid = main_uuid;
  main_spec.symbol_uuid = symbols_uuid;
  main_spec.shared_region_start = kBase;
  main_spec.shared_region_size = kRegion;
  main_spec.dyld_in_cache_mh = kBase + 0x1234;
  main_spec.dyld_in_cache_entry = kBase + 0x5678;
  main_spec.mappings = {
      MappingSpec{kBase, 0x2000, 0x1000, 7, 5},
      MappingSpec{kBase + 0x2000, 0x1000, 0x4000, 3, 3},
  };
  main_spec.slide_mappings = {
      SlideMappingSpec{MappingSpec{kBase, 0x2000, 0x1000, 7, 5}, 0x6000, 0x100,
                       1},
      SlideMappingSpec{MappingSpec{kBase + 0x2000, 0x1000, 0x4000, 3, 3},
                       0x6100, 0x80, 2},
  };
  main_spec.subcaches = {
      SubcacheSpec{sub_uuid, 0x10000, ".01"},
      SubcacheSpec{symbols_uuid, 0x18000, ".symbols"},
  };

  CacheSpec sub_spec;
  sub_spec.magic = "dyld_v1  x86_64";
  sub_spec.uuid = sub_uuid;
  sub_spec.shared_region_start = kBase;
  sub_spec.shared_region_size = kRegion;
  sub_spec.mappings = {MappingSpec{kBase + 0x10000, 0x2000, 0x1000, 7, 5}};
  sub_spec.slide_mappings = {SlideMappingSpec{
      MappingSpec{kBase + 0x10000, 0x2000, 0x1000, 7, 5}, 0x3000, 0x60, 3}};

  CacheSpec symbols_spec;
  symbols_spec.magic = "dyld_v1  x86_64";
  symbols_spec.uuid = symbols_uuid;
  symbols_spec.shared_region_start = kBase;
  symbols_spec.shared_region_size = kRegion;

  const std::vector<uint8_t> main_bytes = build_cache_file(main_spec);
  const std::vector<uint8_t> sub_bytes = build_cache_file(sub_spec);
  const std::vector<uint8_t> symbols_bytes = build_cache_file(symbols_spec);
  REQUIRE(write_bytes(main_path, main_bytes));
  REQUIRE(write_bytes(sub_path, sub_bytes));
  REQUIRE(write_bytes(symbols_path, symbols_bytes));

  // Header-only parse from a 552-byte slice (no table-bounds dependency).
  DscHeader header{};
  DscError error{};
  REQUIRE_STATUS(
      cider::cache::parse_header(main_bytes.data(), kHeaderSize, header, &error),
      DscStatus::ok);
  REQUIRE(header.arch_slice == ArchSlice::x86_64);
  REQUIRE(header.uuid == main_uuid);
  REQUIRE(header.symbol_file_uuid == symbols_uuid);
  REQUIRE(header.has_symbol_file_uuid);
  REQUIRE(header.mapping_offset == kMappingTableOffset);
  REQUIRE(header.mapping_count == 2);
  REQUIRE(header.mapping_with_slide_offset == kSlideTableOffset);
  REQUIRE(header.mapping_with_slide_count == 2);
  REQUIRE(header.subcache_array_offset == kSubcacheTableOffset);
  REQUIRE(header.subcache_array_count == 2);
  REQUIRE(header.shared_region_start == kBase);
  REQUIRE(header.shared_region_size == kRegion);
  REQUIRE(header.dyld_in_cache_mh == kBase + 0x1234);
  REQUIRE(header.dyld_in_cache_entry == kBase + 0x5678);
  REQUIRE(header.platform == 1);
  REQUIRE(header.cache_type == 2);
  REQUIRE(header.format_version == 19);
  REQUIRE(header.cache_sub_type == 1);

  // Direct low-level table parsers on the in-memory image.
  std::vector<cider::cache::DscMapping> direct_mappings;
  std::vector<cider::cache::DscSlideMapping> direct_slides;
  REQUIRE_STATUS(cider::cache::parse_mappings(
                     header, main_bytes.data(), main_bytes.size(),
                     direct_mappings, direct_slides, &error),
                 DscStatus::ok);
  REQUIRE(direct_mappings.size() == 2);
  REQUIRE(direct_slides.size() == 2);
  std::vector<DscSubcacheEntry> direct_subcaches;
  REQUIRE_STATUS(cider::cache::parse_subcache_array(
                     header, main_bytes.data(), main_bytes.size(),
                     direct_subcaches, &error),
                 DscStatus::ok);
  REQUIRE(direct_subcaches.size() == 2);
  REQUIRE(direct_subcaches[0].file_suffix == ".01");
  REQUIRE(direct_subcaches[1].file_suffix == ".symbols");

  // Full in-memory cache parse.
  DscCacheFile parsed{};
  REQUIRE_STATUS(cider::cache::parse_cache_bytes(main_bytes.data(),
                                                 main_bytes.size(), parsed,
                                                 &error),
                 DscStatus::ok);
  REQUIRE(parsed.file_size == main_bytes.size());
  REQUIRE(parsed.mappings.size() == 2);
  REQUIRE(parsed.slide_mappings.size() == 2);
  REQUIRE(parsed.subcache_entries.size() == 2);
  REQUIRE(parsed.mappings[0].vm_addr == kBase);
  REQUIRE(parsed.mappings[0].vm_size == 0x2000);
  REQUIRE(parsed.mappings[0].file_offset == 0x1000);
  REQUIRE(static_cast<uint32_t>(parsed.mappings[0].initial_protection) == 5);
  REQUIRE(static_cast<uint32_t>(parsed.mappings[0].maximum_protection) == 7);
  REQUIRE(parsed.mappings[1].vm_addr == kBase + 0x2000);
  REQUIRE(static_cast<uint32_t>(parsed.mappings[1].initial_protection) == 3);
  REQUIRE(static_cast<uint32_t>(parsed.mappings[1].maximum_protection) == 3);
  REQUIRE(parsed.slide_mappings[0].slide_info_offset == 0x6000);
  REQUIRE(parsed.slide_mappings[0].slide_info_size == 0x100);
  REQUIRE(parsed.slide_mappings[0].flags == 1);
  REQUIRE(parsed.slide_mappings[1].slide_info_offset == 0x6100);
  REQUIRE(parsed.slide_mappings[1].slide_info_size == 0x80);
  REQUIRE(parsed.slide_mappings[1].flags == 2);
  REQUIRE(parsed.subcache_entries[0].uuid == sub_uuid);
  REQUIRE(parsed.subcache_entries[0].vm_offset == 0x10000);
  REQUIRE(parsed.subcache_entries[0].file_suffix == ".01");
  REQUIRE(parsed.subcache_entries[1].uuid == symbols_uuid);
  REQUIRE(parsed.subcache_entries[1].vm_offset == 0x18000);
  REQUIRE(parsed.subcache_entries[1].file_suffix == ".symbols");

  // Temp-file parse.
  DscCacheFile file_parsed{};
  REQUIRE_STATUS(
      cider::cache::parse_cache_file(main_path, file_parsed, &error),
      DscStatus::ok);
  REQUIRE(file_parsed.file_size == main_bytes.size());
  REQUIRE(file_parsed.mappings.size() == 2);
  REQUIRE(file_parsed.slide_mappings.size() == 2);
  REQUIRE(file_parsed.subcache_entries.size() == 2);

  // Full family load.
  DscSharedCache cache{};
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::ok);
  REQUIRE(cache.main.header.uuid == main_uuid);
  REQUIRE(cache.main.header.arch_slice == ArchSlice::x86_64);
  REQUIRE(cache.main.file_size == main_bytes.size());
  REQUIRE(cache.subcaches.size() == 2);
  REQUIRE(cache.subcaches[0].loaded);
  REQUIRE(cache.subcaches[0].entry.file_suffix == ".01");
  REQUIRE(cache.subcaches[0].entry.uuid == sub_uuid);
  REQUIRE(cache.subcaches[0].header.uuid == sub_uuid);
  REQUIRE(cache.subcaches[0].mappings.size() == 1);
  REQUIRE(cache.subcaches[0].slide_mappings.size() == 1);
  REQUIRE(cache.subcaches[0].slide_mappings[0].slide_info_offset == 0x3000);
  REQUIRE(cache.subcaches[1].loaded);
  REQUIRE(cache.subcaches[1].entry.file_suffix == ".symbols");
  REQUIRE(cache.subcaches[1].entry.uuid == symbols_uuid);
  REQUIRE(cache.subcaches[1].header.uuid == symbols_uuid);

  // Sparse plan build (prefers mappingAndSlide table).
  DscMappingPlan plan{};
  REQUIRE_STATUS(cider::cache::build_mapping_plan(cache, plan, &error),
                 DscStatus::ok);
  REQUIRE(plan.contract_version == cider::cache::kDscContractVersion);
  REQUIRE(plan.arch_slice == ArchSlice::x86_64);
  REQUIRE(plan.entry_count == 3);
  REQUIRE(plan.shared_region_start == kBase);
  REQUIRE(plan.shared_region_size == kRegion);
  REQUIRE(plan.main_uuid == main_uuid);
  REQUIRE(plan.symbol_file_uuid == symbols_uuid);
  REQUIRE(plan.has_symbol_file_uuid);
  REQUIRE(plan.dyld_in_cache_mh == kBase + 0x1234);
  REQUIRE(plan.dyld_in_cache_entry == kBase + 0x5678);

  REQUIRE(plan.entries[0].range.start == kBase);
  REQUIRE(plan.entries[0].range.end == kBase + 0x2000);
  REQUIRE(plan.entries[0].file_offset == 0x1000);
  REQUIRE(plan.entries[0].file_size == 0x2000);
  REQUIRE(plan.entries[0].slide_info_offset == 0x6000);
  REQUIRE(plan.entries[0].slide_info_size == 0x100);
  REQUIRE(plan.entries[0].mapping_flags == 1);
  REQUIRE(static_cast<uint32_t>(plan.entries[0].initial_protection) == 5);
  REQUIRE(static_cast<uint32_t>(plan.entries[0].maximum_protection) == 7);
  REQUIRE(plan.entries[0].source_index == 0);
  REQUIRE(plan.entries[0].file_suffix.empty());

  REQUIRE(plan.entries[1].range.start == kBase + 0x2000);
  REQUIRE(plan.entries[1].range.end == kBase + 0x3000);
  REQUIRE(plan.entries[1].file_offset == 0x4000);
  REQUIRE(plan.entries[1].slide_info_offset == 0x6100);
  REQUIRE(plan.entries[1].slide_info_size == 0x80);
  REQUIRE(plan.entries[1].mapping_flags == 2);
  REQUIRE(static_cast<uint32_t>(plan.entries[1].initial_protection) == 3);
  REQUIRE(static_cast<uint32_t>(plan.entries[1].maximum_protection) == 3);
  REQUIRE(plan.entries[1].source_index == 0);

  REQUIRE(plan.entries[2].range.start == kBase + 0x10000);
  REQUIRE(plan.entries[2].range.end == kBase + 0x12000);
  REQUIRE(plan.entries[2].file_offset == 0x1000);
  REQUIRE(plan.entries[2].file_size == 0x2000);
  REQUIRE(plan.entries[2].slide_info_offset == 0x3000);
  REQUIRE(plan.entries[2].slide_info_size == 0x60);
  REQUIRE(plan.entries[2].mapping_flags == 3);
  REQUIRE(plan.entries[2].source_index == 1);
  REQUIRE(plan.entries[2].file_suffix == ".01");

  REQUIRE_STATUS(cider::cache::validate_mapping_plan(plan, &error),
                 DscStatus::ok);

  cider::api::ReserveBatchRequest batch{};
  REQUIRE_STATUS(
      cider::cache::to_reserve_batch_request(plan, batch, &error),
      DscStatus::ok);
  REQUIRE(batch.contract_version == cider::api::kVmContractVersion);
  REQUIRE(batch.request_count == 3);
  for (uint32_t i = 0; i < 3; ++i) {
    REQUIRE(batch.requests[i].contract_version ==
            cider::api::kVmContractVersion);
    REQUIRE(batch.requests[i].flags ==
            cider::api::kReserveFlagFixedNoreplace);
    REQUIRE(batch.requests[i].alignment == kPage);
    REQUIRE(batch.requests[i].protection ==
            plan.entries[i].initial_protection);
    REQUIRE(batch.requests[i].range.start == plan.entries[i].range.start);
    REQUIRE(batch.requests[i].range.end == plan.entries[i].range.end);
  }

#ifdef CIDER_B1_HAVE_VM
  cider::host::linuxvm::GuestMemory memory;
  cider::api::ReserveBatchResult result{};
  cider::api::VmError vm_error{};
  REQUIRE(memory.reserve_batch(batch, result, vm_error) ==
          cider::api::VmStatus::ok);
  REQUIRE(result.reserved_count == 3);
  REQUIRE(memory.region_count() == 3);
  cider::api::SparseRegion region{};
  REQUIRE(memory.find_region(kBase, region));
  REQUIRE(memory.find_region(kBase + 0x1fffull, region));
  REQUIRE(memory.find_region(kBase + 0x10000ull, region));
  REQUIRE(!memory.find_region(kBase + 0x4000ull, region));
#endif

  // Convenience load+plan helper produces the same plan.
  DscSharedCache loaded_again{};
  DscMappingPlan plan_again{};
  REQUIRE_STATUS(cider::cache::load_shared_cache_plan(
                     main_path, loaded_again, plan_again, &error),
                 DscStatus::ok);
  REQUIRE(plan_again.entry_count == plan.entry_count);
  for (uint32_t i = 0; i < plan.entry_count; ++i) {
    REQUIRE(plan_again.entries[i].range.start ==
            plan.entries[i].range.start);
    REQUIRE(plan_again.entries[i].range.end == plan.entries[i].range.end);
    REQUIRE(plan_again.entries[i].source_index ==
            plan.entries[i].source_index);
    REQUIRE(plan_again.entries[i].file_suffix == plan.entries[i].file_suffix);
  }
  return true;
}

bool test_valid_x86_64h_mapping_only_family() {
  TempDir dir;
  REQUIRE(!dir.path.empty());
  constexpr uint64_t kBase = 0x430000000000ull;
  constexpr uint64_t kRegion = 0x20000ull;
  const Uuid main_uuid = make_uuid(0x51);
  const Uuid sub_uuid = make_uuid(0x52);
  const std::string main_path = dir.path + "/dyld_shared_cache_x86_64h";
  const std::string sub_path = main_path + ".02.data";

  CacheSpec main_spec;
  main_spec.magic = "dyld_v1 x86_64h";
  main_spec.uuid = main_uuid;
  main_spec.shared_region_start = kBase;
  main_spec.shared_region_size = kRegion;
  main_spec.dyld_in_cache_mh = 0x1111;
  main_spec.dyld_in_cache_entry = 0x2222;
  main_spec.mappings = {
      MappingSpec{kBase, 0x1000, 0x1000, 7, 5},
      MappingSpec{kBase + 0x1000, 0x1000, 0x2000, 3, 3},
  };
  main_spec.subcaches = {SubcacheSpec{sub_uuid, 0x10000, ".02.data"}};

  CacheSpec sub_spec;
  sub_spec.magic = "dyld_v1 x86_64h";
  sub_spec.uuid = sub_uuid;
  sub_spec.shared_region_start = kBase;
  sub_spec.shared_region_size = kRegion;
  sub_spec.mappings = {
      MappingSpec{kBase + 0x10000, 0x1000, 0x1000, 7, 5},
  };

  REQUIRE(write_bytes(main_path, build_cache_file(main_spec)));
  REQUIRE(write_bytes(sub_path, build_cache_file(sub_spec)));

  DscSharedCache cache{};
  DscError error{};
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::ok);
  REQUIRE(cache.main.header.arch_slice == ArchSlice::x86_64h);
  REQUIRE(cache.main.header.uuid == main_uuid);
  REQUIRE(cache.main.slide_mappings.empty());
  REQUIRE(cache.main.subcache_entries.size() == 1);
  REQUIRE(cache.main.subcache_entries[0].file_suffix == ".02.data");
  REQUIRE(cache.subcaches.size() == 1);
  REQUIRE(cache.subcaches[0].header.arch_slice == ArchSlice::x86_64h);
  REQUIRE(cache.subcaches[0].slide_mappings.empty());

  DscMappingPlan plan{};
  REQUIRE_STATUS(cider::cache::build_mapping_plan(cache, plan, &error),
                 DscStatus::ok);
  REQUIRE(plan.arch_slice == ArchSlice::x86_64h);
  REQUIRE(plan.entry_count == 3);
  REQUIRE(plan.has_symbol_file_uuid == false);
  REQUIRE(plan.dyld_in_cache_mh == 0x1111);
  REQUIRE(plan.dyld_in_cache_entry == 0x2222);
  // Sorted ascending: main[0], main[1] (adjacent), then subcache.
  REQUIRE(plan.entries[0].range.start == kBase);
  REQUIRE(plan.entries[0].range.end == kBase + 0x1000);
  REQUIRE(plan.entries[1].range.start == kBase + 0x1000);
  REQUIRE(plan.entries[1].range.end == kBase + 0x2000);
  REQUIRE(plan.entries[2].range.start == kBase + 0x10000);
  REQUIRE(plan.entries[2].range.end == kBase + 0x11000);
  REQUIRE(plan.entries[2].source_index == 1);
  REQUIRE(plan.entries[2].file_suffix == ".02.data");
  REQUIRE(plan.entries[0].slide_info_size == 0);
  REQUIRE(plan.entries[0].mapping_flags == 0);
  REQUIRE_STATUS(cider::cache::validate_mapping_plan(plan, &error),
                 DscStatus::ok);
  return true;
}

bool test_reject_bad_magic_version_arch() {
  const auto check_magic = [](const std::string& magic,
                              DscStatus expected) -> bool {
    CacheSpec spec = minimal_cache_spec();
    spec.magic = magic;
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    DscCacheFile file{};
    DscError error{};
    const DscStatus status = cider::cache::parse_cache_bytes(
        bytes.data(), bytes.size(), file, &error);
    if (status != expected) {
      std::fprintf(stderr, "magic %s status=%s expected=%s\n",
                   magic.c_str(), cider::cache::status_name(status),
                   cider::cache::status_name(expected));
      return false;
    }
    return true;
  };
  REQUIRE(check_magic("bad_magic_bytes!", DscStatus::invalid_magic));
  REQUIRE(check_magic("dyld_v1", DscStatus::invalid_magic));
  REQUIRE(check_magic("dyld_v2  x86_64", DscStatus::unsupported_version));
  REQUIRE(check_magic("dyld_v0 x86_64", DscStatus::unsupported_version));
  REQUIRE(check_magic("dyld_v1  arm64", DscStatus::unsupported_arch));
  REQUIRE(check_magic("dyld_v1 arm64e", DscStatus::unsupported_arch));
  REQUIRE(check_magic("dyld_v1 x86_64h!", DscStatus::unsupported_arch));

  DscHeader header{};
  DscError error{};
  std::vector<uint8_t> empty_magic = build_cache_file(minimal_cache_spec());
  std::fill(empty_magic.begin(), empty_magic.begin() + 16, 0);
  REQUIRE_STATUS(cider::cache::parse_header(empty_magic.data(),
                                            kHeaderSize, header, &error),
                 DscStatus::invalid_magic);

  std::vector<uint8_t> truncated(kHeaderSize - 1, 0);
  REQUIRE_STATUS(cider::cache::parse_header(truncated.data(), truncated.size(),
                                            header, &error),
                 DscStatus::truncated);
  DscCacheFile file{};
  REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                     truncated.data(), truncated.size(), file, &error),
                 DscStatus::truncated);
  REQUIRE_STATUS(cider::cache::parse_header(nullptr, 0, header, &error),
                 DscStatus::invalid_argument);
  REQUIRE_STATUS(cider::cache::parse_cache_bytes(nullptr, 0, file, &error),
                 DscStatus::invalid_argument);
  return true;
}

bool test_mapping_bounds_and_alignment_validation() {
  DscCacheFile file{};
  DscError error{};

  // Mapping table offset past EOF.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u32(bytes, cider::cache::kDscOffsetMappingOffset,
            static_cast<uint32_t>(bytes.size() + 0x10));
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  // Mapping table overlapping the 552-byte header.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u32(bytes, cider::cache::kDscOffsetMappingOffset, 16);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  // Mapping count limit.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u32(bytes, cider::cache::kDscOffsetMappingCount,
            cider::cache::kDscMaxMappings + 1);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::too_many_mappings);
  }
  // Mapping fileOffset beyond EOF.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, kMappingTableOffset + 16, 0x00000000fffff000ull);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  // Mapping size beyond EOF.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, kMappingTableOffset + 8, 0x0000100000000000ull);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  // Zero-size mapping.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, kMappingTableOffset + 8, 0);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::invalid_mapping);
  }
  // Misaligned vm_addr / vm_size.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, kMappingTableOffset + 0,
            minimal_cache_spec().shared_region_start + 0x800);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::misaligned);
  }
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, kMappingTableOffset + 8, 0x800);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::misaligned);
  }
  // Address overflow (file bounds stay valid so the address check triggers).
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, kMappingTableOffset + 0, 0xfffffffffffff000ull);
    put_u64(bytes, kMappingTableOffset + 8, 0x2000);
    put_u64(bytes, kMappingTableOffset + 16, 0);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::address_violation);
  }
  // Address below sharedRegionStart.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, kMappingTableOffset + 0,
            minimal_cache_spec().shared_region_start - 0x1000);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::address_violation);
  }
  // Address past sharedRegionStart + sharedRegionSize.
  {
    CacheSpec spec = minimal_cache_spec();
    spec.mappings.clear();
    spec.mappings.push_back(MappingSpec{
        spec.shared_region_start + spec.shared_region_size, 0x1000, 0x1000, 7,
        5});
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::address_violation);
  }
  // Shared region itself exceeds the x86_64 guest address space.
  {
    CacheSpec spec;
    spec.uuid = make_uuid(0x61);
    spec.shared_region_start = 0x7ff000000000ull;
    spec.shared_region_size = 0x2000000000ull;
    spec.mappings.push_back(
        MappingSpec{spec.shared_region_start, 0x1000, 0x1000, 7, 5});
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::address_violation);
  }
  // Shared region misaligned.
  {
    CacheSpec spec = minimal_cache_spec();
    spec.shared_region_start += 0x10;
    spec.mappings[0].vm_addr = spec.shared_region_start;
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::misaligned);
  }
  // Invalid protection bits and initProt not a subset of maxProt.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u32(bytes, kMappingTableOffset + 24, 0x10);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::invalid_mapping);
  }
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u32(bytes, kMappingTableOffset + 24, 1);
    put_u32(bytes, kMappingTableOffset + 28, 3);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::invalid_mapping);
  }
  // Code signature bounds.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u64(bytes, cider::cache::kDscOffsetCodeSigOffset,
            bytes.size() + 0x10);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }

  // mappingAndSlide table bounds and slide info bounds.
  CacheSpec slide_spec = minimal_cache_spec();
  slide_spec.slide_mappings = {SlideMappingSpec{
      MappingSpec{slide_spec.shared_region_start, 0x1000, 0x1000, 7, 5}, 0x800,
      0x100, 4}};
  {
    std::vector<uint8_t> bytes = build_cache_file(slide_spec);
    put_u32(bytes, cider::cache::kDscOffsetMappingWithSlideOffset,
            static_cast<uint32_t>(bytes.size() + 0x10));
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  {
    std::vector<uint8_t> bytes = build_cache_file(slide_spec);
    put_u64(bytes, kSlideTableOffset + 24, 0x00000000fffff000ull);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  {
    std::vector<uint8_t> bytes = build_cache_file(slide_spec);
    put_u64(bytes, kSlideTableOffset + 24, 0x1000);
    put_u64(bytes, kSlideTableOffset + 32, 0x2000);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  // Overlap inside mappingAndSlide table.
  {
    CacheSpec spec = minimal_cache_spec();
    spec.mappings.clear();
    spec.slide_mappings = {
        SlideMappingSpec{MappingSpec{spec.shared_region_start, 0x2000, 0x1000,
                                     7, 5},
                         0x800, 0x40, 1},
        SlideMappingSpec{MappingSpec{spec.shared_region_start + 0x1000, 0x2000,
                                     0x4000, 7, 5},
                         0x900, 0x40, 1},
    };
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::segment_overlap);
  }
  return true;
}

bool test_missing_subcache_and_io_errors() {
  TempDir dir;
  REQUIRE(!dir.path.empty());
  constexpr uint64_t kBase = 0x420000000000ull;
  constexpr uint64_t kRegion = 0x100000ull;
  const Uuid main_uuid = make_uuid(0x71);
  const Uuid sub_uuid = make_uuid(0x72);
  const Uuid symbols_uuid = make_uuid(0x73);
  const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
  const std::string sub_path = main_path + ".01";
  const std::string symbols_path = main_path + ".symbols";

  CacheSpec main_spec;
  main_spec.uuid = main_uuid;
  main_spec.symbol_uuid = symbols_uuid;
  main_spec.shared_region_start = kBase;
  main_spec.shared_region_size = kRegion;
  main_spec.mappings = {MappingSpec{kBase, 0x1000, 0x1000, 7, 5}};
  main_spec.subcaches = {
      SubcacheSpec{sub_uuid, 0x10000, ".01"},
      SubcacheSpec{symbols_uuid, 0x18000, ".symbols"},
  };
  CacheSpec sub_spec;
  sub_spec.uuid = sub_uuid;
  sub_spec.shared_region_start = kBase;
  sub_spec.shared_region_size = kRegion;
  CacheSpec symbols_spec;
  symbols_spec.uuid = symbols_uuid;
  symbols_spec.shared_region_start = kBase;
  symbols_spec.shared_region_size = kRegion;

  const std::vector<uint8_t> main_bytes = build_cache_file(main_spec);
  const std::vector<uint8_t> sub_bytes = build_cache_file(sub_spec);
  const std::vector<uint8_t> symbols_bytes = build_cache_file(symbols_spec);
  REQUIRE(write_bytes(main_path, main_bytes));
  REQUIRE(write_bytes(sub_path, sub_bytes));
  REQUIRE(write_bytes(symbols_path, symbols_bytes));

  DscSharedCache cache{};
  DscError error{};
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::ok);
  REQUIRE(cache.subcaches.size() == 2);

  // Missing numbered subcache.
  REQUIRE(std::filesystem::remove(sub_path));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::missing_subcache);
  REQUIRE(error.index == 0);

  // Restore .01, remove .symbols declared subcache.
  REQUIRE(write_bytes(sub_path, sub_bytes));
  REQUIRE(std::filesystem::remove(symbols_path));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::missing_subcache);
  REQUIRE(error.index == 1);

  // Restore .symbols, then truncate .01.
  REQUIRE(write_bytes(symbols_path, symbols_bytes));
  REQUIRE(write_bytes(sub_path, std::vector<uint8_t>(10, 0)));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::truncated);
  REQUIRE(write_bytes(sub_path, sub_bytes));

  // Companion .symbols fallback when no .symbols subcache is declared.
  CacheSpec companion_main = main_spec;
  companion_main.subcaches = {SubcacheSpec{sub_uuid, 0x10000, ".01"}};
  REQUIRE(write_bytes(main_path, build_cache_file(companion_main)));
  REQUIRE(std::filesystem::remove(symbols_path));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::missing_subcache);
  REQUIRE(error.index == 1);

  REQUIRE(write_bytes(symbols_path, symbols_bytes));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::ok);
  REQUIRE(cache.subcaches.size() == 2);
  REQUIRE(cache.subcaches[1].entry.file_suffix == ".symbols");
  REQUIRE(cache.subcaches[1].entry.uuid == symbols_uuid);
  REQUIRE(cache.subcaches[1].header.uuid == symbols_uuid);

  // Missing main cache file.
  REQUIRE(std::filesystem::remove(main_path));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::file_not_found);

  // Wrong-architecture subcache is rejected.
  REQUIRE(write_bytes(main_path, main_bytes));
  REQUIRE(write_bytes(sub_path, sub_bytes));
  CacheSpec wrong_arch_sub = sub_spec;
  wrong_arch_sub.magic = "dyld_v1 x86_64h";
  REQUIRE(write_bytes(sub_path, build_cache_file(wrong_arch_sub)));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::invalid_subcache);
  REQUIRE(error.index == 0);
  return true;
}

bool test_uuid_mismatch_rejected() {
  TempDir dir;
  REQUIRE(!dir.path.empty());
  constexpr uint64_t kBase = 0x420000000000ull;
  constexpr uint64_t kRegion = 0x100000ull;
  const Uuid main_uuid = make_uuid(0x81);
  const Uuid sub_uuid = make_uuid(0x82);
  const Uuid symbols_uuid = make_uuid(0x83);
  const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
  const std::string sub_path = main_path + ".01";
  const std::string symbols_path = main_path + ".symbols";

  CacheSpec main_spec;
  main_spec.uuid = main_uuid;
  main_spec.symbol_uuid = symbols_uuid;
  main_spec.shared_region_start = kBase;
  main_spec.shared_region_size = kRegion;
  main_spec.mappings = {MappingSpec{kBase, 0x1000, 0x1000, 7, 5}};
  main_spec.subcaches = {
      SubcacheSpec{sub_uuid, 0x10000, ".01"},
      SubcacheSpec{symbols_uuid, 0x18000, ".symbols"},
  };
  CacheSpec sub_spec;
  sub_spec.uuid = sub_uuid;
  sub_spec.shared_region_start = kBase;
  sub_spec.shared_region_size = kRegion;
  CacheSpec symbols_spec;
  symbols_spec.uuid = symbols_uuid;
  symbols_spec.shared_region_start = kBase;
  symbols_spec.shared_region_size = kRegion;

  const std::vector<uint8_t> main_bytes = build_cache_file(main_spec);
  const std::vector<uint8_t> sub_bytes = build_cache_file(sub_spec);
  const std::vector<uint8_t> symbols_bytes = build_cache_file(symbols_spec);
  REQUIRE(write_bytes(main_path, main_bytes));
  REQUIRE(write_bytes(sub_path, sub_bytes));
  REQUIRE(write_bytes(symbols_path, symbols_bytes));

  DscSharedCache cache{};
  DscError error{};

  // Subcache header UUID differs from declared entry UUID.
  {
    std::vector<uint8_t> patched = sub_bytes;
    put_uuid(patched, cider::cache::kDscOffsetUuid, make_uuid(0x99));
    REQUIRE(write_bytes(sub_path, patched));
    REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                   DscStatus::uuid_mismatch);
    REQUIRE(error.index == 0);
    REQUIRE(write_bytes(sub_path, sub_bytes));
  }
  // Declared entry UUID differs from subcache header UUID.
  {
    CacheSpec spec = main_spec;
    spec.subcaches[0].uuid = make_uuid(0x98);
    REQUIRE(write_bytes(main_path, build_cache_file(spec)));
    REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                   DscStatus::uuid_mismatch);
    REQUIRE(error.index == 0);
    REQUIRE(write_bytes(main_path, main_bytes));
  }
  // .symbols subcache header/declared UUID differs from symbolFileUUID.
  {
    std::vector<uint8_t> patched = main_bytes;
    put_uuid(patched, cider::cache::kDscOffsetSymbolFileUuid, make_uuid(0x97));
    REQUIRE(write_bytes(main_path, patched));
    REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                   DscStatus::uuid_mismatch);
    REQUIRE(error.index == 1);
    REQUIRE(write_bytes(main_path, main_bytes));
  }
  // .symbols file header differs from declared UUID.
  {
    std::vector<uint8_t> patched = symbols_bytes;
    put_uuid(patched, cider::cache::kDscOffsetUuid, make_uuid(0x96));
    REQUIRE(write_bytes(symbols_path, patched));
    REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                   DscStatus::uuid_mismatch);
    REQUIRE(error.index == 1);
    REQUIRE(write_bytes(symbols_path, symbols_bytes));
  }
  // Companion .symbols fallback with mismatched UUID.
  {
    CacheSpec companion_main = main_spec;
    companion_main.subcaches = {SubcacheSpec{sub_uuid, 0x10000, ".01"}};
    REQUIRE(write_bytes(main_path, build_cache_file(companion_main)));
    std::vector<uint8_t> patched = symbols_bytes;
    put_uuid(patched, cider::cache::kDscOffsetUuid, make_uuid(0x95));
    REQUIRE(write_bytes(symbols_path, patched));
    REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                   DscStatus::uuid_mismatch);
    REQUIRE(error.index == 1);
    REQUIRE(write_bytes(main_path, main_bytes));
    REQUIRE(write_bytes(symbols_path, symbols_bytes));
  }
  return true;
}

bool test_subcache_array_validation() {
  DscCacheFile file{};
  DscError error{};

  // Duplicate suffix.
  {
    constexpr uint64_t kBase = 0x420000000000ull;
    CacheSpec spec = minimal_cache_spec();
    spec.shared_region_start = kBase;
    spec.shared_region_size = 0x100000;
    spec.mappings = {MappingSpec{kBase, 0x1000, 0x1000, 7, 5}};
    spec.subcaches = {
        SubcacheSpec{make_uuid(0x21), 0x10000, ".01"},
        SubcacheSpec{make_uuid(0x22), 0x20000, ".01"},
    };
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::invalid_subcache);
  }
  // Invalid suffixes (empty, ".", "..", no leading dot, slash, double dot).
  for (const std::string& bad_suffix :
       {std::string(""), std::string("."), std::string(".."),
        std::string("01"), std::string(".01/evil"),
        std::string(".a..b")}) {
    CacheSpec spec = minimal_cache_spec();
    spec.subcaches = {SubcacheSpec{make_uuid(0x23), 0x10000, bad_suffix}};
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    const DscStatus status = cider::cache::parse_cache_bytes(
        bytes.data(), bytes.size(), file, &error);
    if (status != DscStatus::invalid_subcache) {
      std::fprintf(stderr, "bad suffix %s status=%s\n", bad_suffix.c_str(),
                   cider::cache::status_name(status));
      REQUIRE(false);
    }
  }
  // Legacy header layout (mappingOffset <= cacheSubType offset) is rejected.
  {
    CacheSpec spec = minimal_cache_spec();
    spec.mappings.clear();
    spec.subcaches = {SubcacheSpec{make_uuid(0x24), 0x10000, ".01"}};
    std::vector<uint8_t> bytes = build_cache_file(spec);
    put_u32(bytes, cider::cache::kDscOffsetMappingOffset, 456);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::invalid_subcache);
  }
  // Subcache array offset past EOF.
  {
    CacheSpec spec = minimal_cache_spec();
    spec.subcaches = {SubcacheSpec{make_uuid(0x25), 0x10000, ".01"}};
    std::vector<uint8_t> bytes = build_cache_file(spec);
    put_u32(bytes, cider::cache::kDscOffsetSubcacheArray,
            static_cast<uint32_t>(bytes.size() + 0x10));
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::bounds_violation);
  }
  // Misaligned subcache vmOffset.
  {
    CacheSpec spec = minimal_cache_spec();
    spec.subcaches = {SubcacheSpec{make_uuid(0x26), 0x123, ".01"}};
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::misaligned);
  }
  // Subcache count limit.
  {
    std::vector<uint8_t> bytes = build_cache_file(minimal_cache_spec());
    put_u32(bytes, cider::cache::kDscOffsetSubcacheCount,
            cider::cache::kDscMaxSubcaches + 1);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::invalid_subcache);
  }
  return true;
}

bool test_overlapping_segments_rejected() {
  constexpr uint64_t kBase = 0x420000000000ull;
  constexpr uint64_t kRegion = 0x100000ull;
  DscCacheFile file{};
  DscError error{};

  // Overlap inside the mapping table.
  {
    CacheSpec spec;
    spec.uuid = make_uuid(0x31);
    spec.shared_region_start = kBase;
    spec.shared_region_size = kRegion;
    spec.mappings = {
        MappingSpec{kBase, 0x2000, 0x1000, 7, 5},
        MappingSpec{kBase + 0x1000, 0x2000, 0x4000, 7, 5},
    };
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), file, &error),
                   DscStatus::segment_overlap);
  }

  // Overlap across main cache and subcache segments.
  TempDir dir;
  REQUIRE(!dir.path.empty());
  const Uuid main_uuid = make_uuid(0x32);
  const Uuid sub_uuid = make_uuid(0x33);
  const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
  const std::string sub_path = main_path + ".01";

  CacheSpec main_spec;
  main_spec.uuid = main_uuid;
  main_spec.shared_region_start = kBase;
  main_spec.shared_region_size = kRegion;
  main_spec.mappings = {MappingSpec{kBase, 0x2000, 0x1000, 7, 5}};
  main_spec.subcaches = {SubcacheSpec{sub_uuid, 0x10000, ".01"}};

  CacheSpec sub_spec;
  sub_spec.uuid = sub_uuid;
  sub_spec.shared_region_start = kBase;
  sub_spec.shared_region_size = kRegion;
  sub_spec.mappings = {
      MappingSpec{kBase + 0x1000, 0x2000, 0x1000, 7, 5},
  };
  REQUIRE(write_bytes(main_path, build_cache_file(main_spec)));
  REQUIRE(write_bytes(sub_path, build_cache_file(sub_spec)));
  DscSharedCache cache{};
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::segment_overlap);

  // Adjacent (non-overlapping) cross-file segments are accepted.
  sub_spec.mappings = {MappingSpec{kBase + 0x2000, 0x1000, 0x1000, 3, 3}};
  REQUIRE(write_bytes(sub_path, build_cache_file(sub_spec)));
  REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                 DscStatus::ok);
  DscMappingPlan plan{};
  REQUIRE_STATUS(cider::cache::build_mapping_plan(cache, plan, &error),
                 DscStatus::ok);
  REQUIRE(plan.entry_count == 2);
  REQUIRE(plan.entries[0].range.start == kBase);
  REQUIRE(plan.entries[0].range.end == kBase + 0x2000);
  REQUIRE(plan.entries[1].range.start == kBase + 0x2000);
  REQUIRE(plan.entries[1].range.end == kBase + 0x3000);
  REQUIRE_STATUS(cider::cache::validate_mapping_plan(plan, &error),
                 DscStatus::ok);
  return true;
}

bool test_plan_limits_and_conversion() {
  constexpr uint64_t kBase = 0x440000000000ull;
  DscError error{};

  // 65 disjoint mappings exceed A4's 64-entry atomic batch limit.
  {
    TempDir dir;
    REQUIRE(!dir.path.empty());
    CacheSpec spec;
    spec.uuid = make_uuid(0x91);
    spec.shared_region_start = kBase;
    spec.shared_region_size = 0x100000;
    for (uint32_t i = 0; i < 65; ++i) {
      spec.mappings.push_back(MappingSpec{
          kBase + static_cast<uint64_t>(i) * 0x1000, 0x1000,
          0x1000 + static_cast<uint64_t>(i) * 0x1000, 7, 5});
    }
    const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
    REQUIRE(write_bytes(main_path, build_cache_file(spec)));
    DscSharedCache cache{};
    DscMappingPlan plan{};
    REQUIRE_STATUS(cider::cache::load_shared_cache_plan(main_path, cache, plan,
                                                        &error),
                   DscStatus::plan_too_large);
  }

  // Exactly 64 mappings fit one atomic batch and convert cleanly.
  {
    TempDir dir;
    REQUIRE(!dir.path.empty());
    CacheSpec spec;
    spec.uuid = make_uuid(0x92);
    spec.shared_region_start = kBase;
    spec.shared_region_size = 0x100000;
    for (uint32_t i = 0; i < 64; ++i) {
      spec.mappings.push_back(MappingSpec{
          kBase + static_cast<uint64_t>(i) * 0x1000, 0x1000,
          0x1000 + static_cast<uint64_t>(i) * 0x1000, 7, 5});
    }
    const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
    REQUIRE(write_bytes(main_path, build_cache_file(spec)));
    DscSharedCache cache{};
    DscMappingPlan plan{};
    REQUIRE_STATUS(cider::cache::load_shared_cache_plan(main_path, cache, plan,
                                                        &error),
                   DscStatus::ok);
    REQUIRE(plan.entry_count == 64);
    for (uint32_t i = 0; i < 64; ++i) {
      REQUIRE(plan.entries[i].range.start ==
              kBase + static_cast<uint64_t>(i) * 0x1000);
      REQUIRE(plan.entries[i].range.end ==
              kBase + static_cast<uint64_t>(i + 1) * 0x1000);
    }
    cider::api::ReserveBatchRequest batch{};
    REQUIRE_STATUS(
        cider::cache::to_reserve_batch_request(plan, batch, &error),
        DscStatus::ok);
    REQUIRE(batch.request_count == 64);
    REQUIRE(batch.requests[63].range.start == kBase + 63 * 0x1000);
    REQUIRE(batch.requests[63].range.end == kBase + 64 * 0x1000);
  }

  // Empty cache loads but cannot produce a reserable non-empty plan.
  {
    TempDir dir;
    REQUIRE(!dir.path.empty());
    CacheSpec spec;
    spec.uuid = make_uuid(0x93);
    spec.shared_region_start = kBase;
    spec.shared_region_size = 0x100000;
    const std::vector<uint8_t> bytes = build_cache_file(spec);
    const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
    REQUIRE(write_bytes(main_path, bytes));
    DscSharedCache cache{};
    DscMappingPlan plan{};
    REQUIRE_STATUS(cider::cache::load_shared_cache(main_path, cache, &error),
                   DscStatus::ok);
    REQUIRE_STATUS(cider::cache::build_mapping_plan(cache, plan, &error),
                   DscStatus::invalid_mapping);
  }

  // Standalone plan validation and tampering rejection.
  {
    DscMappingPlan plan{};
    plan.contract_version = cider::cache::kDscContractVersion;
    plan.arch_slice = ArchSlice::x86_64;
    plan.entry_count = 1;
    plan.entries[0].range = GuestRange{kBase, kBase + 0x1000};
    plan.entries[0].file_offset = 0x1000;
    plan.entries[0].file_size = 0x1000;
    plan.entries[0].initial_protection = MemoryProtection::read;
    plan.entries[0].maximum_protection =
        MemoryProtection::read | MemoryProtection::write |
        MemoryProtection::execute;
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(plan, &error),
                   DscStatus::ok);
    cider::api::ReserveBatchRequest batch{};
    REQUIRE_STATUS(
        cider::cache::to_reserve_batch_request(plan, batch, &error),
        DscStatus::ok);
    REQUIRE(batch.request_count == 1);
    REQUIRE(batch.requests[0].protection == MemoryProtection::read);
    REQUIRE(batch.requests[0].range.start == kBase);
    REQUIRE(batch.requests[0].range.end == kBase + 0x1000);

    // Misaligned range end.
    DscMappingPlan bad = plan;
    bad.entries[0].range.end = kBase + 0x800;
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(bad, &error),
                   DscStatus::misaligned);
    // Empty range.
    bad = plan;
    bad.entries[0].range.end = bad.entries[0].range.start;
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(bad, &error),
                   DscStatus::invalid_mapping);
    // Overlapping entries.
    bad = plan;
    bad.entry_count = 2;
    bad.entries[0].range = GuestRange{kBase, kBase + 0x2000};
    bad.entries[0].file_size = 0x2000;
    bad.entries[1] = bad.entries[0];
    bad.entries[1].range = GuestRange{kBase + 0x1000, kBase + 0x2000};
    bad.entries[1].file_size = 0x1000;
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(bad, &error),
                   DscStatus::segment_overlap);
    REQUIRE_STATUS(cider::cache::to_reserve_batch_request(bad, batch, &error),
                   DscStatus::segment_overlap);
    // Invalid protection bits.
    bad = plan;
    bad.entries[0].initial_protection =
        static_cast<MemoryProtection>(1u << 9);
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(bad, &error),
                   DscStatus::invalid_mapping);
    // initProt not subset of maxProt.
    bad = plan;
    bad.entries[0].initial_protection =
        MemoryProtection::read | MemoryProtection::write;
    bad.entries[0].maximum_protection = MemoryProtection::read;
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(bad, &error),
                   DscStatus::invalid_mapping);
    // Empty / oversized plans.
    bad = plan;
    bad.entry_count = 0;
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(bad, &error),
                   DscStatus::invalid_mapping);
    bad = plan;
    bad.arch_slice = ArchSlice::arm64;
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(bad, &error),
                   DscStatus::unsupported_arch);
  }
  return true;
}

}  // namespace

int main() {
  struct TestCase {
    const char* name;
    bool (*fn)();
  };
  const TestCase tests[] = {
      {"uuid_helpers", test_uuid_helpers},
      {"valid_x86_64_dual_subcache", test_valid_x86_64_dual_subcache},
      {"valid_x86_64h_mapping_only_family",
       test_valid_x86_64h_mapping_only_family},
      {"reject_bad_magic_version_arch", test_reject_bad_magic_version_arch},
      {"mapping_bounds_and_alignment_validation",
       test_mapping_bounds_and_alignment_validation},
      {"missing_subcache_and_io_errors", test_missing_subcache_and_io_errors},
      {"uuid_mismatch_rejected", test_uuid_mismatch_rejected},
      {"subcache_array_validation", test_subcache_array_validation},
      {"overlapping_segments_rejected", test_overlapping_segments_rejected},
      {"plan_limits_and_conversion", test_plan_limits_and_conversion},
  };

  int failed = 0;
  for (const TestCase& test : tests) {
    if (test.fn()) {
      std::printf("[PASS] %s\n", test.name);
    } else {
      std::printf("[FAIL] %s\n", test.name);
      ++failed;
    }
  }
  if (failed != 0) {
    std::fprintf(stderr, "b1_cache_test: %d test(s) failed (%d checks)\n",
                 failed, g_checks);
    return 1;
  }
  std::printf("b1_cache_test: all %zu tests passed (%d checks)\n",
              sizeof(tests) / sizeof(tests[0]), g_checks);
  return 0;
}
