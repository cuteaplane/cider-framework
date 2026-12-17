// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D2 (cache-map) synthetic tests.
//
// Covers:
//  - A4 real file mapping (MAP_PRIVATE|MAP_FIXED_NOREPLACE), PROT permissions,
//    partial-page and beyond-EOF zero-fill;
//  - dual-file shared cache (main cache + .01 subcache) real file page mapping
//    through DscMappingPlan and DscCacheFacts;
//  - wrong UUID rejection at load and mapper validation without residue;
//  - host sentinel page conflict and sparse table overlap full rollback with
//    zero residue (pre-existing sentinel untouched);
//  - I/O failure (missing subcache) full rollback with zero residue;
//  - too many mappings rejected by parser and by plan/mapper limit.

#include <sys/mman.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "api/vm.h"
#include "arch/x86_64/cache/dsc_mapper.h"
#include "arch/x86_64/cache/dsc_parser.h"
#include "host/linux/vm/layout.h"

namespace {

using cider::api::ArchSlice;
using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::api::ReserveBatchResult;
using cider::api::ReserveRequest;
using cider::api::RollbackReport;
using cider::api::SparseRegion;
using cider::api::VmError;
using cider::api::VmStatus;
using cider::cache::DscCacheFacts;
using cider::cache::DscError;
using cider::cache::DscMapReport;
using cider::cache::DscMappingPlan;
using cider::cache::DscSharedCache;
using cider::cache::DscStatus;
using cider::cache::Uuid;
using cider::host::linuxvm::FileMapBatchRequest;
using cider::host::linuxvm::FileMapBatchResult;
using cider::host::linuxvm::FileMapRequest;
using cider::host::linuxvm::GuestMemory;

int g_checks = 0;
int g_failures = 0;

#define REQUIRE(cond)                                                       \
  do {                                                                      \
    ++g_checks;                                                             \
    if (!(cond)) {                                                          \
      ++g_failures;                                                         \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
      return false;                                                         \
    }                                                                       \
  } while (0)

#define REQUIRE_STATUS(expr, expected)                                      \
  do {                                                                      \
    ++g_checks;                                                             \
    const DscStatus status_ = (expr);                                       \
    if (status_ != (expected)) {                                            \
      ++g_failures;                                                         \
      std::fprintf(stderr, "FAIL %s:%d: %s status=%s expected=%s\n",        \
                   __FILE__, __LINE__, #expr,                               \
                   cider::cache::status_name(status_),                      \
                   cider::cache::status_name(expected));                    \
      return false;                                                         \
    }                                                                       \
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
          base / ("cider_d2_cache_map_test_" + std::to_string(stamp) + "_" +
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

std::vector<uint8_t> read_bytes(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return {};
  }
  return std::vector<uint8_t>(std::istreambuf_iterator<char>(in),
                              std::istreambuf_iterator<char>());
}

std::vector<uint8_t> make_payload(uint8_t seed, std::size_t length) {
  std::vector<uint8_t> out(length);
  for (std::size_t i = 0; i < length; ++i) {
    out[i] = static_cast<uint8_t>((seed + i * 29u) & 0xffu);
  }
  return out;
}

bool page_in_proc_maps(uint64_t addr, std::string* perms_out = nullptr) {
  const uint64_t page = addr & ~(kPage - 1);
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return false;
  }
  bool found = false;
  char line[512];
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long map_start = 0;
    unsigned long long map_end = 0;
    char perms[8] = {};
    if (std::sscanf(line, "%llx-%llx %4s", &map_start, &map_end, perms) != 3) {
      continue;
    }
    if (map_start <= page && map_end >= page + kPage) {
      found = true;
      if (perms_out != nullptr) {
        *perms_out = perms;
      }
      break;
    }
  }
  std::fclose(maps);
  return found;
}

bool range_unmapped(uint64_t start, uint64_t end) {
  for (uint64_t addr = start; addr < end; addr += kPage) {
    if (page_in_proc_maps(addr)) {
      return false;
    }
  }
  return true;
}

bool check_guest_bytes(GuestMemory& memory, uint64_t guest_addr,
                       const std::vector<uint8_t>& expected) {
  std::vector<uint8_t> actual(expected.size());
  VmError err{};
  if (memory.copy_in(actual.data(), guest_addr, actual.size(), err) !=
      VmStatus::ok) {
    return false;
  }
  return actual == expected;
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

struct FileSpec {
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
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> payloads;
  uint64_t min_size = 0x1000;
};

std::vector<uint8_t> build_cache_file(const FileSpec& spec) {
  const bool has_mappings = !spec.mappings.empty();
  const bool has_slides = !spec.slide_mappings.empty();
  const bool has_subcaches = !spec.subcaches.empty();

  uint64_t required = std::max<uint64_t>(kHeaderSize, spec.min_size);
  if (has_mappings) {
    required = std::max<uint64_t>(
        required, static_cast<uint64_t>(kMappingTableOffset) +
                      spec.mappings.size() * kMappingInfoSize);
  }
  if (has_slides) {
    required = std::max<uint64_t>(
        required, static_cast<uint64_t>(kSlideTableOffset) +
                      spec.slide_mappings.size() * kSlideInfoSize);
  }
  if (has_subcaches) {
    required = std::max<uint64_t>(
        required, static_cast<uint64_t>(kSubcacheTableOffset) +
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
  for (const auto& payload : spec.payloads) {
    required = std::max<uint64_t>(required,
                                  payload.first + payload.second.size());
  }

  std::vector<uint8_t> buf(static_cast<std::size_t>(required), 0);
  for (const auto& payload : spec.payloads) {
    put_bytes(buf, static_cast<std::size_t>(payload.first),
              payload.second.data(), payload.second.size());
  }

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
    const std::size_t suffix_len =
        std::min<std::size_t>(s.suffix.size(), 32);
    put_bytes(buf, off + 24, s.suffix.data(), suffix_len);
  }
  return buf;
}

// Standard dual-file fixture: main cache (2 segments via mappingAndSlide)
// plus .01 subcache (1 segment via plain mapping table).
struct DualFixture {
  Uuid main_uuid = make_uuid(0x11);
  Uuid sub_uuid = make_uuid(0x22);
  std::vector<uint8_t> payload_main0;
  std::vector<uint8_t> payload_main1;
  std::vector<uint8_t> payload_sub;
  std::string main_path;
  std::string sub_path;
};

bool build_dual_fixture(TempDir& dir, uint64_t base, DualFixture& out) {
  if (dir.path.empty()) {
    return false;
  }
  out.main_path = dir.path + "/dyld_shared_cache_x86_64";
  out.sub_path = out.main_path + ".01";

  constexpr uint64_t kRegion = 0x20000;
  out.payload_main0 = make_payload(0x13, 0x2000);
  out.payload_main1 = make_payload(0x5b, 0x1000);
  out.payload_sub = make_payload(0x91, 0x2000);

  FileSpec main_spec;
  main_spec.magic = "dyld_v1  x86_64";
  main_spec.uuid = out.main_uuid;
  main_spec.shared_region_start = base;
  main_spec.shared_region_size = kRegion;
  main_spec.dyld_in_cache_mh = base + 0x1234;
  main_spec.dyld_in_cache_entry = base + 0x5678;
  main_spec.slide_mappings = {
      SlideMappingSpec{MappingSpec{base, 0x2000, 0x1000, 7, 5}, 0x6000, 0x100,
                       1},
      SlideMappingSpec{
          MappingSpec{base + 0x2000, 0x1000, 0x4000, 7, 3}, 0x6100, 0x80, 2},
  };
  main_spec.subcaches = {SubcacheSpec{out.sub_uuid, 0x10000, ".01"}};
  main_spec.payloads = {{0x1000, out.payload_main0},
                        {0x4000, out.payload_main1}};
  main_spec.min_size = 0x7000;

  FileSpec sub_spec;
  sub_spec.magic = "dyld_v1  x86_64";
  sub_spec.uuid = out.sub_uuid;
  sub_spec.shared_region_start = base;
  sub_spec.shared_region_size = kRegion;
  sub_spec.mappings = {
      MappingSpec{base + 0x10000, 0x2000, 0x1000, 7, 5}};
  sub_spec.payloads = {{0x1000, out.payload_sub}};
  sub_spec.min_size = 0x3000;

  if (!write_bytes(out.main_path, build_cache_file(main_spec))) {
    return false;
  }
  if (!write_bytes(out.sub_path, build_cache_file(sub_spec))) {
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Test 1: A4 real file mapping, PROT permissions, tail zero-fill.
// ---------------------------------------------------------------------------
bool test_a4_file_map_prot_and_zero_fill() {
  TempDir dir;
  REQUIRE(!dir.path.empty());
  const std::string data_path = dir.path + "/tail.bin";
  constexpr uint64_t kBase = 0x410000000000ull;

  std::vector<uint8_t> file_data(0x1800);
  for (std::size_t i = 0; i < file_data.size(); ++i) {
    file_data[i] = static_cast<uint8_t>(0x31u + (i % 0x40u));
  }
  REQUIRE(write_bytes(data_path, file_data));

  GuestMemory memory;
  FileMapBatchRequest batch{};
  batch.contract_version = cider::api::kVmContractVersion;
  batch.request_count = 2;

  // Segment 0: file size 0x1800, requested 0x3000 -> partial final page plus
  // a whole page past EOF must read as zeros.
  batch.requests[0].contract_version = cider::api::kVmContractVersion;
  batch.requests[0].protection =
      MemoryProtection::read | MemoryProtection::write;
  batch.requests[0].maximum_protection =
      static_cast<MemoryProtection>(cider::api::kAllProtectionBits);
  batch.requests[0].file_offset = 0;
  batch.requests[0].range = GuestRange{kBase, kBase + 0x3000};
  batch.requests[0].path = data_path;

  // Segment 1: file_offset 0x1000, 0x1000 bytes requested (0x800 real bytes
  // then zero tail), read|execute only.
  batch.requests[1].contract_version = cider::api::kVmContractVersion;
  batch.requests[1].protection =
      MemoryProtection::read | MemoryProtection::execute;
  batch.requests[1].maximum_protection =
      static_cast<MemoryProtection>(cider::api::kAllProtectionBits);
  batch.requests[1].file_offset = 0x1000;
  batch.requests[1].range = GuestRange{kBase + 0x4000, kBase + 0x5000};
  batch.requests[1].path = data_path;

  FileMapBatchResult result{};
  VmError vm_error{};
  REQUIRE(memory.map_file_batch(batch, result, vm_error) == VmStatus::ok);
  REQUIRE(result.mapped_count == 2);
  REQUIRE(result.rollback.attempted == 0);
  REQUIRE(memory.region_count() == 2);

  std::vector<uint8_t> expected(0x3000, 0);
  std::memcpy(expected.data(), file_data.data(), 0x1800);
  REQUIRE(check_guest_bytes(memory, kBase, expected));

  std::vector<uint8_t> expected_exec(0x1000, 0);
  std::memcpy(expected_exec.data(), file_data.data() + 0x1000, 0x800);
  REQUIRE(check_guest_bytes(memory, kBase + 0x4000, expected_exec));

  std::string perms;
  REQUIRE(page_in_proc_maps(kBase, &perms));
  REQUIRE(perms == "rw-p");
  REQUIRE(page_in_proc_maps(kBase + 0x2000, &perms));
  REQUIRE(perms == "rw-p");
  REQUIRE(page_in_proc_maps(kBase + 0x4000, &perms));
  REQUIRE(perms == "r-xp");

  // PROT_EXEC-only/read segment must reject guest writes.
  const uint8_t byte = 0xee;
  vm_error = {};
  REQUIRE(memory.copy_out(kBase + 0x4000, &byte, 1, vm_error) ==
          VmStatus::permission_denied);

  SparseRegion region{};
  REQUIRE(memory.find_region(kBase + 0x1234, region));
  REQUIRE(region.protection ==
          (MemoryProtection::read | MemoryProtection::write));
  REQUIRE(memory.find_region(kBase + 0x4000, region));
  REQUIRE(region.protection ==
          (MemoryProtection::read | MemoryProtection::execute));
  return true;
}

// ---------------------------------------------------------------------------
// Test 2: dual-file (main + .01) real cache page mapping and facts.
// ---------------------------------------------------------------------------
bool test_dual_file_real_mapping_and_facts() {
  TempDir dir;
  constexpr uint64_t kBase = 0x420000000000ull;
  DualFixture fixture;
  REQUIRE(build_dual_fixture(dir, kBase, fixture));

  GuestMemory memory;
  DscSharedCache cache{};
  DscMappingPlan plan{};
  DscError error{};
  REQUIRE_STATUS(cider::cache::load_shared_cache_plan(
                     fixture.main_path, cache, plan, &error),
                 DscStatus::ok);
  REQUIRE(cache.main.path == fixture.main_path);
  REQUIRE(cache.subcaches.size() == 1);
  REQUIRE(cache.subcaches[0].path == fixture.sub_path);
  REQUIRE(plan.entry_count == 3);

  DscCacheFacts facts{};
  DscMapReport report{};
  REQUIRE_STATUS(cider::cache::map_shared_cache_plan(plan, cache, memory,
                                                     facts, &report, &error),
                 DscStatus::ok);
  REQUIRE(facts.ready);
  REQUIRE(facts.contract_version == cider::cache::kDscMapperContractVersion);
  REQUIRE(facts.base_address == kBase);
  REQUIRE(facts.span_size == 0x12000);
  REQUIRE(facts.uuid == fixture.main_uuid);
  REQUIRE(facts.arch_slice == ArchSlice::x86_64);
  REQUIRE(facts.mapping_count == 3);
  REQUIRE(facts.main_mapping_count == 2);
  REQUIRE(facts.subcache_count == 1);
  REQUIRE(facts.shared_region_start == kBase);
  REQUIRE(facts.shared_region_size == 0x20000);
  REQUIRE(facts.dyld_in_cache_mh == kBase + 0x1234);
  REQUIRE(facts.dyld_in_cache_entry == kBase + 0x5678);
  REQUIRE(!facts.has_symbol_file_uuid);
  REQUIRE(report.mapped_count == 3);
  REQUIRE(report.vm_status == VmStatus::ok);
  REQUIRE(report.rollback.attempted == 0);
  REQUIRE(memory.region_count() == 3);

  // Content from both real files is readable at the mapped guest addresses.
  REQUIRE(check_guest_bytes(memory, kBase, fixture.payload_main0));
  REQUIRE(check_guest_bytes(memory, kBase + 0x2000, fixture.payload_main1));
  REQUIRE(check_guest_bytes(memory, kBase + 0x10000, fixture.payload_sub));

  // PROT permissions on host mappings (private file mappings).
  std::string perms;
  REQUIRE(page_in_proc_maps(kBase, &perms));
  REQUIRE(perms == "r-xp");
  REQUIRE(page_in_proc_maps(kBase + 0x2000, &perms));
  REQUIRE(perms == "rw-p");
  REQUIRE(page_in_proc_maps(kBase + 0x10000, &perms));
  REQUIRE(perms == "r-xp");

  // Read|execute segment rejects writes; read|write private segment accepts
  // writes without modifying the backing file.
  VmError vm_error{};
  const uint8_t probe = 0x42;
  REQUIRE(memory.copy_out(kBase, &probe, 1, vm_error) ==
          VmStatus::permission_denied);
  vm_error = {};
  REQUIRE(memory.copy_out(kBase + 0x2000, &probe, 1, vm_error) ==
          VmStatus::ok);
  uint8_t readback = 0;
  vm_error = {};
  REQUIRE(memory.copy_in(&readback, kBase + 0x2000, 1, vm_error) ==
          VmStatus::ok);
  REQUIRE(readback == probe);
  const std::vector<uint8_t> disk_main = read_bytes(fixture.main_path);
  REQUIRE(disk_main.size() >= 0x4001);
  REQUIRE(disk_main[0x4000] == fixture.payload_main1[0]);

  // Sparse regions carry both initial and maximum permissions.
  SparseRegion region{};
  REQUIRE(memory.find_region(kBase + 0x1ff0, region));
  REQUIRE(region.state == cider::api::RegionState::mapped);
  REQUIRE(region.protection ==
          (MemoryProtection::read | MemoryProtection::execute));
  REQUIRE(region.max_protection ==
          static_cast<MemoryProtection>(cider::api::kAllProtectionBits));
  REQUIRE(memory.find_region(kBase + 0x2000, region));
  REQUIRE(region.protection ==
          (MemoryProtection::read | MemoryProtection::write));
  REQUIRE(memory.find_region(kBase + 0x10000, region));
  REQUIRE(region.protection ==
          (MemoryProtection::read | MemoryProtection::execute));

  // Manual cleanup, then verify convenience API produces the same facts.
  for (uint32_t i = 0; i < plan.entry_count; ++i) {
    vm_error = {};
    REQUIRE(memory.unmap(plan.entries[i].range, vm_error) == VmStatus::ok);
  }
  REQUIRE(memory.region_count() == 0);
  REQUIRE(range_unmapped(kBase, kBase + 0x3000));
  REQUIRE(range_unmapped(kBase + 0x10000, kBase + 0x12000));

  GuestMemory memory2;
  DscCacheFacts facts2{};
  DscMapReport report2{};
  DscSharedCache cache2{};
  DscError error2{};
  REQUIRE_STATUS(cider::cache::load_and_map_shared_cache(
                     fixture.main_path, memory2, facts2, &report2, &cache2,
                     &error2),
                 DscStatus::ok);
  REQUIRE(facts2.ready);
  REQUIRE(facts2.base_address == facts.base_address);
  REQUIRE(facts2.span_size == facts.span_size);
  REQUIRE(facts2.uuid == facts.uuid);
  REQUIRE(facts2.mapping_count == facts.mapping_count);
  REQUIRE(report2.mapped_count == 3);
  REQUIRE(cache2.subcaches.size() == 1);
  REQUIRE(check_guest_bytes(memory2, kBase + 0x10000, fixture.payload_sub));
  return true;
}

// ---------------------------------------------------------------------------
// Test 3: wrong UUID rejected at load and at mapper validation, no residue.
// ---------------------------------------------------------------------------
bool test_wrong_uuid_rejected() {
  TempDir dir_bad;
  REQUIRE(!dir_bad.path.empty());
  constexpr uint64_t kBase = 0x430000000000ull;

  // Build main declaring sub_uuid_a, but write .01 with sub_uuid_b.
  const Uuid main_uuid = make_uuid(0x61);
  const Uuid sub_uuid_a = make_uuid(0x62);
  const Uuid sub_uuid_b = make_uuid(0x63);
  const std::string main_path = dir_bad.path + "/dyld_shared_cache_x86_64";
  const std::string sub_path = main_path + ".01";

  FileSpec main_spec;
  main_spec.uuid = main_uuid;
  main_spec.shared_region_start = kBase;
  main_spec.shared_region_size = 0x20000;
  main_spec.mappings = {MappingSpec{kBase, 0x1000, 0x1000, 7, 5}};
  main_spec.subcaches = {SubcacheSpec{sub_uuid_a, 0x10000, ".01"}};
  main_spec.payloads = {{0x1000, make_payload(0x01, 0x1000)}};
  main_spec.min_size = 0x2000;

  FileSpec sub_spec;
  sub_spec.uuid = sub_uuid_b;  // wrong UUID
  sub_spec.shared_region_start = kBase;
  sub_spec.shared_region_size = 0x20000;
  sub_spec.mappings = {
      MappingSpec{kBase + 0x10000, 0x1000, 0x1000, 7, 5}};
  sub_spec.payloads = {{0x1000, make_payload(0x02, 0x1000)}};
  sub_spec.min_size = 0x2000;

  REQUIRE(write_bytes(main_path, build_cache_file(main_spec)));
  REQUIRE(write_bytes(sub_path, build_cache_file(sub_spec)));

  DscSharedCache cache{};
  DscMappingPlan plan{};
  DscError error{};
  REQUIRE_STATUS(
      cider::cache::load_shared_cache_plan(main_path, cache, plan, &error),
      DscStatus::uuid_mismatch);
  REQUIRE(error.index == 0);

  GuestMemory memory;
  DscCacheFacts facts{};
  DscMapReport report{};
  DscError lm_error{};
  REQUIRE_STATUS(cider::cache::load_and_map_shared_cache(
                     main_path, memory, facts, &report, nullptr, &lm_error),
                 DscStatus::uuid_mismatch);
  REQUIRE(!facts.ready);
  REQUIRE(facts.base_address == 0);
  REQUIRE(memory.region_count() == 0);
  REQUIRE(range_unmapped(kBase, kBase + 0x20000));

  // Mapper rejects a plan whose main UUID was tampered even with a valid cache.
  TempDir dir_ok;
  constexpr uint64_t kBase2 = 0x430100000000ull;
  DualFixture fixture;
  REQUIRE(build_dual_fixture(dir_ok, kBase2, fixture));
  GuestMemory memory2;
  DscSharedCache cache2{};
  DscMappingPlan plan2{};
  DscError error2{};
  REQUIRE_STATUS(cider::cache::load_shared_cache_plan(
                     fixture.main_path, cache2, plan2, &error2),
                 DscStatus::ok);
  plan2.main_uuid[0] ^= 0xff;
  DscCacheFacts facts2{};
  DscMapReport report2{};
  DscError map_error{};
  REQUIRE_STATUS(cider::cache::map_shared_cache_plan(
                     plan2, cache2, memory2, facts2, &report2, &map_error),
                 DscStatus::uuid_mismatch);
  REQUIRE(!facts2.ready);
  REQUIRE(memory2.region_count() == 0);
  REQUIRE(report2.mapped_count == 0);
  REQUIRE(range_unmapped(kBase2, kBase2 + 0x12000));
  return true;
}

// ---------------------------------------------------------------------------
// Test 4: host sentinel conflict -> full rollback, zero residue, sentinel intact.
// ---------------------------------------------------------------------------
bool test_sentinel_conflict_full_rollback() {
  TempDir dir;
  constexpr uint64_t kBase = 0x440000000000ull;
  DualFixture fixture;
  REQUIRE(build_dual_fixture(dir, kBase, fixture));

  DscSharedCache cache{};
  DscMappingPlan plan{};
  DscError error{};
  REQUIRE_STATUS(cider::cache::load_shared_cache_plan(
                     fixture.main_path, cache, plan, &error),
                 DscStatus::ok);
  REQUIRE(plan.entry_count == 3);

  // Raw host sentinel page at the last planned segment (subcache .01).
  const uint64_t sentinel_addr = kBase + 0x10000;
  void* sentinel = ::mmap(reinterpret_cast<void*>(sentinel_addr), kPage,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                          -1, 0);
  REQUIRE(sentinel == reinterpret_cast<void*>(sentinel_addr));
  const uint8_t marker = 0xa5;
  std::memset(sentinel, marker, kPage);
  REQUIRE(page_in_proc_maps(sentinel_addr));

  GuestMemory memory;
  DscCacheFacts facts{};
  DscMapReport report{};
  DscError map_error{};
  REQUIRE_STATUS(cider::cache::map_shared_cache_plan(
                     plan, cache, memory, facts, &report, &map_error),
                 DscStatus::segment_overlap);
  REQUIRE(!facts.ready);
  REQUIRE(facts.base_address == 0);
  REQUIRE(facts.mapping_count == 0);
  REQUIRE(memory.region_count() == 0);
  REQUIRE(report.mapped_count == 0);
  REQUIRE(report.vm_status == VmStatus::address_conflict);
  REQUIRE(report.rollback.attempted == 2);
  REQUIRE(report.rollback.rolled_back == 2);
  REQUIRE(report.rollback.failed == 0);
  REQUIRE(map_error.index == 2);
  REQUIRE(map_error.size == 0x2000);
  REQUIRE(map_error.offset == sentinel_addr);

  // Previously mapped main-cache pages must have zero residue.
  REQUIRE(range_unmapped(kBase, kBase + 0x3000));
  // Sentinel page remains mapped and its contents untouched.
  std::string perms;
  REQUIRE(page_in_proc_maps(sentinel_addr, &perms));
  REQUIRE(perms == "rw-p");
  const uint8_t* raw = reinterpret_cast<const uint8_t*>(sentinel);
  for (uint64_t i = 0; i < kPage; ++i) {
    REQUIRE(raw[i] == marker);
  }
  REQUIRE(::munmap(sentinel, kPage) == 0);
  REQUIRE(range_unmapped(sentinel_addr, sentinel_addr + kPage));
  return true;
}

// ---------------------------------------------------------------------------
// Test 4b: sparse table overlap -> rollback earlier segments, keep sentinel.
// ---------------------------------------------------------------------------
bool test_sparse_overlap_full_rollback() {
  TempDir dir;
  constexpr uint64_t kBase = 0x470000000000ull;
  DualFixture fixture;
  REQUIRE(build_dual_fixture(dir, kBase, fixture));

  DscSharedCache cache{};
  DscMappingPlan plan{};
  DscError error{};
  REQUIRE_STATUS(cider::cache::load_shared_cache_plan(
                     fixture.main_path, cache, plan, &error),
                 DscStatus::ok);

  GuestMemory memory;
  ReserveRequest req{};
  req.contract_version = cider::api::kVmContractVersion;
  req.flags = cider::api::kReserveFlagFixedNoreplace;
  req.protection =
      MemoryProtection::read | MemoryProtection::write;
  req.alignment = static_cast<uint32_t>(kPage);
  req.range = GuestRange{kBase + 0x10000, kBase + 0x11000};
  cider::api::Reservation reservation{};
  VmError vm_error{};
  REQUIRE(memory.reserve_exact(req, reservation, vm_error) == VmStatus::ok);
  const uint8_t sentinel_byte = 0x5c;
  REQUIRE(memory.copy_out(kBase + 0x10000, &sentinel_byte, 1, vm_error) ==
          VmStatus::ok);

  DscCacheFacts facts{};
  DscMapReport report{};
  DscError map_error{};
  REQUIRE_STATUS(cider::cache::map_shared_cache_plan(
                     plan, cache, memory, facts, &report, &map_error),
                 DscStatus::segment_overlap);
  REQUIRE(!facts.ready);
  REQUIRE(report.vm_status == VmStatus::overlap);
  REQUIRE(report.rollback.attempted == 2);
  REQUIRE(report.rollback.rolled_back == 2);
  REQUIRE(report.rollback.failed == 0);
  // Only the pre-existing sentinel region remains.
  REQUIRE(memory.region_count() == 1);
  REQUIRE(range_unmapped(kBase, kBase + 0x3000));

  uint8_t readback = 0;
  REQUIRE(memory.copy_in(&readback, kBase + 0x10000, 1, vm_error) ==
          VmStatus::ok);
  REQUIRE(readback == sentinel_byte);
  REQUIRE(memory.unmap(GuestRange{kBase + 0x10000, kBase + 0x11000},
                       vm_error) == VmStatus::ok);
  REQUIRE(memory.region_count() == 0);
  return true;
}

// ---------------------------------------------------------------------------
// Test 5: I/O failure (missing subcache) -> full rollback, zero residue.
// ---------------------------------------------------------------------------
bool test_io_failure_full_rollback() {
  TempDir dir;
  constexpr uint64_t kBase = 0x450000000000ull;
  DualFixture fixture;
  REQUIRE(build_dual_fixture(dir, kBase, fixture));

  DscSharedCache cache{};
  DscMappingPlan plan{};
  DscError error{};
  REQUIRE_STATUS(cider::cache::load_shared_cache_plan(
                     fixture.main_path, cache, plan, &error),
                 DscStatus::ok);
  std::error_code ec;
  REQUIRE(std::filesystem::remove(fixture.sub_path, ec));
  REQUIRE(!ec);

  GuestMemory memory;
  DscCacheFacts facts{};
  DscMapReport report{};
  DscError map_error{};
  REQUIRE_STATUS(cider::cache::map_shared_cache_plan(
                     plan, cache, memory, facts, &report, &map_error),
                 DscStatus::io_error);
  REQUIRE(!facts.ready);
  REQUIRE(report.mapped_count == 0);
  REQUIRE(report.rollback.attempted == 2);
  REQUIRE(report.rollback.rolled_back == 2);
  REQUIRE(report.rollback.failed == 0);
  REQUIRE(memory.region_count() == 0);
  REQUIRE(range_unmapped(kBase, kBase + 0x3000));
  REQUIRE(range_unmapped(kBase + 0x10000, kBase + 0x12000));
  REQUIRE(map_error.index == 2);
  return true;
}

// ---------------------------------------------------------------------------
// Test 5b: real-style subcache header with sharedRegionStart != 0 and
// sharedRegionSize == 0 parses and maps; bounds/overflow checks stay intact.
// ---------------------------------------------------------------------------
bool test_subcache_zero_shared_region_size() {
  TempDir dir;
  REQUIRE(!dir.path.empty());
  constexpr uint64_t kBase = 0x480000000000ull;
  const Uuid main_uuid = make_uuid(0x81);
  const Uuid sub_uuid = make_uuid(0x82);
  const std::string main_path = dir.path + "/dyld_shared_cache_x86_64";
  const std::string sub_path = main_path + ".01";

  // Main cache declares the full shared region; subcache mirrors Apple's
  // cache_builder by writing sharedRegionStart = subCacheVMAddress and
  // sharedRegionSize = 0.
  FileSpec main_spec;
  main_spec.uuid = main_uuid;
  main_spec.shared_region_start = kBase;
  main_spec.shared_region_size = 0x20000;
  main_spec.mappings = {MappingSpec{kBase, 0x1000, 0x1000, 7, 5}};
  main_spec.subcaches = {SubcacheSpec{sub_uuid, 0x10000, ".01"}};
  main_spec.payloads = {{0x1000, make_payload(0x05, 0x1000)}};
  main_spec.min_size = 0x2000;

  FileSpec sub_spec;
  sub_spec.uuid = sub_uuid;
  sub_spec.shared_region_start = kBase + 0x10000;
  sub_spec.shared_region_size = 0;
  sub_spec.mappings = {
      MappingSpec{kBase + 0x10000, 0x1000, 0x1000, 7, 5}};
  sub_spec.payloads = {{0x1000, make_payload(0x06, 0x1000)}};
  sub_spec.min_size = 0x2000;

  REQUIRE(write_bytes(main_path, build_cache_file(main_spec)));
  REQUIRE(write_bytes(sub_path, build_cache_file(sub_spec)));

  // Direct parse of the subcache accepts the zero shared-region size.
  cider::cache::DscCacheFile parsed_sub{};
  DscError parse_error{};
  REQUIRE_STATUS(cider::cache::parse_cache_file(sub_path, parsed_sub,
                                                &parse_error),
                 DscStatus::ok);
  REQUIRE(parsed_sub.header.shared_region_start == kBase + 0x10000);
  REQUIRE(parsed_sub.header.shared_region_size == 0);
  REQUIRE(parsed_sub.mappings.size() == 1);

  DscSharedCache cache{};
  DscMappingPlan plan{};
  DscError error{};
  REQUIRE_STATUS(cider::cache::load_shared_cache_plan(main_path, cache, plan,
                                                      &error),
                 DscStatus::ok);
  REQUIRE(plan.entry_count == 2);
  REQUIRE(cache.subcaches.size() == 1);
  REQUIRE(cache.subcaches[0].header.shared_region_size == 0);

  GuestMemory memory;
  DscCacheFacts facts{};
  DscMapReport report{};
  DscError map_error{};
  REQUIRE_STATUS(cider::cache::map_shared_cache_plan(
                     plan, cache, memory, facts, &report, &map_error),
                 DscStatus::ok);
  REQUIRE(facts.ready);
  REQUIRE(facts.base_address == kBase);
  REQUIRE(facts.span_size == 0x11000);
  REQUIRE(facts.mapping_count == 2);
  REQUIRE(facts.subcache_count == 1);
  REQUIRE(report.mapped_count == 2);
  REQUIRE(check_guest_bytes(memory, kBase, make_payload(0x05, 0x1000)));
  REQUIRE(check_guest_bytes(memory, kBase + 0x10000,
                            make_payload(0x06, 0x1000)));

  // Main cache with sharedRegionSize == 0 is still rejected by the plan path.
  {
    FileSpec bad_main = main_spec;
    bad_main.uuid = make_uuid(0x83);
    bad_main.subcaches.clear();
    bad_main.shared_region_start = kBase;
    bad_main.shared_region_size = 0;
    const std::string bad_path = dir.path + "/main_zero_region";
    REQUIRE(write_bytes(bad_path, build_cache_file(bad_main)));
    DscSharedCache bad_cache{};
    DscError bad_error{};
    REQUIRE_STATUS(cider::cache::load_shared_cache(bad_path, bad_cache,
                                                   &bad_error),
                   DscStatus::address_violation);
  }

  // Retained validations with sharedRegionSize == 0 and nonzero start:
  // 47-bit upper bound, address overflow, alignment and file bounds.
  {
    FileSpec probe = sub_spec;
    probe.uuid = make_uuid(0x84);
    probe.min_size = 0x3000;
    probe.mappings = {MappingSpec{kBase + 0x10000, 0x1000, 0x1000, 7, 5}};
    probe.payloads = {{0x1000, make_payload(0x07, 0x2000)}};
    const std::vector<uint8_t> base_bytes = build_cache_file(probe);
    cider::cache::DscCacheFile parsed{};
    DscError err{};
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       base_bytes.data(), base_bytes.size(), parsed, &err),
                   DscStatus::ok);

    // 47-bit guest upper bound still enforced.
    std::vector<uint8_t> over_end = base_bytes;
    put_u64(over_end, kMappingTableOffset + 0, 0x7ffffffff000ull);
    put_u64(over_end, kMappingTableOffset + 8, 0x2000);
    put_u64(over_end, kMappingTableOffset + 16, 0x1000);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       over_end.data(), over_end.size(), parsed, &err),
                   DscStatus::address_violation);

    // 64-bit address overflow still enforced.
    std::vector<uint8_t> overflow = base_bytes;
    put_u64(overflow, kMappingTableOffset + 0, 0xfffffffffffff000ull);
    put_u64(overflow, kMappingTableOffset + 8, 0x2000);
    put_u64(overflow, kMappingTableOffset + 16, 0x1000);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       overflow.data(), overflow.size(), parsed, &err),
                   DscStatus::address_violation);

    // Misaligned vm address still rejected.
    std::vector<uint8_t> misaligned = base_bytes;
    put_u64(misaligned, kMappingTableOffset + 0, kBase + 0x10800);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       misaligned.data(), misaligned.size(), parsed, &err),
                   DscStatus::misaligned);

    // File bounds still enforced.
    std::vector<uint8_t> bad_file = base_bytes;
    put_u64(bad_file, kMappingTableOffset + 16, 0x100000);
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bad_file.data(), bad_file.size(), parsed, &err),
                   DscStatus::bounds_violation);
  }
  return true;
}

// ---------------------------------------------------------------------------
// Test 6: too many mappings rejected (header limit, plan limit, subcache limit).
// ---------------------------------------------------------------------------
bool test_too_many_mappings_rejected() {
  // Header mapping_count over kDscMaxMappings (4096).
  {
    FileSpec spec;
    spec.uuid = make_uuid(0x71);
    spec.shared_region_start = 0x460000000000ull;
    spec.shared_region_size = 0x10000;
    spec.mappings = {
        MappingSpec{0x460000000000ull, 0x1000, 0x1000, 7, 5}};
    spec.payloads = {{0x1000, make_payload(0x03, 0x1000)}};
    spec.min_size = 0x2000;
    std::vector<uint8_t> bytes = build_cache_file(spec);
    put_u32(bytes, cider::cache::kDscOffsetMappingCount,
            cider::cache::kDscMaxMappings + 1);
    cider::cache::DscCacheFile parsed{};
    DscError error{};
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), parsed, &error),
                   DscStatus::too_many_mappings);
  }

  // Header subcache count over kDscMaxSubcaches (64).
  {
    FileSpec spec;
    spec.uuid = make_uuid(0x72);
    spec.shared_region_start = 0x460000000000ull;
    spec.shared_region_size = 0x10000;
    spec.mappings = {
        MappingSpec{0x460000000000ull, 0x1000, 0x1000, 7, 5}};
    spec.payloads = {{0x1000, make_payload(0x04, 0x1000)}};
    spec.min_size = 0x2000;
    std::vector<uint8_t> bytes = build_cache_file(spec);
    put_u32(bytes, cider::cache::kDscOffsetSubcacheCount,
            cider::cache::kDscMaxSubcaches + 1);
    cider::cache::DscCacheFile parsed{};
    DscError error{};
    REQUIRE_STATUS(cider::cache::parse_cache_bytes(
                       bytes.data(), bytes.size(), parsed, &error),
                   DscStatus::invalid_subcache);
  }

  // Plan with entry_count over kDscMaxPlanEntries (A4 kMaxReserveBatch = 64).
  {
    DscMappingPlan plan{};
    plan.contract_version = cider::cache::kDscContractVersion;
    plan.arch_slice = ArchSlice::x86_64;
    plan.entry_count = cider::cache::kDscMaxPlanEntries + 1;
    DscError error{};
    REQUIRE_STATUS(cider::cache::validate_mapping_plan(plan, &error),
                   DscStatus::plan_too_large);

    GuestMemory memory;
    DscSharedCache cache{};
    cache.contract_version = cider::cache::kDscContractVersion;
    DscCacheFacts facts{};
    DscMapReport report{};
    DscError map_error{};
    REQUIRE_STATUS(cider::cache::map_shared_cache_plan(
                       plan, cache, memory, facts, &report, &map_error),
                   DscStatus::plan_too_large);
    REQUIRE(!facts.ready);
    REQUIRE(memory.region_count() == 0);
    REQUIRE(report.mapped_count == 0);
  }
  return true;
}

}  // namespace

int main() {
  struct Case {
    const char* name;
    bool (*fn)();
  };
  const Case cases[] = {
      {"a4_file_map_prot_and_zero_fill",
       &test_a4_file_map_prot_and_zero_fill},
      {"dual_file_real_mapping_and_facts",
       &test_dual_file_real_mapping_and_facts},
      {"wrong_uuid_rejected", &test_wrong_uuid_rejected},
      {"sentinel_conflict_full_rollback",
       &test_sentinel_conflict_full_rollback},
      {"sparse_overlap_full_rollback", &test_sparse_overlap_full_rollback},
      {"io_failure_full_rollback", &test_io_failure_full_rollback},
      {"subcache_zero_shared_region_size",
       &test_subcache_zero_shared_region_size},
      {"too_many_mappings_rejected", &test_too_many_mappings_rejected},
  };

  uint32_t failures_before = static_cast<uint32_t>(g_failures);
  for (const Case& c : cases) {
    const uint32_t before = static_cast<uint32_t>(g_failures);
    const bool ok = c.fn();
    if (ok && g_failures == static_cast<int>(before)) {
      std::printf("PASS %s\n", c.name);
    } else {
      std::printf("FAIL %s\n", c.name);
    }
  }

  std::printf("D2 cache-map tests: %d checks, %d failures\n", g_checks,
              g_failures);
  if (g_failures == static_cast<int>(failures_before)) {
    std::printf("ALL D2 CACHE-MAP TESTS PASSED\n");
  }
  return g_failures == 0 ? 0 : 1;
}
