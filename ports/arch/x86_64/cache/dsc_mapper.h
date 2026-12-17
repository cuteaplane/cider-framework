// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D2 (cache-map): maps a validated dyld shared cache
// mapping plan onto real file pages inside the A4 sparse guest memory manager.
//
// Main cache and every subcache (.01, .02, ..., and declared companions) are
// mapped through GuestMemory::map_file_batch with MAP_PRIVATE |
// MAP_FIXED_NOREPLACE, initial PROT permissions, 4 KiB alignment and zero-fill
// past file EOF. Any conflict or I/O failure rolls back every segment already
// mapped. On complete success the read-only DscCacheFacts reports the cache
// base address, span, UUID, mapped segment count and ready flag.

#pragma once

#include <cstdint>
#include <string>

#include "arch/x86_64/cache/dsc_parser.h"

namespace cider::host::linuxvm {
class GuestMemory;
struct FileMapBatchRequest;
}  // namespace cider::host::linuxvm

namespace cider::cache {

inline constexpr uint32_t kDscMapperContractVersion = 1;

// Read-only facts describing a completely mapped shared cache. `ready` is true
// only after every segment in the plan was mapped and retained by A4.
struct DscCacheFacts {
  static constexpr uint32_t kVersion = kDscMapperContractVersion;

  uint32_t contract_version = kDscMapperContractVersion;
  // Lowest mapped guest address across the plan (shared cache base).
  uint64_t base_address = 0;
  // Highest mapped end minus base_address (total mapped span).
  uint64_t span_size = 0;
  Uuid uuid{};
  Uuid symbol_file_uuid{};
  cider::api::ArchSlice arch_slice = cider::api::ArchSlice::unknown;
  // Total mapped segments (main cache + all subcache segments).
  uint32_t mapping_count = 0;
  uint32_t main_mapping_count = 0;
  uint32_t subcache_count = 0;
  uint64_t shared_region_start = 0;
  uint64_t shared_region_size = 0;
  uint64_t dyld_in_cache_mh = 0;
  uint64_t dyld_in_cache_entry = 0;
  bool has_symbol_file_uuid = false;
  bool ready = false;
};

// Detailed mapper result (including A4 rollback report) for diagnostics and
// tests.
struct DscMapReport {
  static constexpr uint32_t kVersion = kDscMapperContractVersion;

  uint32_t contract_version = kDscMapperContractVersion;
  uint32_t mapped_count = 0;
  cider::api::VmStatus vm_status = cider::api::VmStatus::ok;
  int32_t host_errno = 0;
  cider::api::RollbackReport rollback{};
};

// Validate plan/cache agreement (UUIDs, subcaches, file bounds, offsets) and
// convert every plan entry into an A4 FileMapRequest.
DscStatus build_file_map_request(
    const DscMappingPlan& plan, const DscSharedCache& cache,
    cider::host::linuxvm::FileMapBatchRequest& out,
    DscError* error = nullptr);

// Map the plan into `memory` atomically. On success out_facts describes the
// fully ready cache; on any failure no segment from this call remains mapped
// and out_facts.ready is false.
DscStatus map_shared_cache_plan(
    const DscMappingPlan& plan, const DscSharedCache& cache,
    cider::host::linuxvm::GuestMemory& memory, DscCacheFacts& out_facts,
    DscMapReport* out_report = nullptr, DscError* error = nullptr);

// Convenience: load main + all declared subcaches, build the sparse plan and
// map it into `memory`.
DscStatus load_and_map_shared_cache(
    const std::string& main_path, cider::host::linuxvm::GuestMemory& memory,
    DscCacheFacts& out_facts, DscMapReport* out_report = nullptr,
    DscSharedCache* out_cache = nullptr, DscError* error = nullptr);

}  // namespace cider::cache
