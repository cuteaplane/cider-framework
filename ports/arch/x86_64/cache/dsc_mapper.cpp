// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D2 (cache-map): shared cache -> A4 real file page
// mapping adapter.

#include "dsc_mapper.h"

#include "host/linux/vm/layout.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace cider::cache {

using cider::api::ArchSlice;
using cider::api::GuestRange;
using cider::api::RollbackReport;
using cider::api::VmError;
using cider::api::VmStatus;
using cider::host::linuxvm::FileMapBatchRequest;
using cider::host::linuxvm::FileMapBatchResult;
using cider::host::linuxvm::FileMapRequest;
using cider::host::linuxvm::GuestMemory;

namespace {

constexpr uint64_t kPageSize = cider::api::kGuestPageSize;
constexpr uint64_t kPageMask = kPageSize - 1;

DscStatus set_error(DscError* error, DscStatus status, uint32_t index = 0,
                    uint64_t offset = 0, uint64_t size = 0) {
  if (error != nullptr) {
    error->status = status;
    error->index = index;
    error->offset = offset;
    error->size = size;
  }
  return status;
}

DscStatus map_vm_status(VmStatus status) {
  switch (status) {
    case VmStatus::ok:
      return DscStatus::ok;
    case VmStatus::invalid_argument:
      return DscStatus::invalid_argument;
    case VmStatus::misaligned:
      return DscStatus::misaligned;
    case VmStatus::overflow:
      return DscStatus::address_violation;
    case VmStatus::overlap:
      return DscStatus::segment_overlap;
    case VmStatus::address_conflict:
      return DscStatus::segment_overlap;
    case VmStatus::not_reserved:
    case VmStatus::unmapped:
      return DscStatus::invalid_mapping;
    case VmStatus::permission_denied:
    case VmStatus::out_of_memory:
    case VmStatus::host_error:
    case VmStatus::rollback_failed:
      return DscStatus::io_error;
  }
  return DscStatus::io_error;
}

// Resolve the on-disk path and size for a plan entry's source_index.
DscStatus resolve_source(const DscSharedCache& cache, uint32_t source_index,
                         const std::string& entry_suffix,
                         const std::string*& out_path,
                         uint64_t& out_file_size, uint32_t entry_index,
                         DscError* error) {
  if (source_index == 0) {
    if (!entry_suffix.empty()) {
      return set_error(error, DscStatus::invalid_mapping, entry_index, 0,
                       entry_suffix.size());
    }
    if (cache.main.path.empty()) {
      return set_error(error, DscStatus::file_not_found, entry_index, 0, 0);
    }
    out_path = &cache.main.path;
    out_file_size = cache.main.file_size;
    return DscStatus::ok;
  }

  const uint32_t sub_index = source_index - 1;
  if (sub_index >= cache.subcaches.size()) {
    return set_error(error, DscStatus::invalid_subcache, entry_index,
                     source_index, 0);
  }
  const DscSubcache& sub = cache.subcaches[sub_index];
  if (!sub.loaded) {
    return set_error(error, DscStatus::invalid_subcache, entry_index, 0, 0);
  }
  if (sub.header.uuid != sub.entry.uuid) {
    return set_error(error, DscStatus::uuid_mismatch, entry_index, 0, 0);
  }
  if (entry_suffix != sub.entry.file_suffix) {
    return set_error(error, DscStatus::invalid_subcache, entry_index,
                     entry_suffix.size(), sub.entry.file_suffix.size());
  }
  if (sub.path.empty()) {
    return set_error(error, DscStatus::file_not_found, entry_index, 0, 0);
  }
  out_path = &sub.path;
  out_file_size = sub.file_size;
  return DscStatus::ok;
}

}  // namespace

DscStatus build_file_map_request(const DscMappingPlan& plan,
                                 const DscSharedCache& cache,
                                 FileMapBatchRequest& out, DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out = {};

  DscStatus status = validate_mapping_plan(plan, error);
  if (status != DscStatus::ok) {
    return status;
  }
  if (cache.contract_version != kDscContractVersion) {
    return set_error(error, DscStatus::invalid_argument, 0,
                     cache.contract_version, 0);
  }

  const DscHeader& main_header = cache.main.header;
  if (main_header.arch_slice != plan.arch_slice) {
    return set_error(error, DscStatus::unsupported_arch, 0,
                     static_cast<uint64_t>(main_header.arch_slice), 0);
  }
  if (main_header.uuid != plan.main_uuid) {
    return set_error(error, DscStatus::uuid_mismatch, 0, 0, 0);
  }

  // Validate every loaded subcache's identity and architecture up front so a
  // bad UUID/arch can never reach the host mapping layer.
  for (std::size_t i = 0; i < cache.subcaches.size(); ++i) {
    const DscSubcache& sub = cache.subcaches[i];
    const uint32_t sub_index = static_cast<uint32_t>(i + 1);
    if (!sub.loaded) {
      return set_error(error, DscStatus::invalid_subcache, sub_index, 0, 0);
    }
    if (sub.header.arch_slice != main_header.arch_slice) {
      return set_error(error, DscStatus::invalid_subcache, sub_index,
                       static_cast<uint64_t>(sub.header.arch_slice), 0);
    }
    if (sub.header.uuid != sub.entry.uuid) {
      return set_error(error, DscStatus::uuid_mismatch, sub_index, 0, 0);
    }
    if (sub.path.empty()) {
      return set_error(error, DscStatus::file_not_found, sub_index, 0, 0);
    }
    // When the main header declares this subcache suffix, the declared UUID
    // must match the subcache file header as well.
    for (const DscSubcacheEntry& declared : cache.main.subcache_entries) {
      if (declared.file_suffix == sub.entry.file_suffix &&
          declared.uuid != sub.header.uuid) {
        return set_error(error, DscStatus::uuid_mismatch, sub_index, 0, 0);
      }
    }
  }

  out.contract_version = cider::api::kVmContractVersion;
  out.request_count = plan.entry_count;
  for (uint32_t i = 0; i < plan.entry_count; ++i) {
    const DscMappingPlanEntry& entry = plan.entries[i];
    const std::string* path = nullptr;
    uint64_t file_size = 0;
    status = resolve_source(cache, entry.source_index, entry.file_suffix, path,
                            file_size, i, error);
    if (status != DscStatus::ok) {
      return status;
    }

    if (entry.range.start >= entry.range.end) {
      return set_error(error, DscStatus::invalid_mapping, i,
                       entry.range.start, entry.range.size());
    }
    if (entry.file_size != entry.range.size()) {
      return set_error(error, DscStatus::invalid_mapping, i,
                       entry.file_offset, entry.file_size);
    }
    if ((entry.file_offset & kPageMask) != 0) {
      return set_error(error, DscStatus::misaligned, i, entry.file_offset,
                       entry.file_size);
    }
    if (entry.file_offset > file_size ||
        entry.file_size > file_size - entry.file_offset) {
      return set_error(error, DscStatus::bounds_violation, i,
                       entry.file_offset, entry.file_size);
    }

    FileMapRequest& request = out.requests[i];
    request = {};
    request.contract_version = cider::api::kVmContractVersion;
    request.protection = entry.initial_protection;
    request.maximum_protection = entry.maximum_protection;
    request.file_offset = entry.file_offset;
    request.range = entry.range;
    request.path = *path;
  }
  return DscStatus::ok;
}

DscStatus map_shared_cache_plan(const DscMappingPlan& plan,
                                const DscSharedCache& cache,
                                GuestMemory& memory, DscCacheFacts& out_facts,
                                DscMapReport* out_report, DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out_facts = {};
  out_facts.contract_version = kDscMapperContractVersion;
  out_facts.ready = false;
  if (out_report != nullptr) {
    *out_report = {};
    out_report->contract_version = kDscMapperContractVersion;
  }

  FileMapBatchRequest batch{};
  DscError local_error{};
  DscStatus status = build_file_map_request(plan, cache, batch, &local_error);
  if (status != DscStatus::ok) {
    if (error != nullptr) {
      *error = local_error;
    }
    if (out_report != nullptr) {
      out_report->vm_status = VmStatus::invalid_argument;
    }
    return status;
  }

  FileMapBatchResult batch_result{};
  VmError vm_error{};
  const VmStatus vm_status = memory.map_file_batch(batch, batch_result, vm_error);
  if (out_report != nullptr) {
    out_report->mapped_count = batch_result.mapped_count;
    out_report->vm_status = vm_error.status;
    out_report->host_errno = vm_error.host_errno;
    out_report->rollback = batch_result.rollback;
    if (out_report->rollback.attempted == 0 &&
        vm_error.rollback.attempted != 0) {
      out_report->rollback = vm_error.rollback;
    }
  }
  if (vm_status != VmStatus::ok) {
    const DscStatus mapped_status = map_vm_status(vm_status);
    uint32_t failing_index = 0;
    for (uint32_t i = 0; i < plan.entry_count; ++i) {
      if (vm_error.failing_start >= plan.entries[i].range.start &&
          vm_error.failing_start < plan.entries[i].range.end) {
        failing_index = i;
        break;
      }
    }
    return set_error(error, mapped_status, failing_index,
                     vm_error.failing_start, vm_error.failing_size);
  }

  // Complete success: derive read-only facts from the validated plan/cache.
  uint64_t min_start = std::numeric_limits<uint64_t>::max();
  uint64_t max_end = 0;
  uint32_t main_count = 0;
  for (uint32_t i = 0; i < plan.entry_count; ++i) {
    const DscMappingPlanEntry& entry = plan.entries[i];
    min_start = std::min(min_start, entry.range.start);
    max_end = std::max(max_end, entry.range.end);
    if (entry.source_index == 0) {
      ++main_count;
    }
  }

  out_facts.contract_version = kDscMapperContractVersion;
  out_facts.base_address = min_start;
  out_facts.span_size = max_end - min_start;
  out_facts.uuid = cache.main.header.uuid;
  out_facts.symbol_file_uuid = cache.main.header.symbol_file_uuid;
  out_facts.arch_slice = plan.arch_slice;
  out_facts.mapping_count = plan.entry_count;
  out_facts.main_mapping_count = main_count;
  out_facts.subcache_count =
      static_cast<uint32_t>(cache.subcaches.size());
  out_facts.shared_region_start = plan.shared_region_start;
  out_facts.shared_region_size = plan.shared_region_size;
  out_facts.dyld_in_cache_mh = cache.main.header.dyld_in_cache_mh;
  out_facts.dyld_in_cache_entry = cache.main.header.dyld_in_cache_entry;
  out_facts.has_symbol_file_uuid = cache.main.header.has_symbol_file_uuid;
  out_facts.ready = true;
  return DscStatus::ok;
}

DscStatus load_and_map_shared_cache(const std::string& main_path,
                                    GuestMemory& memory,
                                    DscCacheFacts& out_facts,
                                    DscMapReport* out_report,
                                    DscSharedCache* out_cache,
                                    DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out_facts = {};
  out_facts.contract_version = kDscMapperContractVersion;
  out_facts.ready = false;
  if (out_cache != nullptr) {
    *out_cache = {};
  }
  if (out_report != nullptr) {
    *out_report = {};
    out_report->contract_version = kDscMapperContractVersion;
  }

  DscSharedCache cache{};
  DscMappingPlan plan{};
  DscError local_error{};
  DscStatus status =
      load_shared_cache_plan(main_path, cache, plan, &local_error);
  if (status != DscStatus::ok) {
    if (error != nullptr) {
      *error = local_error;
    }
    if (out_report != nullptr) {
      out_report->vm_status = VmStatus::invalid_argument;
    }
    return status;
  }

  status = map_shared_cache_plan(plan, cache, memory, out_facts, out_report,
                                 error);
  if (status == DscStatus::ok && out_cache != nullptr) {
    *out_cache = std::move(cache);
  }
  if (status != DscStatus::ok) {
    out_facts = {};
    out_facts.contract_version = kDscMapperContractVersion;
    out_facts.ready = false;
  }
  return status;
}

}  // namespace cider::cache
