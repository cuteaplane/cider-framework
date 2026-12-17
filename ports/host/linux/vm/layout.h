// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: Linux x86_64 sparse guest virtual memory manager.
//
// All guest ranges are half-open [start, end) and page aligned to 4096 bytes.
// The address space is tracked as a sparse interval map; no linear bitmap is
// ever allocated. Backing mappings are placed 1:1 with MAP_FIXED_NOREPLACE so
// existing host mappings are never overwritten, and failed batches roll back
// every mapping they created.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>

#include "api/vm.h"

namespace cider::host::linuxvm {

// Guest x86_64 user address space covered by the manager: [0, 1 << 47).
inline constexpr uint64_t kGuestAddressSpaceEnd = uint64_t{1} << 47;

// One file-backed page mapping request for map_file_batch().
//
// The mapping is placed exactly at `range` using
// MAP_PRIVATE | MAP_FIXED_NOREPLACE, with `protection` as the initial host
// protection and `maximum_protection` recorded in the sparse region table.
// [file_offset, file_offset + range.size()) is backed by the real file pages;
// any tail past the file's current EOF (including a partial final page or
// whole pages past EOF) is zero-filled. `file_offset` must be 4 KiB aligned.
struct FileMapRequest {
  static constexpr uint32_t kVersion = api::kVmContractVersion;

  uint32_t contract_version = api::kVmContractVersion;
  api::MemoryProtection protection = api::MemoryProtection::read;
  api::MemoryProtection maximum_protection =
      static_cast<api::MemoryProtection>(api::kAllProtectionBits);
  uint64_t file_offset = 0;
  api::GuestRange range{};
  std::string path{};
};

struct FileMapBatchRequest {
  static constexpr uint32_t kVersion = api::kVmContractVersion;
  static constexpr uint32_t kMaxRequests = api::kMaxReserveBatch;

  uint32_t contract_version = api::kVmContractVersion;
  uint32_t request_count = 0;
  std::array<FileMapRequest, api::kMaxReserveBatch> requests{};
};

struct FileMapBatchResult {
  static constexpr uint32_t kVersion = api::kVmContractVersion;

  uint32_t contract_version = api::kVmContractVersion;
  uint32_t mapped_count = 0;
  api::RollbackReport rollback{};
};

// Sparse x86_64 guest memory manager backed by Linux 4 KiB pages.
//
// Satisfies cider::api::GuestMemory. All public methods are thread safe; the
// sparse interval table is protected by a mutex.
class GuestMemory {
 public:
  GuestMemory() = default;
  ~GuestMemory();

  GuestMemory(const GuestMemory&) = delete;
  GuestMemory& operator=(const GuestMemory&) = delete;
  GuestMemory(GuestMemory&&) = delete;
  GuestMemory& operator=(GuestMemory&&) = delete;

  api::VmStatus reserve_exact(const api::ReserveRequest& request,
                              api::Reservation& reservation,
                              api::VmError& error);

  api::VmStatus reserve_batch(const api::ReserveBatchRequest& request,
                              api::ReserveBatchResult& result,
                              api::VmError& error);

  // Atomically map real file pages into the guest sparse table using
  // MAP_PRIVATE | MAP_FIXED_NOREPLACE. On any validation error, I/O failure,
  // sparse overlap, or host mapping conflict, every segment already mapped by
  // this batch is unmapped and removed from the table; pre-existing host or
  // guest mappings are never modified.
  api::VmStatus map_file_batch(const FileMapBatchRequest& request,
                               FileMapBatchResult& result,
                               api::VmError& error);

  api::VmStatus protect(const api::GuestRange& range,
                        api::MemoryProtection protection,
                        api::VmError& error);

  api::VmStatus unmap(const api::GuestRange& range, api::VmError& error);

  bool find_region(uint64_t guest_address,
                   api::SparseRegion& region) const;

  api::VmStatus copy_in(void* host_dst, uint64_t guest_address,
                        std::size_t length, api::VmError& error);

  api::VmStatus copy_out(uint64_t guest_address, const void* host_src,
                         std::size_t length, api::VmError& error);

  // Diagnostic helpers (not part of the api::GuestMemory contract).
  std::size_t region_count() const;

 private:
  api::VmStatus validate_reserve_request(const api::ReserveRequest& request,
                                         api::VmError& error) const;
  api::VmStatus validate_page_range(const api::GuestRange& range,
                                    api::VmError& error) const;
  api::VmStatus reserve_one_locked(const api::ReserveRequest& request,
                                   api::Reservation& reservation,
                                   api::VmError& error);
  bool overlaps_locked(const api::GuestRange& range,
                       api::GuestRange& conflict) const;
  bool find_region_locked(uint64_t guest_address,
                          api::SparseRegion& region) const;
  bool range_is_mapped_locked(const api::GuestRange& range,
                              api::VmStatus& missing_status) const;
  api::VmStatus copy_check_locked(uint64_t guest_address,
                                  std::size_t length,
                                  api::MemoryProtection required,
                                  api::VmError& error) const;

  void split_region_at_locked(uint64_t address);
  void erase_range_locked(const api::GuestRange& range);
  void erase_region_by_id_locked(uint32_t region_id);
  uint32_t allocate_region_id_locked();

  static int host_protection(api::MemoryProtection protection);
  static api::VmStatus status_from_errno(int host_errno);

  mutable std::mutex mutex_;
  std::map<uint64_t, api::SparseRegion> regions_;
  uint32_t next_region_id_ = 1;
};

static_assert(api::GuestMemory<GuestMemory>,
              "GuestMemory must satisfy cider::api::GuestMemory");

}  // namespace cider::host::linuxvm
