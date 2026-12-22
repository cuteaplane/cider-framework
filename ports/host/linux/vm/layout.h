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
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "api/vm.h"

namespace cider::host::linuxvm {

// Side metadata associated with a sparse region (not part of the fixed
// cider::api::SparseRegion wire layout). Used by the upstream-kernel memory
// adapter to answer mapping queries that need the backing path/offset and
// shared flag without consulting /proc/self/maps for guest-owned ranges.
struct MappingMeta {
  std::string path{};
  uint64_t file_offset = 0;
  bool shared = false;
};

struct RegionView {
  api::SparseRegion region{};
  MappingMeta meta{};
};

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

  // Extended sparse-ledger queries and managed mapping operations used by the
  // upstream-kernel memory adapter. All ranges are half-open [start, end) and
  // page aligned to 4096 bytes.
  bool find_region_at_or_after(uint64_t guest_address,
                               RegionView& region) const;
  std::vector<RegionView> snapshot() const;
  uint64_t owned_bytes() const;

  // Fast ledger queries used by the hot upstream idroid::vm paths. Unlike
  // snapshot(), these never copy the whole region table or its path strings.
  bool overlaps(uint64_t start, uint64_t end) const;
  bool fully_covered(
      uint64_t start, uint64_t end,
      api::MemoryProtection* common_protection = nullptr) const;
  bool find_covering(uint64_t start, uint64_t end, RegionView& region) const;
  bool collect_overlapping(uint64_t start, uint64_t end,
                           std::vector<RegionView>& out) const;
  bool find_gap(uint64_t lo, uint64_t hi, uint64_t alignment, uint64_t length,
                uint64_t& out) const;

  // Signal-handler-safe, allocation-free check of whether the 4 KiB guest
  // page containing guest_address is owned by a ledger region (mapped or
  // reserved). Readers traverse an atomic radix bitmap; writers mutate it
  // under mutex_. A concurrent map/unmap may be observed either way.
  bool page_owned_unlocked(uint64_t guest_address) const noexcept;

  // Maps [range.start, range.end) with a host mapping exactly at that address.
  // `host_flags` is a Linux mmap flag set (MAP_SHARED/MAP_PRIVATE and
  // MAP_ANONYMOUS as appropriate); MAP_FIXED placement policy is controlled by
  // `replace`:
  //   kNever        - range must have no sparse overlap and no host mapping.
  //   kOwned        - range must be fully covered by existing sparse regions;
  //                   only those ledger-owned mappings are replaced.
  //   kOwnedOrFree  - full ledger coverage is replaced, an untouched hole with
  //                   no host mapping may be populated, and mixed/partial or
  //                   unowned host mappings are rejected without modification.
  enum class MapReplace : uint8_t { kNever = 0, kOwned = 1, kOwnedOrFree = 2 };
  api::VmStatus map_host_range(const api::GuestRange& range,
                               api::MemoryProtection protection,
                               api::MemoryProtection maximum_protection,
                               int host_flags, int fd, uint64_t file_offset,
                               const char* path, bool shared, MapReplace replace,
                               api::VmError& error);

  // Moves an existing host staging mapping at src_address to dst.start with
  // MREMAP_FIXED, under the same ownership rules as kOwnedOrFree.
  api::VmStatus move_into_range(const api::GuestRange& dst,
                                uint64_t src_address,
                                api::MemoryProtection protection,
                                const char* path, uint64_t file_offset,
                                bool shared, api::VmError& error);

  // Unmaps ledger-owned portions of range. With require_full, every page must
  // be covered by mapped sparse regions (atomic, same semantics as unmap()).
  api::VmStatus unmap_owned_range(const api::GuestRange& range,
                                  bool require_full, api::VmError& error);

  // Updates only the sparse ledger (no host syscalls): replaces the metadata
  // of [range.start, range.end) with one mapped/reserved region.
  api::VmStatus upsert_ledger_range(const api::GuestRange& range,
                                    api::RegionState state,
                                    api::MemoryProtection protection,
                                    api::MemoryProtection maximum_protection,
                                    const char* path, uint64_t file_offset,
                                    bool shared, api::VmError& error);

  // Removes queued sparse entries overlapping range without touching host
  // mappings (mark-free semantics).
  api::VmStatus clear_ledger_range(const api::GuestRange& range,
                                   api::VmError& error);

  // Unmaps every mapped sparse region.
  void clear_all();

  // Unmaps/removes every mapped region outside the sorted `kept` ranges.
  void clear_except(const std::vector<api::GuestRange>& kept);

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
  void erase_region_at_locked(uint64_t start);
  void set_page_bits_locked(uint64_t start, uint64_t end, bool set);
  void clear_all_page_bits_locked();
  void release_page_bitmap_locked();
  uint32_t allocate_region_id_locked();
  bool range_fully_covered_locked(const api::GuestRange& range,
                                  api::MemoryProtection* common_protection) const;
  bool host_maps_conflict(const api::GuestRange& range,
                          api::GuestRange& conflict) const;
  void insert_region_locked(const api::GuestRange& range,
                            api::MemoryProtection protection,
                            api::MemoryProtection maximum_protection,
                            api::RegionState state,
                            const char* path, uint64_t file_offset,
                            bool shared);

  static int host_protection(api::MemoryProtection protection);
  static api::VmStatus status_from_errno(int host_errno);

  struct PageRoot;
  struct PageMid;
  struct PageLeaf;

  mutable std::mutex mutex_;
  std::map<uint64_t, api::SparseRegion> regions_;
  std::map<uint64_t, MappingMeta> meta_;
  uint32_t next_region_id_ = 1;
  std::atomic<PageRoot*> page_root_{nullptr};
};

static_assert(api::GuestMemory<GuestMemory>,
              "GuestMemory must satisfy cider::api::GuestMemory");

}  // namespace cider::host::linuxvm
