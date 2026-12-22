// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: exact sparse reservation and atomic batch rollback.

#include "host/linux/vm/layout.h"

#include <sys/mman.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace cider::host::linuxvm {

using api::GuestRange;
using api::MemoryProtection;
using api::RegionState;
using api::Reservation;
using api::ReserveBatchRequest;
using api::ReserveBatchResult;
using api::ReserveRequest;
using api::RollbackReport;
using api::SparseRegion;
using api::VmError;
using api::VmStatus;

namespace {

constexpr uint32_t kKnownReserveFlags =
    api::kReserveFlagFixedNoreplace | api::kReserveFlagAnonymous |
    api::kReserveFlagNoAccess | api::kReserveFlagZeroFill;

bool is_power_of_two(uint64_t value) {
  return value != 0 && (value & (value - 1)) == 0;
}

void set_error(VmError& error, VmStatus status, uint64_t start,
               uint64_t size) {
  error.status = status;
  error.failing_start = start;
  error.failing_size = size;
}

// On EEXIST, report the actual host mapping(s) intersecting the request by
// reading /proc/self/maps. Falls back to the request range if unavailable.
bool find_host_conflict(const GuestRange& range, GuestRange& conflict) {
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return false;
  }

  bool found = false;
  uint64_t conflict_start = 0;
  uint64_t conflict_end = 0;
  char line[512];
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long map_start = 0;
    unsigned long long map_end = 0;
    if (std::sscanf(line, "%llx-%llx", &map_start, &map_end) != 2) {
      continue;
    }
    if (map_end <= range.start || map_start >= range.end) {
      continue;
    }
    const uint64_t lo =
        std::max<uint64_t>(static_cast<uint64_t>(map_start), range.start);
    const uint64_t hi =
        std::min<uint64_t>(static_cast<uint64_t>(map_end), range.end);
    if (lo >= hi) {
      continue;
    }
    if (!found) {
      conflict_start = lo;
      conflict_end = hi;
      found = true;
    } else {
      conflict_start = std::min(conflict_start, lo);
      conflict_end = std::max(conflict_end, hi);
    }
  }
  std::fclose(maps);

  if (found) {
    conflict = GuestRange{conflict_start, conflict_end};
  }
  return found;
}

}  // namespace

int GuestMemory::host_protection(MemoryProtection protection) {
  int prot = 0;
  if (api::has_protection(protection, MemoryProtection::read)) {
    prot |= PROT_READ;
  }
  if (api::has_protection(protection, MemoryProtection::write)) {
    prot |= PROT_WRITE;
  }
  if (api::has_protection(protection, MemoryProtection::execute)) {
    prot |= PROT_EXEC;
  }
  return prot;
}

VmStatus GuestMemory::status_from_errno(int host_errno) {
  switch (host_errno) {
    case EEXIST:
      return VmStatus::address_conflict;
    case ENOMEM:
      return VmStatus::out_of_memory;
    case EOVERFLOW:
      return VmStatus::overflow;
    case EACCES:
    case EPERM:
      return VmStatus::permission_denied;
    case EINVAL:
      return VmStatus::invalid_argument;
    default:
      return VmStatus::host_error;
  }
}

GuestMemory::~GuestMemory() {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& entry : regions_) {
    const SparseRegion& region = entry.second;
    if (region.state == RegionState::mapped && region.flags != 0) {
      ::munmap(reinterpret_cast<void*>(static_cast<uintptr_t>(region.range.start)),
               static_cast<std::size_t>(region.range.size()));
    }
  }
  regions_.clear();
  meta_.clear();
  release_page_bitmap_locked();
}

VmStatus GuestMemory::validate_reserve_request(const ReserveRequest& request,
                                               VmError& error) const {
  error = {};
  error.failing_start = request.range.start;
  error.failing_size = request.range.size();

  auto fail = [&](VmStatus status) {
    error.status = status;
    return status;
  };

  if (request.contract_version != api::kVmContractVersion) {
    return fail(VmStatus::invalid_argument);
  }
  if ((request.flags & ~kKnownReserveFlags) != 0) {
    return fail(VmStatus::invalid_argument);
  }
  if ((request.flags & api::kReserveFlagFixedNoreplace) == 0) {
    return fail(VmStatus::invalid_argument);
  }
  if (!api::is_valid_protection(request.protection)) {
    return fail(VmStatus::invalid_argument);
  }
  if (!is_power_of_two(request.alignment) ||
      request.alignment < api::kGuestPageSize) {
    return fail(VmStatus::invalid_argument);
  }

  if (request.range.start > request.range.end) {
    return fail(VmStatus::overflow);
  }
  if (request.range.start == request.range.end) {
    return fail(VmStatus::invalid_argument);
  }
  if (request.range.end > kGuestAddressSpaceEnd) {
    return fail(VmStatus::overflow);
  }

  const uint64_t align_mask =
      static_cast<uint64_t>(request.alignment) - 1;
  if ((request.range.start & align_mask) != 0 ||
      (request.range.end & align_mask) != 0) {
    return fail(VmStatus::misaligned);
  }

  return VmStatus::ok;
}

VmStatus GuestMemory::reserve_one_locked(const ReserveRequest& request,
                                         Reservation& reservation,
                                         VmError& error) {
  error = {};
  reservation = {};

  VmStatus status = validate_reserve_request(request, error);
  if (status != VmStatus::ok) {
    return status;
  }

  GuestRange conflict{};
  if (overlaps_locked(request.range, conflict)) {
    error.status = VmStatus::overlap;
    error.conflict_range = conflict;
    return VmStatus::overlap;
  }

  MemoryProtection effective = request.protection;
  if ((request.flags & api::kReserveFlagNoAccess) != 0) {
    effective = MemoryProtection::none;
  }

  const uint64_t length64 = request.range.size();
  const std::size_t length = static_cast<std::size_t>(length64);
  void* desired =
      reinterpret_cast<void*>(static_cast<uintptr_t>(request.range.start));
  const int host_prot = host_protection(effective);

  errno = 0;
  void* mapped = ::mmap(desired, length, host_prot,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                        -1, 0);
  if (mapped == MAP_FAILED) {
    const int saved_errno = errno;
    error.host_errno = saved_errno;
    if (saved_errno == EEXIST) {
      error.status = VmStatus::address_conflict;
      if (!find_host_conflict(request.range, error.conflict_range)) {
        error.conflict_range = request.range;
      }
      return VmStatus::address_conflict;
    }
    error.status = status_from_errno(saved_errno);
    return error.status;
  }

  if (mapped != desired) {
    // MAP_FIXED_NOREPLACE must either place exactly at desired or fail with
    // EEXIST. Never accept a silently relocated mapping; clean it up.
    const int unmap_result = ::munmap(mapped, length);
    const int cleanup_errno = unmap_result == 0 ? 0 : errno;
    error.host_errno = cleanup_errno != 0 ? cleanup_errno : EEXIST;
    error.conflict_range = request.range;
    if (cleanup_errno != 0) {
      error.status = VmStatus::rollback_failed;
      error.rollback.attempted = 1;
      error.rollback.rolled_back = 0;
      error.rollback.failed = 1;
      return VmStatus::rollback_failed;
    }
    error.status = VmStatus::address_conflict;
    return VmStatus::address_conflict;
  }

  SparseRegion region{};
  region.contract_version = api::kVmContractVersion;
  region.region_id = allocate_region_id_locked();
  region.flags = request.flags;
  region.state = RegionState::mapped;
  region.range = request.range;
  region.protection = effective;
  region.max_protection =
      static_cast<MemoryProtection>(api::kAllProtectionBits);
  regions_.emplace(region.range.start, region);
  meta_[region.range.start] = MappingMeta{};
  set_page_bits_locked(region.range.start, region.range.end, true);

  reservation = {};
  reservation.contract_version = api::kVmContractVersion;
  reservation.region_id = region.region_id;
  reservation.flags = request.flags;
  reservation.protection = effective;
  reservation.range = request.range;

  error = {};
  return VmStatus::ok;
}

VmStatus GuestMemory::reserve_exact(const ReserveRequest& request,
                                    Reservation& reservation,
                                    VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};
  reservation = {};
  const VmStatus status = reserve_one_locked(request, reservation, error);
  if (status != VmStatus::ok) {
    reservation = {};
  }
  return status;
}

VmStatus GuestMemory::reserve_batch(const ReserveBatchRequest& request,
                                    ReserveBatchResult& result,
                                    VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  result = {};
  result.contract_version = api::kVmContractVersion;
  error = {};

  if (request.contract_version != api::kVmContractVersion) {
    set_error(error, VmStatus::invalid_argument, 0, request.request_count);
    return VmStatus::invalid_argument;
  }
  if (request.request_count == 0 ||
      request.request_count > api::kMaxReserveBatch) {
    set_error(error, VmStatus::invalid_argument, 0, request.request_count);
    return VmStatus::invalid_argument;
  }

  std::array<Reservation, api::kMaxReserveBatch> created{};
  uint32_t created_count = 0;

  for (uint32_t i = 0; i < request.request_count; ++i) {
    Reservation reservation{};
    VmError request_error{};
    const VmStatus status =
        reserve_one_locked(request.requests[i], reservation, request_error);
    if (status != VmStatus::ok) {
      error = request_error;

      RollbackReport report{};
      report.attempted = created_count;
      uint32_t rolled_back = 0;
      uint32_t failed = 0;

      for (uint32_t j = created_count; j > 0; --j) {
        const Reservation& entry = created[j - 1];
        void* addr =
            reinterpret_cast<void*>(static_cast<uintptr_t>(entry.range.start));
        const std::size_t len = static_cast<std::size_t>(entry.range.size());
        if (::munmap(addr, len) == 0) {
          erase_region_at_locked(entry.range.start);
          ++rolled_back;
        } else {
          ++failed;
        }
      }

      report.rolled_back = rolled_back;
      report.failed = failed;
      error.rollback = report;
      result.rollback = report;
      result.reserved_count = 0;
      result.reservations = {};

      if (failed != 0) {
        // Preserve the original failure details in error while reporting the
        // rollback failure as the returned status.
        error.status = VmStatus::rollback_failed;
        return VmStatus::rollback_failed;
      }
      error.status = status;
      return status;
    }

    created[created_count] = reservation;
    ++created_count;
  }

  for (uint32_t i = 0; i < created_count; ++i) {
    result.reservations[i] = created[i];
  }
  result.reserved_count = created_count;
  result.rollback = {};
  error = {};
  return VmStatus::ok;
}

}  // namespace cider::host::linuxvm
