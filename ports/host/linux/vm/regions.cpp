// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: sparse region table, protection, unmap and copy.

#include "host/linux/vm/layout.h"

#include <sys/mman.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <vector>

namespace cider::host::linuxvm {

using api::GuestRange;
using api::MemoryProtection;
using api::RegionState;
using api::SparseRegion;
using api::VmError;
using api::VmStatus;

namespace {

void set_error(VmError& error, VmStatus status, uint64_t start,
               uint64_t size) {
  error.status = status;
  error.failing_start = start;
  error.failing_size = size;
}

}  // namespace

bool GuestMemory::overlaps_locked(const GuestRange& range,
                                  GuestRange& conflict) const {
  auto it = regions_.lower_bound(range.start);

  // The next region starts at/after range.start.
  if (it != regions_.end() && it->second.range.start < range.end) {
    const uint64_t lo = std::max(range.start, it->second.range.start);
    const uint64_t hi = std::min(range.end, it->second.range.end);
    conflict = GuestRange{lo, hi};
    return true;
  }

  // The preceding region may overlap range.start from below.
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > range.start) {
      const uint64_t lo = std::max(range.start, prev->second.range.start);
      const uint64_t hi = std::min(range.end, prev->second.range.end);
      conflict = GuestRange{lo, hi};
      return true;
    }
  }

  return false;
}

bool GuestMemory::find_region_locked(uint64_t guest_address,
                                     SparseRegion& region) const {
  auto it = regions_.upper_bound(guest_address);
  if (it == regions_.begin()) {
    return false;
  }
  --it;
  if (guest_address < it->second.range.start ||
      guest_address >= it->second.range.end) {
    return false;
  }
  region = it->second;
  return true;
}

bool GuestMemory::find_region(uint64_t guest_address,
                              SparseRegion& region) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return find_region_locked(guest_address, region);
}

std::size_t GuestMemory::region_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return regions_.size();
}

uint32_t GuestMemory::allocate_region_id_locked() {
  uint32_t id = next_region_id_;
  if (id == 0) {
    id = 1;
  }
  ++next_region_id_;
  if (next_region_id_ == 0) {
    next_region_id_ = 1;
  }
  return id;
}

bool GuestMemory::range_is_mapped_locked(const GuestRange& range,
                                         VmStatus& missing_status) const {
  uint64_t cursor = range.start;
  auto it = regions_.upper_bound(cursor);
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > cursor) {
      it = prev;
    }
  }

  while (cursor < range.end) {
    if (it == regions_.end() || it->second.range.start > cursor ||
        it->second.range.end <= cursor) {
      missing_status = VmStatus::not_reserved;
      return false;
    }
    if (it->second.state != RegionState::mapped) {
      missing_status = VmStatus::unmapped;
      return false;
    }
    cursor = std::min(range.end, it->second.range.end);
    ++it;
  }
  return true;
}

void GuestMemory::split_region_at_locked(uint64_t address) {
  auto it = regions_.upper_bound(address);
  if (it == regions_.begin()) {
    return;
  }
  --it;
  SparseRegion& region = it->second;
  if (address <= region.range.start || address >= region.range.end) {
    return;
  }

  SparseRegion right = region;
  right.range.start = address;
  right.region_id = allocate_region_id_locked();
  regions_.emplace(address, right);
  region.range.end = address;

  auto meta_it = meta_.find(region.range.start);
  MappingMeta right_meta{};
  if (meta_it != meta_.end()) {
    right_meta = meta_it->second;
    if (!right_meta.path.empty() || right_meta.shared || right_meta.file_offset != 0) {
      right_meta.file_offset += address - region.range.start;
    }
  }
  meta_[address] = std::move(right_meta);
}

void GuestMemory::erase_range_locked(const GuestRange& range) {
  std::vector<SparseRegion> survivors;
  struct MetaSurvivor {
    uint64_t start;
    MappingMeta meta;
  };
  std::vector<MetaSurvivor> meta_survivors;

  auto it = regions_.lower_bound(range.start);
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > range.start) {
      it = prev;
    }
  }

  while (it != regions_.end() && it->second.range.start < range.end) {
    SparseRegion current = it->second;
    MappingMeta current_meta{};
    auto meta_it = meta_.find(current.range.start);
    if (meta_it != meta_.end()) {
      current_meta = meta_it->second;
      meta_.erase(meta_it);
    }
    it = regions_.erase(it);

    if (current.range.start < range.start) {
      SparseRegion left = current;
      left.range.end = range.start;
      survivors.push_back(left);
      meta_survivors.push_back({left.range.start, current_meta});
    }
    if (current.range.end > range.end) {
      SparseRegion right = current;
      right.range.start = range.end;
      right.region_id = allocate_region_id_locked();
      survivors.push_back(right);
      MappingMeta right_meta = current_meta;
      if (!right_meta.path.empty() || right_meta.shared || right_meta.file_offset != 0) {
        right_meta.file_offset += range.end - current.range.start;
      }
      meta_survivors.push_back({right.range.start, std::move(right_meta)});
    }
  }

  for (const SparseRegion& region : survivors) {
    regions_.emplace(region.range.start, region);
  }
  for (MetaSurvivor& survivor : meta_survivors) {
    meta_[survivor.start] = std::move(survivor.meta);
  }
}

void GuestMemory::erase_region_by_id_locked(uint32_t region_id) {
  for (auto it = regions_.begin(); it != regions_.end(); ++it) {
    if (it->second.region_id == region_id) {
      const uint64_t start = it->first;
      regions_.erase(it);
      meta_.erase(start);
      return;
    }
  }
}

VmStatus GuestMemory::validate_page_range(const GuestRange& range,
                                          VmError& error) const {
  error = {};
  error.failing_start = range.start;
  error.failing_size = range.size();

  auto fail = [&](VmStatus status) {
    error.status = status;
    return status;
  };

  if (range.start > range.end) {
    return fail(VmStatus::overflow);
  }
  if (range.start == range.end) {
    return fail(VmStatus::invalid_argument);
  }
  if (range.end > kGuestAddressSpaceEnd) {
    return fail(VmStatus::overflow);
  }
  if (!range.is_aligned(api::kGuestPageSize)) {
    return fail(VmStatus::misaligned);
  }
  return VmStatus::ok;
}

VmStatus GuestMemory::protect(const GuestRange& range,
                              MemoryProtection protection, VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};

  VmStatus status = validate_page_range(range, error);
  if (status != VmStatus::ok) {
    return status;
  }

  if (!api::is_valid_protection(protection)) {
    set_error(error, VmStatus::invalid_argument, range.start, range.size());
    return VmStatus::invalid_argument;
  }

  VmStatus missing = VmStatus::not_reserved;
  if (!range_is_mapped_locked(range, missing)) {
    set_error(error, missing, range.start, range.size());
    return missing;
  }

  const int host_prot = host_protection(protection);
  const std::size_t length = static_cast<std::size_t>(range.size());
  if (::mprotect(reinterpret_cast<void*>(static_cast<uintptr_t>(range.start)),
                 length, host_prot) != 0) {
    const int saved_errno = errno;
    set_error(error, status_from_errno(saved_errno), range.start, range.size());
    error.host_errno = saved_errno;
    return error.status;
  }

  split_region_at_locked(range.start);
  split_region_at_locked(range.end);

  auto it = regions_.lower_bound(range.start);
  while (it != regions_.end() && it->second.range.start < range.end) {
    it->second.protection = protection;
    ++it;
  }

  error = {};
  return VmStatus::ok;
}

VmStatus GuestMemory::unmap(const GuestRange& range, VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};

  VmStatus status = validate_page_range(range, error);
  if (status != VmStatus::ok) {
    return status;
  }

  VmStatus missing = VmStatus::not_reserved;
  if (!range_is_mapped_locked(range, missing)) {
    set_error(error, missing, range.start, range.size());
    return missing;
  }

  const std::size_t length = static_cast<std::size_t>(range.size());
  if (::munmap(reinterpret_cast<void*>(static_cast<uintptr_t>(range.start)),
               length) != 0) {
    const int saved_errno = errno;
    set_error(error, status_from_errno(saved_errno), range.start, range.size());
    error.host_errno = saved_errno;
    return error.status;
  }

  erase_range_locked(range);
  error = {};
  return VmStatus::ok;
}

VmStatus GuestMemory::copy_check_locked(uint64_t guest_address,
                                        std::size_t length,
                                        MemoryProtection required,
                                        VmError& error) const {
  error = {};
  error.failing_start = guest_address;
  error.failing_size = static_cast<uint64_t>(length);

  if (length == 0) {
    if (guest_address > kGuestAddressSpaceEnd) {
      error.status = VmStatus::overflow;
      return VmStatus::overflow;
    }
    return VmStatus::ok;
  }

  const uint64_t length64 = static_cast<uint64_t>(length);
  if (length64 > std::numeric_limits<uint64_t>::max() - guest_address) {
    error.status = VmStatus::overflow;
    return VmStatus::overflow;
  }
  const uint64_t end = guest_address + length64;
  if (guest_address >= kGuestAddressSpaceEnd ||
      end > kGuestAddressSpaceEnd) {
    error.status = VmStatus::overflow;
    return VmStatus::overflow;
  }

  uint64_t cursor = guest_address;
  while (cursor < end) {
    auto it = regions_.upper_bound(cursor);
    if (it == regions_.begin()) {
      error.status = VmStatus::not_reserved;
      return VmStatus::not_reserved;
    }
    --it;
    if (cursor < it->second.range.start || cursor >= it->second.range.end) {
      error.status = VmStatus::not_reserved;
      return VmStatus::not_reserved;
    }
    if (it->second.state != RegionState::mapped) {
      error.status = VmStatus::unmapped;
      return VmStatus::unmapped;
    }
    if (!api::has_protection(it->second.protection, required)) {
      error.status = VmStatus::permission_denied;
      return VmStatus::permission_denied;
    }
    cursor = std::min(end, it->second.range.end);
  }

  return VmStatus::ok;
}

VmStatus GuestMemory::copy_in(void* host_dst, uint64_t guest_address,
                              std::size_t length, VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};

  if (length > 0 && host_dst == nullptr) {
    set_error(error, VmStatus::invalid_argument, guest_address, length);
    return VmStatus::invalid_argument;
  }

  VmStatus status = copy_check_locked(guest_address, length,
                                      MemoryProtection::read, error);
  if (status != VmStatus::ok) {
    error.status = status;
    return status;
  }
  if (length == 0) {
    return VmStatus::ok;
  }

  const void* guest_ptr =
      reinterpret_cast<const void*>(static_cast<uintptr_t>(guest_address));
  std::memcpy(host_dst, guest_ptr, length);
  return VmStatus::ok;
}

VmStatus GuestMemory::copy_out(uint64_t guest_address, const void* host_src,
                               std::size_t length, VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};

  if (length > 0 && host_src == nullptr) {
    set_error(error, VmStatus::invalid_argument, guest_address, length);
    return VmStatus::invalid_argument;
  }

  VmStatus status = copy_check_locked(guest_address, length,
                                      MemoryProtection::write, error);
  if (status != VmStatus::ok) {
    error.status = status;
    return status;
  }
  if (length == 0) {
    return VmStatus::ok;
  }

  void* guest_ptr =
      reinterpret_cast<void*>(static_cast<uintptr_t>(guest_address));
  std::memcpy(guest_ptr, host_src, length);
  return VmStatus::ok;
}

}  // namespace cider::host::linuxvm
