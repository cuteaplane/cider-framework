// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: extended sparse-ledger queries and managed mapping
// transactions used by the upstream-kernel memory adapter. These methods keep
// the rule that exact placement never replaces an unowned host mapping:
// MAP_FIXED is used only for ranges already covered by the sparse ledger,
// MAP_FIXED_NOREPLACE for fresh holes, and every failure leaves the sparse
// table and pre-existing host mappings untouched.

#include "host/linux/vm/layout.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <limits>
#include <utility>
#include <vector>

namespace cider::host::linuxvm {

using api::GuestRange;
using api::MemoryProtection;
using api::RegionState;
using api::SparseRegion;
using api::VmError;
using api::VmStatus;

namespace {

void set_error(VmError& error, VmStatus status, uint64_t start, uint64_t size) {
  error.status = status;
  error.failing_start = start;
  error.failing_size = size;
}

}  // namespace

bool GuestMemory::range_fully_covered_locked(
    const GuestRange& range, MemoryProtection* common_protection) const {
  if (range.start >= range.end) {
    return false;
  }
  uint64_t cursor = range.start;
  MemoryProtection common =
      static_cast<MemoryProtection>(api::kAllProtectionBits);
  bool any = false;
  auto it = regions_.upper_bound(cursor);
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > cursor) {
      it = prev;
    }
  }
  while (cursor < range.end) {
    if (it == regions_.end() || it->second.range.start > cursor ||
        it->second.range.end <= cursor ||
        it->second.state != RegionState::mapped) {
      return false;
    }
    const uint64_t end = std::min(range.end, it->second.range.end);
    if (end <= cursor) {
      return false;
    }
    common = common & it->second.protection;
    any = true;
    cursor = end;
    ++it;
  }
  if (common_protection != nullptr) {
    *common_protection = common;
  }
  return any && cursor == range.end;
}

bool GuestMemory::host_maps_conflict(const GuestRange& range,
                                     GuestRange& conflict) const {
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return false;
  }
  bool found = false;
  uint64_t conflict_start = 0;
  uint64_t conflict_end = 0;
  char line[512];
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long lo = 0;
    unsigned long long hi = 0;
    if (std::sscanf(line, "%llx-%llx", &lo, &hi) != 2) {
      continue;
    }
    if (static_cast<uint64_t>(hi) <= range.start ||
        static_cast<uint64_t>(lo) >= range.end) {
      continue;
    }
    const uint64_t a =
        std::max<uint64_t>(static_cast<uint64_t>(lo), range.start);
    const uint64_t b =
        std::min<uint64_t>(static_cast<uint64_t>(hi), range.end);
    if (a >= b) {
      continue;
    }
    if (!found) {
      conflict_start = a;
      conflict_end = b;
      found = true;
    } else {
      conflict_start = std::min(conflict_start, a);
      conflict_end = std::max(conflict_end, b);
    }
  }
  std::fclose(maps);
  if (found) {
    conflict = GuestRange{conflict_start, conflict_end};
  }
  return found;
}

void GuestMemory::insert_region_locked(const GuestRange& range,
                                       MemoryProtection protection,
                                       MemoryProtection maximum_protection,
                                       RegionState state, const char* path,
                                       uint64_t file_offset, bool shared) {
  SparseRegion region{};
  region.contract_version = api::kVmContractVersion;
  region.region_id = allocate_region_id_locked();
  region.flags = api::kReserveFlagFixedNoreplace;
  region.state = state;
  region.range = range;
  region.protection = protection;
  region.max_protection = maximum_protection;
  regions_[range.start] = region;
  set_page_bits_locked(range.start, range.end, true);
  MappingMeta meta{};
  if (path != nullptr) {
    meta.path = path;
  }
  meta.file_offset = file_offset;
  meta.shared = shared;
  meta_[range.start] = std::move(meta);
}

bool GuestMemory::find_region_at_or_after(uint64_t guest_address,
                                          RegionView& region) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = regions_.upper_bound(guest_address);
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > guest_address) {
      it = prev;
    }
  }
  if (it == regions_.end()) {
    return false;
  }
  region.region = it->second;
  region.meta = MappingMeta{};
  auto meta_it = meta_.find(it->first);
  if (meta_it != meta_.end()) {
    region.meta = meta_it->second;
  }
  return true;
}

std::vector<RegionView> GuestMemory::snapshot() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<RegionView> out;
  out.reserve(regions_.size());
  for (const auto& entry : regions_) {
    RegionView view{};
    view.region = entry.second;
    auto meta_it = meta_.find(entry.first);
    if (meta_it != meta_.end()) {
      view.meta = meta_it->second;
    }
    out.push_back(std::move(view));
  }
  return out;
}

uint64_t GuestMemory::owned_bytes() const {
  std::lock_guard<std::mutex> lock(mutex_);
  uint64_t total = 0;
  for (const auto& entry : regions_) {
    total += entry.second.range.size();
  }
  return total;
}

bool GuestMemory::fully_covered(
    uint64_t start, uint64_t end,
    MemoryProtection* common_protection) const {
  if (end <= start) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  return range_fully_covered_locked({start, end}, common_protection);
}

bool GuestMemory::find_covering(uint64_t start, uint64_t end,
                                RegionView& region) const {
  if (end <= start) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = regions_.upper_bound(start);
  if (it == regions_.begin()) {
    return false;
  }
  --it;
  if (it->second.range.start > start || it->second.range.end < end) {
    return false;
  }
  region.region = it->second;
  region.meta = MappingMeta{};
  auto meta_it = meta_.find(it->first);
  if (meta_it != meta_.end()) {
    region.meta = meta_it->second;
  }
  return true;
}

bool GuestMemory::collect_overlapping(uint64_t start, uint64_t end,
                                      std::vector<RegionView>& out) const {
  out.clear();
  if (end <= start) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = regions_.lower_bound(start);
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > start) {
      it = prev;
    }
  }
  while (it != regions_.end() && it->second.range.start < end) {
    if (it->second.range.end > start) {
      RegionView view{};
      view.region = it->second;
      auto meta_it = meta_.find(it->first);
      if (meta_it != meta_.end()) {
        view.meta = meta_it->second;
      }
      out.push_back(std::move(view));
    }
    ++it;
  }
  return !out.empty();
}

bool GuestMemory::find_gap(uint64_t lo, uint64_t hi, uint64_t alignment,
                           uint64_t length, uint64_t& out) const {
  if (length == 0 || lo >= hi || alignment < api::kGuestPageSize ||
      (alignment & (alignment - 1)) != 0) {
    return false;
  }
  const uint64_t mask = alignment - 1;
  auto align_up = [mask](uint64_t value) {
    if (value > std::numeric_limits<uint64_t>::max() - mask) {
      return std::numeric_limits<uint64_t>::max();
    }
    return (value + mask) & ~mask;
  };
  std::lock_guard<std::mutex> lock(mutex_);
  uint64_t cur = align_up(lo);
  if (cur > hi || length > hi - cur) {
    return false;
  }
  auto it = regions_.upper_bound(cur);
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > cur) {
      it = prev;
    }
  }
  for (;;) {
    if (it == regions_.end() || it->second.range.start >= cur + length) {
      out = cur;
      return true;
    }
    if (it->second.range.end > cur) {
      cur = align_up(it->second.range.end);
      if (cur > hi || length > hi - cur) {
        return false;
      }
    }
    ++it;
  }
}

VmStatus GuestMemory::map_host_range(const GuestRange& range,
                                     MemoryProtection protection,
                                     MemoryProtection maximum_protection,
                                     int host_flags, int fd,
                                     uint64_t file_offset, const char* path,
                                     bool shared, MapReplace replace,
                                     VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};
  error.failing_start = range.start;
  error.failing_size = range.size();

  VmStatus status = validate_page_range(range, error);
  if (status != VmStatus::ok) {
    return status;
  }
  if (!api::is_valid_protection(protection) ||
      !api::is_valid_protection(maximum_protection) ||
      (static_cast<uint32_t>(protection) &
       ~static_cast<uint32_t>(maximum_protection)) != 0) {
    set_error(error, VmStatus::invalid_argument, range.start, range.size());
    return VmStatus::invalid_argument;
  }
  if (file_offset > std::numeric_limits<uint64_t>::max() - range.size()) {
    set_error(error, VmStatus::overflow, range.start, range.size());
    return VmStatus::overflow;
  }

  GuestRange conflict{};
  const bool overlaps = overlaps_locked(range, conflict);
  const bool covered = range_fully_covered_locked(range, nullptr);
  int placement = MAP_FIXED_NOREPLACE;

  switch (replace) {
    case MapReplace::kNever:
      if (overlaps) {
        error.status = VmStatus::overlap;
        error.conflict_range = conflict;
        return VmStatus::overlap;
      }
      placement = MAP_FIXED_NOREPLACE;
      break;
    case MapReplace::kOwned:
      if (!covered) {
        if (overlaps) {
          error.status = VmStatus::overlap;
          error.conflict_range = conflict;
          return VmStatus::overlap;
        }
        set_error(error, VmStatus::not_reserved, range.start, range.size());
        return VmStatus::not_reserved;
      }
      placement = MAP_FIXED;
      break;
    case MapReplace::kOwnedOrFree:
      if (covered) {
        placement = MAP_FIXED;
      } else if (overlaps) {
        error.status = VmStatus::overlap;
        error.conflict_range = conflict;
        return VmStatus::overlap;
      } else if (host_maps_conflict(range, conflict)) {
        error.status = VmStatus::address_conflict;
        error.host_errno = EEXIST;
        error.conflict_range = conflict;
        return VmStatus::address_conflict;
      } else {
        placement = MAP_FIXED_NOREPLACE;
      }
      break;
  }

  const int base_flags =
      host_flags & ~(MAP_FIXED | MAP_FIXED_NOREPLACE);
  const int host_prot = host_protection(protection);
  const std::size_t length = static_cast<std::size_t>(range.size());
  void* desired =
      reinterpret_cast<void*>(static_cast<uintptr_t>(range.start));
  errno = 0;
  void* mapped = ::mmap(desired, length, host_prot,
                        base_flags | placement, fd,
                        static_cast<off_t>(file_offset));
  if (mapped == MAP_FAILED) {
    const int saved_errno = errno;
    error.host_errno = saved_errno;
    if (saved_errno == EEXIST) {
      error.status = VmStatus::address_conflict;
      if (!host_maps_conflict(range, conflict)) {
        conflict = range;
      }
      error.conflict_range = conflict;
      return VmStatus::address_conflict;
    }
    error.status = status_from_errno(saved_errno);
    return error.status;
  }
  if (mapped != desired) {
    const int unmap_result = ::munmap(mapped, length);
    error.host_errno = unmap_result == 0 ? EEXIST : errno;
    error.conflict_range = range;
    error.status = VmStatus::address_conflict;
    return VmStatus::address_conflict;
  }

  erase_range_locked(range);
  insert_region_locked(range, protection, maximum_protection,
                       RegionState::mapped, path, file_offset, shared);
  error = {};
  return VmStatus::ok;
}

VmStatus GuestMemory::move_into_range(const GuestRange& dst,
                                      uint64_t src_address,
                                      MemoryProtection protection,
                                      const char* path, uint64_t file_offset,
                                      bool shared, VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};
  error.failing_start = dst.start;
  error.failing_size = dst.size();

  VmStatus status = validate_page_range(dst, error);
  if (status != VmStatus::ok) {
    return status;
  }
  if (!api::is_valid_protection(protection)) {
    set_error(error, VmStatus::invalid_argument, dst.start, dst.size());
    return VmStatus::invalid_argument;
  }
  if ((src_address & (api::kGuestPageSize - 1)) != 0 ||
      (dst.start & (api::kGuestPageSize - 1)) != 0) {
    set_error(error, VmStatus::misaligned, dst.start, dst.size());
    return VmStatus::misaligned;
  }

  GuestRange conflict{};
  const bool overlaps = overlaps_locked(dst, conflict);
  const bool covered = range_fully_covered_locked(dst, nullptr);
  if (!covered) {
    if (overlaps) {
      error.status = VmStatus::overlap;
      error.conflict_range = conflict;
      return VmStatus::overlap;
    }
    if (host_maps_conflict(dst, conflict)) {
      error.status = VmStatus::address_conflict;
      error.host_errno = EEXIST;
      error.conflict_range = conflict;
      return VmStatus::address_conflict;
    }
  }

  void* moved = ::mremap(
      reinterpret_cast<void*>(static_cast<uintptr_t>(src_address)),
      static_cast<std::size_t>(dst.size()),
      static_cast<std::size_t>(dst.size()),
      MREMAP_MAYMOVE | MREMAP_FIXED,
      reinterpret_cast<void*>(static_cast<uintptr_t>(dst.start)));
  if (moved == MAP_FAILED) {
    const int saved_errno = errno;
    error.host_errno = saved_errno;
    error.status = status_from_errno(saved_errno);
    return error.status;
  }

  const MemoryProtection max_prot =
      static_cast<MemoryProtection>(api::kAllProtectionBits);
  erase_range_locked(dst);
  insert_region_locked(dst, protection, max_prot, RegionState::mapped, path,
                       file_offset, shared);
  error = {};
  return VmStatus::ok;
}

VmStatus GuestMemory::unmap_owned_range(const GuestRange& range,
                                        bool require_full, VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};

  VmStatus status = validate_page_range(range, error);
  if (status != VmStatus::ok) {
    return status;
  }
  if (require_full) {
    VmStatus missing = VmStatus::not_reserved;
    if (!range_is_mapped_locked(range, missing)) {
      set_error(error, missing, range.start, range.size());
      return missing;
    }
    if (::munmap(reinterpret_cast<void*>(static_cast<uintptr_t>(range.start)),
                 static_cast<std::size_t>(range.size())) != 0) {
      const int saved_errno = errno;
      error.host_errno = saved_errno;
      error.status = status_from_errno(saved_errno);
      return error.status;
    }
    erase_range_locked(range);
    return VmStatus::ok;
  }

  struct Piece {
    uint64_t start;
    uint64_t end;
    bool mapped;
  };
  std::vector<Piece> pieces;
  auto it = regions_.lower_bound(range.start);
  if (it != regions_.begin()) {
    auto prev = std::prev(it);
    if (prev->second.range.end > range.start) {
      it = prev;
    }
  }
  while (it != regions_.end() && it->second.range.start < range.end) {
    const uint64_t lo = std::max(range.start, it->second.range.start);
    const uint64_t hi = std::min(range.end, it->second.range.end);
    if (lo < hi) {
      pieces.push_back({lo, hi, it->second.state == RegionState::mapped});
    }
    ++it;
  }
  if (pieces.empty()) {
    return VmStatus::ok;
  }
  VmStatus result = VmStatus::ok;
  int first_errno = 0;
  for (const Piece& piece : pieces) {
    if (piece.mapped &&
        ::munmap(reinterpret_cast<void*>(static_cast<uintptr_t>(piece.start)),
                 static_cast<std::size_t>(piece.end - piece.start)) != 0) {
      if (result == VmStatus::ok) {
        result = status_from_errno(errno);
        first_errno = errno;
      }
      continue;
    }
    GuestRange piece_range{piece.start, piece.end};
    erase_range_locked(piece_range);
  }
  if (result != VmStatus::ok) {
    error.status = result;
    error.host_errno = first_errno;
    error.failing_start = range.start;
    error.failing_size = range.size();
  }
  return result;
}

VmStatus GuestMemory::upsert_ledger_range(const GuestRange& range,
                                          RegionState state,
                                          MemoryProtection protection,
                                          MemoryProtection maximum_protection,
                                          const char* path, uint64_t file_offset,
                                          bool shared, VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};
  VmStatus status = validate_page_range(range, error);
  if (status != VmStatus::ok) {
    return status;
  }
  if (!api::is_valid_protection(protection) ||
      !api::is_valid_protection(maximum_protection) ||
      (static_cast<uint32_t>(protection) &
       ~static_cast<uint32_t>(maximum_protection)) != 0) {
    set_error(error, VmStatus::invalid_argument, range.start, range.size());
    return VmStatus::invalid_argument;
  }
  erase_range_locked(range);
  insert_region_locked(range, protection, maximum_protection, state, path,
                       file_offset, shared);
  error = {};
  return VmStatus::ok;
}

VmStatus GuestMemory::clear_ledger_range(const GuestRange& range,
                                         VmError& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  error = {};
  VmStatus status = validate_page_range(range, error);
  if (status != VmStatus::ok) {
    return status;
  }
  erase_range_locked(range);
  return VmStatus::ok;
}

void GuestMemory::clear_all() {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& entry : regions_) {
    if (entry.second.state == RegionState::mapped) {
      ::munmap(
          reinterpret_cast<void*>(static_cast<uintptr_t>(entry.second.range.start)),
          static_cast<std::size_t>(entry.second.range.size()));
    }
  }
  regions_.clear();
  meta_.clear();
  clear_all_page_bits_locked();
}

void GuestMemory::clear_except(const std::vector<GuestRange>& kept) {
  std::lock_guard<std::mutex> lock(mutex_);
  struct Piece {
    SparseRegion region;
    MappingMeta meta;
    bool survived;
  };
  std::vector<Piece> pieces;
  pieces.reserve(regions_.size());
  for (const auto& entry : regions_) {
    const SparseRegion& region = entry.second;
    MappingMeta meta{};
    auto meta_it = meta_.find(entry.first);
    if (meta_it != meta_.end()) {
      meta = meta_it->second;
    }
    bool covered_all = false;
    for (const GuestRange& keep : kept) {
      if (keep.start <= region.range.start && region.range.end <= keep.end) {
        covered_all = true;
        break;
      }
    }
    if (covered_all) {
      pieces.push_back({region, std::move(meta), true});
      continue;
    }
    // Intersect the region with kept ranges; unmap only the parts outside.
    uint64_t cursor = region.range.start;
    for (const GuestRange& keep : kept) {
      if (keep.end <= cursor || keep.start >= region.range.end) {
        continue;
      }
      const uint64_t lo = std::max(cursor, keep.start);
      const uint64_t hi = std::min(region.range.end, keep.end);
      if (lo > cursor && region.state == RegionState::mapped) {
        ::munmap(reinterpret_cast<void*>(static_cast<uintptr_t>(cursor)),
                 static_cast<std::size_t>(lo - cursor));
      }
      if (hi > lo) {
        SparseRegion piece = region;
        piece.range.start = lo;
        piece.range.end = hi;
        if (lo != region.range.start) {
          piece.region_id = allocate_region_id_locked();
        }
        MappingMeta piece_meta = meta;
        piece_meta.file_offset += lo - region.range.start;
        pieces.push_back({piece, std::move(piece_meta), true});
      }
      cursor = hi;
    }
    if (cursor < region.range.end && region.state == RegionState::mapped) {
      ::munmap(reinterpret_cast<void*>(static_cast<uintptr_t>(cursor)),
               static_cast<std::size_t>(region.range.end - cursor));
    }
  }
  std::map<uint64_t, SparseRegion> new_regions;
  std::map<uint64_t, MappingMeta> new_meta;
  for (Piece& piece : pieces) {
    if (!piece.survived) {
      continue;
    }
    const uint64_t key = piece.region.range.start;
    auto existing = new_regions.find(key);
    if (existing != new_regions.end()) {
      // Same start can only appear for duplicate kept ranges; retain the first.
      continue;
    }
    new_regions.emplace(key, piece.region);
    new_meta.emplace(key, std::move(piece.meta));
  }
  for (const auto& entry : regions_) {
    set_page_bits_locked(entry.second.range.start, entry.second.range.end,
                         false);
  }
  for (const auto& entry : new_regions) {
    set_page_bits_locked(entry.second.range.start, entry.second.range.end,
                         true);
  }
  regions_.swap(new_regions);
  meta_.swap(new_meta);
}

}  // namespace cider::host::linuxvm
