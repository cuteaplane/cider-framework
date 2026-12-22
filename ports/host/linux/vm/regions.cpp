// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: sparse region table, protection, unmap and copy.

#include "host/linux/vm/layout.h"

#include <sys/mman.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <new>
#include <vector>

namespace cider::host::linuxvm {

using api::GuestRange;
using api::MemoryProtection;
using api::RegionState;
using api::SparseRegion;
using api::VmError;
using api::VmStatus;

// Lock-free page-coverage bitmap. The guest 47-bit address space has 2^35
// 4 KiB pages; page indices are split 12/11/12 bits across a lazily allocated
// radix tree. Readers (signal handlers) only perform atomic loads; writers
// hold mutex_ and never free nodes while the GuestMemory is alive, so a
// reader can never observe a dangling node.
struct GuestMemory::PageRoot {
  PageRoot() {
    for (auto& slot : mid) {
      slot.store(nullptr, std::memory_order_relaxed);
    }
  }
  std::atomic<void*> mid[4096];
};

struct GuestMemory::PageMid {
  PageMid() {
    for (auto& slot : leaf) {
      slot.store(nullptr, std::memory_order_relaxed);
    }
  }
  std::atomic<void*> leaf[2048];
};

struct GuestMemory::PageLeaf {
  PageLeaf() {
    for (auto& word : bits) {
      word.store(0, std::memory_order_relaxed);
    }
  }
  std::atomic<uint64_t> bits[64];
};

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

bool GuestMemory::overlaps(uint64_t start, uint64_t end) const {
  if (end <= start) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  GuestRange conflict{};
  return overlaps_locked({start, end}, conflict);
}

void GuestMemory::set_page_bits_locked(uint64_t start, uint64_t end,
                                       bool set) {
  if (end <= start || start >= kGuestAddressSpaceEnd) {
    return;
  }
  if (end > kGuestAddressSpaceEnd) {
    end = kGuestAddressSpaceEnd;
  }
  static_assert(api::kGuestPageSize == 4096, "radix bitmap assumes 4 KiB pages");
  constexpr uint64_t kPageBits = 12;
  constexpr uint64_t kPageSize = api::kGuestPageSize;
  constexpr uint64_t kMaxPageIndex = kGuestAddressSpaceEnd / kPageSize;
  uint64_t first = start / kPageSize;
  uint64_t last = (end + kPageSize - 1) / kPageSize;
  if (last > kMaxPageIndex) {
    last = kMaxPageIndex;
  }
  if (last <= first) {
    return;
  }
  PageRoot* root = page_root_.load(std::memory_order_relaxed);
  if (root == nullptr) {
    if (!set) {
      return;
    }
    root = new (std::nothrow) PageRoot();
    if (root == nullptr) {
      return;
    }
    page_root_.store(root, std::memory_order_release);
  }
  uint64_t p = first;
  while (p < last) {
    const uint32_t i2 = static_cast<uint32_t>((p >> 23) & 0xfffu);
    const uint32_t i1 = static_cast<uint32_t>((p >> kPageBits) & 0x7ffu);
    const uint64_t leaf_base = p & ~uint64_t{0xfff};
    const uint64_t leaf_end = std::min(last, leaf_base + 4096);
    PageMid* mid = static_cast<PageMid*>(
        root->mid[i2].load(std::memory_order_relaxed));
    if (mid == nullptr) {
      if (!set) {
        // Skip the whole 2^23-page (32 GiB) root slot in one step.
        p = std::min(last, ((p >> 23) + 1) << 23);
        continue;
      }
      mid = new (std::nothrow) PageMid();
      if (mid == nullptr) {
        return;
      }
      root->mid[i2].store(mid, std::memory_order_release);
    }
    PageLeaf* leaf = static_cast<PageLeaf*>(
        mid->leaf[i1].load(std::memory_order_relaxed));
    if (leaf == nullptr) {
      if (!set) {
        p = leaf_end;
        continue;
      }
      leaf = new (std::nothrow) PageLeaf();
      if (leaf == nullptr) {
        return;
      }
      mid->leaf[i1].store(leaf, std::memory_order_release);
    }
    const uint64_t a = p - leaf_base;
    const uint64_t b = leaf_end - leaf_base;
    const uint32_t w0 = static_cast<uint32_t>(a >> 6);
    const uint32_t w1 = static_cast<uint32_t>((b - 1) >> 6);
    for (uint32_t w = w0; w <= w1; ++w) {
      const uint32_t lo = w == w0 ? static_cast<uint32_t>(a & 63) : 0;
      const uint32_t hi =
          w == w1 ? static_cast<uint32_t>(((b - 1) & 63) + 1) : 64;
      const uint64_t mask =
          (~uint64_t{0} << lo) & (hi == 64 ? ~uint64_t{0} : ((uint64_t{1} << hi) - 1));
      const uint64_t old = leaf->bits[w].load(std::memory_order_relaxed);
      leaf->bits[w].store(set ? (old | mask) : (old & ~mask),
                          std::memory_order_relaxed);
    }
    p = leaf_end;
  }
}

void GuestMemory::clear_all_page_bits_locked() {
  PageRoot* root = page_root_.load(std::memory_order_relaxed);
  if (root == nullptr) {
    return;
  }
  for (auto& mid_slot : root->mid) {
    PageMid* mid = static_cast<PageMid*>(mid_slot.load(std::memory_order_relaxed));
    if (mid == nullptr) {
      continue;
    }
    for (auto& leaf_slot : mid->leaf) {
      PageLeaf* leaf =
          static_cast<PageLeaf*>(leaf_slot.load(std::memory_order_relaxed));
      if (leaf == nullptr) {
        continue;
      }
      for (auto& word : leaf->bits) {
        word.store(0, std::memory_order_relaxed);
      }
    }
  }
}

void GuestMemory::release_page_bitmap_locked() {
  PageRoot* root = page_root_.load(std::memory_order_relaxed);
  if (root == nullptr) {
    return;
  }
  page_root_.store(nullptr, std::memory_order_release);
  for (auto& mid_slot : root->mid) {
    PageMid* mid = static_cast<PageMid*>(mid_slot.load(std::memory_order_relaxed));
    if (mid == nullptr) {
      continue;
    }
    for (auto& leaf_slot : mid->leaf) {
      PageLeaf* leaf =
          static_cast<PageLeaf*>(leaf_slot.load(std::memory_order_relaxed));
      delete leaf;
    }
    delete mid;
  }
  delete root;
}

bool GuestMemory::page_owned_unlocked(uint64_t guest_address) const noexcept {
  if (guest_address >= kGuestAddressSpaceEnd) {
    return false;
  }
  const uint64_t p = guest_address / api::kGuestPageSize;
  PageRoot* root = page_root_.load(std::memory_order_acquire);
  if (root == nullptr) {
    return false;
  }
  const uint32_t i2 = static_cast<uint32_t>((p >> 23) & 0xfffu);
  PageMid* mid = static_cast<PageMid*>(
      root->mid[i2].load(std::memory_order_acquire));
  if (mid == nullptr) {
    return false;
  }
  const uint32_t i1 = static_cast<uint32_t>((p >> 12) & 0x7ffu);
  PageLeaf* leaf = static_cast<PageLeaf*>(
      mid->leaf[i1].load(std::memory_order_acquire));
  if (leaf == nullptr) {
    return false;
  }
  const uint32_t i0 = static_cast<uint32_t>(p & 0xfffu);
  const uint64_t word = leaf->bits[i0 >> 6].load(std::memory_order_relaxed);
  return ((word >> (i0 & 63)) & 1u) != 0;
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

  bool touched = false;
  while (it != regions_.end() && it->second.range.start < range.end) {
    touched = true;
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
  if (touched) {
    set_page_bits_locked(range.start, range.end, false);
  }
}

void GuestMemory::erase_region_at_locked(uint64_t start) {
  auto it = regions_.find(start);
  if (it == regions_.end()) {
    return;
  }
  set_page_bits_locked(it->second.range.start, it->second.range.end, false);
  regions_.erase(it);
  meta_.erase(start);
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
