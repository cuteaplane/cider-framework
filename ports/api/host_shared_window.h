// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "guest_memory_provider.h"
#include "host_shared_buffer.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <utility>

namespace cider::api {

// Inline helper for a translated guest's trusted GPU device-region window.
// The window reserves one exact guest VA span; blocks are mapped as real
// shared aliases of the GPU region fd and replaced by PROT_NONE reservation on
// release. Neither guest addresses nor host pointers are cross-cast, and all
// lifetime changes are revalidated at the stopped guest boundary before
// touching the ledger.
class HostSharedDeviceWindow {
 public:
  static constexpr uint64_t kPage = HostOwnedSharedBuffer::kAlignment;

  HostSharedDeviceWindow() = default;
  ~HostSharedDeviceWindow() { forget(); }
  HostSharedDeviceWindow(const HostSharedDeviceWindow&) = delete;
  HostSharedDeviceWindow& operator=(const HostSharedDeviceWindow&) = delete;

  bool active() const noexcept { return allocated_ != 0; }
  uint64_t base() const noexcept { return base_; }
  uint64_t size() const noexcept { return size_; }

  bool live(GuestMemoryProvider& provider) const noexcept {
    if (!active()) return false;
    if (!pieces_.empty()) {
      const auto& entry = *pieces_.begin();
      if (entry.second.end <= entry.first) return false;
      const uint64_t length = std::min<uint64_t>(kPage, entry.second.end - entry.first);
      const auto lifetime = provider.mapping_lifetime(
          entry.first, static_cast<size_t>(length), MemoryProtection::none);
      return lifetime && lifetime.epoch == entry.second.epoch;
    }
    if (!blocks_.empty()) {
      const auto& entry = *blocks_.begin();
      const uint64_t length = std::min<uint64_t>(kPage, entry.second.size);
      const auto lifetime = provider.mapping_lifetime(
          base_ + entry.first, static_cast<size_t>(length),
          MemoryProtection::read | MemoryProtection::write);
      return lifetime && lifetime.epoch == entry.second.epoch;
    }
    return false;
  }

  VmStatus reserve(GuestMemoryProvider& provider, uint64_t region_size,
                   VmError& error) noexcept {
    if (active()) return fail(error, VmStatus::invalid_argument, base_, region_size);
    if (!region_size || (region_size % kPage))
      return fail(error, VmStatus::misaligned, 0, region_size);
    if (region_size > SIZE_MAX)
      return fail(error, VmStatus::overflow, 0, region_size);
    GuestAllocation allocation{};
    VmError inner{};
    if (auto status = provider.allocate_anonymous(
            0, static_cast<size_t>(region_size), MemoryProtection::none, false, allocation, inner);
        status != VmStatus::ok) {
      error = inner;
      return status;
    }
    if (!allocation.lifetime || allocation.range.start == 0 ||
        allocation.range.size() != region_size) {
      (void)provider.release(allocation, inner);
      return fail(error, VmStatus::host_error, allocation.range.start, allocation.range.size());
    }
    allocated_ = allocation.range.start;
    base_ = allocated_;
    size_ = region_size;
    blocks_.clear();
    pieces_.clear();
    pieces_.emplace(allocated_, Piece{allocated_ + region_size, allocation.lifetime.epoch});
    error = {};
    return VmStatus::ok;
  }

  // Maps region [offset, offset+size) at base()+offset as a real shared alias
  // of the device range. already is set when the identical live mapping was
  // already present (repeated cached block ask).
  VmStatus map_block(GuestMemoryProvider& provider, int fd, uint64_t offset, size_t size,
                     bool& already, VmError& error) noexcept {
    already = false;
    if (!active()) return fail(error, VmStatus::not_reserved, 0, size);
    if ((offset % kPage) || (size % kPage))
      return fail(error, VmStatus::misaligned, base_ + offset, size);
    if (fd < 0 || !size || size > HostOwnedSharedBuffer::kMaxDeviceBytes ||
        offset > size_ || size > size_ - offset)
      return fail(error, VmStatus::invalid_argument, base_ + offset, size);
    if (!live(provider)) return fail(error, VmStatus::not_reserved, base_ + offset, size);
    const uint64_t start = base_ + offset;
    const uint64_t end = start + size;

    auto existing = blocks_.find(offset);
    if (existing != blocks_.end()) {
      if (existing->second.size == size) {
        const auto lifetime =
            provider.mapping_lifetime(start, size,
                                      MemoryProtection::read | MemoryProtection::write);
        if (lifetime && lifetime.epoch == existing->second.epoch) {
          already = true;
          error = {};
          return VmStatus::ok;
        }
        blocks_.erase(existing);
        return fail(error, VmStatus::not_reserved, start, size);
      }
      VmError drop_error{};
      const auto dropped = unmap_block(provider, offset, drop_error);
      if (dropped != VmStatus::ok && dropped != VmStatus::not_reserved) {
        error = drop_error;
        return dropped;
      }
    }
    for (const auto& entry : blocks_) {
      const uint64_t other_start = base_ + entry.first;
      if (entry.first == offset) continue;
      if (other_start < end && start < other_start + entry.second.size)
        return fail(error, VmStatus::overlap, start, size);
    }
    if (const auto covered = verify_pieces(provider, start, end); covered != VmStatus::ok)
      return fail(error, covered, start, size);

    std::unique_ptr<HostOwnedSharedBuffer> backing;
    VmError backing_error{};
    if (auto status = HostOwnedSharedBuffer::create_device_range(fd, offset, size, backing,
                                                                 backing_error);
        status != VmStatus::ok) {
      error = backing_error;
      return status;
    }
    auto* mapper = guest_host_shared_mapping_provider(&provider);
    if (!mapper) return fail(error, VmStatus::host_error, start, size);

    VmError inner{};
    if (auto status = provider.deallocate({start, end}, inner); status != VmStatus::ok) {
      error = inner;
      return status;
    }
    remove_pieces(start, end);
    GuestAllocation mapped{};
    auto status = mapper->map_host_shared(*backing, start,
                                          MemoryProtection::read | MemoryProtection::write,
                                          true, mapped, inner);
    if (status != VmStatus::ok || mapped.range.start != start || mapped.range.size() != size ||
        !mapped.lifetime) {
      GuestAllocation restored{};
      VmError restore_error{};
      const auto restored_status = provider.allocate_anonymous(
          start, size, MemoryProtection::none, true, restored, restore_error);
      if (restored_status == VmStatus::ok && restored.range.start == start &&
          restored.range.size() == size && restored.lifetime)
        insert_piece(start, end, restored.lifetime.epoch);
      if (status == VmStatus::ok)
        return fail(error, VmStatus::host_error, start, size);
      error = inner;
      return status;
    }
    blocks_.emplace(offset, Block{size, mapped.lifetime.epoch});
    error = {};
    return VmStatus::ok;
  }

  VmStatus unmap_block(GuestMemoryProvider& provider, uint64_t offset,
                       VmError& error) noexcept {
    if (!active()) return fail(error, VmStatus::not_reserved, 0, 0);
    auto it = blocks_.find(offset);
    if (it == blocks_.end()) return fail(error, VmStatus::not_reserved, base_ + offset, 0);
    const Block block = it->second;
    const uint64_t start = base_ + offset;
    if (!live(provider)) {
      blocks_.erase(it);
      return fail(error, VmStatus::not_reserved, start, block.size);
    }
    const auto lifetime = provider.mapping_lifetime(
        start, static_cast<size_t>(block.size),
        MemoryProtection::read | MemoryProtection::write);
    if (!lifetime || lifetime.epoch != block.epoch) {
      blocks_.erase(it);
      return fail(error, VmStatus::not_reserved, start, block.size);
    }
    GuestAllocation allocation{{start, start + block.size}, {block.epoch}};
    VmError inner{};
    if (auto status = provider.release(allocation, inner); status != VmStatus::ok) {
      if (status == VmStatus::not_reserved || status == VmStatus::unmapped)
        blocks_.erase(it);
      error = inner;
      return status;
    }
    GuestAllocation restored{};
    VmError restore_error{};
    const auto status = provider.allocate_anonymous(
        start, static_cast<size_t>(block.size), MemoryProtection::none, true, restored,
        restore_error);
    blocks_.erase(it);
    if (status != VmStatus::ok) {
      error = restore_error;
      return status;
    }
    if (restored.range.start != start || restored.range.size() != block.size ||
        !restored.lifetime)
      return fail(error, VmStatus::host_error, start, block.size);
    insert_piece(start, start + block.size, restored.lifetime.epoch);
    error = {};
    return VmStatus::ok;
  }

  void forget_block(uint64_t offset) noexcept { blocks_.erase(offset); }

  // Releases every live block and placeholder piece when the provider is
  // present. Without a provider (fork child) or after the guest address space
  // was replaced, only forgets local state instead of touching another VM.
  void close(GuestMemoryProvider* provider) noexcept {
    if (provider && active() && live(*provider)) {
      while (!blocks_.empty()) {
        const uint64_t offset = blocks_.begin()->first;
        VmError inner{};
        const auto status = unmap_block(*provider, offset, inner);
        if (status != VmStatus::ok && blocks_.contains(offset)) blocks_.erase(offset);
      }
      for (const auto& entry : pieces_) {
        if (entry.second.end <= entry.first) continue;
        const auto lifetime = provider->mapping_lifetime(
            entry.first, static_cast<size_t>(entry.second.end - entry.first),
            MemoryProtection::none);
        if (!lifetime || lifetime.epoch != entry.second.epoch) continue;
        VmError inner{};
        (void)provider->deallocate({entry.first, entry.second.end}, inner);
      }
    }
    forget();
  }

  void forget() noexcept {
    blocks_.clear();
    pieces_.clear();
    allocated_ = base_ = size_ = 0;
  }

 private:
  struct Piece {
    uint64_t end = 0;
    uint64_t epoch = 0;
  };
  struct Block {
    uint64_t size = 0;
    uint64_t epoch = 0;
  };

  static VmStatus fail(VmError& error, VmStatus status, uint64_t start,
                       uint64_t size) noexcept {
    error = {};
    error.status = status;
    error.failing_start = start;
    error.failing_size = size;
    return status;
  }

  VmStatus verify_pieces(GuestMemoryProvider& provider, uint64_t start,
                         uint64_t end) const noexcept {
    uint64_t cursor = start;
    auto it = pieces_.upper_bound(start);
    if (it == pieces_.begin()) return VmStatus::unmapped;
    --it;
    while (cursor < end) {
      if (it == pieces_.end() || it->first > cursor || it->second.end <= cursor)
        return VmStatus::unmapped;
      const uint64_t stop = std::min(end, it->second.end);
      const auto lifetime = provider.mapping_lifetime(
          cursor, static_cast<size_t>(stop - cursor), MemoryProtection::none);
      if (!lifetime || lifetime.epoch != it->second.epoch) return VmStatus::not_reserved;
      cursor = stop;
      if (cursor >= it->second.end) ++it;
    }
    return VmStatus::ok;
  }

  void remove_pieces(uint64_t start, uint64_t end) noexcept {
    auto it = pieces_.upper_bound(start);
    if (it != pieces_.begin()) --it;
    while (it != pieces_.end() && it->first < end) {
      if (it->second.end <= start) {
        ++it;
        continue;
      }
      const uint64_t piece_start = it->first;
      const uint64_t piece_end = it->second.end;
      const uint64_t epoch = it->second.epoch;
      it = pieces_.erase(it);
      if (piece_start < start) pieces_.emplace(piece_start, Piece{start, epoch});
      if (piece_end > end) {
        pieces_.emplace(end, Piece{piece_end, epoch});
        break;
      }
    }
  }

  void insert_piece(uint64_t start, uint64_t end, uint64_t epoch) noexcept {
    if (start >= end || !epoch) return;
    auto it = pieces_.emplace(start, Piece{end, epoch}).first;
    if (it != pieces_.begin()) {
      auto previous = std::prev(it);
      if (previous->second.end == start && previous->second.epoch == epoch) {
        previous->second.end = end;
        pieces_.erase(it);
        it = previous;
      }
    }
    auto next = std::next(it);
    if (next != pieces_.end() && it->second.end == next->first &&
        it->second.epoch == next->second.epoch) {
      it->second.end = next->second.end;
      pieces_.erase(next);
    }
  }

  uint64_t allocated_ = 0;
  uint64_t base_ = 0;
  uint64_t size_ = 0;
  std::map<uint64_t, Block> blocks_;
  std::map<uint64_t, Piece> pieces_;
};

}  // namespace cider::api
