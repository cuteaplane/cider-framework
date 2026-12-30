// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace cider::unrosetta2 {

// Private x64 emitter metadata. All targets share one site pool, with
// one-based indices and zero terminating each target's incoming chain.
template <template <class> class Alloc = std::allocator>
class LinkSites {
 public:
  uint32_t add(uint64_t address, uint8_t kind, uint32_t next, int32_t stub) {
    assert((address >> 61) == 0 && kind < 8 && next <= sites_.size());
    // The emitter uses three tag bits and 61 address bits. Tag the byte
    // address before taking an unsigned delta, so unaligned sites work too.
    // Allow 64 MiB before the first site and 448 MiB after it, covering the
    // normal 384 MiB code cache. Earlier sites wrap modulo 2^64 and need
    // the high word, just like distant overflow or shared slabs.
    if (sites_.empty()) base_ = (address - (uint64_t{64} << 20)) << 3;
    const uint64_t delta = ((address << 3) | kind) - base_;
    append(high_, static_cast<uint32_t>(delta >> 32));
    append(stubs_, stub);
    sites_.push_back({static_cast<uint32_t>(delta), next});
    return static_cast<uint32_t>(sites_.size());
  }

  // The live linker can remove the last jump when its target becomes
  // the next block. Return the former head of this exact target chain.
  uint32_t drop_last([[maybe_unused]] uint32_t head) {
    assert(head && head == sites_.size());
    const auto next = sites_.back().next;
    sites_.pop_back();
    if (!high_.empty()) high_.pop_back();
    if (!stubs_.empty()) stubs_.pop_back();
    return next;
  }

  template <class F>
  void for_each(uint32_t head, F&& visit) const {
    while (head) {
      const size_t index = head - 1;
      const auto site = sites_[index];
      const uint64_t high = high_.empty() ? 0 : high_[index];
      const uint64_t tagged = base_ + ((high << 32) | site.low);
      visit(tagged >> 3, static_cast<uint8_t>(tagged & 7), stubs_.empty() ? 0 : stubs_[index]);
      head = site.next;
    }
  }

  void clear() {
    sites_.clear();
    high_.clear();
    stubs_.clear();
  }

  size_t memory_bytes() const {
    return sites_.capacity() * sizeof(Site) + high_.capacity() * sizeof(uint32_t) +
           stubs_.capacity() * sizeof(int32_t);
  }

 private:
  struct Site {
    uint32_t low;
    uint32_t next;
  };
  static_assert(sizeof(Site) == 8);

  // Materialize each optional column on its first nonzero value. Prior
  // indices must still resolve to zero when traversing an older chain.
  template <class T>
  void append(std::vector<T, Alloc<T>>& column, T value) {
    if (column.empty()) {
      if (!value) return;
      column.resize(sites_.size() + 1);
      column.back() = value;
      return;
    }
    column.push_back(value);
  }

  uint64_t base_{};
  std::vector<Site, Alloc<Site>> sites_;
  std::vector<uint32_t, Alloc<uint32_t>> high_;
  std::vector<int32_t, Alloc<int32_t>> stubs_;
};

}  // namespace cider::unrosetta2
