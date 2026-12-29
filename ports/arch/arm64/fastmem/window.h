// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

#include <sys/mman.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace cider::unrosetta2::fastmem {

// Optional second base of a private JIT's UserCallbacks. The emitter checks
// the callback type, table identity and exact load PC at compilation only.
// Owns the split tables *instead of* FastTable. Destroy the JIT first.
class Window {
 public:
  static constexpr size_t entries = arch::arm64::kGuestAddressLimit >> 12;
  static constexpr size_t write_offset = entries * sizeof(void*);
  static constexpr uint64_t capacity = 2 * 1024 * 1024;
  static_assert(sizeof(void*) == 8 && write_offset == (1u << 30));
  static_assert(capacity % kPageSize == 0);

  // No guest slot doubles as metadata. R14 still points at read slot 0.
  // The descriptor is in a private extra host page immediately before it.
  struct Descriptor {
    uint64_t begin;
    uint64_t starts;  // valid starting offsets for one 8-byte read
    uint64_t bias;
  };
  static constexpr int begin_disp = -int(sizeof(Descriptor));
  static constexpr int starts_disp = begin_disp + int(offsetof(Descriptor, starts));
  static constexpr int bias_disp = begin_disp + int(offsetof(Descriptor, bias));

  Window(Guest& guest, std::vector<uint64_t> load_pcs) : guest_(guest), sites_(std::move(load_pcs)) {
    std::sort(sites_.begin(), sites_.end());
    void* raw = mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) return;
    storage_ = static_cast<uint8_t*>(raw);
    descriptor_ = std::construct_at(reinterpret_cast<Descriptor*>(storage_ + prefix - sizeof(Descriptor)));
  }

  Window(const Window&) = delete;
  Window& operator=(const Window&) = delete;
  ~Window() {
    if (storage_) munmap(storage_, bytes);
  }

  void** table() const noexcept {
    return storage_ ? reinterpret_cast<void**>(storage_ + prefix) : nullptr;
  }
  bool selected(void** bound_table, uint64_t pc) const noexcept {
    return storage_ && bound_table == table() && std::binary_search(sites_.begin(), sites_.end(), pc);
  }

  // A ticket never contains a host pointer. Revalidate the live descriptor
  // even for an unchanged epoch: protect/split and no-copy alias promotion
  // can preserve the allocation receipt. Never carry a bias across Run().
  struct Ticket {
    uint64_t address;
    uint64_t epoch;
  };

  // Single-owner stopped-guest discipline, as for Guest::observer. Create
  // immediately around one synchronous JIT Run; no concurrent VM mutation.
  // Invalidate *before* publishing even a failed or rolled-back change.
  class Lease final : public MemoryObserver {
   public:
    Lease(Window& window, Ticket ticket) noexcept : window_(window) {
      window_.clear();
      if (window_.leased_ || !window_.prepare(ticket)) return;
      window_.leased_ = true;
      attached_ = true;
      previous_ = window_.guest_.observer;
      window_.guest_.observer = this;
    }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    ~Lease() override {
      if (!attached_) return;
      window_.clear();
      if (window_.guest_.observer == this) window_.guest_.observer = previous_;
      window_.leased_ = false;
    }
    bool active() const noexcept { return attached_ && window_.descriptor_->starts; }

    bool map(const Mapping& mapping) override {
      window_.clear();
      return !previous_ || previous_->map(mapping);
    }
    bool protect(uint64_t va, uint64_t size, uint32_t protection) override {
      window_.clear();
      return !previous_ || previous_->protect(va, size, protection);
    }
    bool unmap(uint64_t va, uint64_t size) override {
      window_.clear();
      return !previous_ || previous_->unmap(va, size);
    }

   private:
    Window& window_;
    MemoryObserver* previous_ = nullptr;
    bool attached_ = false;
  };

 private:
  static constexpr size_t prefix = 4096, bytes = prefix + 2 * write_offset;
  Guest& guest_;
  std::vector<uint64_t> sites_;
  uint8_t* storage_ = nullptr;
  Descriptor* descriptor_ = nullptr;
  bool leased_ = false;

  void clear() noexcept {
    if (descriptor_) *descriptor_ = {};
  }

  bool prepare(Ticket t) noexcept {
    if (!descriptor_ || sites_.empty() || !t.epoch || !guest_.memory_consistent() ||
        t.address >= arch::arm64::kGuestAddressLimit) return false;
    const auto& ledger = guest_.mappings;
    const auto it = std::lower_bound(ledger.begin(), ledger.end(), t.address,
        [](const Mapping& m, uint64_t va) { return m.end <= va; });
    if (it == ledger.end() || it->begin > t.address || it->end > arch::arm64::kGuestAddressLimit ||
        (it->begin | it->end) % kPageSize || it->end - t.address < 8 ||
        it->epoch != t.epoch || it->object_id != t.epoch || !it->host ||
        it->protection != (Read | Write) || it->shared || it->external || it->local_alias) return false;

    // Clip to a single current record, even if two neighbours have the
    // same epoch and bias. Keep the ticket's complete load inside the span.
    const auto last = (t.address + 7) & ~(kPageSize - 1);
    const auto begin = std::max(it->begin, last - std::min(last, capacity / 2));
    const auto length = std::min(capacity, it->end - begin);
    const auto bias = reinterpret_cast<uintptr_t>(it->host) - it->begin;
    *descriptor_ = {begin, length - 7, bias};
    return true;
  }
};

}  // namespace cider::unrosetta2::fastmem
