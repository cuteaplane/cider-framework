// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

#include <algorithm>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>

namespace cider::unrosetta2::objc {

// Second base of a private JIT's callbacks. The JIT is destroyed first.
// No host mapping pointer survives between runs. Neither a guest VA nor a
// prediction grants access to the mapping that previously occupied it.
class ClassWindow {
 public:
  struct CacheHints {
    uint64_t words[256]{};
    // One translation per selector hash. Only a successful, checked
    // lookup can set a tag. An address derived from the low 48 bits of
    // the cache and a 16-bit index cannot equal UINT64_MAX.
    uint64_t addresses[256];
    uint64_t biases[256];
    uint8_t populated = 0;
    uint64_t direct = 0, trained = 0;
    CacheHints() noexcept { invalidate(); }
    void invalidate() noexcept {
      std::memset(addresses, 0xff, sizeof(addresses));
      std::memset(biases, 0, sizeof(biases));
      populated = 0;
    }
    uint64_t matches = 0;
    uint64_t misses = 0;
  };

  struct State {
    uint64_t begin = 0;
    uint64_t starts = 0;
    uint64_t bias = 0;
    uint64_t hint = UINT64_MAX;
    uint64_t hits = 0;
    uint64_t misses = 0;
  };

  ClassWindow() {
    const char* mode = std::getenv("CIDER_OBJC_CLASS_WINDOW");
    trace_ = mode && std::strcmp(mode, "trace") == 0;
    enabled_ = trace_ || (mode && std::strcmp(mode, "1") == 0);
    const char* hints = std::getenv("CIDER_OBJC_CACHE_HINTS");
    trace_hints_ = hints && std::strcmp(hints, "trace") == 0;
    if (trace_hints_ || (hints && std::strcmp(hints, "1") == 0)) {
      const char* probe = std::getenv("CIDER_OBJC_FIRST_HIT");
      if (probe && std::strcmp(probe, "1") == 0)
        hints_.reset(new (std::nothrow) CacheHints);
    }
  }
  ClassWindow(const ClassWindow&) = delete;
  ClassWindow& operator=(const ClassWindow&) = delete;
  ~ClassWindow() {
    if (trace_ && (state_.hits || state_.misses))
      std::fprintf(stderr, "ur2class1 hits=%" PRIu64 " misses=%" PRIu64 "\n",
                   state_.hits, state_.misses);
    if (trace_hints_ && hints_ && (hints_->matches || hints_->misses))
      std::fprintf(stderr, "ur2hint1 matches=%" PRIu64 " misses=%" PRIu64
                           " direct=%" PRIu64 " trained=%" PRIu64 "\n",
                   hints_->matches, hints_->misses, hints_->direct, hints_->trained);
  }

  State* state() noexcept { return enabled_ ? &state_ : nullptr; }
  bool tracing() const noexcept { return trace_; }

  // Embedded only by verified private probes, stable for the life of the JIT.
  CacheHints* cache_hints() noexcept { return hints_.get(); }
  bool tracing_hints() const noexcept { return trace_hints_; }

  // Guest mapping changes are serialized outside Jit::Run, just as for
  // the existing callback read cache. Recheck even if the hint and epoch
  // stayed the same. A protect or alias promotion can retain both.
  class Lease {
   public:
    Lease(ClassWindow& window, const Guest& guest) noexcept
        : state_(window.state()), buckets_(state_ ? window.cache_hints() : nullptr) {
      if (!state_ || !guest.memory_consistent()) return;
      const auto va = state_->hint;
      constexpr auto limit = arch::arm64::kGuestAddressLimit;
      if (va > limit - 8 || (va & 7)) return;
      const auto& maps = guest.mappings;
      const auto m = std::lower_bound(maps.begin(), maps.end(), va,
          [](const Mapping& item, uint64_t address) { return item.end <= address; });
      if (m == maps.end() || m->begin > va || m->end - va < 8 || m->end > limit ||
          (m->begin | m->end) % kPageSize || !m->host || !m->epoch ||
          m->object_id != m->epoch || m->protection != (Read | Write) ||
          m->shared || m->local_alias) return;
      // Includes MAP_PRIVATE file mappings. This lease only covers translation.
      state_->begin = m->begin;
      state_->bias = reinterpret_cast<uintptr_t>(m->host) - m->begin;
      state_->starts = m->end - m->begin - 7;
    }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    ~Lease() {
      // Even when the class window missed, buckets may have used the
      // read table in this run. Never carry those host addresses over
      // a protection change, remap, fork or switch of guest thread.
      if (buckets_ && buckets_->populated) buckets_->invalidate();
      if (state_) state_->starts = state_->bias = state_->begin = 0;
    }

   private:
    State* state_;
    CacheHints* buckets_;
  };

 private:
  std::unique_ptr<CacheHints> hints_;
  State state_;
  bool enabled_, trace_, trace_hints_;
};

}  // namespace cider::unrosetta2::objc
