// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

#include <algorithm>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace cider::unrosetta2::objc {

// Second base of a private JIT's callbacks. The JIT is destroyed first.
// Only a guest VA survives between runs. A hint gives no right to access
// the mapping that previously occupied that VA.
class ClassWindow {
 public:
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
  }
  ClassWindow(const ClassWindow&) = delete;
  ClassWindow& operator=(const ClassWindow&) = delete;
  ~ClassWindow() {
    if (trace_ && (state_.hits || state_.misses))
      std::fprintf(stderr, "ur2class1 hits=%" PRIu64 " misses=%" PRIu64 "\n",
                   state_.hits, state_.misses);
  }

  State* state() noexcept { return enabled_ ? &state_ : nullptr; }
  bool tracing() const noexcept { return trace_; }

  // Guest mapping changes are serialized outside Jit::Run, just as for
  // the existing callback read cache. Recheck even if the hint and epoch
  // stayed the same. A protect or alias promotion can retain both.
  class Lease {
   public:
    Lease(ClassWindow& window, const Guest& guest) noexcept : state_(window.state()) {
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
      // Includes MAP_PRIVATE file mappings. Never retain the cache word.
      state_->begin = m->begin;
      state_->bias = reinterpret_cast<uintptr_t>(m->host) - m->begin;
      state_->starts = m->end - m->begin - 7;
    }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    ~Lease() {
      if (state_) state_->starts = state_->bias = state_->begin = 0;
    }

   private:
    State* state_;
  };

 private:
  State state_;
  bool enabled_, trace_;
};

}  // namespace cider::unrosetta2::objc
