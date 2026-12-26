// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/platform_clock.h"
#include "host/linux/platform_clock.h"

#include <atomic>

namespace cider::upstream::platform_clock {

// A runner is one guest architecture per process. A process-wide provider
// binds before any shared ikernel clock read and never changes its domain.
// Native code supplies its calibrated ns reader; translated code supplies a
// host monotonic reader. Guest units are exported only at ABI boundaries.
struct Provider {
  api::ClockProfile guest;
  uint64_t (*read_internal_ns)() noexcept = nullptr;
};

class Binding {
 public:
  // Provider objects must have static lifetime. Binding the same provider is
  // idempotent; switching after any use (including default selection) fails.
  bool bind(const Provider& provider) noexcept {
    if (!provider.guest.valid() || !provider.read_internal_ns) return false;
    const Provider* expected = nullptr;
    return selected_.compare_exchange_strong(expected, &provider,
                                              std::memory_order_acq_rel,
                                              std::memory_order_acquire) ||
           expected == &provider;
  }

  const Provider* current() const noexcept {
    return selected_.load(std::memory_order_acquire);
  }

  const Provider& current_or_bind(const Provider& fallback) noexcept {
    if (auto* selected = current()) return *selected;
    // Production fallback is a valid static provider.
    bind(fallback);
    if (auto* selected = current()) return *selected;
    return fallback;
  }

 private:
  std::atomic<const Provider*> selected_{nullptr};
};

inline Binding process_binding;
inline constexpr Provider arm64_provider{
    api::kArm64Clock, &host::linux_clock::monotonic_ns};

inline bool bind(const Provider& provider) noexcept {
  return process_binding.bind(provider);
}
inline const Provider* current() noexcept { return process_binding.current(); }
inline const Provider& current_or_bind(const Provider& fallback) noexcept {
  return process_binding.current_or_bind(fallback);
}
inline uint64_t guest_ticks(const Provider& provider) noexcept {
  return api::ns_to_ticks(provider.read_internal_ns(), provider.guest);
}
inline uint64_t guest_deadline_ns(uint64_t ticks, const Provider& provider) noexcept {
  return api::ticks_to_ns_ceil(ticks, provider.guest);
}

}  // namespace cider::upstream::platform_clock
