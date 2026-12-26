// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/platform_clock.h"

#include <atomic>
#include <cstdint>
#include <time.h>

namespace cider::host::linux_clock {

inline bool read_ns(clockid_t clock, uint64_t& ns) noexcept {
  timespec ts{};
  if (clock_gettime(clock, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 ||
      ts.tv_nsec >= static_cast<long>(api::kInternalFrequencyHz))
    return false;
  uint64_t sec = static_cast<uint64_t>(ts.tv_sec);
  uint64_t fraction = static_cast<uint64_t>(ts.tv_nsec);
  if (sec > (UINT64_MAX - fraction) / api::kInternalFrequencyHz) return false;
  ns = sec * api::kInternalFrequencyHz + fraction;
  return true;
}

// CLOCK_MONOTONIC excludes suspend; preserve the existing emulated guest
// counter's epoch (the Linux std::chrono::steady_clock clock). Shared ARM
// kernel internal ns and the guest counter use the same domain.
inline uint64_t monotonic_ns() noexcept {
  static std::atomic<uint64_t> last{0};
  uint64_t sample = 0;
  if (!read_ns(CLOCK_MONOTONIC, sample)) return last.load(std::memory_order_acquire);
  uint64_t previous = last.load(std::memory_order_relaxed);
  while (sample > previous &&
         !last.compare_exchange_weak(previous, sample, std::memory_order_acq_rel,
                                     std::memory_order_relaxed)) {}
  // Never invent advancement if the host clock is unavailable. Repeated
  // readings may match (in particular a 24 MHz guest's quantized ticks).
  return sample > previous ? sample : previous;
}

// Choose raw vs fallback once: mixing domains after a transient read
// failure would invalidate a TSC calibration and could change the epoch.
inline uint64_t monotonic_raw_ns() noexcept {
  static const clockid_t source = [] {
    uint64_t ignored = 0;
    return read_ns(CLOCK_MONOTONIC_RAW, ignored) ? CLOCK_MONOTONIC_RAW : CLOCK_MONOTONIC;
  }();
  uint64_t ns = 0;
  return read_ns(source, ns) ? ns : 0;
}

// Wall time of host boot. This is not an absolute monotonic deadline.
inline bool boot_epoch_usec(uint64_t& usec) noexcept {
  uint64_t wall = 0, uptime = 0;
  if (!read_ns(CLOCK_REALTIME, wall) || !read_ns(CLOCK_BOOTTIME, uptime) ||
      wall < uptime) return false;
  usec = (wall - uptime) / 1000;
  return true;
}

}  // namespace cider::host::linux_clock
