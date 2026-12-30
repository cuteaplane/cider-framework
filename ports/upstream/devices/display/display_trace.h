// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>

namespace cider::devices::display::trace {

inline const bool enabled = [] {
  const char* value = std::getenv("UNROSETTA2_TRACE_TIMELINE");
  return value && std::strcmp(value, "1") == 0;
}();

// Optional executor-side snapshot. Never access a scheduler from a worker.
inline thread_local int (*runnable_peers)() noexcept = nullptr;
inline thread_local void (*engine_counters)(std::array<int64_t, 7>&, int (*)() noexcept) noexcept = nullptr;

// The GPU ledger uses this host clock. Guest Mach ticks and SwapEnd's
// requested presentation time are different domains.
inline uint64_t now_ns(clockid_t clock = CLOCK_MONOTONIC) {
  timespec ts{};
  if (clock_gettime(clock, &ts) != 0) return 0;
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

}  // namespace cider::devices::display::trace
