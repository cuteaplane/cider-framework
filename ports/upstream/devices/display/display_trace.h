// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>

namespace cider::devices::display::trace {

inline const bool enabled = [] {
  const char* value = std::getenv("UNROSETTA2_TRACE_TIMELINE");
  return value && std::strcmp(value, "1") == 0;
}();

// The GPU ledger uses this host clock. Guest Mach ticks and SwapEnd's
// requested presentation time are different domains.
inline uint64_t now_ns() {
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

}  // namespace cider::devices::display::trace
