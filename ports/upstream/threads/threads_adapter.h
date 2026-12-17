// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework K6 (threads): adapter diagnostics for standalone tests and
// integration verification. The production ABI symbols live in
// idroid::threads (kernel/threads.h); these helpers are not referenced by the
// upstream kernel objects.

#pragma once

#include <cstdint>

namespace cider::upstream::threads {

struct WorkqStats {
  int workers = 0;
  int idle = 0;
  int constrained = 0;
  int pending = 0;
  bool kevent_requested_normal = false;
  bool kevent_requested_manager = false;
  bool manager_busy = false;
  uint64_t workers_started = 0;
  uint64_t worker_start_failures = 0;
};

WorkqStats workq_stats() noexcept;

}  // namespace cider::upstream::threads
