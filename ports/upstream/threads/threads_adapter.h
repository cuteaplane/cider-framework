// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework K6 (threads): adapter diagnostics for standalone tests and
// integration verification. The production ABI symbols live in
// idroid::threads (kernel/threads.h); these helpers are not referenced by the
// upstream kernel objects.

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <ctime>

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

// Old-generation worker drain state (POSIX_SPAWN_SETEXEC / execve). kill_others()
// sets draining, refuses new workqueue requests, retires idle worker threads and
// waits (bounded) for the old generation to leave before reset_after_fork().
struct KillStats {
  bool draining = false;      // new workqueue requests are refused
  int active = 0;             // live worker host threads of this generation
  uint64_t last_stopped = 0;  // workers that left during the last kill_others()
  int last_active = 0;        // workers still active when the last kill_others() returned
  bool timed_out = false;     // the last kill_others() hit its timeout
};

KillStats kill_stats() noexcept;
void set_kill_timeout_ms(uint32_t ms) noexcept;
// Process-wide switch used by the ARM64 runtime: while true, Cider's x86 host
// workqueue worker spawning is suspended. Requests notify the cooperative
// scheduler instead. Defaults to false.
void set_host_workqueue_suspended(bool suspended) noexcept;

// One idle consumer per process. Construct before collecting work so a
// concurrent notification between the empty check and sleep is observable.
class WorkqueueWait {
 public:
  WorkqueueWait() noexcept;
  ~WorkqueueWait();
  WorkqueueWait(const WorkqueueWait&) = delete;
  WorkqueueWait& operator=(const WorkqueueWait&) = delete;
  // CLOCK_MONOTONIC absolute deadline. Returns 0 on notification, otherwise
  // ETIMEDOUT or a host error number. Always recheck the queues on wake.
  int wait_until(const timespec& absolute) const noexcept;

 private:
  std::atomic<uint32_t>* word_;
  uint32_t snapshot_;
  bool collecting_;
};
// White-box diagnostic for the timeout path: set the live-worker count without a
// real thread so the bounded wait can be exercised deterministically. Returns the
// previous value.
int debug_set_active_workers(int active) noexcept;

// White-box diagnostic: the host pthread stack size the adapter actually requests
// for a caller-requested size. Glibc rejects a pthread_create whose stack cannot
// hold the executable's static TLS, so this clamps up to a >= 1 MiB floor. Lets
// the K6 test prove bsdthread_create/workqueue host threads are created with a
// live, large-enough stack instead of failing with EINVAL/EAGAIN.
std::size_t debug_host_thread_stack_size(std::size_t requested) noexcept;

}  // namespace cider::upstream::threads
