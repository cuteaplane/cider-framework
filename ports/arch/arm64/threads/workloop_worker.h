// SPDX-License-Identifier: GPL-3.0-or-later
//
// ARM64 workloop worker bridge for Cider's workloop engine (kernel/kevent.cpp).
//
// Cider's workloop engine speaks a raw-pointer ABI: EVFILT_WORKLOOP changes
// carry a guest pointer in ext[1] (the libdispatch queue-state word) that the
// engine dereferences as a host address, and workqueue threads are normally
// created as host x86 threads by kernel/threads.cpp.  The ARM64 runtime has
// neither host-addressable guest memory nor x86 worker threads: guest threads
// are scheduled cooperatively by thread_scheduler.h.
//
// This module is self-contained and owns:
//   * stable host mirror words for every guest workloop state address, so a
//     knote registered by Cider keeps a valid host pointer across syscalls;
//   * translation of kevent_id(375) changes/events (guest <-> Cider), including
//     optional VFS descriptor-number translation;
//   * per-workloop request metadata and per-worker stack/port records;
//   * collection of workloop events into guest worker stacks and spawning of
//     libpthread _pthread_wqthread guest threads (or reporting a work item);
//   * WQOPS_THREAD_WORKLOOP_RETURN(0x100) change application, re-collection,
//     and either restarting the same guest thread with REUSE or retiring it.
//
// Integration notes for the parent runtime are in the implementation file and
// in the final hand-off report.  No existing runtime file is modified here.

#pragma once

#include "thread_service.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace cider::unrosetta2::thread {

// Optional runtime hooks.  All callbacks are nonthrowing and remain borrowed
// for the lifetime of the bridge.
struct WorkloopHooks {
  void* context = nullptr;

  // Reserve a fresh guest Mach thread port (nonzero) for a worker before it is
  // launched.  When set, the bridge records that real port with Cider (via
  // workloop_collect/rebind) instead of a transient token.  The runtime's
  // PortHooks::allocate_thread must hand this same port to the next
  // Scheduler::create call (for example, a one-entry reservation queue).
  // release_port must be idempotent: the bridge calls it when a reserved port
  // is not consumed or when thread creation fails before consumption; if the
  // scheduler already retired the port, release_port is a no-op.
  uint32_t (*reserve_port)(void* context) = nullptr;
  void (*release_port)(void* context, uint32_t port) = nullptr;

  // Optional custom thread creation for a reserved port.  On success the
  // thread is runnable and owns `port` (start.cpu.x[1] is already `port`); on
  // failure the callback must release `port` itself and return a Darwin errno.
  // When null, the bridge calls State::scheduler.create and expects
  // PortHooks::allocate_thread to return the reserved port.  Supplying this
  // hook also allows the runtime to launch a worker while the scheduler has no
  // current runnable thread (Scheduler::create requires one).
  int (*create_thread)(void* context, Guest& guest, State& state,
                       const ThreadStart& start, uint32_t port) = nullptr;

  // Optional descriptor filter ident translation between guest VFS fd numbers
  // and Cider's host fds (EVFILT_READ/WRITE/VNODE/SOCK/EXCEPT).  Return 0 and
  // set *ident on success, or a Darwin errno.  For workloop_return, a failing
  // ident_to_host substitutes an invalid host fd so Cider reports the failure
  // as an EV_ERROR event instead of failing the worker-return syscall.
  int (*ident_to_host)(void* context, int16_t filter, uint64_t* ident) = nullptr;
  int (*ident_to_guest)(void* context, int16_t filter, uint64_t* ident) = nullptr;
};

struct WorkloopSysResult {
  int err = 0;
  uint64_t v0 = 0;
  uint64_t v1 = 0;
};

struct WorkloopKeventResult {
  int err = 0;
  uint64_t v0 = 0;  // event count returned to the guest eventlist
  uint64_t v1 = 0;
  bool worker_spawned = false;   // a wqthread worker was created for this request
  bool request_pending = false;  // a request was observed but not serviced
  uint64_t workloop_id = 0;
  uint64_t workloop_qos = 0;     // priority word for service_workloop/poll
};

struct WorkloopReturnResult {
  int err = 0;
  bool restart = false;      // rewrite current guest thread with `next`
  bool exit_thread = false;  // no events remain; caller should request_exit(0)
  uint64_t workloop_id = 0;
  CpuContext next{};         // complete context when restart == true
};

struct WorkloopWorkItem {
  uint64_t workloop_id = 0;
  uint64_t qos = 0;
  bool async = false;  // registered async knote (timer/Mach port/fd/signal/proc)
};

class WorkloopBridge {
 public:
  WorkloopBridge();
  explicit WorkloopBridge(WorkloopHooks hooks);
  ~WorkloopBridge();
  WorkloopBridge(const WorkloopBridge&) = delete;
  WorkloopBridge& operator=(const WorkloopBridge&) = delete;
  WorkloopBridge(WorkloopBridge&&) noexcept;
  WorkloopBridge& operator=(WorkloopBridge&&) noexcept;

  void set_hooks(WorkloopHooks hooks);
  WorkloopHooks hooks() const;

  // Drop all per-process state: mirror slots, workloop registry, worker
  // records, and pending stack releases.  Call after Cider's kevent reset on
  // fork/exec so no live knote retains a mirror pointer, or on process
  // teardown.
  void reset();

  // kqueue_workloop_ctl(cmd, options, params, size) with guest params copied
  // and workloop create/destroy tracked.
  WorkloopSysResult workloop_ctl(Guest& guest, const uint64_t* a);

  // kevent_id(id, changelist, nchanges, eventlist, nevents, data_out,
  // data_available, flags).  Copies changes from guest, mirrors EVFILT_WORKLOOP
  // ext[1] state words, calls Cider's workloop engine, translates events back
  // and copies them to the guest eventlist.  When the changes request a worker
  // and the scheduler is active, it also collects events and launches a worker
  // through service_workloop (remove the runtime's inline post-kevent_id
  // collect/spawn block when adopting this).
  WorkloopKeventResult kevent_id(Guest& guest, State& state, const uint64_t* a);

  // workq_kernreturn(WQOPS_THREAD_WORKLOOP_RETURN=0x100, eventlist, nevents,
  // prio) for the calling guest worker.  Applies the returned changes, collects
  // more events for the worker's workloop and either requests a context restart
  // at _pthread_wqthread with REUSE (restart=true) or reports exit_thread.
  WorkloopReturnResult workloop_return(Guest& guest, State& state,
                                       const uint64_t* a);

  // Collect events for `id` and launch a worker.  `qos` is a priority word; 0
  // selects the last observed request priority (default QoS if none).  Returns
  // 0 when a worker was spawned, EAGAIN when nothing is deliverable or the
  // workloop is owned/serviced, or a Darwin errno.
  int service_workloop(Guest& guest, State& state, uint64_t id,
                       uint64_t qos = 0);

  // Service known workloops that may have pending asynchronous work (timers,
  // Mach ports, descriptors, signals, proc events).  Call at a stopped
  // boundary while a guest thread is runnable, or provide create_thread for
  // idle wakeups.  Returns the number of workers spawned.
  int poll(Guest& guest, State& state);

  // Report workloops that may need service (no live worker or owner).  The
  // runtime can use this to log or schedule a spawn instead of calling poll().
  std::vector<WorkloopWorkItem> pending_work() const;

  // Spawn a worker from events already collected by the caller into host
  // buffers (Cider workloop_collect layout).  `service_token` is the thread id
  // passed to workloop_collect; when nonzero and different from the new guest
  // port the bridge rebinds Cider's servicer/owner record.
  Result spawn_worker(Guest& guest, State& state, uint64_t id, uint64_t qos,
                      const uint8_t* events, size_t nevents,
                      const uint8_t* host_data, size_t data_size,
                      size_t data_left, uint32_t service_token = 0);

  // Unmap guest stacks retired by workloop_return.  Safe at a stopped boundary.
  void reap_stacks(Guest& guest);

  void forget_workloop(uint64_t id);

  size_t mirror_count() const;
  size_t known_workloop_count() const;
  size_t worker_count() const;
  bool is_worker(uint32_t port) const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace cider::unrosetta2::thread
