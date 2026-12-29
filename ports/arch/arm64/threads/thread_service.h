// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "thread_scheduler.h"

#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <utility>

namespace cider::unrosetta2::thread {

struct Result {
  int err = 0;
  uint64_t v0 = 0;
  uint64_t v1 = 0;
  // Mutually exclusive with a synchronous return; caller must save the trap.
  std::optional<DeferredWait> deferred{};
};

// Process-local service; LocalState mirrors the currently running virtual
// thread. Scheduler activation is opt-in only after complete backend support.
struct State : LocalState {
  int pid = 0;
  uint64_t bsdthread_register_flags = 0;
  uint64_t thread_self = 0;  // registered pthread entry stub
  uint64_t wqthread = 0;
  uint32_t pthread_size = 0, tsd_offset = 0, mach_thread_self_offset = 0;
  uint64_t dispatchqueue_offset = 0;
  bool registered = false;
  bool has_thread_offsets = false;
  bool workq_opened = false;
  // A psynch drop can run before the locker reaches the kernel.
  struct Grant { uint64_t epoch; uint32_t count; };
  std::map<uint64_t, Grant> mutex_grants;
  bool identity_registered = false;
  bool park_after_syscall = false;
  bool returning_worker = false;
  std::map<uint32_t, std::pair<uint64_t, uint64_t>> workloop_threads;
  // Threads created by workq_kernreturn / workloop dispatch are tagged
  // THREAD_TAG_WORKQUEUE in XNU; non-workloop workers start bound to a
  // workqueue thread request and support WORKQ_SET_SELF_WQ_KEVENT_UNBIND.
  std::set<uint32_t> workqueue_threads;
  std::set<uint32_t> bound_workqueue_threads;
  SignalActions actions{};
  Scheduler scheduler;
};

bool init(State& state, int guest_pid);
// The runner supplies eight ABI argument slots for direct calls. Reject
// indirect calls requiring unavailable arguments in the dispatcher.
Result dispatch(Guest& guest, State& state, uint64_t number, const uint64_t* args);
bool handles(uint64_t number);
// Start a libpthread wqthread worker for workloop `id` with host-collected
// events/data copied into its guest stack. Parent runtime calls this after
// collecting events through idroid::kevent::workloop_collect.
Result spawn_workloop_worker(Guest& guest, State& state, uint64_t id, uint64_t qos,
                             const uint8_t* events, size_t nevents,
                             const uint8_t* host_data, size_t data_size,
                             size_t data_left, bool from_idle = false,
                             uint64_t service_token = 0, bool workloop = true,
                             bool manager = false);
// Stable host mirrors for guest workloop queue-state words (kernel/kevent.cpp
// reads ext[1] as a host address). Shared by runtime kevent_id and worker
// return paths.
void sync_workloop_mirrors(Guest& guest);
uint64_t* workloop_mirror_word(Guest& guest, uint64_t guest_addr);
// Only after kevent has discarded the previous task's queue-state pointers.
void reset_workloop_mirrors();

}  // namespace cider::unrosetta2::thread
