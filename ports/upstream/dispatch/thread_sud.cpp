// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): per-host-thread syscall-user-dispatch arming for spawned guest
// threads.
//
// The initial guest process thread arms SUD itself in boot/upstream_boot.cpp.
// Threads later created by the guest (pthread_create -> bsdthread_create and the
// libdispatch workqueue workers) start life as fresh Linux tasks with SUD either
// disabled or inheriting the creator's selector byte as ALLOW, so their guest
// syscalls would execute as raw Linux syscalls and never reach the ikernel. That
// is fatal for the guest libpthread: __pthread_terminate() issues
// bsdthread_terminate (syscall 361), gets a raw ENOSYS back, and reports
// "BUG IN LIBPTHREAD: thread didn't terminate" (ud2).
//
// K6 (ports/upstream/threads/threads_adapter.cpp) calls cider_host_thread_sud_begin()
// on each newly created host thread before entering guest code. This translation
// unit provides the strong definition: it installs the shared SUD ucontext
// callback, which runs idroid::trap::dispatch (the real BSD/Mach bridge) and
// delivers any pending guest signals directly on the SIGSYS ucontext. It is
// compiled only into the mounted (cider) build so the standalone K6 and K1 test
// targets keep their thin, dispatch-free link.

#include <ucontext.h>

#include "host/linux/sud/selector.h"
#include "signals.h"
#include "trap.h"
#include "sud_profile.h"
#include "upstream/signal/signal_delivery.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace {
void profile_dispatch(ucontext_t* uc) noexcept {
  using namespace cider::upstream::sud_profile;
  auto& regs = uc->uc_mcontext.gregs;
  auto* c = select(idroid::g_exe_path, regs[REG_RAX], regs[REG_RDI]);
  if (!c) return idroid::trap::dispatch(uc);
  c->entered.fetch_add(1, std::memory_order_relaxed);
  const auto wall = now(CLOCK_MONOTONIC);
  const auto cpu = now(CLOCK_THREAD_CPUTIME_ID);
  idroid::trap::dispatch(uc);
  const auto cpu_end = now(CLOCK_THREAD_CPUTIME_ID);
  const auto wall_end = now(CLOCK_MONOTONIC);
  if (cpu && cpu_end >= cpu) c->cpu_ns.fetch_add(cpu_end - cpu, std::memory_order_relaxed);
  if (wall && wall_end >= wall) c->wall_ns.fetch_add(wall_end - wall, std::memory_order_relaxed);
  c->returned.fetch_add(1, std::memory_order_relaxed);
}
}  // namespace

// Shared production SUD callback (mounted builds). The boot process thread
// (ports/upstream/boot/upstream_boot.cpp) and spawned guest threads both
// register this function as ThreadOptions::ucontext_handler, so there is one
// dispatch + deferred-signal path and no SyscallFrame snapshot copy.
extern "C" void cider_host_sud_dispatch_ucontext(
    ucontext_t* uc, void* /*user_data*/) noexcept {
  if (uc == nullptr) {
    return;
  }
  if (cider::upstream::sud_profile::counters) profile_dispatch(uc);
  else idroid::trap::dispatch(uc);

  // Syscall-return delivery point: consume Darwin signals queued while this
  // thread was inside the host syscall and install a frame for a caught signal.
  if (idroid::ThreadHost* const th = idroid::current_thread()) {
    (void)idroid_deliver_pending_signals(th, uc);
  }
}

// Arm per-thread SUD + alternate signal stack for the calling host thread.
// Returns 1 on success, 0 when SUD is unavailable (the caller then runs the thread
// without interception, matching the previous behaviour).
extern "C" int cider_host_thread_sud_begin(void) {
  cider::sud::SudError error{};
  cider::sud::ThreadOptions options{};
  options.ucontext_handler = &cider_host_sud_dispatch_ucontext;
  options.user_data = nullptr;
  if (cider::sud::prepare_thread(options, error) != cider::sud::SudStatus::ok) {
    return 0;
  }
  return 1;
}
