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
// unit provides the strong definition: it installs a per-thread dispatcher that
// adapts the saved Linux SyscallFrame to a ucontext_t, runs idroid::trap::dispatch
// (the real BSD/Mach bridge), delivers any pending guest signals, and copies the
// result back. It is compiled only into the mounted (cider) build so the
// standalone K6 and K1 test targets keep their thin, dispatch-free link.

#include <ucontext.h>

#include "host/linux/sud/selector.h"
#include "signals.h"
#include "trap.h"
#include "upstream/signal/signal_delivery.h"

namespace {

// Mirrors boot/upstream_boot.cpp's sud_syscall_handler: the SUD SIGSYS callback
// runs with selector == ALLOW on the alternate signal stack. Build a ucontext_t
// from the saved frame, let the ikernel dispatch bridge service it, then write
// the (possibly rewritten) registers back so the handler resumes the guest with
// the correct syscall return value and any workqueue context restart.
void thread_sud_syscall_handler(cider::sud::SyscallFrame& frame, void* /*user_data*/) noexcept {
  // 优先复用 SIGSYS 的真实 ucontext_t，确保延迟信号投递与 sigreturn 能完整读写
  // callee-saved 寄存器 (RBX/RBP/R12-R15)、fpregs (FXSAVE/XMM) 以及 uc_sigmask。
  ucontext_t fallback_uc{};
  ucontext_t* const uc = frame.host_ucontext != nullptr
                             ? static_cast<ucontext_t*>(frame.host_ucontext)
                             : &fallback_uc;
  greg_t* const g = uc->uc_mcontext.gregs;
  if (frame.host_ucontext == nullptr) {
    g[REG_RAX] = static_cast<greg_t>(frame.rax);
    g[REG_RDI] = static_cast<greg_t>(frame.rdi);
    g[REG_RSI] = static_cast<greg_t>(frame.rsi);
    g[REG_RDX] = static_cast<greg_t>(frame.rdx);
    g[REG_R10] = static_cast<greg_t>(frame.r10);
    g[REG_R8] = static_cast<greg_t>(frame.r8);
    g[REG_R9] = static_cast<greg_t>(frame.r9);
    g[REG_RCX] = static_cast<greg_t>(frame.rcx);
    g[REG_R11] = static_cast<greg_t>(frame.r11);
    g[REG_RIP] = static_cast<greg_t>(frame.rip);
    g[REG_RSP] = static_cast<greg_t>(frame.rsp);
    g[REG_EFL] = static_cast<greg_t>(frame.rflags);
  }

  idroid::trap::dispatch(uc);

  // Syscall-return delivery point: consume Darwin signals queued while this
  // thread was inside the host syscall and install a frame for a caught signal.
  if (idroid::ThreadHost* const th = idroid::current_thread()) {
    (void)idroid_deliver_pending_signals(th, uc);
  }

  frame.rax = static_cast<uint64_t>(g[REG_RAX]);
  frame.rdi = static_cast<uint64_t>(g[REG_RDI]);
  frame.rsi = static_cast<uint64_t>(g[REG_RSI]);
  frame.rdx = static_cast<uint64_t>(g[REG_RDX]);
  frame.r10 = static_cast<uint64_t>(g[REG_R10]);
  frame.r8 = static_cast<uint64_t>(g[REG_R8]);
  frame.r9 = static_cast<uint64_t>(g[REG_R9]);
  frame.rcx = static_cast<uint64_t>(g[REG_RCX]);
  frame.r11 = static_cast<uint64_t>(g[REG_R11]);
  frame.rip = static_cast<uint64_t>(g[REG_RIP]);
  frame.rsp = static_cast<uint64_t>(g[REG_RSP]);
  frame.rflags = static_cast<uint64_t>(g[REG_EFL]);
}

}  // namespace

// Arm per-thread SUD + alternate signal stack for the calling host thread.
// Returns 1 on success, 0 when SUD is unavailable (the caller then runs the thread
// without interception, matching the previous behaviour).
extern "C" int cider_host_thread_sud_begin(void) {
  cider::sud::SudError error{};
  cider::sud::ThreadOptions options{};
  options.handler = &thread_sud_syscall_handler;
  options.user_data = nullptr;
  if (cider::sud::prepare_thread(options, error) != cider::sud::SudStatus::ok) {
    return 0;
  }
  return 1;
}
