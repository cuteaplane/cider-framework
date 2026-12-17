// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework K2 (signal): guest signal delivery closed loop.
//
// This header exposes the deferred guest-signal delivery path added on top of
// the queueing done by idroid_signal_dispatch(). Pending Darwin signals are
// connected to ports/arch/x86_64/threads/signal_frame.cpp's
// build_guest_signal_frame() so that, before the guest resumes, a caught
// signal is turned into a real Darwin x86_64 signal frame and the host
// ucontext is rewritten to enter the guest trampoline. The reference behaviour
// is modelled on Apfelkern kernel/signals.cpp deliver_pending_guest_signal()
// (GPL-3.0-or-later); see the fusion plan section 3.
//
// Counters (queued / selected thread / frame built / restored) are recorded to
// make the loop observable in unit tests without a full guest image.

#pragma once

#include <cstdint>
#include <ucontext.h>

#include "signals.h"

namespace idroid {

struct SignalDeliveryStats {
  // Signals queued by idroid_signal_dispatch() (per-thread or process-global).
  uint64_t queued = 0;
  // Delivery calls that found a live target thread with deliverable, unblocked
  // pending signals (a thread was selected to receive a signal).
  uint64_t selected = 0;
  // Darwin x86_64 signal frames successfully built and installed.
  uint64_t frame_built = 0;
  // Successful guest_sigreturn() restores of a delivered frame.
  uint64_t restored = 0;
};

// Consume the calling thread's pending Darwin signals and, for the highest
// priority caught/unblocked one, build a Darwin signal frame into guest memory
// and rewrite *uc to enter the guest trampoline. Handles the guest signal mask,
// blocked-signal unblocking, the alternate signal stack, SA_RESTART rewind and
// SA_RESETHAND. `from_host_signal` selects how the host mask is updated: for a
// delivery from inside a host signal handler (return via rt_sigreturn) the
// frame's uc_sigmask is updated; otherwise (syscall-return path) the host mask
// is synced directly. Returns true when a frame was installed.
bool deliver_pending_guest_signal(ThreadHost* th, ucontext_t* uc,
                                  bool from_host_signal);

SignalDeliveryStats signal_delivery_stats();
void signal_delivery_reset_stats();

}  // namespace idroid

// C ABI shim for the deferred (syscall-return) delivery point; `uc` is a
// ucontext_t*. Returns 1 when a frame was installed, 0 otherwise.
extern "C" int idroid_deliver_pending_signals(idroid::ThreadHost* th, void* uc);
