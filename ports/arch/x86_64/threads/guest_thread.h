// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework K6 (threads): x86_64 guest thread entry state helpers.
//
// Bridges the upstream idroid::threads::GuestRegs x86_64 layout to the A1
// call_frame entry (cider::arch::x86_64::entry::enter_guest) and to saved
// Linux x86_64 ucontext_t register snapshots for workqueue thread restarts.
// It never interprets ARM x0..x7 state.

#pragma once

#include <cstdint>
#include <ucontext.h>

namespace cider::arch::x86_64::threads {

// One guest thread upcall entry in x86_64 Darwin SysV ABI order:
// rdi/rsi/rdx/rcx/r8/r9 carry the six thread entry arguments, rsp/rip the
// stack and entry point, gs_base the guest %gs TSD pointer.
struct GuestThreadEntry {
  uint64_t rdi = 0;
  uint64_t rsi = 0;
  uint64_t rdx = 0;
  uint64_t rcx = 0;
  uint64_t r8 = 0;
  uint64_t r9 = 0;
  uint64_t rsp = 0;
  uint64_t rip = 0;
  uint64_t rflags = 0x202;
  uint64_t gs_base = 0;
};

// Applies a fresh upcall entry to a saved Linux x86_64 ucontext_t: RIP, RSP,
// RDI, RSI, RDX, RCX, R8, R9, R10 (= RCX SysV alias), R11, RFLAGS and clears
// RAX. Used by workqueue THREAD_RETURN/KEVENT_RETURN/WORKLOOP_RETURN restarts.
bool apply_entry_to_ucontext(ucontext_t& uc, const GuestThreadEntry& entry) noexcept;

// Extracts the entry-visible registers from a saved Linux x86_64 ucontext_t.
bool entry_from_ucontext(const ucontext_t& uc, GuestThreadEntry& out) noexcept;

// Binds the calling host thread's guest %gs base via A6, then enters guest code
// through A1 thread_entry (which builds the return stub and loads rdi..r9/r10,
// entering the Darwin thread-start stub with rsp % 16 == 0).
// Returns when guest code returns to the A1 return stub. `saved_host_gs` (when
// non-null) receives the previous host GS base to restore after the guest
// invocation; on failure GS is restored before returning false.
bool enter_guest_thread(const GuestThreadEntry& entry, uint64_t* saved_host_gs,
                        int* host_errno) noexcept;

}  // namespace cider::arch::x86_64::threads
