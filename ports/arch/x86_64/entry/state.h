// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A · A1 (entry): x86_64 guest entry state layout.
//
// This header is the single source of truth for the host save frame and the
// guest entry call-state layout used by enter.S.  offsets.cpp exports the
// exact C++ offsets to the assembler as entry_offsets.inc (generated at build
// time) and statically asserts the layout invariants; enter.S never embeds
// hand-written magic offsets.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "api/cpu.h"
#include "api/exec.h"

namespace cider::arch::x86_64::entry {

inline constexpr uint32_t kEntryLayoutVersion = 1;

// System V AMD64 ABI red zone: 128 bytes immediately below the stack pointer
// that must not be modified across an entry/exit rendezvous.
inline constexpr uint64_t kHostRedZoneBytes = 128;

// Guest entry frame created below the caller-supplied (16-byte aligned) stack
// pointer:
//   [guest_rsp + 0]  = guest return stub address
//   [guest_rsp + 8]  = 7th guest argument  (SysV stack arg)
//   [guest_rsp + 16] = 8th guest argument  (SysV stack arg)
//   guest_rsp % 16 == 8  (normal function-entry alignment)
//   [guest_rsp - 128, guest_rsp) stays available as the guest red zone.
inline constexpr uint64_t kGuestFrameReserve = 24;
inline constexpr uint64_t kGuestReturnSlotOffset = 0;
inline constexpr uint64_t kGuestArg6SlotOffset = 8;
inline constexpr uint64_t kGuestArg7SlotOffset = 16;

// Darwin thread-entry frame created below the caller-supplied (16-byte aligned)
// stack pointer for EntryMode::thread_entry. XNU's bsdthread_create / workqueue
// ABI enters `_thread_start` / `_start_wqthread` with rsp % 16 == 0: those stubs
// begin `push 0; push rbp; mov rbp,rsp; sub $0x10,rsp; call ...`, supplying the
// missing return-address slot themselves. Entering them at rsp % 16 == 8 (the
// call_frame convention) shifts every subsequent frame by 8 bytes and makes the
// callee's `movaps %xmm0,-0x60(%rbp)` fault with #GP. Reserve a multiple of 16
// (so rsp % 16 == 0) while still installing the A1 return stub and stack-arg
// slots below the stack top (all writes stay strictly below the guest stack top,
// so the pthread_t/self region is never touched):
//   [guest_rsp + 0]  = guest return stub address
//   [guest_rsp + 8]  = 7th guest argument  (unused by thread entries)
//   [guest_rsp + 16] = 8th guest argument  (unused by thread entries)
//   guest_rsp % 16 == 0
//   [guest_rsp - 128, guest_rsp) stays available as the guest red zone.
inline constexpr uint64_t kThreadEntryFrameReserve = 32;  // multiple of 16 -> rsp % 16 == 0

// User-visible arithmetic flags passed into the guest (CF, PF, AF, ZF, SF, OF
// and the reserved bit 1). DF/TF/IF/IOPL and system bits are masked out.
inline constexpr uint64_t kGuestStatusFlagsMask = 0x8D7ull;

// Entry stack convention selected per invocation:
//   call_frame:    original function-call style entry below stack_pointer
//                  (return stub + stack args 6/7 installed at rsp = aligned-24;
//                  guest returns via `ret` to the A1 return stub).
//   process_start: Darwin x86_64 process/_start ABI: rsp == stack_pointer
//                  (16-byte aligned), [rsp] == argc, [rsp+8] == argv[0], and
//                  A1 never writes to the guest stack. Guest exits through
//                  SYS_exit; the backend redirects to the A1 return stub.
//   thread_entry:  Darwin bsdthread_create/workqueue thread ABI: the guest entry
//                  point (`_thread_start` / `_start_wqthread`) is entered with
//                  rsp % 16 == 0 (return stub + stack args 6/7 installed at
//                  rsp = aligned-32). The entry stub builds its own
//                  `push 0; push rbp` frame, so it must see rsp % 16 == 0; a
//                  call_frame (rsp % 16 == 8) entry shifts the frame by 8 and
//                  makes the callee's 16-byte-aligned `movaps` spill fault.
//                  Guest exits through bsdthread_terminate/SYS_exit.
enum class EntryMode : uint64_t {
  call_frame = 0,
  process_start = 1,
  thread_entry = 2,
};

// Guest entry/exit captures.
struct GuestExit {
  uint64_t v0 = 0;            // guest RAX on return
  uint64_t v1 = 0;            // guest RDX on return
  uint64_t status_flags = 0;  // guest RFLAGS on return
  uint64_t guest_rsp = 0;     // guest RSP after its return instruction
  uint8_t carry = 0;          // guest RFLAGS.CF
  uint8_t reserved[7] = {};
};

// Host save frame placed below the protected 128-byte red zone.  The frame
// base is 16-byte aligned; the first member is the 512-byte FXSAVE64 area
// (XMM0-15, x87, MXCSR and x87 control word).
struct alignas(16) HostEntryFrame {
  alignas(16) uint8_t fxsave[512] = {};
  uint64_t host_rsp = 0;       // host RSP at asm entry (points at return address)
  uint64_t host_rflags = 0;    // host RFLAGS at asm entry
  uint64_t host_rbx = 0;
  uint64_t host_rbp = 0;
  uint64_t host_r12 = 0;
  uint64_t host_r13 = 0;
  uint64_t host_r14 = 0;
  uint64_t host_r15 = 0;
  uint64_t state_ptr = 0;      // EntryCallState* active for this entry
  uint64_t reserved0 = 0;
};

// Per-entry call state shared by enter_guest(), enter.S and the guest return
// stub.  Values for guest results and host_frame are written by enter.S; the
// active state pointer is published in the host TLS slot
// cider_entry_active_state so the return stub never has to trust guest
// registers.
struct alignas(16) EntryCallState {
  uint64_t entry_rip = 0;      // offset 0
  uint64_t stack_pointer = 0;  // offset 8 (16-byte aligned guest stack top)
  uint64_t status_flags = 0;   // offset 16
  std::array<uint64_t, api::kGuestContextMaxArgs> args{};  // offset 24
  uint64_t guest_rax = 0;      // offset 88
  uint64_t guest_rdx = 0;      // offset 96
  uint64_t guest_rflags = 0;   // offset 104
  uint64_t guest_rsp = 0;      // offset 112
  uint64_t host_frame = 0;     // offset 120 (HostEntryFrame*)
  uint64_t entry_mode = 0;     // offset 128 (EntryMode raw value)
};

static_assert(sizeof(EntryCallState::args) == 8 * sizeof(uint64_t));
static_assert(sizeof(HostEntryFrame) % 16 == 0,
              "HostEntryFrame must keep 16-byte alignment for FXSAVE64");
static_assert(alignof(HostEntryFrame) == 16);
static_assert(sizeof(EntryCallState) == 144, "EntryCallState layout changed");
static_assert(offsetof(EntryCallState, entry_mode) == 128,
              "EntryCallState entry_mode offset changed");
static_assert(kGuestFrameReserve % 16 == 8,
              "guest entry frame reserve must yield rsp % 16 == 8");
static_assert(kThreadEntryFrameReserve % 16 == 0,
              "Darwin thread-entry frame reserve must yield rsp % 16 == 0");
static_assert(kHostRedZoneBytes == 128, "System V AMD64 red zone is 128 bytes");

// Assembly entry point implemented in enter.S.  Saves the host context,
// switches to the guest stack/frame per EntryCallState::entry_mode, enters
// guest code and returns once the guest returns to the A1 return stub.
extern "C" void cider_x86_64_enter_asm(EntryCallState* state) noexcept;

// Global assembly return stub used by SUD/exit backends to unwind a
// process_start guest back into enter_guest(), capturing RAX/RDX/RFLAGS/RSP
// before restoring the host context.
extern "C" void cider_x86_64_guest_return_stub() noexcept;

// Numeric address of cider_x86_64_guest_return_stub (for signal-frame RIP
// redirection from the runner without embedding assembly symbols).
uint64_t guest_return_stub_address() noexcept;

// Host TLS slot holding the innermost active EntryCallState* for this thread.
// enter_guest() publishes/restores it with nesting support; enter.S reads it
// from the guest return stub.
extern "C" {
extern thread_local EntryCallState* cider_entry_active_state;
}

// Public entry API: validate request, run guest code synchronously and
// capture the guest return register state into `out`.
//   mode == call_frame (default): original function-call style entry; guest
//     returns via `ret` to the A1 return stub.
//   mode == process_start: Darwin _start ABI (rsp == request.stack_pointer,
//     [rsp] == argc, [rsp+8] == argv[0]); guest exits via SYS_exit/backend.
//   mode == thread_entry: Darwin bsdthread_create/workqueue thread ABI; the
//     guest entry stub is entered with rsp % 16 == 0 (return stub + stack
//     args installed at request.stack_pointer - 32); guest exits via
//     bsdthread_terminate/SYS_exit or returns to the A1 return stub.
// Does not touch FS/GS (TSD setup belongs to A6). On failure `error.status`
// matches the returned ExecStatus and `out` is zeroed.
api::ExecStatus enter_guest(const api::EnterRequest& request,
                            GuestExit& out,
                            api::ExecError& error,
                            EntryMode mode = EntryMode::call_frame) noexcept;

// Layout metrics exported for tests and diagnostics (derived with
// offsetof/sizeof in offsets.cpp).
struct EntryLayoutMetrics {
  uint32_t layout_version = kEntryLayoutVersion;
  uint32_t frame_size = 0;
  uint32_t frame_align = 0;
  uint32_t fxsave_offset = 0;
  uint32_t host_rsp_offset = 0;
  uint32_t host_rflags_offset = 0;
  uint32_t host_rbx_offset = 0;
  uint32_t host_rbp_offset = 0;
  uint32_t host_r12_offset = 0;
  uint32_t host_r13_offset = 0;
  uint32_t host_r14_offset = 0;
  uint32_t host_r15_offset = 0;
  uint32_t state_ptr_offset = 0;
  uint32_t state_size = 0;
  uint32_t state_args_offset = 0;
  uint32_t state_guest_rax_offset = 0;
  uint32_t state_guest_rdx_offset = 0;
  uint32_t state_guest_rflags_offset = 0;
  uint32_t state_guest_rsp_offset = 0;
  uint32_t state_host_frame_offset = 0;
  uint32_t state_entry_mode_offset = 0;
};

EntryLayoutMetrics entry_layout_metrics() noexcept;

}  // namespace cider::arch::x86_64::entry
