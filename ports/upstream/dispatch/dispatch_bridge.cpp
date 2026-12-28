// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): x86_64 platform dispatch bridge.
//
// Decodes a synthetic x86_64 register snapshot through the A3 codec, fills
// checked stack arguments only up to the generated trap table's required
// argument count, routes to the real upstream idroid::trap::bsd /
// idroid::trap::mach implementations, handles machdep 3 (TSD update), and
// encodes the decision back through the A3 codec.

#include "upstream/dispatch/dispatch_bridge.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <ucontext.h>

#include "darwin.h"
#include "gen/trap_names.inc"
#include "pthread_cancel.h"
#include "signals.h"
#include "trap.h"

namespace cider::upstream::dispatch {
namespace {

using cider::api::TrapAction;
using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;
using cider::arch::x86_64::Registers;
using cider::arch::x86_64::TrapCodecStatus;

constexpr std::size_t kUpstreamArgSlots = 9;  // upstream trap.cpp prepares 9 slots
constexpr uint32_t kMaxSyscallArgs = cider::api::kTrapMaxArgs;  // 8
constexpr uint64_t kStackArgBaseOffset = cider::arch::x86_64::kStackArgBaseOffset;

// Darwin kern_return_t values used for bridge-level failures that never reach
// the upstream Mach/BSD handlers.
constexpr uint64_t kKernInvalidAddress = 1;
constexpr uint64_t kKernInvalidArgument = 4;
constexpr uint64_t kKernNotSupported = 46;

// Darwin errno values for machdep bridge failures (matching the established
// Darwin bridge machdep contract).
constexpr uint64_t kDarwinEINVAL = 22;
constexpr uint64_t kDarwinENOSYS = 78;

constexpr int kMachdepThreadFastSetCthreadSelf = 3;

constexpr std::size_t kBsdTableCount = sizeof(idroid::gen::kBsd) / sizeof(idroid::gen::kBsd[0]);
constexpr std::size_t kMachTableCount = sizeof(idroid::gen::kMach) / sizeof(idroid::gen::kMach[0]);

struct ArgFillStatus {
  bool ok = true;
  bool missing_register = false;
  bool missing_stack = false;
};

const idroid::gen::TrapName* bsd_entry(int n) noexcept {
  if (n <= 0 || static_cast<std::size_t>(n) >= kBsdTableCount) {
    return nullptr;
  }
  const idroid::gen::TrapName& entry = idroid::gen::kBsd[n];
  return entry.name != nullptr ? &entry : nullptr;
}

const idroid::gen::TrapName* mach_entry(int n) noexcept {
  if (n < 0 || static_cast<std::size_t>(n) >= kMachTableCount) {
    return nullptr;
  }
  const idroid::gen::TrapName& entry = idroid::gen::kMach[n];
  return entry.name != nullptr ? &entry : nullptr;
}

bool read_stack_slot(const DispatchHooks& hooks, uint64_t resume_rsp,
                     uint32_t slot, uint64_t& out) noexcept {
  // Raw argument slots 6, 7, 8... live at [rsp + 8], [rsp + 16], [rsp + 24]...
  // (slot 6 is the first stack argument after the guest return address).
  if (slot < 6 || hooks.read_guest == nullptr) {
    return false;
  }
  const uint64_t offset =
      kStackArgBaseOffset + static_cast<uint64_t>(slot - 6) * sizeof(uint64_t);
  if (resume_rsp > std::numeric_limits<uint64_t>::max() - offset) {
    return false;
  }
  out = 0;
  return hooks.read_guest(hooks.context, resume_rsp + offset, &out, sizeof(out));
}

// Fill upstream `a[0..needed-1]` from a TrapRequest. For indirect BSD call 0,
// `slot = i + 1` removes the leading syscall-number slot. Only `needed`
// arguments are fetched; a missing register or failed checked stack read is
// reported instead of zero-filling a supposedly valid call.
ArgFillStatus fill_args(TrapRequest& request, uint32_t needed, bool indirect,
                        const DispatchHooks& hooks,
                        std::array<uint64_t, kUpstreamArgSlots>& out) noexcept {
  ArgFillStatus status{};
  const uint32_t shift = indirect ? 1u : 0u;
  // Populate every already-decoded slot once so upstream logging and handlers
  // see the complete register argument set even for 0-argument calls.
  if (request.valid_arg_mask == 0x3fu) {
    if (indirect) {
      out[0] = request.args[1];
      out[1] = request.args[2];
      out[2] = request.args[3];
      out[3] = request.args[4];
      out[4] = request.args[5];
    } else {
      out[0] = request.args[0];
      out[1] = request.args[1];
      out[2] = request.args[2];
      out[3] = request.args[3];
      out[4] = request.args[4];
      out[5] = request.args[5];
    }
  } else {
    const uint32_t decoded_limit = kMaxSyscallArgs - shift;
    for (uint32_t i = 0; i < decoded_limit; ++i) {
      const uint32_t slot = i + shift;
      if (request.has_arg(slot)) {
        out[i] = request.args[slot];
      } else if (slot < 6 && i < needed) {
        status.ok = false;
        status.missing_register = true;
        return status;
      }
    }
  }
  // Register arguments were copied above. Only stack slots can still be
  // missing for a required argument; `stack_start` is the first index whose
  // raw slot is >= 6.
  const uint32_t stack_start = 6u - shift;
  for (uint32_t i = stack_start; i < needed; ++i) {
    const uint32_t slot = i + shift;
    if (request.has_arg(slot)) {
      continue;
    }
    uint64_t value = 0;
    if (!read_stack_slot(hooks, request.resume_rsp, slot, value)) {
      status.ok = false;
      status.missing_stack = true;
      return status;
    }
    out[i] = value;
    // Record the fetched slot back into the A3 request when it fits the fixed
    // 8-slot contract (an 8-arg indirect call's third stack slot is slot 8 and
    // remains bridge-local).
    if (slot < kMaxSyscallArgs) {
      request.args[slot] = value;
      request.valid_arg_mask =
          static_cast<uint8_t>(request.valid_arg_mask | (1u << slot));
    }
  }
  return status;
}

// For an unknown trap number there is no generated argument count; copy the
// already-valid decoded slots without performing speculative stack reads so
// the upstream handler can reject the call normally (ENOSYS / NOT_SUPPORTED).
void fill_unknown_args(const TrapRequest& request, bool indirect,
                       std::array<uint64_t, kUpstreamArgSlots>& out) noexcept {
  if (request.valid_arg_mask == 0x3fu) {
    if (indirect) {
      out[0] = request.args[1];
      out[1] = request.args[2];
      out[2] = request.args[3];
      out[3] = request.args[4];
      out[4] = request.args[5];
    } else {
      out[0] = request.args[0];
      out[1] = request.args[1];
      out[2] = request.args[2];
      out[3] = request.args[3];
      out[4] = request.args[4];
      out[5] = request.args[5];
    }
    return;
  }
  for (uint32_t i = 0; i < kMaxSyscallArgs; ++i) {
    const uint32_t slot = indirect ? i + 1 : i;
    if (slot < kMaxSyscallArgs && request.has_arg(slot)) {
      out[i] = request.args[slot];
    }
  }
}

// Match iDroid trap.cpp's entry cancellation points; __semwait_signal and
// psynch_cvwait enter theirs later, inside the BSD handler after handoff.
bool cancel_on_entry(int n, uint64_t op) noexcept {
  using namespace idroid::gen;
  switch (n) {
    case B_read: case B_write: case B_open: case B_close: case B_wait4:
    case B_recvmsg: case B_sendmsg: case B_recvfrom: case B_accept: case B_msync:
    case B_fcntl: case B_select: case B_fsync: case B_connect: case B_sigsuspend:
    case B_readv: case B_writev: case B_sendto: case B_pread: case B_pwrite:
    case B_waitid: case B_fdatasync: case B_poll: case B_msgsnd: case B_msgrcv:
    case B_sem_wait: case B_aio_suspend: case B___sigwait: case B_pselect:
    case B_connectx: case B_openat: case B_preadv: case B_pwritev:
      return true;
    case B_ulock_wait: case B_ulock_wait2:
      return op & idroid::pthread_cancel::kUlfWaitCancelPoint;
    default:
      return false;
  }
}

bool is_eintr_restartable_bsd(int n) noexcept {
  switch (n) {
    case idroid::gen::B_read:
    case idroid::gen::B_read_nocancel:
    case idroid::gen::B_write:
    case idroid::gen::B_write_nocancel:
    case idroid::gen::B_pread:
    case idroid::gen::B_pread_nocancel:
    case idroid::gen::B_pwrite:
    case idroid::gen::B_pwrite_nocancel:
    case idroid::gen::B_readv:
    case idroid::gen::B_readv_nocancel:
    case idroid::gen::B_writev:
    case idroid::gen::B_writev_nocancel:
    case idroid::gen::B_wait4:
    case idroid::gen::B_wait4_nocancel:
    case idroid::gen::B_accept:
    case idroid::gen::B_accept_nocancel:
    case idroid::gen::B_recvfrom:
    case idroid::gen::B_recvfrom_nocancel:
    case idroid::gen::B_recvmsg:
    case idroid::gen::B_recvmsg_nocancel:
    case idroid::gen::B_sendto:
    case idroid::gen::B_sendto_nocancel:
    case idroid::gen::B_sendmsg:
    case idroid::gen::B_sendmsg_nocancel:
    case idroid::gen::B_flock:
      return true;
    default:
      return false;
  }
}

void arm_eintr_restart(const TrapRequest& request, const Registers* original_regs,
                       idroid::ThreadHost* th, bool& armed) noexcept {
  if (th == nullptr) {
    return;
  }
  uint64_t restart_pc = 0;
  if (!cider::arch::x86_64::syscall_restart_rip(request.resume_rip, restart_pc)) {
    return;
  }
  // x86_64 restart bookkeeping (applied by the K2 signal/entry backend):
  //   restart_pc     = address of the 2-byte `syscall` instruction
  //   restart_x0     = original RAX (return register / syscall number)
  //   restart_x16    = original raw syscall number (low 32 bits of RAX)
  //   restart_pstate = original RFLAGS
  //   can_restart    = 1
  th->restart_pc = restart_pc;
  th->restart_x0 = original_regs != nullptr
                       ? original_regs->rax
                       : static_cast<uint64_t>(request.raw_call_number);
  th->restart_x16 = static_cast<uint64_t>(request.raw_call_number);
  th->restart_pstate = original_regs != nullptr ? original_regs->rflags : 0;
  th->can_restart = 1;
  armed = true;
}

DispatchDecision dispatch_bsd(TrapRequest& request, const Registers* original_regs,
                              idroid::ThreadHost* th, ucontext_t* uc,
                              const DispatchHooks& hooks) noexcept {
  DispatchDecision decision{};
  int n = static_cast<int>(request.call_number);
  const bool indirect = (n == 0);
  std::array<uint64_t, kUpstreamArgSlots> a{};
  const idroid::gen::TrapName* entry = nullptr;

  if (indirect) {
    if (!request.has_arg(0)) {
      decision.result = TrapResult::fail(idroid::darwin::EINVAL_);
      return decision;
    }
    n = static_cast<int>(request.args[0]);
    entry = bsd_entry(n);
    if (entry == nullptr) {
      fill_unknown_args(request, true, a);
    }
  } else {
    entry = bsd_entry(n);
    if (entry == nullptr) {
      fill_unknown_args(request, false, a);
    }
  }

  if (entry != nullptr) {
    const uint32_t needed = entry->nargs;
    if (needed > kMaxSyscallArgs) {
      // The generated table caps at 8 args; an indirect call consumes one raw
      // slot for the number but the bridge reads the third stack slot when
      // needed, so any larger table entry is an explicit refusal.
      decision.result = TrapResult::fail(idroid::darwin::EINVAL_);
      return decision;
    }
    const ArgFillStatus fill = fill_args(request, needed, indirect, hooks, a);
    if (!fill.ok) {
      decision.result = TrapResult::fail(idroid::darwin::EFAULT_);
      return decision;
    }
  }

  // BSD sigreturn restores a signal frame directly; hand it to the signal
  // backend before the BSD table and never re-encode a restored frame.
  if (n == idroid::gen::B_sigreturn) {
    if (hooks.sigreturn != nullptr) {
      int err = 0;
      if (hooks.sigreturn(hooks.context, th, uc, a[0], static_cast<int>(a[1]), &err)) {
        decision.frame_restored = true;
        decision.result.action = TrapAction::Restore;
        return decision;
      }
      if (err != 0) {
        decision.result = TrapResult::fail(err);
      } else {
        decision.result = TrapResult::ok(0, 0);
      }
      return decision;
    }
  }

  idroid::trap::Ctx ctx{uc, th};
  auto* flags = th && cancel_on_entry(n, a[0]) ? &th->cancel_flags : nullptr;
  idroid::pthread_cancel::CancelPointGuard guard(flags);
  const auto r = guard.should_cancel_now() ? idroid::trap::Sys::fail(idroid::darwin::EINTR_)
                                           : idroid::trap::bsd(ctx, n, a.data());
  if (r.err != 0) {
    decision.result = TrapResult::fail(r.err);
    if (r.err == idroid::darwin::EINTR_ && is_eintr_restartable_bsd(n) &&
        !idroid::pthread_cancel::should_cancel_atomic(flags)) {
      arm_eintr_restart(request, original_regs, th, decision.restart_armed);
    }
  } else {
    decision.result = TrapResult::ok(r.v0, r.v1);
  }
  return decision;
}

DispatchDecision dispatch_mach(TrapRequest& request, idroid::ThreadHost* th,
                               ucontext_t* uc, const DispatchHooks& hooks) noexcept {
  DispatchDecision decision{};
  const int n = static_cast<int>(request.call_number);
  std::array<uint64_t, kUpstreamArgSlots> a{};
  const idroid::gen::TrapName* entry = mach_entry(n);
  if (entry == nullptr) {
    fill_unknown_args(request, false, a);
  } else {
    const uint32_t needed = entry->nargs;
    if (needed > kMaxSyscallArgs) {
      decision.result = TrapResult::ok(kKernInvalidArgument,
                                       request.has_arg(2) ? request.args[2] : 0);
      return decision;
    }
    const ArgFillStatus fill = fill_args(request, needed, false, hooks, a);
    if (!fill.ok) {
      decision.result = TrapResult::ok(kKernInvalidAddress,
                                       request.has_arg(2) ? request.args[2] : 0);
      return decision;
    }
  }

  idroid::trap::Ctx ctx{uc, th};
  const uint64_t kr = idroid::trap::mach(ctx, n, a.data());
  // Mach traps return only RAX (kern_return_t); preserve the guest's RDX by
  // passing its original value through the A3 non-BSD encode slot.
  decision.result = TrapResult::ok(kr, request.has_arg(2) ? request.args[2] : 0);
  return decision;
}

DispatchDecision dispatch_machdep(const TrapRequest& request, idroid::ThreadHost* th,
                                  const DispatchHooks& hooks) noexcept {
  DispatchDecision decision{};
  const int n = static_cast<int>(request.call_number);
  const uint64_t original_rdx = request.has_arg(2) ? request.args[2] : 0;
  if (n != kMachdepThreadFastSetCthreadSelf) {
    decision.result = TrapResult::ok(kKernNotSupported, original_rdx);
    return decision;
  }
  if (!request.has_arg(0)) {
    decision.result = TrapResult::ok(kDarwinEINVAL, original_rdx);
    return decision;
  }
  if (hooks.set_tsd == nullptr) {
    decision.result = TrapResult::ok(kDarwinENOSYS, original_rdx);
    return decision;
  }
  const uint64_t new_tsd = request.args[0];
  if (!hooks.set_tsd(hooks.context, th, new_tsd)) {
    decision.result = TrapResult::ok(kDarwinEINVAL, original_rdx);
    return decision;
  }
  // Keep ThreadHost::tsd and the guest %gs base in sync even when a custom
  // hook updates only the GS backend.
  if (th != nullptr) {
    th->tsd = new_tsd;
  }
  decision.result = TrapResult::ok(0, original_rdx);
  return decision;
}

DispatchDecision dispatch_request_impl(TrapRequest& request,
                                       const Registers* original_regs,
                                       idroid::ThreadHost* th, ucontext_t* uc,
                                       const DispatchHooks& hooks) noexcept {
  switch (request.trap_class) {
    case TrapClass::bsd:
      return dispatch_bsd(request, original_regs, th, uc, hooks);
    case TrapClass::mach:
      return dispatch_mach(request, th, uc, hooks);
    case TrapClass::machdep:
      return dispatch_machdep(request, th, hooks);
  }
  DispatchDecision decision{};
  decision.result = TrapResult::fail(idroid::darwin::EINVAL_);
  return decision;
}

// Internal implementation shared by dispatch_registers() and
// dispatch_ucontext().
DispatchOutcome dispatch_registers_impl(Registers& regs, idroid::ThreadHost* th,
                                        ucontext_t* uc,
                                        const DispatchHooks& hooks) noexcept {
  DispatchOutcome outcome{};
  outcome.decode_status = cider::arch::x86_64::decode(regs, outcome.request);
  if (outcome.decode_status != TrapCodecStatus::ok) {
    return outcome;
  }

  const DispatchDecision decision =
      dispatch_request_impl(outcome.request, &regs, th, uc, hooks);
  outcome.result = decision.result;
  outcome.restart_armed = decision.restart_armed;
  outcome.frame_restored = decision.frame_restored;
  if (decision.frame_restored) {
    // guest_sigreturn restored the frame directly into uc; encoding here would
    // overwrite the restored RIP/RSP/RAX with the original syscall values.
    outcome.encode_status = TrapCodecStatus::ok;
    outcome.applied = false;
    return outcome;
  }

  outcome.encode_status = cider::arch::x86_64::encode(outcome.request, outcome.result, regs);
  outcome.applied = (outcome.encode_status == TrapCodecStatus::ok);
  return outcome;
}

}  // namespace

DispatchDecision dispatch_request(const TrapRequest& request,
                                  const Registers* original_regs,
                                  idroid::ThreadHost* th, ucontext_t* uc,
                                  const DispatchHooks& hooks) noexcept {
  TrapRequest mutable_request = request;
  return dispatch_request_impl(mutable_request, original_regs, th, uc, hooks);
}

DispatchOutcome dispatch_registers(Registers& regs, idroid::ThreadHost* th,
                                   ucontext_t* uc,
                                   const DispatchHooks& hooks) noexcept {
  return dispatch_registers_impl(regs, th, uc, hooks);
}

DispatchOutcome dispatch_registers(Registers& regs, idroid::ThreadHost* th,
                                   ucontext_t* uc) noexcept {
  return dispatch_registers(regs, th, uc, default_hooks());
}

bool registers_from_ucontext(const ucontext_t& uc, Registers& out) noexcept {
  const greg_t* g = uc.uc_mcontext.gregs;
  out.rax = static_cast<uint64_t>(g[REG_RAX]);
  out.rbx = static_cast<uint64_t>(g[REG_RBX]);
  out.rcx = static_cast<uint64_t>(g[REG_RCX]);
  out.rdx = static_cast<uint64_t>(g[REG_RDX]);
  out.rsi = static_cast<uint64_t>(g[REG_RSI]);
  out.rdi = static_cast<uint64_t>(g[REG_RDI]);
  out.rbp = static_cast<uint64_t>(g[REG_RBP]);
  out.rsp = static_cast<uint64_t>(g[REG_RSP]);
  out.r8 = static_cast<uint64_t>(g[REG_R8]);
  out.r9 = static_cast<uint64_t>(g[REG_R9]);
  out.r10 = static_cast<uint64_t>(g[REG_R10]);
  out.r11 = static_cast<uint64_t>(g[REG_R11]);
  out.r12 = static_cast<uint64_t>(g[REG_R12]);
  out.r13 = static_cast<uint64_t>(g[REG_R13]);
  out.r14 = static_cast<uint64_t>(g[REG_R14]);
  out.r15 = static_cast<uint64_t>(g[REG_R15]);
  out.rip = static_cast<uint64_t>(g[REG_RIP]);
  out.rflags = static_cast<uint64_t>(g[REG_EFL]);
  return true;
}

bool registers_to_ucontext(const Registers& regs, ucontext_t& uc) noexcept {
  greg_t* g = uc.uc_mcontext.gregs;
  g[REG_RAX] = static_cast<greg_t>(regs.rax);
  g[REG_RBX] = static_cast<greg_t>(regs.rbx);
  g[REG_RCX] = static_cast<greg_t>(regs.rcx);
  g[REG_RDX] = static_cast<greg_t>(regs.rdx);
  g[REG_RSI] = static_cast<greg_t>(regs.rsi);
  g[REG_RDI] = static_cast<greg_t>(regs.rdi);
  g[REG_RBP] = static_cast<greg_t>(regs.rbp);
  g[REG_RSP] = static_cast<greg_t>(regs.rsp);
  g[REG_R8] = static_cast<greg_t>(regs.r8);
  g[REG_R9] = static_cast<greg_t>(regs.r9);
  g[REG_R10] = static_cast<greg_t>(regs.r10);
  g[REG_R11] = static_cast<greg_t>(regs.r11);
  g[REG_R12] = static_cast<greg_t>(regs.r12);
  g[REG_R13] = static_cast<greg_t>(regs.r13);
  g[REG_R14] = static_cast<greg_t>(regs.r14);
  g[REG_R15] = static_cast<greg_t>(regs.r15);
  g[REG_RIP] = static_cast<greg_t>(regs.rip);
  g[REG_EFL] = static_cast<greg_t>(regs.rflags);
  return true;
}

bool dispatch_ucontext(ucontext_t* uc, idroid::ThreadHost* th,
                       const DispatchHooks& hooks) noexcept {
  if (uc == nullptr) {
    return false;
  }
  // Populate every field through an aggregate initializer so no uninitialized
  // register state exists anywhere in the snapshot and the default member
  // initializers do not add a redundant zeroing pass.
  greg_t* const g = uc->uc_mcontext.gregs;
  Registers regs{
      static_cast<uint64_t>(g[REG_RAX]),
      static_cast<uint64_t>(g[REG_RBX]),
      static_cast<uint64_t>(g[REG_RCX]),
      static_cast<uint64_t>(g[REG_RDX]),
      static_cast<uint64_t>(g[REG_RSI]),
      static_cast<uint64_t>(g[REG_RDI]),
      static_cast<uint64_t>(g[REG_RBP]),
      static_cast<uint64_t>(g[REG_RSP]),
      static_cast<uint64_t>(g[REG_R8]),
      static_cast<uint64_t>(g[REG_R9]),
      static_cast<uint64_t>(g[REG_R10]),
      static_cast<uint64_t>(g[REG_R11]),
      static_cast<uint64_t>(g[REG_R12]),
      static_cast<uint64_t>(g[REG_R13]),
      static_cast<uint64_t>(g[REG_R14]),
      static_cast<uint64_t>(g[REG_R15]),
      static_cast<uint64_t>(g[REG_RIP]),
      static_cast<uint64_t>(g[REG_EFL])};

  TrapRequest request{};
  if (cider::arch::x86_64::decode(regs, request) != TrapCodecStatus::ok) {
    return false;
  }
  const DispatchDecision decision =
      dispatch_request_impl(request, &regs, th, uc, hooks);
  if (decision.frame_restored) {
    // The sigreturn hook already wrote the restored frame into *uc.
    return true;
  }
  const uint64_t before_rip = regs.rip;
  const uint64_t before_rsp = regs.rsp;
  if (cider::arch::x86_64::encode(request, decision.result, regs) !=
      TrapCodecStatus::ok) {
    return false;
  }

  // Upstream bsd()/mach() may rewrite *uc directly (for example K6's
  // workq_kernreturn restart writes RIP/RSP/argument registers through
  // Ctx.uc). Overlay only the slots that A3 encode owns and leave every other
  // field (including handler rewrites and FP state) untouched:
  //   - Return: RAX always; RDX for BSD success/machdep; CF for BSD/machdep;
  //     Mach returns only RAX and preserves RDX/RFLAGS and all other GPRs.
  //   - Continuation RIP/RSP only when encode changed them relative to the
  //     pre-dispatch snapshot (explicit resume_rip/resume_rsp or Restart).
  const TrapAction action = decision.result.action;
  if (action == TrapAction::Return) {
    g[REG_RAX] = static_cast<greg_t>(regs.rax);
    if (request.trap_class == TrapClass::bsd) {
      if (decision.result.carry == 0) {
        g[REG_RDX] = static_cast<greg_t>(regs.rdx);
      }
      const uint64_t flags =
          (static_cast<uint64_t>(g[REG_EFL]) & ~cider::arch::x86_64::kRflagsCarry) |
          (regs.rflags & cider::arch::x86_64::kRflagsCarry);
      g[REG_EFL] = static_cast<greg_t>(flags);
    } else if (request.trap_class == TrapClass::machdep) {
      g[REG_RDX] = static_cast<greg_t>(regs.rdx);
      const uint64_t flags =
          (static_cast<uint64_t>(g[REG_EFL]) & ~cider::arch::x86_64::kRflagsCarry) |
          (regs.rflags & cider::arch::x86_64::kRflagsCarry);
      g[REG_EFL] = static_cast<greg_t>(flags);
    }
  }
  if (regs.rip != before_rip) {
    g[REG_RIP] = static_cast<greg_t>(regs.rip);
  }
  if (regs.rsp != before_rsp) {
    g[REG_RSP] = static_cast<greg_t>(regs.rsp);
  }
  return true;
}

bool dispatch_ucontext(ucontext_t* uc) noexcept {
  return dispatch_ucontext(uc, idroid::current_thread(), default_hooks());
}

}  // namespace cider::upstream::dispatch
