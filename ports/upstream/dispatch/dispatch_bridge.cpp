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

bool bsd_known(int n) noexcept {
  return n > 0 && static_cast<std::size_t>(n) < kBsdTableCount &&
         idroid::gen::kBsd[n].name != nullptr;
}

uint32_t bsd_nargs(int n) noexcept {
  return bsd_known(n) ? idroid::gen::kBsd[n].nargs : 0;
}

bool mach_known(int n) noexcept {
  return n >= 0 && static_cast<std::size_t>(n) < kMachTableCount &&
         idroid::gen::kMach[n].name != nullptr;
}

uint32_t mach_nargs(int n) noexcept {
  return mach_known(n) ? idroid::gen::kMach[n].nargs : 0;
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
  // Populate every already-decoded argument slot first so upstream logging and
  // handlers see the complete register argument set even for 0-argument calls.
  for (uint32_t i = 0; i < kMaxSyscallArgs; ++i) {
    const uint32_t slot = indirect ? i + 1 : i;
    if (slot < kMaxSyscallArgs && request.has_arg(slot)) {
      out[i] = request.args[slot];
    }
  }
  // Fetch only the stack slots required by the generated argument count. A
  // missing register or failed checked stack read is reported instead of
  // zero-filling a supposedly valid call.
  for (uint32_t i = 0; i < needed; ++i) {
    const uint32_t slot = indirect ? i + 1 : i;
    if (slot < kMaxSyscallArgs && request.has_arg(slot)) {
      continue;
    }
    if (slot >= 6) {
      uint64_t value = 0;
      if (!read_stack_slot(hooks, request.resume_rsp, slot, value)) {
        status.ok = false;
        status.missing_stack = true;
        return status;
      }
      out[i] = value;
      // Record the fetched slot back into the A3 request when it fits the
      // fixed 8-slot contract (an 8-arg indirect call's third stack slot is
      // slot 8 and remains bridge-local).
      if (slot < kMaxSyscallArgs) {
        request.args[slot] = value;
        request.valid_arg_mask =
            static_cast<uint8_t>(request.valid_arg_mask | (1u << slot));
      }
      continue;
    }
    status.ok = false;
    status.missing_register = true;
    return status;
  }
  return status;
}

// For an unknown trap number there is no generated argument count; copy the
// already-valid decoded slots without performing speculative stack reads so
// the upstream handler can reject the call normally (ENOSYS / NOT_SUPPORTED).
void fill_unknown_args(const TrapRequest& request, bool indirect,
                       std::array<uint64_t, kUpstreamArgSlots>& out) noexcept {
  for (uint32_t i = 0; i < kMaxSyscallArgs; ++i) {
    const uint32_t slot = indirect ? i + 1 : i;
    if (slot < kMaxSyscallArgs && request.has_arg(slot)) {
      out[i] = request.args[slot];
    }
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
  bool known = false;
  uint32_t needed = 0;

  if (indirect) {
    if (!request.has_arg(0)) {
      decision.result = TrapResult::fail(idroid::darwin::EINVAL_);
      return decision;
    }
    n = static_cast<int>(request.args[0]);
    known = bsd_known(n);
    needed = bsd_nargs(n);
    if (!known) {
      fill_unknown_args(request, true, a);
    }
  } else {
    known = bsd_known(n);
    needed = bsd_nargs(n);
    if (!known) {
      fill_unknown_args(request, false, a);
    }
  }

  if (known) {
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
  const idroid::trap::Sys r = idroid::trap::bsd(ctx, n, a.data());
  if (r.err != 0) {
    decision.result = TrapResult::fail(r.err);
    if (r.err == idroid::darwin::EINTR_ && is_eintr_restartable_bsd(n)) {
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
  const bool known = mach_known(n);
  const uint32_t needed = mach_nargs(n);
  if (!known) {
    fill_unknown_args(request, false, a);
  } else if (needed > kMaxSyscallArgs) {
    decision.result = TrapResult::ok(kKernInvalidArgument,
                                     request.has_arg(2) ? request.args[2] : 0);
    return decision;
  } else {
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
// dispatch_ucontext(). `before_encode_out`, when non-null, receives the
// pre-encode register snapshot (the values decoded from the incoming frame)
// so dispatch_ucontext() can distinguish encode's return-slot writes from
// control-flow changes made directly by the upstream handler through Ctx.uc.
DispatchOutcome dispatch_registers_impl(Registers& regs, idroid::ThreadHost* th,
                                        ucontext_t* uc, const DispatchHooks& hooks,
                                        Registers* before_encode_out) noexcept {
  DispatchOutcome outcome{};
  uint64_t restart_rip = 0;
  outcome.decode_status = cider::arch::x86_64::decode(regs, outcome.request, &restart_rip);
  if (outcome.decode_status != TrapCodecStatus::ok) {
    return outcome;
  }

  const Registers original = regs;
  const DispatchDecision decision =
      dispatch_request_impl(outcome.request, &original, th, uc, hooks);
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

  if (before_encode_out != nullptr) {
    *before_encode_out = regs;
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
  return dispatch_registers_impl(regs, th, uc, hooks, nullptr);
}

DispatchOutcome dispatch_registers(Registers& regs, idroid::ThreadHost* th,
                                   ucontext_t* uc) noexcept {
  return dispatch_registers(regs, th, uc, default_hooks());
}

bool registers_from_ucontext(const ucontext_t& uc, Registers& out) noexcept {
  const greg_t* g = uc.uc_mcontext.gregs;
  Registers regs{};
  regs.rax = static_cast<uint64_t>(g[REG_RAX]);
  regs.rbx = static_cast<uint64_t>(g[REG_RBX]);
  regs.rcx = static_cast<uint64_t>(g[REG_RCX]);
  regs.rdx = static_cast<uint64_t>(g[REG_RDX]);
  regs.rsi = static_cast<uint64_t>(g[REG_RSI]);
  regs.rdi = static_cast<uint64_t>(g[REG_RDI]);
  regs.rbp = static_cast<uint64_t>(g[REG_RBP]);
  regs.rsp = static_cast<uint64_t>(g[REG_RSP]);
  regs.r8 = static_cast<uint64_t>(g[REG_R8]);
  regs.r9 = static_cast<uint64_t>(g[REG_R9]);
  regs.r10 = static_cast<uint64_t>(g[REG_R10]);
  regs.r11 = static_cast<uint64_t>(g[REG_R11]);
  regs.r12 = static_cast<uint64_t>(g[REG_R12]);
  regs.r13 = static_cast<uint64_t>(g[REG_R13]);
  regs.r14 = static_cast<uint64_t>(g[REG_R14]);
  regs.r15 = static_cast<uint64_t>(g[REG_R15]);
  regs.rip = static_cast<uint64_t>(g[REG_RIP]);
  regs.rflags = static_cast<uint64_t>(g[REG_EFL]);
  out = regs;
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
  Registers regs{};
  if (!registers_from_ucontext(*uc, regs)) {
    return false;
  }
  Registers before_encode{};
  const DispatchOutcome outcome =
      dispatch_registers_impl(regs, th, uc, hooks, &before_encode);
  if (outcome.frame_restored) {
    // The sigreturn hook already wrote the restored frame into *uc.
    return true;
  }
  if (!outcome.applied) {
    return false;
  }

  // Upstream bsd()/mach() may rewrite *uc directly (for example K6's
  // workq_kernreturn restart writes RIP/RSP/argument registers through
  // Ctx.uc). Re-read *uc after dispatch and overlay only the slots that A3
  // encode owns, instead of writing back the pre-dispatch snapshot:
  //   - Return: RAX always; RDX for BSD success/machdep; CF for BSD/machdep;
  //     Mach returns only RAX and preserves RDX/RFLAGS and all other GPRs.
  //   - Continuation RIP/RSP only when encode changed them relative to the
  //     pre-dispatch snapshot (explicit resume_rip/resume_rsp or Restart).
  Registers merged{};
  if (!registers_from_ucontext(*uc, merged)) {
    return false;
  }
  const TrapAction action = outcome.result.action;
  if (action == TrapAction::Return) {
    merged.rax = regs.rax;
    if (outcome.request.trap_class == TrapClass::bsd) {
      if (outcome.result.carry == 0) {
        merged.rdx = regs.rdx;
      }
      merged.rflags = (merged.rflags & ~cider::arch::x86_64::kRflagsCarry) |
                      (regs.rflags & cider::arch::x86_64::kRflagsCarry);
    } else if (outcome.request.trap_class == TrapClass::machdep) {
      merged.rdx = regs.rdx;
      merged.rflags = (merged.rflags & ~cider::arch::x86_64::kRflagsCarry) |
                      (regs.rflags & cider::arch::x86_64::kRflagsCarry);
    }
  }
  if (regs.rip != before_encode.rip) {
    merged.rip = regs.rip;
  }
  if (regs.rsp != before_encode.rsp) {
    merged.rsp = regs.rsp;
  }
  return registers_to_ucontext(merged, *uc);
}

bool dispatch_ucontext(ucontext_t* uc) noexcept {
  return dispatch_ucontext(uc, idroid::current_thread(), default_hooks());
}

}  // namespace cider::upstream::dispatch
