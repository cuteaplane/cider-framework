// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: x86_64 Darwin syscall encode.

#include "arch/x86_64/trap/regs.h"

namespace cider::arch::x86_64 {
namespace {

using cider::api::TrapAction;
using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;

bool is_known_trap_class(TrapClass trap_class) noexcept {
  switch (trap_class) {
    case TrapClass::bsd:
    case TrapClass::mach:
    case TrapClass::machdep:
      return true;
  }
  return false;
}

uint64_t resolve_rip(const TrapRequest& request, const TrapResult& result,
                     const Registers& regs) noexcept {
  if (result.resume_rip != 0) {
    return result.resume_rip;
  }
  if (request.resume_rip != 0) {
    return request.resume_rip;
  }
  return regs.rip;
}

uint64_t resolve_rsp(const TrapRequest& request, const TrapResult& result,
                     const Registers& regs) noexcept {
  if (result.resume_rsp != 0) {
    return result.resume_rsp;
  }
  if (request.resume_rsp != 0) {
    return request.resume_rsp;
  }
  return regs.rsp;
}

void write_return_values(TrapClass trap_class, const TrapResult& result,
                         Registers& regs) noexcept {
  if (trap_class == TrapClass::bsd && result.carry != 0) {
    // Darwin BSD error convention: positive errno in RAX and CF set. RDX is
    // not part of the failure return and stays untouched.
    regs.rax = static_cast<uint64_t>(static_cast<uint32_t>(result.errno_value));
    regs.rflags |= kRflagsCarry;
    return;
  }

  // BSD success, Mach and machdep results: primary value in RAX, optional
  // secondary value in RDX, and CF clear (Mach uses RAX=kern_return_t without
  // the CF error convention).
  regs.rax = result.v0;
  regs.rdx = result.v1;
  regs.rflags &= ~kRflagsCarry;
}

}  // namespace

TrapCodecStatus encode(const TrapRequest& request, const TrapResult& result,
                       Registers& regs) noexcept {
  if (request.contract_version != cider::api::kTrapContractVersion ||
      result.contract_version != cider::api::kTrapContractVersion) {
    return TrapCodecStatus::invalid_contract_version;
  }
  if (!is_known_trap_class(request.trap_class)) {
    return TrapCodecStatus::invalid_argument;
  }

  // Validated above: mutate the snapshot in place. Every failure returns before
  // this point, so failed encodes still leave `regs` untouched.
  switch (result.action) {
    case TrapAction::Return:
      write_return_values(request.trap_class, result, regs);
      regs.rip = resolve_rip(request, result, regs);
      regs.rsp = resolve_rsp(request, result, regs);
      return TrapCodecStatus::ok;
    case TrapAction::Restart:
      // Re-execute the original syscall instruction: preserve RAX (syscall
      // number), RDX/other argument registers and RFLAGS while rewinding RIP.
      regs.rip = resolve_rip(request, result, regs);
      regs.rsp = resolve_rsp(request, result, regs);
      return TrapCodecStatus::ok;
    case TrapAction::Restore:
      // Guest state restoration is performed by the backend; the encoder only
      // installs the requested control-flow continuation.
      regs.rip = resolve_rip(request, result, regs);
      regs.rsp = resolve_rsp(request, result, regs);
      return TrapCodecStatus::ok;
    case TrapAction::Exit:
      // No guest continuation: leave the snapshot untouched and let the caller
      // observe TrapAction::Exit and result.exit_code.
      return TrapCodecStatus::ok;
    default:
      return TrapCodecStatus::unsupported_action;
  }
}

}  // namespace cider::arch::x86_64
