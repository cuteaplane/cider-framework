// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: x86_64 Darwin syscall decode.

#include "arch/x86_64/trap/regs.h"

#include <limits>

namespace cider::arch::x86_64 {
namespace {

using cider::api::kTrapMaxArgs;
using cider::api::kTrapRegisterArgCount;
using cider::api::TrapClass;
using cider::api::TrapRequest;

void clear_outputs(TrapRequest& out, uint64_t* out_restart_rip) noexcept {
  out = TrapRequest{};
  if (out_restart_rip != nullptr) {
    *out_restart_rip = 0;
  }
}

}  // namespace

TrapCodecStatus decode(const Registers& regs, const GuestStackReader* stack,
                       TrapRequest& out, uint64_t* out_restart_rip) noexcept {
  clear_outputs(out, out_restart_rip);

  // Darwin x86_64 syscall numbers use the low 32 bits of RAX: high 8 bits are
  // the class and low 24 bits are the call number.
  const uint32_t raw_call_number = static_cast<uint32_t>(regs.rax & 0xFFFFFFFFull);
  TrapClass trap_class = TrapClass::bsd;
  if (!cider::api::trap_class_from_code(
          cider::api::trap_call_class_code(raw_call_number), trap_class)) {
    return TrapCodecStatus::unknown_trap_class;
  }

  uint64_t restart_rip = 0;
  if (!syscall_restart_rip(regs.rip, restart_rip)) {
    return TrapCodecStatus::invalid_instruction_pointer;
  }

  TrapRequest request{};
  request.contract_version = cider::api::kTrapContractVersion;
  request.trap_class = trap_class;
  request.raw_call_number = raw_call_number;
  request.call_number = cider::api::trap_call_number(raw_call_number);
  request.resume_rip = regs.rip;
  request.resume_rsp = regs.rsp;

  static_assert(TrapRequest::kMaxArgs == kTrapMaxArgs);
  static_assert(kTrapRegisterArgCount == 6);
  request.args[0] = regs.rdi;
  request.args[1] = regs.rsi;
  request.args[2] = regs.rdx;
  request.args[3] = regs.r10;
  request.args[4] = regs.r8;
  request.args[5] = regs.r9;
  uint8_t valid_mask = static_cast<uint8_t>((1u << kTrapRegisterArgCount) - 1u);

  if (stack != nullptr) {
    if (regs.rsp > std::numeric_limits<uint64_t>::max() -
                       (kStackArgBaseOffset + kStackArgCount * sizeof(uint64_t))) {
      return TrapCodecStatus::stack_arg_read_failed;
    }
    for (uint32_t i = 0; i < kStackArgCount; ++i) {
      const uint64_t address =
          regs.rsp + kStackArgBaseOffset + static_cast<uint64_t>(i) * sizeof(uint64_t);
      uint64_t value = 0;
      if (!stack->read_u64(address, value)) {
        return TrapCodecStatus::stack_arg_read_failed;
      }
      request.args[kTrapRegisterArgCount + i] = value;
      valid_mask = static_cast<uint8_t>(valid_mask | (1u << (kTrapRegisterArgCount + i)));
    }
  }

  request.valid_arg_mask = valid_mask;
  out = request;
  if (out_restart_rip != nullptr) {
    *out_restart_rip = restart_rip;
  }
  return TrapCodecStatus::ok;
}

TrapCodecStatus decode(const Registers& regs, TrapRequest& out,
                       uint64_t* out_restart_rip) noexcept {
  return decode(regs, nullptr, out, out_restart_rip);
}

}  // namespace cider::arch::x86_64
