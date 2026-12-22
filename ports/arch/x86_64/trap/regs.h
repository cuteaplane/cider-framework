// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: x86_64 Darwin trap codec declarations.
//
// The decoder translates a synthetic x86_64 register snapshot into the
// architecture-neutral cider::api::TrapRequest. The encoder writes a
// cider::api::TrapResult back into a register snapshot. No host signal-frame
// types or host OS headers are exposed here.

#pragma once

#include <cstddef>
#include <cstdint>

#include "api/trap.h"

namespace cider::arch::x86_64 {

// RFLAGS bit 0 is the ABI carry flag used by Darwin BSD syscalls to signal an
// error return (RAX then holds the positive errno).
inline constexpr uint64_t kRflagsCarry = 1ull << 0;

// Darwin x86_64 traps are issued with the two-byte `0f 05` (syscall)
// instruction. A trap snapshot records RIP after that instruction, so the
// restart point is RIP - kSyscallInstructionSize.
inline constexpr uint64_t kSyscallInstructionSize = 2;

// Extra syscall arguments (7th, 8th) live on the caller's stack. The BSD
// syscall wrapper is entered with a CALL, so its return address occupies
// [rsp] and argument 7 is at [rsp + 8].
inline constexpr uint64_t kStackArgBaseOffset = 8;
inline constexpr uint32_t kStackArgCount =
    cider::api::kTrapMaxArgs - cider::api::kTrapRegisterArgCount;

// Complete x86_64 general-purpose snapshot needed by the trap codec. Fields
// are plain integers so callers may map them from an execution backend
// without depending on host register-file types. Default initialization keeps
// every field defined (0); hot callers that fill all fields with an aggregate
// initializer or explicit assignments avoid the default stores without
// weakening that contract for other callers.
struct Registers {
  uint64_t rax = 0;
  uint64_t rbx = 0;
  uint64_t rcx = 0;
  uint64_t rdx = 0;
  uint64_t rsi = 0;
  uint64_t rdi = 0;
  uint64_t rbp = 0;
  uint64_t rsp = 0;
  uint64_t r8 = 0;
  uint64_t r9 = 0;
  uint64_t r10 = 0;
  uint64_t r11 = 0;
  uint64_t r12 = 0;
  uint64_t r13 = 0;
  uint64_t r14 = 0;
  uint64_t r15 = 0;
  uint64_t rip = 0;
  uint64_t rflags = 0;
};

enum class TrapCodecStatus : int32_t {
  ok = 0,
  invalid_argument = 1,
  unknown_trap_class = 2,
  stack_arg_read_failed = 3,
  invalid_instruction_pointer = 4,
  invalid_contract_version = 5,
  unsupported_action = 6,
};

// Checked guest-memory callback used to fetch stack arguments. The callback
// must validate that [guest_address, guest_address + length) belongs to guest
// memory and copy into host_dst; returning false rejects the access. The codec
// never dereferences guest addresses directly.
struct GuestStackReader {
  void* context = nullptr;
  bool (*read)(void* context, uint64_t guest_address, void* host_dst,
               std::size_t length) = nullptr;

  bool read_u64(uint64_t guest_address, uint64_t& out) const noexcept {
    if (read == nullptr) {
      return false;
    }
    out = 0;
    return read(context, guest_address, &out, sizeof(out));
  }
};

// Decode a register snapshot into a normalized TrapRequest.
//
// - `regs.rax` low 32 bits are split by the api/trap.h helpers into the high-8
//   class byte (0x01 Mach, 0x02 BSD, 0x03 machdep) and the low-24 call number.
//   Unknown classes are rejected with unknown_trap_class.
// - Arguments 0..5 come from rdi, rsi, rdx, r10, r8, r9.
// - When `stack` is non-null, arguments 6 and 7 are read through the checked
//   reader from [rsp + 8] and [rsp + 16]. A rejected read fails the whole
//   decode with stack_arg_read_failed so a syscall is never dispatched with
//   silently missing arguments. When `stack` is null only the six register
//   arguments are marked valid (valid_arg_mask == 0x3f).
// - request.resume_rip is regs.rip (continuation after the syscall);
//   request.resume_rsp is regs.rsp. If `out_restart_rip` is non-null it
//   receives the restart point regs.rip - 2.
// - On failure `out` is cleared and `out_restart_rip` (if provided) is zeroed.
TrapCodecStatus decode(const Registers& regs, const GuestStackReader* stack,
                       cider::api::TrapRequest& out,
                       uint64_t* out_restart_rip = nullptr) noexcept;

// Convenience overload decoding only the six register arguments.
TrapCodecStatus decode(const Registers& regs, cider::api::TrapRequest& out,
                       uint64_t* out_restart_rip = nullptr) noexcept;

// Encode a dispatcher decision back into an x86_64 register snapshot.
//
// - Return: writes the syscall result and continuation control flow.
//   * BSD error (request.trap_class == bsd && result.carry != 0): rax gets the
//     positive errno and RFLAGS.CF is set; rdx is left untouched.
//   * Success and non-BSD classes (Mach/machdep): rax = v0, rdx = v1, and
//     RFLAGS.CF is cleared. Mach traps never use the CF error convention even
//     if result.carry was set.
//   * rip/resume target: result.resume_rip when non-zero, otherwise
//     request.resume_rip (falling back to the incoming regs.rip if both are
//     zero). Same rule for resume_rsp / regs.rsp.
// - Restart: preserves all syscall argument and result registers (including
//   rax, rdx and rflags) because the guest re-executes the `syscall`
//   instruction, and rewinds control flow to result.resume_rip (normally the
//   decoded restart point regs.rip - 2; 0 keeps request.resume_rip per the
//   TrapResult contract) and resume_rsp as above.
// - Restore: leaves general-purpose registers and RFLAGS for the backend's
//   state restore and updates only control flow (resume_rip/resume_rsp).
// - Exit: guest has exited; registers are left untouched and ok is returned.
// - Unknown actions fail with unsupported_action. Contract version or class
//   mismatches fail with invalid_contract_version/invalid_argument. On any
//   failure `regs` is left unmodified.
TrapCodecStatus encode(const cider::api::TrapRequest& request,
                       const cider::api::TrapResult& result,
                       Registers& regs) noexcept;

// Helper for callers that need the restart RIP outside decode().
inline constexpr bool syscall_restart_rip(uint64_t resume_rip,
                                          uint64_t& out) noexcept {
  if (resume_rip < kSyscallInstructionSize) {
    return false;
  }
  out = resume_rip - kSyscallInstructionSize;
  return true;
}

}  // namespace cider::arch::x86_64
