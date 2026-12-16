// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A contract: trap decode/encode boundary.
//
// Darwin x86_64 syscall numbers use bits 24..31 for the class (0x01 Mach,
// 0x02 BSD, 0x03 machdep) and bits 0..23 for the call number.
// Versioned public contract: fixed-width fields only. No host signal frame
// types, no architecture-private registers, no host GUI objects.

#pragma once

#include <array>
#include <cstdint>

namespace cider::api {

inline constexpr uint32_t kTrapContractVersion = 1;
inline constexpr uint32_t kTrapMaxArgs = 8;           // 6 register args + up to 2 checked stack args
inline constexpr uint32_t kTrapRegisterArgCount = 6;  // rdi, rsi, rdx, r10, r8, r9

inline constexpr uint32_t kSyscallClassShift = 24;
inline constexpr uint32_t kSyscallClassMask = 0xFFu;
inline constexpr uint32_t kSyscallNumberMask = 0x00FFFFFFu;

inline constexpr uint8_t kSyscallClassMach = 0x01;
inline constexpr uint8_t kSyscallClassBsd = 0x02;
inline constexpr uint8_t kSyscallClassMachdep = 0x03;

enum class TrapClass : uint8_t {
  bsd = 0,
  mach = 1,
  machdep = 2,
};

inline constexpr uint8_t trap_class_code(TrapClass trap_class) noexcept {
  switch (trap_class) {
    case TrapClass::bsd:
      return kSyscallClassBsd;
    case TrapClass::mach:
      return kSyscallClassMach;
    case TrapClass::machdep:
      return kSyscallClassMachdep;
  }
  return 0;
}

inline constexpr bool trap_class_from_code(uint8_t code, TrapClass& out) noexcept {
  switch (code) {
    case kSyscallClassMach:
      out = TrapClass::mach;
      return true;
    case kSyscallClassBsd:
      out = TrapClass::bsd;
      return true;
    case kSyscallClassMachdep:
      out = TrapClass::machdep;
      return true;
    default:
      return false;
  }
}

inline constexpr uint32_t trap_call_number(uint32_t raw_call_number) noexcept {
  return raw_call_number & kSyscallNumberMask;
}

inline constexpr uint8_t trap_call_class_code(uint32_t raw_call_number) noexcept {
  return static_cast<uint8_t>((raw_call_number >> kSyscallClassShift) & kSyscallClassMask);
}

inline constexpr bool trap_is_known_class(uint32_t raw_call_number) noexcept {
  TrapClass ignored = TrapClass::bsd;
  return trap_class_from_code(trap_call_class_code(raw_call_number), ignored);
}

// A normalized trap invocation produced by the architecture decoder and
// consumed by the BSD/Mach/machdep dispatcher.
// Ownership: plain value type; owns no resources.
struct TrapRequest {
  static constexpr uint32_t kVersion = kTrapContractVersion;
  static constexpr uint32_t kMaxArgs = kTrapMaxArgs;

  uint32_t contract_version = kTrapContractVersion;
  TrapClass trap_class = TrapClass::bsd;
  uint8_t valid_arg_mask = 0;  // bit i set => args[i] carries a decoded argument
  uint8_t reserved0 = 0;
  uint16_t flags = 0;
  uint32_t raw_call_number = 0;  // full 32-bit value (class in high 8 bits)
  uint32_t call_number = 0;      // decoded low-24-bit call number
  std::array<uint64_t, kTrapMaxArgs> args{};
  uint64_t resume_rip = 0;  // guest continuation after the trapping instruction
  uint64_t resume_rsp = 0;  // guest stack pointer at the trap site

  constexpr bool has_arg(uint32_t index) const noexcept {
    return index < kTrapMaxArgs && (valid_arg_mask & (1u << index)) != 0;
  }
};

inline constexpr uint8_t kTrapResultFlagErrnoValid = 1u << 0;
inline constexpr uint8_t kTrapResultFlagExitCodeValid = 1u << 1;

enum class TrapAction : uint8_t {
  Return = 0,   // resume guest at result.resume_rip (or request.resume_rip)
  Restart = 1,  // re-execute guest call at result.resume_rip
  Restore = 2,  // restore guest state and resume at result.resume_rip
  Exit = 3,     // guest exited with result.exit_code
};

// Normalized decision returned by the dispatcher to the architecture encoder.
// Ownership: plain value type; owns no resources.
struct TrapResult {
  static constexpr uint32_t kVersion = kTrapContractVersion;

  uint32_t contract_version = kTrapContractVersion;
  TrapAction action = TrapAction::Return;
  uint8_t carry = 0;  // 1 => ABI carry flag set (BSD error convention)
  uint8_t flags = 0;  // kTrapResultFlag*
  int32_t errno_value = 0;  // positive BSD errno when carry != 0; 0 on success
  uint64_t v0 = 0;          // primary return value / syscall return
  uint64_t v1 = 0;          // secondary return value (two-word BSD returns)
  uint64_t resume_rip = 0;  // continuation for Restart/Restore; 0 keeps request.resume_rip
  uint64_t resume_rsp = 0;  // continuation stack; 0 keeps request.resume_rsp
  int32_t exit_code = 0;    // guest exit status for TrapAction::Exit
  uint32_t reserved0 = 0;

  static constexpr TrapResult ok(uint64_t value0 = 0, uint64_t value1 = 0) noexcept {
    TrapResult out{};
    out.action = TrapAction::Return;
    out.v0 = value0;
    out.v1 = value1;
    return out;
  }

  static constexpr TrapResult fail(int32_t error_number, uint64_t value0 = 0) noexcept {
    TrapResult out{};
    out.action = TrapAction::Return;
    out.carry = 1;
    out.flags = kTrapResultFlagErrnoValid;
    out.errno_value = error_number;
    out.v0 = value0;
    return out;
  }

  static constexpr TrapResult restart(uint64_t rip, uint64_t rsp = 0) noexcept {
    TrapResult out{};
    out.action = TrapAction::Restart;
    out.resume_rip = rip;
    out.resume_rsp = rsp;
    return out;
  }

  static constexpr TrapResult restore(uint64_t rip, uint64_t rsp = 0) noexcept {
    TrapResult out{};
    out.action = TrapAction::Restore;
    out.resume_rip = rip;
    out.resume_rsp = rsp;
    return out;
  }

  static constexpr TrapResult exit_process(int32_t code) noexcept {
    TrapResult out{};
    out.action = TrapAction::Exit;
    out.flags = kTrapResultFlagExitCodeValid;
    out.exit_code = code;
    out.v0 = static_cast<uint64_t>(static_cast<int64_t>(code));
    return out;
  }
};

static_assert(sizeof(TrapRequest) == 104, "TrapRequest layout changed without version bump");
static_assert(sizeof(TrapResult) == 56, "TrapResult layout changed without version bump");
static_assert(TrapRequest::kMaxArgs == 8, "TrapRequest arg capacity is fixed by contract");

}  // namespace cider::api
