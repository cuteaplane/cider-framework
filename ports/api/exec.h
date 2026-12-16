// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A contract: execution backend boundary.
//
// GuestContext is an ABI-level abstraction of guest-visible state: no host
// signal frame types, no architecture-private registers, and no host headers.
// Route A selects the concrete backend at compile time (checked by the
// ExecBackend concept) to avoid dynamic dispatch on the hot path.

#pragma once

#include <array>
#include <concepts>
#include <cstdint>

#include "cpu.h"
#include "trap.h"

namespace cider::api {

inline constexpr uint32_t kExecContractVersion = 1;
inline constexpr uint32_t kGuestContextMaxArgs = kTrapMaxArgs;

enum class ExecStatus : int32_t {
  ok = 0,
  invalid_argument = 1,
  unsupported_arch = 2,
  unsupported_slice = 3,
  invalid_state = 4,
  not_entered = 5,
  already_entered = 6,
  out_of_memory = 7,
  address_conflict = 8,
  host_error = 9,
  restore_failed = 10,
};

enum class GuestStateFlags : uint32_t {
  none = 0,
  context_valid = 1u << 0,
  fp_state_valid = 1u << 1,
  tsd_valid = 1u << 2,
  signal_mask_valid = 1u << 3,
};

inline constexpr GuestStateFlags operator|(GuestStateFlags lhs, GuestStateFlags rhs) noexcept {
  return static_cast<GuestStateFlags>(static_cast<uint32_t>(lhs) | static_cast<uint32_t>(rhs));
}

inline constexpr bool has_state_flag(GuestStateFlags mask, GuestStateFlags bit) noexcept {
  return (static_cast<uint32_t>(mask) & static_cast<uint32_t>(bit)) == static_cast<uint32_t>(bit);
}

// Fixed-width error report returned by ExecBackend operations.
struct ExecError {
  static constexpr uint32_t kVersion = kExecContractVersion;

  uint32_t contract_version = kExecContractVersion;
  ExecStatus status = ExecStatus::ok;
  int32_t host_errno = 0;  // host errno when status == host_error
  uint64_t detail = 0;     // optional backend-defined diagnostic tag
  uint64_t reserved0 = 0;
};

// ABI-level guest execution context. Only generic fixed-width fields cross
// this boundary; each architecture backend adapts its concrete register state
// (including floating-point/SIMD state internally) to/from this view.
// Ownership: plain value type; owns no resources.
struct GuestContext {
  static constexpr uint32_t kVersion = kExecContractVersion;
  static constexpr uint32_t kMaxArgs = kGuestContextMaxArgs;

  uint32_t contract_version = kExecContractVersion;
  GuestStateFlags state_flags = GuestStateFlags::none;
  ArchSlice arch_slice = ArchSlice::unknown;
  uint8_t carry = 0;  // ABI carry flag (BSD error convention)
  uint16_t reserved0 = 0;
  int32_t errno_value = 0;
  uint64_t rip = 0;
  uint64_t rsp = 0;
  uint64_t status_flags = 0;  // generic ABI flags snapshot
  uint64_t v0 = 0;            // primary return slot
  uint64_t v1 = 0;            // secondary return slot
  uint64_t tsd_base = 0;      // per-thread TSD base (x86_64 GS base)
  std::array<uint64_t, kGuestContextMaxArgs> args{};
};

inline constexpr uint32_t kEnterFlagNone = 0;
inline constexpr uint32_t kEnterFlagPreserveCarry = 1u << 0;

// Initial guest entry request. The backend owns the host context save and
// guest stack handoff; request.stack_pointer must already describe a mapped,
// aligned guest stack from ImagePlan.
struct EnterRequest {
  static constexpr uint32_t kVersion = kExecContractVersion;

  uint32_t contract_version = kExecContractVersion;
  ArchSlice arch_slice = ArchSlice::unknown;
  uint8_t reserved0 = 0;
  uint16_t reserved1 = 0;
  uint32_t flags = kEnterFlagNone;
  uint64_t entry_rip = 0;
  uint64_t stack_pointer = 0;
  uint64_t status_flags = 0;
  uint64_t tsd_base = 0;
  std::array<uint64_t, kGuestContextMaxArgs> args{};
};

// Execution backend contract.
//
// Required operations:
// - enter(request, trap_result, error): save host context, switch to the
//   guest stack, and enter guest code at request.entry_rip. Returns ok when
//   control returns to the host (including TrapResult::exit_process) and
//   reports unsupported slices/states through ExecError.
// - resume(context, trap_result, error): apply the decoded TrapAction
//   (Return/Restart/Restore/Exit) and resume guest execution; Restart must
//   re-execute the original trapping instruction at resume_rip.
// - capture_state(context, error): capture current guest-visible state
//   (including FP state internally) into context without heap allocation.
// - set_tsd(context, tsd_base, error): set per-thread TSD (x86_64 GS base)
//   without disturbing host TLS; leaves context.tsd_base updated on success.
//
// Ownership: the backend owns any host save-area resources it allocates; the
// caller owns request/context/trap_result/error values passed by reference.
template <typename Backend>
concept ExecBackend = requires(
    Backend& backend,
    const EnterRequest& request,
    TrapResult& trap_result,
    GuestContext& context,
    uint64_t tsd_base,
    ExecError& error) {
  { backend.enter(request, trap_result, error) } -> std::same_as<ExecStatus>;
  { backend.resume(context, trap_result, error) } -> std::same_as<ExecStatus>;
  { backend.capture_state(context, error) } -> std::same_as<ExecStatus>;
  { backend.set_tsd(context, tsd_base, error) } -> std::same_as<ExecStatus>;
};

static_assert(sizeof(ExecError) == 32, "ExecError layout changed without version bump");
static_assert(sizeof(GuestContext) == 128, "GuestContext layout changed without version bump");
static_assert(sizeof(EnterRequest) == 112, "EnterRequest layout changed without version bump");

}  // namespace cider::api
