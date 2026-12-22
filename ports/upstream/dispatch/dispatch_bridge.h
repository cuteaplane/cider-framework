// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): x86_64 platform dispatch bridge between the Cider A3 trap
// codec contract and the upstream idroid::trap::bsd / idroid::trap::mach
// implementation compiled directly from kernel/*.cpp.
//
// The bridge owns only the x86_64 platform seams:
//   - A3 decode/encode of the synthetic x86_64 register snapshot;
//   - checked fetch of 7th/8th stack arguments through GuestStackReader;
//   - indirect BSD call 0 number removal and argument shifting;
//   - BSD/Mach/machdep routing (machdep 3 updates guest TSD/GS);
//   - upstream EINTR whitelist restart bookkeeping in ThreadHost;
//   - sigreturn hand-off so a restored signal frame is never overwritten.
//
// It never duplicates BSD/Mach service logic: every BSD or Mach call reaches
// the real idroid::trap::bsd / idroid::trap::mach strong definitions.

#pragma once

#include <cstddef>
#include <cstdint>
#include <ucontext.h>

#include "api/trap.h"
#include "arch/x86_64/trap/regs.h"

namespace idroid {
struct ThreadHost;
}

namespace cider::upstream::dispatch {

inline constexpr uint32_t kDispatchContractVersion = 1;

// Platform callbacks. A null callback selects the production default (see
// default_hooks()): checked guest copy_in for stack arguments, A6 %gs write for
// machdep TSD updates, and the K2 guest_sigreturn for BSD sigreturn.
struct DispatchHooks {
  void* context = nullptr;

  // Checked guest-memory read used for stack arguments (slots 6+). Must never
  // dereference guest addresses directly.
  bool (*read_guest)(void* context, uint64_t guest_address, void* host_dst,
                     std::size_t length) noexcept = nullptr;

  // Update guest TSD (%gs base) for machdep trap 3. The bridge also records
  // the same value in ThreadHost::tsd after a successful update.
  bool (*set_tsd)(void* context, idroid::ThreadHost* th,
                  uint64_t tsd_base) noexcept = nullptr;

  // BSD sigreturn hand-off. Return true when the signal frame was restored
  // directly into `uc` (the bridge then skips A3 encode so the restored frame
  // is never overwritten); return false with *err_out set on failure.
  bool (*sigreturn)(void* context, idroid::ThreadHost* th, ucontext_t* uc,
                    uint64_t frame_addr, int flavor, int* err_out) noexcept = nullptr;
};

namespace detail {
bool default_read_guest(void* context, uint64_t guest_address, void* host_dst,
                        std::size_t length) noexcept;
bool default_set_tsd(void* context, idroid::ThreadHost* th,
                     uint64_t tsd_base) noexcept;
bool default_sigreturn(void* context, idroid::ThreadHost* th, ucontext_t* uc,
                       uint64_t frame_addr, int flavor, int* err_out) noexcept;
}  // namespace detail

// Production hook table. Inline so each dispatch does not pay a cross-TU
// aggregate-return call; the callbacks themselves stay in platform_defaults.cpp.
inline DispatchHooks default_hooks() noexcept {
  return DispatchHooks{nullptr, &detail::default_read_guest,
                       &detail::default_set_tsd, &detail::default_sigreturn};
}

// Result of dispatching one already-decoded TrapRequest.
struct DispatchDecision {
  cider::api::TrapResult result{};
  bool restart_armed = false;   // EINTR whitelist saved restart state
  bool frame_restored = false;  // sigreturn restored uc directly; do not encode
};

// Complete outcome of decoding, dispatching and encoding one register frame.
struct DispatchOutcome {
  uint32_t contract_version = kDispatchContractVersion;
  cider::api::TrapRequest request{};
  cider::api::TrapResult result{};
  cider::arch::x86_64::TrapCodecStatus decode_status =
      cider::arch::x86_64::TrapCodecStatus::ok;
  cider::arch::x86_64::TrapCodecStatus encode_status =
      cider::arch::x86_64::TrapCodecStatus::ok;
  bool applied = false;         // encoded back into the register snapshot
  bool restart_armed = false;   // EINTR whitelist restart saved
  bool frame_restored = false;  // sigreturn restored the frame directly
};

// Dispatch a normalized request to the real upstream BSD/Mach implementation
// (or machdep TSD update). `original_regs` supplies the pre-dispatch RAX/RFLAGS
// for EINTR restart bookkeeping; when null, request.raw_call_number is used.
DispatchDecision dispatch_request(const cider::api::TrapRequest& request,
                                  const cider::arch::x86_64::Registers* original_regs,
                                  idroid::ThreadHost* th, ucontext_t* uc,
                                  const DispatchHooks& hooks) noexcept;

// Decode via A3, dispatch, and encode back into `regs` via A3. On decode or
// encode failure `regs` is left unchanged and outcome.applied is false.
DispatchOutcome dispatch_registers(cider::arch::x86_64::Registers& regs,
                                   idroid::ThreadHost* th, ucontext_t* uc,
                                   const DispatchHooks& hooks) noexcept;
DispatchOutcome dispatch_registers(cider::arch::x86_64::Registers& regs,
                                   idroid::ThreadHost* th,
                                   ucontext_t* uc) noexcept;

// x86_64 ucontext_t <-> A3 Registers conversion. Only the general-purpose
// register file, RIP/RSP and RFLAGS are mapped; FP/XSAVE state stays owned by
// the signal/entry backend.
bool registers_from_ucontext(const ucontext_t& uc,
                             cider::arch::x86_64::Registers& out) noexcept;
bool registers_to_ucontext(const cider::arch::x86_64::Registers& regs,
                           ucontext_t& uc) noexcept;

// Dispatch directly from a host ucontext_t snapshot. Returns false on decode
// or encode failure (ucontext untouched in that case). The overload without
// hooks/th uses current_thread() and default_hooks().
bool dispatch_ucontext(ucontext_t* uc, idroid::ThreadHost* th,
                       const DispatchHooks& hooks) noexcept;
bool dispatch_ucontext(ucontext_t* uc) noexcept;

}  // namespace cider::upstream::dispatch
