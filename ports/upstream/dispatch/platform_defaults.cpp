// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): production defaults for the platform dispatch hooks.
//
// Reuses the existing platform components without duplicating kernel service
// logic:
//   - checked guest reads: upstream idroid::trap::copy_in (bsd_sysctl.cpp);
//   - machdep TSD update: A6 %gs backend write_gs_base (ports/arch/x86_64/tsd);
//   - BSD sigreturn: K2 idroid::guest_sigreturn.

#include "upstream/dispatch/dispatch_bridge.h"

#include <cstddef>
#include <cstdint>
#include <ucontext.h>

#include "arch/x86_64/threads/thread_lifecycle.h"
#include "darwin.h"
#include "signals.h"
#include "trap.h"

namespace cider::upstream::dispatch {
namespace {

bool default_read_guest(void* /*context*/, uint64_t guest_address,
                        void* host_dst, std::size_t length) noexcept {
  return idroid::trap::copy_in(host_dst, guest_address, length);
}

bool default_set_tsd(void* /*context*/, idroid::ThreadHost* th,
                     uint64_t tsd_base) noexcept {
  int host_errno = 0;
  if (!cider::arch::x86_64::tsd::write_gs_base(tsd_base, &host_errno)) {
    return false;
  }
  if (th != nullptr) {
    th->tsd = tsd_base;
  }
  return true;
}

bool default_sigreturn(void* /*context*/, idroid::ThreadHost* th,
                       ucontext_t* uc, uint64_t frame_addr, int flavor,
                       int* err_out) noexcept {
  if (err_out != nullptr) {
    *err_out = 0;
  }
  if (uc == nullptr) {
    if (err_out != nullptr) {
      *err_out = idroid::darwin::EINVAL_;
    }
    return false;
  }
  return idroid::guest_sigreturn(th, uc, frame_addr, flavor, err_out);
}

}  // namespace

DispatchHooks default_hooks() noexcept {
  DispatchHooks hooks{};
  hooks.read_guest = &default_read_guest;
  hooks.set_tsd = &default_set_tsd;
  hooks.sigreturn = &default_sigreturn;
  return hooks;
}

}  // namespace cider::upstream::dispatch
