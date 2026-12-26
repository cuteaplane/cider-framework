// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): upstream idroid::trap::dispatch(ucontext_t*) entry point.
//
// Mirrors the control flow of upstream trap.cpp's dispatch(): stay-if-ending
// guard around the platform bridge. The bridge itself decodes through A3,
// calls the real idroid::trap::bsd / idroid::trap::mach, and encodes back.

#include "upstream/dispatch/dispatch_bridge.h"

#include <ucontext.h>

#include "upstream/dispatch/proc_compat.h"
#include "signals.h"
#include "trap.h"

namespace idroid::trap {

void dispatch(ucontext_t* uc) {
  proc::stay_if_ending();
  cider::upstream::dispatch::dispatch_ucontext(uc, idroid::current_thread(),
                                               cider::upstream::dispatch::default_hooks());
  proc::stay_if_ending();
}

}  // namespace idroid::trap
