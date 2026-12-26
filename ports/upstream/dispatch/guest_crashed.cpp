// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): missing idroid::trap::guest_crashed symbol.
//
// Preserves upstream trap.cpp behavior: report the fatal signal, run the
// upstream proc::on_exit path with the Darwin signal number, then re-raise the
// host signal so the parent's wait observes the crash.

#include <signal.h>
#include <unistd.h>

#include "log.h"
#include "upstream/dispatch/proc_compat.h"
#include "trap.h"

namespace idroid::trap {

void guest_crashed(int sig) {
  logf("ikernel: guest process ends on signal %d", sig);
  proc::on_exit(proc::linux_signal_to_darwin(sig));
  signal(sig, SIG_DFL);
  raise(sig);  // the parent's wait sees the signal
  _exit(128 + sig);
}

}  // namespace idroid::trap
