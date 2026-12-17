// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel boot sequence (K0 skeleton).
//
// The final initialization order follows upstream kernel/main.cpp: fd limit,
// log, guest root, writable temp area, macOS identity/SSV, CPU topology,
// shared memory, fd state lock, inode cache, panel/soft-device state, IOKit,
// ipc::init, proc::init_first, fileport::init, memobj::init, iosurface::init,
// iokit::init_input, then A4/signal setup and proc::exec_image.
// K0 wires the concrete calls here once the K1-K7 adapter interfaces land.

#include "upstream/boot/boot.h"

#include <cstdio>

namespace cider::upstream {

int boot_main(const cider::runner::CliOptions& options) {
  (void)options;
  std::fprintf(stderr,
               "cider-upstream: upstream kernel adapters are not yet linked "
               "(K0 boot skeleton)\n");
  return cider::runner::kExitExecutionError;
}

}  // namespace cider::upstream
