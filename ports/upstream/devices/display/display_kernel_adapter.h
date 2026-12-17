// SPDX-License-Identifier: GPL-3.0-or-later
//
// Kernel glue for the Intel IOFramebuffer / AppleGPUWrangler prototype (M1).
//
// `kernel/mig.cpp` calls these three functions from its single 2800..2899
// pre-dispatch point (declared there as a block-scope `extern`, so no kernel
// header changes are needed; a block-scope declaration inside `idroid::mig`
// resolves these names in `idroid::mig`).  Everything here is compiled with the
// kernel headers (iokit/ipc/vm/mig) and only exists when the display adapter
// target is linked into the production `cider` (or the standalone surface test).
#pragma once

#include <cstdint>

namespace idroid::mig {

enum class Kobj : std::uint8_t;
struct Request;
struct ReplySpec;

// Whether the display pre-dispatch is enabled (default yes; `CIDER_DISPLAY_MIG=0`
// turns it off so the exact pre-existing 2800..2899 path is used unchanged).
bool cider_display_mig_enabled();

// Serves a validated Intel display external method.  Returns true when the
// request was handled here and `out` holds the reply; false when the request is
// not a verified display connection, in which case the caller must hand the
// original request, reply and port rights to `iokit::serve` exactly once.
bool cider_display_mig_serve(Kobj kind, const Request& rq, ReplySpec& out);

// Stops scanout capture, revokes the hostlink callback, then releases the
// managed VRAM/cursor mappings.  Idempotent; safe to call twice.
void cider_display_mig_shutdown();

}  // namespace idroid::mig
