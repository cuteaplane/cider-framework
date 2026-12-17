// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: the `pipewire` verifier.  Plays a short tone
// through the PipeWire backend, or reports 77 BLOCKED when the backend was not
// built (libpipewire-0.3 development files missing) or PipeWire is unreachable.

#include "backend_smoke.h"

#include <cstdio>
#include <cstdlib>

int main() {
  const char* run_id = std::getenv("CIDER_P2_RUN_ID");
  if (run_id && *run_id) std::printf("RUN_ID: %s\n", run_id);
  return cider::audio_test::run_backend_smoke(cider::audio::BackendKind::kPipeWire, "pipewire");
}
