// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"
#include "api/cpu.h"

#include <cstdint>
#include <functional>

namespace cider::unrosetta2::mach {

struct State {
  uint32_t task_port = 0x103;
  uint32_t host_port = 0x203;
  uint32_t thread_port = 0x204;
  uint32_t next_port = 0x1000;
  std::function<uint32_t()> allocate_port;
  // Set by the loader on initial dispatch and after a successful exec.
  api::ArchSlice guest_slice = api::ArchSlice::unknown;
};

// Dispatches a positive Mach trap magnitude (e.g. 10, 27, 89) with guest
// registers x0..x5 and returns a Darwin kern_return_t (0 on success).
uint64_t dispatch(Guest& guest, State& state, int trap, const uint64_t* args);

// iokit_user_client_trap(connect, index, p1..p6) for the translated ARM64e
// guest. Only a verified IOSurfaceRoot connection held by the current task is
// served (through the display adapter's translated surface store); everything
// else returns an honest IOReturn and never reaches the native iokit path.
uint64_t iokit_user_client_trap(Guest& guest, const uint64_t* args);

}  // namespace cider::unrosetta2::mach
