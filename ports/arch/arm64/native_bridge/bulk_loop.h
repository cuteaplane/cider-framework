// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arm_loop_state.h"
#include "bulk_dispatch.h"

namespace cider::unrosetta2::native {

enum class Skip { none, site, budget_or_tail, pattern, mapping, overlap, threshold, backend };

struct LoopResult {
  Status status;
  Skip skip;
  uint64_t bytes = 0, ticks = 0;
  bool shared_move = false;
};

// Internal executor for an already matched site. Use NativeBridge::run_loop
// at guest execution boundaries.
LoopResult execute_batch(NativeBridge&, LoopKind, Guest&, thread::CpuContext&,
                         uint64_t budget, const LoopPolicy&);

}  // namespace cider::unrosetta2::native
