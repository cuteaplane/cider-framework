// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arm_loop_registry.h"

namespace cider::unrosetta2 {
namespace thread { struct CpuContext; }

namespace native {

struct LoopBatch {
  uint64_t bytes;
  uint64_t ticks;
};

// Only take whole, back-edge-taking iterations. The original ARM code
// owns the last iteration, any fractional budget and the epilogue.
LoopBatch plan_batch(LoopKind, uint64_t count, uint64_t budget);
void commit_batch(thread::CpuContext&, LoopBatch, const uint8_t* next_pair);

}  // namespace native
}  // namespace cider::unrosetta2
