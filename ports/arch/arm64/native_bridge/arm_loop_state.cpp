// SPDX-License-Identifier: GPL-3.0-or-later
#include "arm_loop_state.h"

#include "arch/arm64/threads/thread_scheduler.h"

#include <algorithm>
#include <cstring>

namespace cider::unrosetta2::native {

LoopBatch plan_batch(LoopKind kind, uint64_t count, uint64_t budget) {
  if (!count || count > arch::arm64::kGuestAddressLimit) return {};
  auto plan = [&](BulkShape shape) -> LoopBatch {
    const auto iterations = std::min((count - 1) / shape.stride, budget / shape.ticks);
    return {iterations * shape.stride, iterations * shape.ticks};
  };
  return kind == LoopKind::move ? plan(kMove) : plan(kFill);
}

void commit_batch(thread::CpuContext& cpu, LoopBatch batch, const uint8_t* next_pair) {
  using R = BulkRegisters;
  if (next_pair) {
    std::memcpy(cpu.q[R::first].data(), next_pair, 16);
    std::memcpy(cpu.q[R::second].data(), next_pair + 16, 16);
    cpu.x[R::next_src] += batch.bytes;
  }
  cpu.x[R::dst] += batch.bytes;
  cpu.x[R::count] -= batch.bytes;
  // The bounded positive count remains strictly positive after SUBS.
  // C=1, N=Z=V=0. B.HI returns to the same PC.
  cpu.nzcv = R::taken_nzcv;
}

}  // namespace cider::unrosetta2::native
