// SPDX-License-Identifier: GPL-3.0-or-later
#include "arm_loop_state.h"

#include "arch/arm64/threads/thread_scheduler.h"

#include <algorithm>
#include <cstring>

namespace cider::unrosetta2::native {

LoopBatch plan_batch(LoopKind kind, uint64_t count, uint64_t budget) {
  const uint64_t stride = kind == LoopKind::move ? 32 : 64;
  const uint64_t cost = kind == LoopKind::move ? 6 : 5;
  if (!count || count > arch::arm64::kGuestAddressLimit) return {};
  const auto iterations = std::min((count - 1) / stride, budget / cost);
  return {iterations * stride, iterations * cost};
}

void commit_batch(thread::CpuContext& cpu, LoopBatch batch, const uint8_t* next_pair) {
  if (next_pair) {
    std::memcpy(cpu.q[0].data(), next_pair, 16);
    std::memcpy(cpu.q[1].data(), next_pair + 16, 16);
    cpu.x[1] += batch.bytes;
  }
  cpu.x[3] += batch.bytes;
  cpu.x[2] -= batch.bytes;
  // The bounded positive count remains strictly positive after SUBS.
  // C=1, N=Z=V=0. B.HI returns to the same PC.
  cpu.nzcv = 0x20000000;
}

}  // namespace cider::unrosetta2::native
