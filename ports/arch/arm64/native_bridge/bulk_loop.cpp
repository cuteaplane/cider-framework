// SPDX-License-Identifier: GPL-3.0-or-later
#include "bulk_loop.h"

#include "arch/arm64/threads/thread_scheduler.h"
#include "native_memory.h"

#include <cstring>

namespace cider::unrosetta2::native {

LoopResult execute_batch(NativeBridge& bridge, LoopKind kind, Guest& guest,
                         thread::CpuContext& cpu, uint64_t budget, const LoopPolicy& policy) {
  const auto& x = cpu.x;
  const auto batch = plan_batch(kind, x[2], budget);
  if (!batch.bytes) return {Status::declined, Skip::budget_or_tail};
  const uint8_t* next_pair = nullptr;
  Status result;
  if (kind == LoopKind::move) {
    const auto w = move_window(guest, x[0], x[3], x[1], x[2]);
    if (!w.src.host || !w.dst.host) return {Status::declined, Skip::mapping};
    if (w.src.overlaps(w.dst)) return {Status::declined, Skip::overlap};
    if (batch.bytes < (w.src.writable ? policy.move_rw : policy.move_ro))
      return {Status::declined, Skip::threshold};

    const auto* in = w.src.host + w.prefix;
    auto* out = w.dst.host + w.prefix;
    next_pair = in + batch.bytes;
    // The first store consumes registers, even if memory changed since
    // LDNP. Dispatch the rest first so a declined call cannot leak a store.
    // Full-window nonaliasing makes this reordering unobservable.
    const bool staged = std::memcmp(cpu.q[0].data(), in, 16) ||
                        std::memcmp(cpu.q[1].data(), in + 16, 16);
    const uint64_t skip = staged ? 32 : 0;
    if (batch.bytes == skip) return {Status::declined, Skip::budget_or_tail};
    result = dispatch_move(bridge, policy.path, guest, x[3] + skip, x[1] - 32 + skip,
                           out + skip, in + skip, batch.bytes - skip);
    if (result == Status::completed && staged) {
      std::memcpy(out, cpu.q[0].data(), 16);
      std::memcpy(out + 16, cpu.q[1].data(), 16);
    }
  } else {
    const uint8_t byte = static_cast<uint8_t>(cpu.q[0][0]);
    const uint64_t repeated = byte * 0x0101010101010101ULL;
    if (cpu.q[0][0] != repeated || cpu.q[0][1] != repeated)
      return {Status::declined, Skip::pattern};
    if (batch.bytes < policy.fill) return {Status::declined, Skip::threshold};
    const auto out = borrow(guest, x[3], x[2] + 64, Write);
    if (!out.host) return {Status::declined, Skip::mapping};
    result = dispatch_fill(bridge, policy.path, guest, x[3], out, byte, batch.bytes);
  }
  if (result != Status::completed) return {result, Skip::backend};
  commit_batch(cpu, batch, next_pair);
  return {Status::completed, Skip::none, batch.bytes, batch.ticks};
}

}  // namespace cider::unrosetta2::native
