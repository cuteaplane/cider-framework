// SPDX-License-Identifier: GPL-3.0-or-later
#include "bulk_loop.h"

#include "arch/arm64/threads/thread_scheduler.h"
#include "native_memory.h"

#include <cstring>
#include <emmintrin.h>

namespace cider::unrosetta2::native {

// Different host views can name the same physical bytes. Reproduce the two
// vector stores followed by the two preloads of each ARM iteration, including
// the last preload. Never compare, reread or reorder shared data via libc.
static LoopResult shared_move(const MoveWindow& w, thread::CpuContext& cpu, LoopBatch batch) {
  auto* out = w.dst.host + w.prefix;
  const auto* next = w.src.host + w.prefix + 32;
  __m128i q0, q1;
  std::memcpy(&q0, cpu.q[0].data(), 16);
  std::memcpy(&q1, cpu.q[1].data(), 16);
  for (uint64_t i = 0; i < batch.bytes; i += 32) {
    asm volatile("movdqu %0, (%2)\n\t"
                 "movdqu %1, 16(%2)\n\t"
                 "movdqu (%3), %0\n\t"
                 "movdqu 16(%3), %1"
                 : "+x"(q0), "+x"(q1) : "r"(out + i), "r"(next + i) : "memory");
  }
  uint8_t pair[32];
  std::memcpy(pair, &q0, 16);
  std::memcpy(pair + 16, &q1, 16);
  commit_batch(cpu, batch, pair);
  return {Status::completed, Skip::none, batch.bytes, batch.ticks, true};
}

LoopResult execute_batch(NativeBridge& bridge, LoopKind kind, Guest& guest,
                         thread::CpuContext& cpu, uint64_t budget, const LoopPolicy& policy) {
  const auto& x = cpu.x;
  const auto batch = plan_batch(kind, x[2], budget);
  if (!batch.bytes) return {Status::declined, Skip::budget_or_tail};
  const uint8_t* next_pair = nullptr;
  Status result;
  if (kind == LoopKind::move) {
    auto w = move_window(guest, x[0], x[3], x[1], x[2]);
    const bool shared = !w.src.host && !w.dst.host && policy.shared_moves &&
                        policy.path == LoopPath::libc && !((x[1] | x[3]) & 15);
    if (shared)
      w = move_window(guest, x[0], x[3], x[1], x[2], Backing::host_shared);
    if (!w.src.host || !w.dst.host) return {Status::declined, Skip::mapping};
    if (w.src.overlaps(w.dst)) return {Status::declined, Skip::overlap};
    if (batch.bytes < (w.src.writable ? policy.move_rw : policy.move_ro))
      return {Status::declined, Skip::threshold};

    if (shared) return shared_move(w, cpu, batch);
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
