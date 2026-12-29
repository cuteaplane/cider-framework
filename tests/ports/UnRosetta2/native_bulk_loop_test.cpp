// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"

using namespace cider::unrosetta2;
using namespace fixture;

int main() {
  constexpr auto libc = LoopPolicy::automatic(LoopPath::libc);
  constexpr auto intel = LoopPolicy::automatic(LoopPath::intel);
  static_assert(libc.guard_minimum(LoopKind::move) == 3072 && libc.move_rw == libc.move_ro);
  static_assert(intel.guard_minimum(LoopKind::move) == 6144 && intel.move_rw == intel.move_ro);
  static_assert(libc.guard_minimum(LoopKind::fill) == 7680);
  static_assert(intel.guard_minimum(LoopKind::fill) == 12288);
  static_assert(LoopPolicy{}.guard_minimum(LoopKind::move) == 2048);
  Guest g;
  auto* in = allocate(g, src, kPageSize);
  auto* out = allocate(g, dst, kPageSize);
  for (size_t i = 0; i < kPageSize; ++i) in[i] = uint8_t(i * 13 + (i >> 8));
  std::memset(out, 0xac, kPageSize);
  const std::vector<uint8_t> before(out, out + kPageSize);
  NativeBridge bridge(nullptr);
  const LoopPolicy force{LoopPath::libc, 0, 0, 0};
  auto decline = [&](thread::CpuContext c, Skip why, LoopPolicy p, uint64_t budget = 60) {
    const auto saved = c;
    auto r = execute_batch(bridge, c.pc == sites[0].pc ? LoopKind::move : LoopKind::fill,
                           g, c, budget, p);
    assert(r.status == Status::declined && r.skip == why && !r.ticks && !r.bytes);
    assert(same(saved, c) && !std::memcmp(out, before.data(), kPageSize));
  };
  auto c = context(sites[0], in, 4096);
  decline(c, Skip::budget_or_tail, force, 5);
  decline(c, Skip::threshold, {});
  // X2 clears the libc guard, but the budget leaves the batch one pair short.
  decline(c, Skip::threshold, libc, 96 * 6 - 1);
  const auto saved = c;
  const auto stale = execute_match(bridge, {0, false}, g, c, 96 * 6, libc);
  assert(stale.status == Status::declined && stale.skip == Skip::site && !stale.ticks);
  assert(same(c, saved) && !std::memcmp(out, before.data(), kPageSize));
  decline(c, Skip::backend, {LoopPath::intel, 0, 0, 0});
  auto overlap = c;
  overlap.x[1] = dst + 96 + 2048;  // overlap outside the current 320-byte batch
  decline(overlap, Skip::overlap, force);
  overlap.x[1] = (dst + 96) | 0xab00000000000000ULL;
  decline(overlap, Skip::overlap, force);
  auto near = c;
  near.x[1] = src + kPageSize - 319;  // last preload crosses the mapping
  decline(near, Skip::mapping, force);
  near.x[1] = 16;
  decline(near, Skip::mapping, force);
  auto f = context(sites[2], in, 4096);
  f.q[0][1] ^= 1;
  decline(f, Skip::pattern, force);
  assert(!g.protect(dst, kPageSize, Read));
  decline(c, Skip::mapping, force);
  assert(!g.protect(dst, kPageSize, Read | Write));
  assert(!g.protect(src, kPageSize, Read));
  c.x[1] |= 0xcd00000000000000ULL;
  c.x[0] |= 0xaa00000000000000ULL;
  c.x[3] |= 0xaa00000000000000ULL;
  auto r = execute_batch(bridge, LoopKind::move, g, c, 384, {});
  assert(r.status == Status::completed && r.bytes == 2048 && r.ticks == 384);
  assert(!std::memcmp(out + 64, in + 64, r.bytes));
  assert(c.x[1] == (0xcd00000000000000ULL | (src + 96 + 2048)));
  assert(c.x[3] == (0xaa00000000000000ULL | (dst + 64 + 2048)));

  // Model the ledger flags independently of firmware. Neither mixed views
  // nor ordinary anonymous shared mappings qualify for ordered replay.
  auto ordered = force;
  ordered.shared_moves = true;
  auto& source = g.mappings.front();
  auto& target = g.mappings.back();
  std::memcpy(out, before.data(), kPageSize);
  c = context(sites[0], in, 4096);
  source.shared = source.external = true;
  decline(c, Skip::mapping, ordered);
  target.shared = true;
  decline(c, Skip::mapping, ordered);
  target.external = true;
  decline(c, Skip::mapping, force);
  decline(near, Skip::mapping, ordered);
  auto partial = c;
  partial.x[1] = src + kPageSize - 4096;
  decline(partial, Skip::mapping, ordered);
  decline(c, Skip::budget_or_tail, ordered, 5);
  decline(f, Skip::pattern, ordered);
  decline(context(sites[2], in, 4096), Skip::mapping, ordered);
  c.q[0][0] ^= 0x1234;
  const auto first = c.q[0];
  r = execute_batch(bridge, LoopKind::move, g, c, 7, ordered);
  assert(r.status == Status::completed && r.shared_move && r.bytes == 32 && r.ticks == 6);
  assert(!std::memcmp(out + 64, first.data(), 16) && !std::memcmp(out + 80, in + 80, 16));
  assert(!std::memcmp(c.q[0].data(), in + 96, 16) && !std::memcmp(c.q[1].data(), in + 112, 16));
  assert(!std::memcmp(out + 96, before.data() + 96, kPageSize - 96));
}
