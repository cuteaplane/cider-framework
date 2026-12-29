// SPDX-License-Identifier: GPL-3.0-or-later
#include "compare_loop.h"

#include "arch/arm64/threads/thread_scheduler.h"
#include "native_memory.h"
#include "replacement_registry.h"

#include <algorithm>
#include <cstring>
#include <emmintrin.h>

namespace cider::unrosetta2::native {
namespace {

using Rule = CompareRule;
constexpr Leaf platform{"libsystem_platform", 0, kPageSize, Rule::page_sha256};
static_assert(Rule::offset + Rule::code_bytes <= kPageSize);
static_assert(Rule::stride == sizeof(__m128i));

uint64_t rx_epoch(const Guest& g, uint64_t page) {
  if (g.wait_identity(page, kPageSize, Write)) return 0;
  return g.wait_identity(page, kPageSize, Read | Execute);
}

}  // namespace

bool CompareLoop::bind(const Guest& g, uint64_t page, std::string_view cache_uuid) {
  epoch_ = 0;
  if (cache_uuid != Rule::uuid || page % kPageSize ||
      page > arch::arm64::kGuestAddressLimit - kPageSize)
    return false;
  const auto epoch = rx_epoch(g, page);
  const auto* code = g.translate(page, kPageSize, Read | Execute);
  if (!epoch || !code || !verify_pages(platform, {code, kPageSize})) return false;
  std::memcpy(instructions_.data(), code + Rule::offset, instructions_.size());
  page_ = page;
  epoch_ = epoch;
  return true;
}

LoopResult CompareLoop::after_first_equal(const Guest& g, thread::CpuContext& c,
                                         uint64_t budget) const {
  if (!at_first_equal(c.pc)) return LoopResult::decline(Skip::site);
  if (c.x[2] < Rule::minimum || budget < Rule::minimum_ticks)
    return LoopResult::decline(Skip::threshold);

  // The first CBZ already retired in Dynarmic. Stage the taken SUBS/B.HI
  // until run() has revalidated the entire loop (including this branch)
  // and both data spans. A decline resumes ARM at the unmodified SUBS.
  constexpr auto branch_ticks = Rule::iteration_ticks - Rule::compare_ticks;
  auto next = c;
  next.pc = pc();
  next.x[2] -= Rule::stride;
  next.nzcv = 0x20000000;
  auto result = run(g, next, budget - branch_ticks);
  if (result.status == Status::completed) {
    result.ticks += branch_ticks;
    c = next;
  }
  return result;
}

LoopResult CompareLoop::run(const Guest& g, thread::CpuContext& c, uint64_t budget) const {
  if (!epoch_ || c.pc != pc() || rx_epoch(g, page_) != epoch_)
    return LoopResult::decline(Skip::site);
  // A write followed by restored RX permissions can retain the epoch.
  const auto* code = g.translate(c.pc, instructions_.size(), Read | Execute);
  if (!code || std::memcmp(code, instructions_.data(), instructions_.size()))
    return LoopResult::decline(Skip::pattern);

  const uint64_t count = c.x[2];
  if (!count || count > arch::arm64::kGuestAddressLimit - Rule::stride ||
      budget < Rule::compare_ticks)
    return LoopResult::decline(Skip::budget_or_tail);
  // A final CBZ can fit even when SUBS/B.HI cannot. Bound the scan to
  // main vectors. ARM owns the overlapping tail addressed by X4/X5.
  const uint64_t full = budget / Rule::iteration_ticks;
  const uint64_t blocks = full + (budget % Rule::iteration_ticks >= Rule::compare_ticks);
  const uint64_t vectors = std::min(blocks, 1 + (count - 1) / Rule::stride);
  const uint64_t limit = vectors * Rule::stride;
  const auto left = borrow(g, c.x[0], limit, Read);
  const auto right = borrow(g, c.x[1], limit, Read);
  if (!left.host || !right.host) return LoopResult::decline(Skip::mapping);

  // Private reads may alias. Compare exactly one pair at a time so that
  // nothing past the first unequal vector is loaded. ARM needs every
  // lane of the last CMEQ mask to select the differing byte afterwards.
  uint64_t bytes = 0;
  __m128i mask;
  bool equal;
  do {
    __m128i a, b;
    std::memcpy(&a, left.host + bytes, sizeof(a));
    std::memcpy(&b, right.host + bytes, sizeof(b));
    mask = _mm_cmpeq_epi8(a, b);
    equal = _mm_movemask_epi8(mask) == 0xffff;
    bytes += Rule::stride;
  } while (equal && bytes < limit);

  c.x[0] += bytes;
  c.x[1] += bytes;
  c.x[3] = equal ? 0xff : 0;  // UMINV B0 followed by FMOV W3, S0.
  c.q[0] = {c.x[3], 0};
  std::memcpy(c.q[1].data(), &mask, sizeof(mask));

  const uint64_t iterations = bytes / Rule::stride;
  const bool compare_only = !equal || iterations > full;
  const uint64_t decrements = iterations - compare_only;
  const uint64_t ticks = decrements * Rule::iteration_ticks +
                         (compare_only ? Rule::compare_ticks : 0);
  // CBZ preserves NZCV and X2. Earlier completed iterations necessarily
  // took B.HI. Only the final SUBS can give zero or borrow, never overflow.
  const uint64_t consumed = decrements * Rule::stride;
  if (decrements) {
    c.x[2] -= consumed;
    c.nzcv = count > consumed ? 0x20000000 : count == consumed ? 0x60000000 : 0x80000000;
  }
  if (!equal)
    c.pc = page_ + Rule::mismatch_offset;
  else if (compare_only)
    c.pc += Rule::compare_ticks * sizeof(uint32_t);
  else if (count <= consumed)
    c.pc += Rule::code_bytes;
  return {Status::completed, Skip::none, bytes, ticks};
}

}  // namespace cider::unrosetta2::native
