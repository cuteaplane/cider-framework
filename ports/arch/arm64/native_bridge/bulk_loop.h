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

  // Only pre-write declines can resume ARM with zero bytes and ticks.
  // Preserve backend status verbatim after a call that may have written.
  static constexpr LoopResult decline(Skip reason) { return {Status::declined, reason}; }
};

// Internal executor for an already matched site.
LoopResult execute_batch(NativeBridge&, LoopKind, Guest&, thread::CpuContext&,
                         uint64_t budget, const LoopPolicy&);

// Stopped callers and integrated guards share the same validation boundary.
// A match is valid only for the current stopped guest and PC.
inline LoopResult execute_match(NativeBridge& bridge, ArmLoopRegistry::Match match,
                                Guest& guest, thread::CpuContext& cpu,
                                uint64_t budget, const LoopPolicy& policy) {
  if (!match.valid) return LoopResult::decline(Skip::site);
  return execute_batch(bridge, kRules[match.slot].kind, guest, cpu, budget, policy);
}

}  // namespace cider::unrosetta2::native
