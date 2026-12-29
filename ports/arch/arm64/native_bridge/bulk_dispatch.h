// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "native_bridge.h"

namespace cider::unrosetta2::native {

enum class LoopPath { libc, intel };

// Thresholds apply to the work actually covered by this budget.
struct LoopPolicy {
  LoopPath path = LoopPath::libc;
  uint64_t move_rw = 8192, move_ro = 2048, fill = 16384;
  bool shared_moves = false;
};

struct Borrow;
Status dispatch_move(NativeBridge&, LoopPath, Guest&, uint64_t dst, uint64_t src,
                     uint8_t* out, const uint8_t* in, uint64_t bytes);
Status dispatch_fill(NativeBridge&, LoopPath, Guest&, uint64_t dst, const Borrow& out,
                     uint8_t byte, uint64_t bytes);

}  // namespace cider::unrosetta2::native
