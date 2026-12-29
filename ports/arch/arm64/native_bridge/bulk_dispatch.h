// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "native_bridge.h"
#include "native_rule.h"

namespace cider::unrosetta2::native {

struct Borrow;
Status dispatch_move(NativeBridge&, LoopPath, Guest&, uint64_t dst, uint64_t src,
                     uint8_t* out, const uint8_t* in, uint64_t bytes);
Status dispatch_fill(NativeBridge&, LoopPath, Guest&, uint64_t dst, const Borrow& out,
                     uint8_t byte, uint64_t bytes);

}  // namespace cider::unrosetta2::native
