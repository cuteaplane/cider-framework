// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

namespace cider::unrosetta2::native {

// A borrow expires on return to the scheduler or any VM mutation. It must
// never enter an image, process or JIT cache.
struct Borrow {
  uint8_t* host = nullptr;
  uint64_t object = 0, offset = 0, size = 0;
  bool writable = false;
  bool overlaps(const Borrow& other) const;
};

Borrow borrow(const Guest& guest, uint64_t tagged, uint64_t size, Access access);

// At a forward-loop entry X1 points one pair past the bytes held in Q0/Q1.
// Validate the original move, including its prefix, final preload and tail,
// even when only a short budget-limited prefix will run natively.
struct MoveWindow {
  Borrow src, dst;
  uint64_t prefix = 0;
};
enum class Backing { private_memory, host_shared };
MoveWindow move_window(const Guest&, uint64_t start, uint64_t dst,
                       uint64_t next_src, uint64_t count, Backing = Backing::private_memory);

}  // namespace cider::unrosetta2::native
