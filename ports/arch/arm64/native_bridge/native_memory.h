// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

namespace cider::unrosetta2::native {

// A borrow expires on return to the scheduler or any VM mutation. It must
// never enter an image, process or JIT cache.
struct Borrow {
  uint8_t* host = nullptr;
  uint64_t object = 0, offset = 0, size = 0;
  bool overlaps(const Borrow& other) const;
};

Borrow borrow(const Guest& guest, uint64_t tagged, uint64_t size, Access access);

}  // namespace cider::unrosetta2::native
