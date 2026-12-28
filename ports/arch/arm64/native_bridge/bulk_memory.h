// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "native_bridge.h"

namespace cider::unrosetta2::native {

Result bulk_move(const IntelImage&, NativeStack&, Guest&, uint64_t dst, uint64_t src,
                 uint64_t size);
Result bulk_fill(const IntelImage&, NativeStack&, Guest&, uint64_t dst, int byte,
                 uint64_t size);

}  // namespace cider::unrosetta2::native
