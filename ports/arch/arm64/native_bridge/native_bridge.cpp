// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_bridge.h"

#include "bulk_memory.h"

#include <utility>

namespace cider::unrosetta2::native {

NativeBridge::NativeBridge(std::shared_ptr<const IntelImage> image)
    : image_(std::move(image)) {}

Result NativeBridge::move(Guest& guest, uint64_t dst, uint64_t src, uint64_t size) {
  if (!ready()) return {};
  return bulk_move(*image_, stack_, guest, dst, src, size);
}

Result NativeBridge::fill(Guest& guest, uint64_t dst, int byte, uint64_t size) {
  if (!ready()) return {};
  return bulk_fill(*image_, stack_, guest, dst, byte, size);
}

}  // namespace cider::unrosetta2::native
