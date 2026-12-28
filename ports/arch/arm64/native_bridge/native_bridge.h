// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "intel_image.h"
#include "native_abi.h"

namespace cider::unrosetta2 {
struct Guest;

namespace native {

// Only declined permits running the original ARM path. An invalid return
// may follow writes and must stop the caller without replaying them.
enum class Status { declined, completed, invalid_return };
struct Result {
  Status status = Status::declined;
  uint64_t value = 0;  // Original tagged guest destination, never a host VA.
};

// Share the immutable image, not the stack. Call only with a stopped,
// exclusively owned Guest. No architectural state or ticks are synthesized.
class NativeBridge {
 public:
  explicit NativeBridge(std::shared_ptr<const IntelImage> image);
  bool ready() const { return image_ && stack_.valid(); }
  Result move(Guest& guest, uint64_t dst, uint64_t src, uint64_t size);
  Result fill(Guest& guest, uint64_t dst, int byte, uint64_t size);

 private:
  std::shared_ptr<const IntelImage> image_;
  NativeStack stack_;
};

}  // namespace native
}  // namespace cider::unrosetta2
