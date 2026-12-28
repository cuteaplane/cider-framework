// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "intel_image.h"
#include "native_abi.h"

namespace cider::unrosetta2 {
struct Guest;
namespace thread { struct CpuContext; }

namespace native {

class ArmLoopRegistry;
struct LoopResult;
struct LoopPolicy;

// Only declined permits running the original ARM path. An invalid return
// may follow writes and must stop the caller without replaying them.
enum class Status { declined, completed, invalid_return };
struct Result {
  Status status = Status::declined;
  uint64_t value = 0;  // Original tagged guest destination, never a host VA.
};

// Share the immutable image, not the stack. Call only with a stopped,
// exclusively owned Guest. move/fill do not change CPU state or ticks.
class NativeBridge {
 public:
  explicit NativeBridge(std::shared_ptr<const IntelImage> image);
  bool ready() const { return image_ && stack_.valid(); }
  Result move(Guest& guest, uint64_t dst, uint64_t src, uint64_t size);
  Result fill(Guest& guest, uint64_t dst, int byte, uint64_t size);
  // Budget is an input. Deduct the reported ticks exactly once on success.
  // The libc path needs a verified ARM site but no Intel image.
  LoopResult run_loop(const ArmLoopRegistry&, Guest&, thread::CpuContext&,
                      uint64_t budget, const LoopPolicy&);

 private:
  std::shared_ptr<const IntelImage> image_;
  NativeStack stack_;
};

}  // namespace native
}  // namespace cider::unrosetta2
