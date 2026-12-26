// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "guest_thread_directory.h"

namespace cider::upstream::threads {

// Value to feed the normal BSD trap return encoder when the guest syscall
// finishes. No register, host errno or host scheduling state lives here.
struct UlockResult {
  int err = 0;
  uint64_t v0 = 0;
};
inline constexpr uint32_t kUlockNoErrno = 0x01000000; // ULF_NO_ERRNO

constexpr UlockResult ulock_result(uint32_t op, int darwin_error) {
  if (!darwin_error) return {};
  if (op & kUlockNoErrno)
    return {0, static_cast<uint64_t>(-static_cast<int64_t>(darwin_error))};
  return {darwin_error, 0};
}

// Pending continuation for a supported *private compare-word* wait. This is
// not a successful syscall result: only a resumed CPU whose exact guest
// identity owns a one-shot queue completion may request the corresponding
// return value. Other ulock classes need their own queue/owner contracts.
struct DeferredUlock {
  uint32_t op = 0;
  constexpr UlockResult finish(WaitCompletion reason) const {
    namespace d = idroid::darwin;
    switch (reason) {
      case WaitCompletion::woken: return {};
      case WaitCompletion::timed_out: return ulock_result(op, d::ETIMEDOUT_);
      case WaitCompletion::cancelled: return ulock_result(op, d::EINTR_);
      case WaitCompletion::invalidated: return ulock_result(op, d::EFAULT_);
    }
    return ulock_result(op, d::EINVAL_);
  }
};

}  // namespace cider::upstream::threads
