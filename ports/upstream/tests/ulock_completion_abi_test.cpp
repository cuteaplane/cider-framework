// SPDX-License-Identifier: GPL-3.0-or-later
#include "../threads/ulock_completion_abi.h"

namespace th = cider::upstream::threads;
namespace d = idroid::darwin;
constexpr bool encodings() {
  // Verify the original immediate errno suppression for both forms, then
  // verify the pending continuation encodes a completion identically.
  for (int e = 0; e <= 106; ++e) {
    for (uint32_t op : {1u, 0x01000001u}) {
      auto got = th::ulock_result(op, e);
      const bool noerr = (op & 0x01000000u) != 0;
      if (got.err != (noerr ? 0 : e) ||
          got.v0 != (noerr ? static_cast<uint64_t>(-int64_t(e)) : 0))
        return false;
    }
  }
  for (uint32_t op : {1u, 0x01000001u}) {
    const th::DeferredUlock deferred{op};
    for (auto [reason, err] : {
        std::pair{th::WaitCompletion::woken, 0},
        std::pair{th::WaitCompletion::timed_out, int(d::ETIMEDOUT_)},
        std::pair{th::WaitCompletion::cancelled, int(d::EINTR_)},
        std::pair{th::WaitCompletion::invalidated, int(d::EFAULT_)}}) {
      auto got = deferred.finish(reason);
      auto expected = th::ulock_result(op, err);
      if (got.err != expected.err || got.v0 != expected.v0) return false;
    }
  }
  return true;
}
static_assert(encodings());
int main() {}
