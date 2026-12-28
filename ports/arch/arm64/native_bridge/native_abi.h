// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <atomic>
#include <cstdint>

namespace cider::unrosetta2::native {

// One synchronous A1 call at a time. No Darwin TLS, floating arguments,
// callbacks, or suspension. Only trusted host code supplies entry addresses.
class NativeStack {
 public:
  NativeStack();
  NativeStack(const NativeStack&) = delete;
  ~NativeStack();
  bool valid() const { return mapping_ != nullptr; }

  enum class Status { declined, returned, invalid_return };
  struct Result {
    Status status = Status::declined;
    uint64_t rax = 0, rdx = 0;
  };
  Result call(uintptr_t entry, const std::array<uint64_t, 8>& args) noexcept;

 private:
  uint8_t* mapping_ = nullptr;
  std::atomic_flag active_ = ATOMIC_FLAG_INIT;
};

}  // namespace cider::unrosetta2::native
