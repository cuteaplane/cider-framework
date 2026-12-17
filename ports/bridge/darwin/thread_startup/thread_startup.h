// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: libSystem thread/ulock BSD startup traps.
//
// Handles the D4-exclusive BSD call numbers:
//   thread_selfid(372), workq_open(367), workq_kernreturn(368),
//   bsdthread_ctl(478), ulock_wait(515), ulock_wake(516), ulock_wait2(544).
//
// BSD calls return TrapResult::ok(value) on success and TrapResult::fail(errno)
// (CF=1) on error. ULF_NO_ERRNO (0x01000000) ulock operations return a negative
// error value in v0 with CF=0, matching XNU.

#pragma once

#include <cstdint>
#include <mutex>
#include <unordered_map>

#include "api/trap.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"

namespace cider::bridge::darwin::thread_startup {

inline constexpr uint32_t kBsdWorkqOpen = 367;
inline constexpr uint32_t kBsdWorkqKernreturn = 368;
inline constexpr uint32_t kBsdThreadSelfId = 372;
inline constexpr uint32_t kBsdBsdthreadCtl = 478;
inline constexpr uint32_t kBsdUlockWait = 515;
inline constexpr uint32_t kBsdUlockWake = 516;
inline constexpr uint32_t kBsdUlockWait2 = 544;

inline constexpr uint32_t kUlCompareAndWait = 1;
inline constexpr uint32_t kUlUnfairLock = 2;
inline constexpr uint32_t kUlCompareAndWaitShared = 3;
inline constexpr uint32_t kUlUnfairLock64Shared = 4;
inline constexpr uint32_t kUlCompareAndWait64 = 5;
inline constexpr uint32_t kUlCompareAndWait64Shared = 6;

inline constexpr uint32_t kUlfWakeAll = 0x00000100;
inline constexpr uint32_t kUlfWakeThread = 0x00000200;
inline constexpr uint32_t kUlfWakeAllowNonOwner = 0x00000400;
inline constexpr uint32_t kUlfWaitWorkqDataContention = 0x00010000;
inline constexpr uint32_t kUlfWaitCancelPoint = 0x00020000;
inline constexpr uint32_t kUlfWaitAdaptiveSpin = 0x00040000;
inline constexpr uint32_t kUlfNoErrno = 0x01000000;

inline constexpr uint32_t kUlfWaitMask =
    kUlfNoErrno | kUlfWaitWorkqDataContention | kUlfWaitCancelPoint |
    kUlfWaitAdaptiveSpin;
inline constexpr uint32_t kUlfWakeMask =
    kUlfNoErrno | kUlfWakeAll | kUlfWakeThread | kUlfWakeAllowNonOwner;

struct ThreadStartupConfig {
  // Optional A4 guest memory view used to validate ulock addresses and read
  // lock words through the contract instead of dereferencing guest addresses
  // directly. The futex syscall still requires the guest mapping to be 1:1
  // with host virtual addresses (true for the A4 Linux x86_64 GuestMemory).
  GuestMemoryView memory{};
  int32_t (*gettid_fn)(void* context) = nullptr;
  void* gettid_context = nullptr;
  uint32_t ncpu = 0;  // 0 => sysconf(_SC_NPROCESSORS_ONLN) or 1
};

class ThreadStartup {
 public:
  explicit ThreadStartup(ThreadStartupConfig config = {}) noexcept;

  ThreadStartup(const ThreadStartup&) = delete;
  ThreadStartup& operator=(const ThreadStartup&) = delete;

  static bool is_handled_call(uint32_t call_number) noexcept;
  bool handles(uint32_t call_number) const noexcept {
    return is_handled_call(call_number);
  }

  BridgeDispatchResult dispatch(const api::TrapRequest& request) noexcept;

  uint32_t ncpu() const noexcept { return ncpu_; }

 private:
  BridgeDispatchResult handle_thread_selfid() const noexcept;
  BridgeDispatchResult handle_workq_open() const noexcept;
  BridgeDispatchResult handle_workq_kernreturn(
      const api::TrapRequest& request) noexcept;
  BridgeDispatchResult handle_bsdthread_ctl(
      const api::TrapRequest& request) const noexcept;
  BridgeDispatchResult handle_ulock_wait(const api::TrapRequest& request,
                                         bool wait2) noexcept;
  BridgeDispatchResult handle_ulock_wake(
      const api::TrapRequest& request) noexcept;

  uint64_t current_tid() const noexcept;
  BridgeDispatchResult ok_bsd(uint64_t value = 0) const noexcept;
  BridgeDispatchResult fail_bsd(int32_t darwin_errno) const noexcept;
  BridgeDispatchResult ulock_result(uint32_t operation, int32_t darwin_errno,
                                    uint64_t value = 0) const noexcept;
  bool validate_ulock_address(uint64_t addr, size_t lock_size) const noexcept;
  void unfair_waiter_enter(uint64_t addr) noexcept;
  uint64_t unfair_waiter_leave(uint64_t addr) noexcept;

  GuestMemoryView memory_{};
  ThreadStartupConfig config_{};
  uint32_t ncpu_ = 1;

  std::mutex waiters_mutex_;
  std::unordered_map<uint64_t, uint32_t> unfair_waiters_;
};

}  // namespace cider::bridge::darwin::thread_startup
