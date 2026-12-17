// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: libSystem thread/ulock BSD startup traps.
//
// ulock_wait/wait2/wake map directly onto Linux futexes:
//   - types 3/4/6 use shared FUTEX_WAIT/FUTEX_WAKE;
//   - types 1/2/3 are 32-bit words, types 4/5/6 are 64-bit words;
//   - a 64-bit wait pre-compares the full 64-bit value and returns success on
//     mismatch; a 32-bit mismatch is Linux EAGAIN which also maps to success;
//   - Linux ETIMEDOUT/EINTR/EFAULT/EINVAL are translated to Darwin numbers
//     (60/4/14/22), and ULF_NO_ERRNO returns -errno with CF=0.

#include "bridge/darwin/thread_startup/thread_startup.h"

#include <cerrno>
#include <cstring>
#include <ctime>
#include <limits>
#include <linux/futex.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "bridge/darwin/darwin_abi.h"

namespace cider::bridge::darwin::thread_startup {

namespace {

using api::TrapClass;
using api::TrapRequest;
using api::TrapResult;
using api::VmError;
using api::VmStatus;

bool has_args(const TrapRequest& request, uint32_t count) noexcept {
  for (uint32_t i = 0; i < count; ++i) {
    if (!request.has_arg(i)) {
      return false;
    }
  }
  return true;
}

uint32_t arg_u32(const TrapRequest& request, uint32_t index) noexcept {
  return static_cast<uint32_t>(request.args[index]);
}

int32_t linux_errno_to_darwin(int host_errno) noexcept {
  switch (host_errno) {
    case ETIMEDOUT:
      return kDarwinETIMEDOUT;
    case EINTR:
      return kDarwinEINTR;
    case EAGAIN:
      return kDarwinEAGAIN;
    case EINVAL:
      return kDarwinEINVAL;
    case EFAULT:
      return kDarwinEFAULT;
    case ENOENT:
      return kDarwinENOENT;
    case ESRCH:
      return kDarwinESRCH;
    case ENOMEM:
      return kDarwinENOMEM;
    default:
      return darwin_errno_from_linux(host_errno);
  }
}

bool valid_ulock_type(uint32_t type) noexcept {
  return type >= kUlCompareAndWait && type <= kUlCompareAndWait64Shared;
}

bool ulock_shared(uint32_t type) noexcept {
  return type == kUlCompareAndWaitShared || type == kUlUnfairLock64Shared ||
         type == kUlCompareAndWait64Shared;
}

bool ulock_64(uint32_t type) noexcept {
  return type == kUlUnfairLock64Shared || type == kUlCompareAndWait64 ||
         type == kUlCompareAndWait64Shared;
}

bool ulock_unfair(uint32_t type) noexcept {
  return type == kUlUnfairLock || type == kUlUnfairLock64Shared;
}

}  // namespace

ThreadStartup::ThreadStartup(ThreadStartupConfig config) noexcept
    : memory_(config.memory), config_(config) {
  if (config_.ncpu != 0) {
    ncpu_ = config_.ncpu;
  } else {
    const long online = ::sysconf(_SC_NPROCESSORS_ONLN);
    ncpu_ = online > 0 ? static_cast<uint32_t>(online) : 1u;
  }
}

bool ThreadStartup::is_handled_call(uint32_t call_number) noexcept {
  switch (call_number) {
    case kBsdWorkqOpen:
    case kBsdWorkqKernreturn:
    case kBsdThreadSelfId:
    case kBsdBsdthreadCtl:
    case kBsdUlockWait:
    case kBsdUlockWake:
    case kBsdUlockWait2:
      return true;
    default:
      return false;
  }
}

BridgeDispatchResult ThreadStartup::ok_bsd(uint64_t value) const noexcept {
  return BridgeDispatchResult{TrapResult::ok(value), BridgeDispatchStatus::ok,
                              0};
}

BridgeDispatchResult ThreadStartup::fail_bsd(
    int32_t darwin_errno) const noexcept {
  return BridgeDispatchResult{TrapResult::fail(darwin_errno),
                              BridgeDispatchStatus::ok, 0};
}

BridgeDispatchResult ThreadStartup::ulock_result(uint32_t operation,
                                                 int32_t darwin_errno,
                                                 uint64_t value) const noexcept {
  if (darwin_errno == 0) {
    return ok_bsd(value);
  }
  if ((operation & kUlfNoErrno) != 0) {
    return ok_bsd(static_cast<uint64_t>(-static_cast<int64_t>(darwin_errno)));
  }
  return fail_bsd(darwin_errno);
}

uint64_t ThreadStartup::current_tid() const noexcept {
  if (config_.gettid_fn != nullptr) {
    const int32_t tid = config_.gettid_fn(config_.gettid_context);
    if (tid > 0) {
      return static_cast<uint64_t>(static_cast<int64_t>(tid));
    }
  }
  const long tid = ::syscall(SYS_gettid);
  if (tid > 0) {
    return static_cast<uint64_t>(tid);
  }
  return static_cast<uint64_t>(::getpid());
}

bool ThreadStartup::validate_ulock_address(uint64_t addr,
                                           size_t lock_size) const noexcept {
  if (addr == 0 || !memory_.valid()) {
    return false;
  }
  if (lock_size != 4 && lock_size != 8) {
    return false;
  }
  if (addr > std::numeric_limits<uint64_t>::max() - lock_size) {
    return false;
  }
  uint8_t scratch[8] = {};
  VmError error{};
  return memory_.copy_in(scratch, addr, lock_size, error) == VmStatus::ok;
}

void ThreadStartup::unfair_waiter_enter(uint64_t addr) noexcept {
  std::lock_guard<std::mutex> lock(waiters_mutex_);
  ++unfair_waiters_[addr];
}

uint64_t ThreadStartup::unfair_waiter_leave(uint64_t addr) noexcept {
  std::lock_guard<std::mutex> lock(waiters_mutex_);
  auto it = unfair_waiters_.find(addr);
  if (it == unfair_waiters_.end()) {
    return 0;
  }
  uint64_t left = 0;
  if (it->second > 0) {
    --it->second;
    left = it->second;
  }
  if (it->second == 0) {
    unfair_waiters_.erase(it);
  }
  return left;
}

BridgeDispatchResult ThreadStartup::handle_thread_selfid() const noexcept {
  return ok_bsd(current_tid());
}

BridgeDispatchResult ThreadStartup::handle_workq_open() const noexcept {
  // Minimal workqueue initialization stub: libSystem/libdispatch opens the
  // workqueue during startup; worker spawning is outside D4's minimal scope.
  return ok_bsd(0);
}

BridgeDispatchResult ThreadStartup::handle_workq_kernreturn(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 4)) {
    return {TrapResult::fail(kDarwinEINVAL),
            BridgeDispatchStatus::invalid_request, 0};
  }
  const uint32_t options = arg_u32(request, 0);
  switch (options) {
    case 0x004:  // WQOPS_THREAD_RETURN
    case 0x010:  // WQOPS_QUEUE_NEWSPISUPP
    case 0x020:  // WQOPS_QUEUE_REQTHREADS
    case 0x030:  // WQOPS_QUEUE_REQTHREADS2
    case 0x040:  // WQOPS_THREAD_KEVENT_RETURN
    case 0x080:  // WQOPS_SET_EVENT_MANAGER_PRIORITY
    case 0x100:  // WQOPS_THREAD_WORKLOOP_RETURN
    case 0x200:  // WQOPS_SHOULD_NARROW
    case 0x400:  // WQOPS_SETUP_DISPATCH
      return ok_bsd(0);
    default:
      return fail_bsd(kDarwinENOTSUP);
  }
}

BridgeDispatchResult ThreadStartup::handle_bsdthread_ctl(
    const TrapRequest& request) const noexcept {
  if (!has_args(request, 4)) {
    return {TrapResult::fail(kDarwinEINVAL),
            BridgeDispatchStatus::invalid_request, 0};
  }
  const uint64_t cmd = request.args[0];
  const uint64_t arg1 = request.args[1];
  const uint64_t arg2 = request.args[2];
  const uint64_t arg3 = request.args[3];
  if (cmd == 0x800) {  // BSDTHREAD_CTL_QOS_MAX_PARALLELISM
    if (arg3 != 0) {
      return fail_bsd(kDarwinEINVAL);
    }
    if (arg2 > 0x7) {
      return fail_bsd(kDarwinEINVAL);
    }
    const bool realtime = (arg2 & 0x2) != 0;
    const bool logical = (arg2 & 0x1) != 0;
    const bool cluster_shared = (arg2 & 0x4) != 0;
    (void)logical;
    if (cluster_shared) {
      return fail_bsd(kDarwinENOTSUP);
    }
    if (realtime) {
      if (arg1 != 0) {
        return fail_bsd(kDarwinEINVAL);
      }
      return ok_bsd(ncpu_);
    }
    if (arg1 == 0 || arg1 >= 7) {
      return fail_bsd(kDarwinEINVAL);
    }
    return ok_bsd(ncpu_);
  }
  // Other bsdthread_ctl commands (QoS override/SET_SELF hints) are accepted as
  // no-op stubs during startup; no per-thread QoS policy is modelled.
  return ok_bsd(0);
}

BridgeDispatchResult ThreadStartup::handle_ulock_wait(
    const TrapRequest& request, bool wait2) noexcept {
  const uint32_t required = wait2 ? 5u : 4u;
  if (!has_args(request, required)) {
    return {TrapResult::fail(kDarwinEINVAL),
            BridgeDispatchStatus::invalid_request, 0};
  }
  const uint32_t operation = arg_u32(request, 0);
  const uint32_t type = operation & 0xFFu;
  const uint32_t flags = operation & ~0xFFu;
  if (!valid_ulock_type(type)) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  if ((flags & ~kUlfWaitMask) != 0) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  const uint64_t addr = request.args[1];
  const uint64_t value = request.args[2];
  const size_t lock_size = ulock_64(type) ? 8u : 4u;
  if (addr == 0 || (addr & (lock_size - 1)) != 0) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  if (!validate_ulock_address(addr, lock_size)) {
    return ulock_result(operation, kDarwinEFAULT);
  }

  uint64_t timeout_ns = 0;
  if (wait2) {
    timeout_ns = request.args[3];
  } else {
    timeout_ns = static_cast<uint64_t>(arg_u32(request, 3)) * 1000ull;
  }

  if (ulock_64(type)) {
    uint64_t current = 0;
    VmError vm_error{};
    if (memory_.copy_in(&current, addr, sizeof(current), vm_error) !=
        VmStatus::ok) {
      return ulock_result(operation, kDarwinEFAULT);
    }
    if (current != value) {
      return ulock_result(operation, 0, 0);
    }
  }

  struct timespec ts {};
  const struct timespec* timeout_ptr = nullptr;
  if (timeout_ns != 0) {
    ts.tv_sec = static_cast<time_t>(timeout_ns / 1000000000ull);
    ts.tv_nsec = static_cast<long>(timeout_ns % 1000000000ull);
    timeout_ptr = &ts;
  }

  const bool unfair = ulock_unfair(type);
  const bool track_waiters = type == kUlUnfairLock;
  if (track_waiters) {
    unfair_waiter_enter(addr);
  }
  const int opcode = ulock_shared(type) ? FUTEX_WAIT : FUTEX_WAIT_PRIVATE;
  const long result = ::syscall(
      SYS_futex, reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), opcode,
      static_cast<uint32_t>(value), timeout_ptr, nullptr, 0);
  const int host_errno = result < 0 ? errno : 0;
  uint64_t left = 1;
  if (track_waiters) {
    left = unfair_waiter_leave(addr);
  }
  if (host_errno == ETIMEDOUT) {
    return ulock_result(operation, kDarwinETIMEDOUT);
  }
  if (host_errno == EINTR) {
    return ulock_result(operation, kDarwinEINTR);
  }
  if (host_errno != 0 && host_errno != EAGAIN) {
    return ulock_result(operation, linux_errno_to_darwin(host_errno));
  }
  // result == 0 (woken) or EAGAIN (value changed before sleeping): both are
  // successful ulock_wait completion with 0 for compare-and-wait and the
  // remaining waiter count for unfair locks.
  return unfair ? ok_bsd(left) : ulock_result(operation, 0, 0);
}

BridgeDispatchResult ThreadStartup::handle_ulock_wake(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 3)) {
    return {TrapResult::fail(kDarwinEINVAL),
            BridgeDispatchStatus::invalid_request, 0};
  }
  const uint32_t operation = arg_u32(request, 0);
  const uint32_t type = operation & 0xFFu;
  const uint32_t flags = operation & ~0xFFu;
  if (!valid_ulock_type(type)) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  if ((flags & ~kUlfWakeMask) != 0) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  const bool set_owner = type == kUlUnfairLock || type == kUlUnfairLock64Shared;
  if ((flags & kUlfWakeThread) != 0 &&
      ((flags & kUlfWakeAll) != 0 || set_owner)) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  if ((flags & kUlfWakeAllowNonOwner) != 0 && !set_owner) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  const uint64_t addr = request.args[1];
  const size_t lock_size = ulock_64(type) ? 8u : 4u;
  if (addr == 0 || (addr & (lock_size - 1)) != 0) {
    return ulock_result(operation, kDarwinEINVAL);
  }
  if (!validate_ulock_address(addr, lock_size)) {
    return ulock_result(operation, kDarwinEFAULT);
  }
  const bool all = (flags & kUlfWakeAll) != 0;
  const int opcode =
      ulock_shared(type) ? FUTEX_WAKE : FUTEX_WAKE_PRIVATE;
  errno = 0;
  const long result = ::syscall(
      SYS_futex, reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), opcode,
      all ? 0x7FFFFFFF : 1, nullptr, nullptr, 0);
  if (result < 0) {
    return ulock_result(operation,
                        linux_errno_to_darwin(errno != 0 ? errno : EINVAL));
  }
  if (result == 0) {
    return ulock_result(operation, kDarwinENOENT);
  }
  return ulock_result(operation, 0, 0);
}

BridgeDispatchResult ThreadStartup::dispatch(
    const TrapRequest& request) noexcept {
  if (request.contract_version != api::kTrapContractVersion ||
      request.trap_class != TrapClass::bsd) {
    return {TrapResult::fail(kDarwinEINVAL),
            BridgeDispatchStatus::invalid_request, request.call_number};
  }
  switch (request.call_number) {
    case kBsdThreadSelfId:
      return handle_thread_selfid();
    case kBsdWorkqOpen:
      return handle_workq_open();
    case kBsdWorkqKernreturn:
      return handle_workq_kernreturn(request);
    case kBsdBsdthreadCtl:
      return handle_bsdthread_ctl(request);
    case kBsdUlockWait:
      return handle_ulock_wait(request, false);
    case kBsdUlockWait2:
      return handle_ulock_wait(request, true);
    case kBsdUlockWake:
      return handle_ulock_wake(request);
    default:
      return fail_bsd(kDarwinENOSYS);
  }
}

}  // namespace cider::bridge::darwin::thread_startup
