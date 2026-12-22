// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: Linux PR_SET_SYSCALL_USER_DISPATCH (SUD) backend.
//
// Each prepared thread owns an independent selector byte and a private
// alternate signal stack. The process-wide SIGSYS action is installed through
// raw rt_sigaction with a custom restorer placed in the SUD-allowed page
// (.cider_sud_allowed), so rt_sigreturn never recurses into SIGSYS even when
// the selector is restored to BLOCK before returning from the handler.

#pragma once

#include <cstddef>
#include <cstdint>
#include <ucontext.h>

namespace cider::sud {

inline constexpr uint32_t kSudContractVersion = 1;
inline constexpr std::size_t kDefaultAltStackSize = 1024 * 1024;

enum class Selector : uint8_t {
  allow = 0,  // SYSCALL_DISPATCH_FILTER_ALLOW
  block = 1,  // SYSCALL_DISPATCH_FILTER_BLOCK
};

enum class SudStatus : int32_t {
  ok = 0,
  invalid_argument = 1,
  unsupported = 2,
  layout_invalid = 3,
  signal_install_failed = 4,
  altstack_failed = 5,
  prctl_failed = 6,
  teardown_failed = 7,
  thread_query_failed = 8,
};

struct SudError {
  static constexpr uint32_t kVersion = kSudContractVersion;

  uint32_t contract_version = kSudContractVersion;
  SudStatus status = SudStatus::ok;
  int32_t host_errno = 0;  // positive errno from the failing host syscall
  uint64_t detail = 0;     // backend-defined diagnostic tag

  explicit operator bool() const noexcept { return status != SudStatus::ok; }
};

struct AllowedRegion {
  const void* base = nullptr;
  std::size_t size = 0;
};

// Register and siginfo snapshot passed to a per-thread dispatch callback.
// The callback may update rax, the argument registers, rip, rsp and rflags;
// the handler writes all mutable fields back to the saved ucontext before
// restoring the selector to BLOCK. Default initialization defines every field
// for callers that do not populate all of them. Callbacks that operate on the
// real SIGSYS ucontext_t can instead be registered through
// ThreadOptions::ucontext_handler, which bypasses this snapshot entirely.
struct SyscallFrame {
  // siginfo fields captured at SIGSYS delivery.
  int32_t siginfo_code = 0;
  int32_t siginfo_errno = 0;
  int32_t siginfo_syscall = 0;
  uint32_t siginfo_arch = 0;
  uint64_t siginfo_call_addr = 0;

  // Saved user context at the intercepted syscall instruction.
  uint64_t rax = 0;
  uint64_t rdi = 0;
  uint64_t rsi = 0;
  uint64_t rdx = 0;
  uint64_t r10 = 0;
  uint64_t r8 = 0;
  uint64_t r9 = 0;
  uint64_t rcx = 0;
  uint64_t r11 = 0;
  uint64_t rip = 0;
  uint64_t rsp = 0;
  uint64_t rflags = 0;

  // 指向当前 SIGSYS 信号处理器的真实 Linux ucontext_t*，供需要读写完整寄存器
  // (RBX/RBP/R12-R15)、fpregs (FXSAVE/XMM) 及 uc_sigmask 的回调使用。
  void* host_ucontext = nullptr;
};

using SyscallHandler = void (*)(SyscallFrame& frame, void* user_data);

// Register-only SUD callback: receives the real SIGSYS ucontext_t and owns all
// guest register edits in place (no SyscallFrame snapshot is built or copied).
using UcontextHandler = void (*)(ucontext_t* ucontext, void* user_data);

struct ThreadOptions {
  SyscallHandler handler = nullptr;
  void* user_data = nullptr;
  // Fast path for callbacks that read and write guest registers exclusively
  // through the real SIGSYS ucontext_t. When non-null this takes precedence
  // over `handler`; the backend skips building and writing back SyscallFrame,
  // and the callback's gregs edits are what resume the guest. Setting neither
  // handler is rejected by prepare_thread().
  UcontextHandler ucontext_handler = nullptr;
};

struct ThreadInfo {
  bool prepared = false;
  const void* selector_address = nullptr;
  Selector selector = Selector::allow;
  const void* alt_stack_base = nullptr;
  std::size_t alt_stack_size = 0;
  uint64_t handled_count = 0;
  uint64_t recursion_count = 0;
  uint64_t unexpected_count = 0;
};

// Installs the process-wide SIGSYS action (once), installs this thread's
// alternate signal stack, and enables SUD for this thread with a private
// selector byte. The selector is left in ALLOW on success. Calling this again
// on the same thread updates the callback; calling it in a child after fork
// re-registers the child (detected by TID).
SudStatus prepare_thread(const ThreadOptions& options, SudError& error) noexcept;

inline SudStatus prepare_thread(const ThreadOptions& options) noexcept {
  SudError error{};
  return prepare_thread(options, error);
}

// Re-arms SUD in a fork child from inside the inherited SIGSYS handler
// callback. The child has a copied ThreadState (configured=1, handler valid)
// and the inherited alternate signal stack is already installed; Linux does
// not carry the parent's SUD registration into the new task. This re-enables
// SUD for the child task without touching in_handler, the handler callback or
// the active alternate stack, leaving the selector in ALLOW so the enclosing
// handler can finish its ucontext write and restore BLOCK on return.
SudStatus rearm_after_fork_child(SudError& error) noexcept;

inline SudStatus rearm_after_fork_child() noexcept {
  SudError error{};
  return rearm_after_fork_child(error);
}

// Disables SUD for this thread and restores the previous alternate stack.
// The process-wide SIGSYS action stays installed for other prepared threads.
SudStatus teardown_thread(SudError& error) noexcept;

inline SudStatus teardown_thread() noexcept {
  SudError error{};
  return teardown_thread(error);
}

AllowedRegion allowed_region() noexcept;
ThreadInfo thread_info() noexcept;

void* selector_address() noexcept;
void set_selector(Selector value) noexcept;
Selector current_selector() noexcept;

inline void allow_syscalls() noexcept { set_selector(Selector::allow); }
inline void block_syscalls() noexcept { set_selector(Selector::block); }

// Temporarily allows host syscalls on this thread and restores the previous
// selector on scope exit.
class ScopedAllow {
 public:
  ScopedAllow() noexcept : previous_(current_selector()) {
    if (previous_ != Selector::allow) {
      set_selector(Selector::allow);
    }
  }

  ~ScopedAllow() noexcept {
    if (previous_ != Selector::allow) {
      set_selector(previous_);
    }
  }

  ScopedAllow(const ScopedAllow&) = delete;
  ScopedAllow& operator=(const ScopedAllow&) = delete;

 private:
  Selector previous_;
};

// Host-side helpers whose syscall instructions live inside .cider_sud_allowed.
// They are safe to call while selector == BLOCK and intentionally bypass
// interception.
long allowed_getpid() noexcept;
long allowed_syscall(long nr, long a1 = 0, long a2 = 0, long a3 = 0, long a4 = 0,
                     long a5 = 0, long a6 = 0) noexcept;

}  // namespace cider::sud
