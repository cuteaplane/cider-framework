// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: Linux PR_SET_SYSCALL_USER_DISPATCH backend.
//
// Design notes:
// - SUD state (selector pointer, allowed range, alt stack) is per-thread in
//   the kernel. Every thread calls prepare_thread() and receives its own
//   thread_local selector byte and alternate signal stack.
// - SIGSYS is installed exactly once per process using raw rt_sigaction so
//   our restorer in .cider_sud_allowed is preserved (glibc's sigaction
//   replaces sa_restorer with libc's __restore_rt, which triggers recursive
//   SIGSYS if the selector is BLOCK when returning from the signal).
// - The handler first switches the selector to ALLOW, runs the per-thread
//   callback, writes the modified registers back to the signal ucontext, and
//   finally stores BLOCK as the very last operation. atomic_signal_fence
//   prevents the compiler from reordering that store before ucontext updates
//   at any optimization level.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "host/linux/sud/selector.h"

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <linux/prctl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>

#if !defined(__linux__) || !defined(__x86_64__)
#error "cider SUD backend requires x86_64 Linux"
#endif

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif
#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000
#endif
#ifndef SA_ONSTACK
#define SA_ONSTACK 0x08000000
#endif

static_assert(static_cast<uint8_t>(cider::sud::Selector::allow) ==
                  SYSCALL_DISPATCH_FILTER_ALLOW,
              "Selector::allow must match kernel ABI");
static_assert(static_cast<uint8_t>(cider::sud::Selector::block) ==
                  SYSCALL_DISPATCH_FILTER_BLOCK,
              "Selector::block must match kernel ABI");

extern "C" {
extern char cider_sud_allowed_start[];
extern char cider_sud_allowed_end[];
extern long cider_sud_allowed_getpid();
extern long cider_sud_allowed_syscall(long nr, long a1, long a2, long a3,
                                      long a4, long a5, long a6);
extern void cider_sud_sigreturn_restorer();
extern void cider_sud_sigsys_handler(int signo, siginfo_t* info, void* uctx);
}

namespace {

using cider::sud::Selector;
using cider::sud::SudError;
using cider::sud::SudStatus;
using cider::sud::SyscallFrame;
using cider::sud::SyscallHandler;
using cider::sud::ThreadInfo;
using cider::sud::ThreadOptions;
using cider::sud::UcontextHandler;

inline constexpr uint8_t kAllow = static_cast<uint8_t>(Selector::allow);

inline void compiler_fence() noexcept {
  std::atomic_signal_fence(std::memory_order_seq_cst);
}

// x86_64 Linux raw syscall wrappers. These execute outside the SUD-allowed
// page, so callers must ensure selector == ALLOW (or SUD is not yet enabled).
inline bool is_syscall_error(long result) noexcept {
  const unsigned long u = static_cast<unsigned long>(result);
  return u >= static_cast<unsigned long>(-4095L);
}

inline int32_t syscall_errno(long result) noexcept {
  return result < 0 ? static_cast<int32_t>(-result) : 0;
}

inline long raw_syscall0(long nr) noexcept {
  long ret = nr;
  asm volatile("syscall"
               : "+a"(ret)
               :
               : "rcx", "r11", "memory");
  return ret;
}

inline long raw_syscall2(long nr, long a1, long a2) noexcept {
  long ret = nr;
  asm volatile("syscall"
               : "+a"(ret)
               : "D"(a1), "S"(a2)
               : "rcx", "r11", "memory");
  return ret;
}

inline long raw_syscall4(long nr, long a1, long a2, long a3, long a4) noexcept {
  long ret = nr;
  register long r10 asm("r10") = a4;
  asm volatile("syscall"
               : "+a"(ret)
               : "D"(a1), "S"(a2), "d"(a3), "r"(r10)
               : "rcx", "r11", "memory");
  return ret;
}

inline long raw_syscall5(long nr, long a1, long a2, long a3, long a4,
                         long a5) noexcept {
  long ret = nr;
  register long r10 asm("r10") = a4;
  register long r8 asm("r8") = a5;
  asm volatile("syscall"
               : "+a"(ret)
               : "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
               : "rcx", "r11", "memory");
  return ret;
}

// Kernel ABI layout for rt_sigaction on x86_64 (sigsetsize == 8).
struct KernelSigaction {
  void (*handler)(int, siginfo_t*, void*);
  unsigned long flags;
  void (*restorer)();
  unsigned long mask;
};

static_assert(sizeof(KernelSigaction) == 32,
              "kernel sigaction layout must be 32 bytes on x86_64");
inline constexpr unsigned long kKernelSigsetSize = 8;

struct ThreadState {
  alignas(64) volatile uint8_t selector;
  uint8_t configured;
  uint8_t in_handler;
  uint8_t alt_stack_installed;
  uint8_t has_previous_altstack;
  SyscallHandler handler;
  UcontextHandler ucontext_handler;
  void* user_data;
  long owner_tid;
  uint64_t handled_count;
  uint64_t recursion_count;
  uint64_t unexpected_count;
  stack_t previous_altstack;
  void* alt_stack_mem = nullptr;
};

thread_local ThreadState g_thread_state
    __attribute__((tls_model("initial-exec")));

std::atomic<int> g_handler_state{0};  // 0=uninit, 1=installing, 2=installed

inline void set_error(SudError& error, SudStatus status, int32_t host_errno = 0,
                      uint64_t detail = 0) noexcept {
  error.status = status;
  error.host_errno = host_errno;
  error.detail = detail;
}

bool restore_previous_altstack(ThreadState& st, int32_t& host_errno) noexcept {
  if (st.alt_stack_installed == 0) {
    return true;
  }

  stack_t ss{};
  const bool restore_previous =
      st.has_previous_altstack != 0 &&
      (st.previous_altstack.ss_flags & SS_DISABLE) == 0 &&
      st.previous_altstack.ss_sp != st.alt_stack_mem;
  if (restore_previous) {
    ss = st.previous_altstack;
    ss.ss_flags &= ~SS_ONSTACK;
  } else {
    ss.ss_sp = nullptr;
    ss.ss_size = 0;
    ss.ss_flags = SS_DISABLE;
  }

  const long result =
      raw_syscall2(SYS_sigaltstack, reinterpret_cast<long>(&ss), 0L);
  st.alt_stack_installed = 0;
  st.has_previous_altstack = 0;
  if (is_syscall_error(result)) {
    host_errno = syscall_errno(result);
    return false;
  }
  return true;
}

SudStatus install_handler_once(SudError& error) noexcept {
  for (;;) {
    const int state = g_handler_state.load(std::memory_order_acquire);
    if (state == 2) {
      return SudStatus::ok;
    }
    if (state == 0) {
      int expected = 0;
      if (g_handler_state.compare_exchange_strong(
              expected, 1, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        KernelSigaction action{};
        action.handler = &cider_sud_sigsys_handler;
        action.flags = static_cast<unsigned long>(SA_SIGINFO | SA_ONSTACK |
                                                  SA_RESTORER | SA_NODEFER);
        action.restorer = &cider_sud_sigreturn_restorer;
        action.mask = 0;

        const long result = raw_syscall4(
            SYS_rt_sigaction, static_cast<long>(SIGSYS),
            reinterpret_cast<long>(&action), 0L,
            static_cast<long>(kKernelSigsetSize));
        if (is_syscall_error(result)) {
          g_handler_state.store(0, std::memory_order_release);
          error.contract_version = cider::sud::kSudContractVersion;
          set_error(error, SudStatus::signal_install_failed,
                    syscall_errno(result));
          return error.status;
        }
        g_handler_state.store(2, std::memory_order_release);
        return SudStatus::ok;
      }
      continue;
    }
    asm volatile("pause" ::: "memory");
  }
}

}  // namespace

extern "C" void cider_sud_sigsys_handler(int signo, siginfo_t* info,
                                         void* uctx_raw) {
  (void)signo;
  ThreadState& st = g_thread_state;

  // Step 1: allow host syscalls immediately on handler entry.
  const uint8_t previous_selector = st.selector;
  st.selector = static_cast<uint8_t>(SYSCALL_DISPATCH_FILTER_ALLOW);
  std::atomic_signal_fence(std::memory_order_seq_cst);

  const SyscallHandler syscall_handler = st.handler;
  const UcontextHandler ucontext_handler = st.ucontext_handler;
  if (previous_selector != static_cast<uint8_t>(SYSCALL_DISPATCH_FILTER_BLOCK) ||
      st.configured == 0 ||
      (syscall_handler == nullptr && ucontext_handler == nullptr) ||
      info == nullptr || uctx_raw == nullptr ||
      info->si_code != SYS_USER_DISPATCH) {
    ++st.unexpected_count;
    compiler_fence();
    st.selector = previous_selector;
    compiler_fence();
    return;
  }

  if (st.in_handler > 8) {
    ++st.recursion_count;
    compiler_fence();
    st.selector = previous_selector;
    compiler_fence();
    return;
  }

  void* const user_data = st.user_data;
  if (ucontext_handler != nullptr) {
    // Register-only callback: it edits the real SIGSYS ucontext_t directly.
    ++st.in_handler;
    ucontext_handler(static_cast<ucontext_t*>(uctx_raw), user_data);
    --st.in_handler;
    ++st.handled_count;
  } else {
    ucontext_t* uc = static_cast<ucontext_t*>(uctx_raw);
    gregset_t& gregs = uc->uc_mcontext.gregs;
    // Aggregate initialization supplies every field, so the generic callback
    // still gets the complete snapshot without an extra default-init pass.
    SyscallFrame frame{
        info->si_code,
        info->si_errno,
        static_cast<int32_t>(info->si_syscall),
        static_cast<uint32_t>(info->si_arch),
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(info->si_call_addr)),
        static_cast<uint64_t>(gregs[REG_RAX]),
        static_cast<uint64_t>(gregs[REG_RDI]),
        static_cast<uint64_t>(gregs[REG_RSI]),
        static_cast<uint64_t>(gregs[REG_RDX]),
        static_cast<uint64_t>(gregs[REG_R10]),
        static_cast<uint64_t>(gregs[REG_R8]),
        static_cast<uint64_t>(gregs[REG_R9]),
        static_cast<uint64_t>(gregs[REG_RCX]),
        static_cast<uint64_t>(gregs[REG_R11]),
        static_cast<uint64_t>(gregs[REG_RIP]),
        static_cast<uint64_t>(gregs[REG_RSP]),
        static_cast<uint64_t>(gregs[REG_EFL]),
        uctx_raw};

    ++st.in_handler;
    syscall_handler(frame, user_data);
    --st.in_handler;

    // Step 2: write all callback changes back to the signal frame first.
    gregs[REG_RAX] = static_cast<greg_t>(frame.rax);
    gregs[REG_RDI] = static_cast<greg_t>(frame.rdi);
    gregs[REG_RSI] = static_cast<greg_t>(frame.rsi);
    gregs[REG_RDX] = static_cast<greg_t>(frame.rdx);
    gregs[REG_R10] = static_cast<greg_t>(frame.r10);
    gregs[REG_R8] = static_cast<greg_t>(frame.r8);
    gregs[REG_R9] = static_cast<greg_t>(frame.r9);
    gregs[REG_RCX] = static_cast<greg_t>(frame.rcx);
    gregs[REG_R11] = static_cast<greg_t>(frame.r11);
    gregs[REG_RIP] = static_cast<greg_t>(frame.rip);
    gregs[REG_RSP] = static_cast<greg_t>(frame.rsp);
    gregs[REG_EFL] = static_cast<greg_t>(frame.rflags);
    ++st.handled_count;
  }

  // Step 3: restore BLOCK strictly after the ucontext update and as the last
  // operation before returning to the allowed-page sigreturn restorer.
  std::atomic_signal_fence(std::memory_order_seq_cst);
  st.selector = static_cast<uint8_t>(SYSCALL_DISPATCH_FILTER_BLOCK);
  std::atomic_signal_fence(std::memory_order_seq_cst);
}

namespace cider::sud {

AllowedRegion allowed_region() noexcept {
  AllowedRegion region{};
  region.base = static_cast<const void*>(cider_sud_allowed_start);
  region.size = static_cast<std::size_t>(
      cider_sud_allowed_end - cider_sud_allowed_start);
  return region;
}

ThreadInfo thread_info() noexcept {
  ThreadState& st = g_thread_state;
  ThreadInfo info{};
  info.prepared = st.configured != 0;
  info.selector_address =
      const_cast<const void*>(static_cast<const volatile void*>(&st.selector));
  info.selector = static_cast<Selector>(st.selector);
  info.alt_stack_base = st.alt_stack_mem;
  info.alt_stack_size =
      st.alt_stack_mem != nullptr ? cider::sud::kDefaultAltStackSize : 0;
  info.handled_count = st.handled_count;
  info.recursion_count = st.recursion_count;
  info.unexpected_count = st.unexpected_count;
  return info;
}

void* selector_address() noexcept {
  return const_cast<uint8_t*>(&g_thread_state.selector);
}

void set_selector(Selector value) noexcept {
  g_thread_state.selector = static_cast<uint8_t>(value);
  compiler_fence();
}

Selector current_selector() noexcept {
  return static_cast<Selector>(g_thread_state.selector);
}

SudStatus prepare_thread(const ThreadOptions& options,
                         SudError& error) noexcept {
  error = SudError{};
  ThreadState& st = g_thread_state;

  // Disarm this thread before issuing any host syscall below.
  st.selector = kAllow;
  compiler_fence();

  if (options.handler == nullptr && options.ucontext_handler == nullptr) {
    set_error(error, SudStatus::invalid_argument);
    return error.status;
  }

  const AllowedRegion region = allowed_region();
  const uintptr_t base = reinterpret_cast<uintptr_t>(region.base);
  const uintptr_t restorer =
      reinterpret_cast<uintptr_t>(&cider_sud_sigreturn_restorer);
  const uintptr_t selector_addr =
      reinterpret_cast<uintptr_t>(&st.selector);
  if (base == 0 || (base & 0xfffU) != 0 || region.size != 4096 ||
      restorer < base || restorer >= base + region.size ||
      (selector_addr >= base && selector_addr < base + region.size)) {
    set_error(error, SudStatus::layout_invalid, 0, region.size);
    return error.status;
  }

  const long tid = raw_syscall0(SYS_gettid);
  if (is_syscall_error(tid)) {
    set_error(error, SudStatus::thread_query_failed, syscall_errno(tid));
    return error.status;
  }

  if (st.configured != 0 && st.owner_tid == tid) {
    st.handler = options.handler;
    st.ucontext_handler = options.ucontext_handler;
    st.user_data = options.user_data;
    return SudStatus::ok;
  }

  if (st.configured != 0) {
    // Copied state from fork(): the child is a different task. Disable any
    // inherited kernel SUD state before re-registering a fresh selector.
    const long off = raw_syscall5(
        SYS_prctl, static_cast<long>(PR_SET_SYSCALL_USER_DISPATCH),
        static_cast<long>(PR_SYS_DISPATCH_OFF), 0L, 0L, 0L);
    (void)off;
    st.configured = 0;
    st.in_handler = 0;
    st.alt_stack_installed = 0;
    st.has_previous_altstack = 0;
    st.handler = nullptr;
    st.ucontext_handler = nullptr;
    st.user_data = nullptr;
    st.owner_tid = 0;
  }

  st.handled_count = 0;
  st.recursion_count = 0;
  st.unexpected_count = 0;

  const SudStatus handler_status = install_handler_once(error);
  if (handler_status != SudStatus::ok) {
    return handler_status;
  }

  stack_t old_stack{};
  long result =
      raw_syscall2(SYS_sigaltstack, 0L, reinterpret_cast<long>(&old_stack));
  if (is_syscall_error(result)) {
    set_error(error, SudStatus::altstack_failed, syscall_errno(result));
    return error.status;
  }
  if ((old_stack.ss_flags & SS_ONSTACK) != 0) {
    set_error(error, SudStatus::altstack_failed, EPERM);
    return error.status;
  }

  stack_t new_stack{};
  if (st.alt_stack_mem == nullptr) {
    void* alt_mem = ::mmap(nullptr, cider::sud::kDefaultAltStackSize,
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (alt_mem == MAP_FAILED) {
      set_error(error, SudStatus::altstack_failed, errno);
      return error.status;
    }
    st.alt_stack_mem = alt_mem;
  }
  new_stack.ss_sp = st.alt_stack_mem;
  new_stack.ss_size = cider::sud::kDefaultAltStackSize;
  new_stack.ss_flags = 0;
  result = raw_syscall2(SYS_sigaltstack, reinterpret_cast<long>(&new_stack),
                        0L);
  if (is_syscall_error(result)) {
    set_error(error, SudStatus::altstack_failed, syscall_errno(result));
    return error.status;
  }
  st.previous_altstack = old_stack;
  st.has_previous_altstack = 1;
  st.alt_stack_installed = 1;

  const long enable = raw_syscall5(
      SYS_prctl, static_cast<long>(PR_SET_SYSCALL_USER_DISPATCH),
      static_cast<long>(PR_SYS_DISPATCH_ON), static_cast<long>(base),
      static_cast<long>(region.size),
      reinterpret_cast<long>(&st.selector));
  if (is_syscall_error(enable)) {
    const int32_t err = syscall_errno(enable);
    int32_t ignored = 0;
    (void)restore_previous_altstack(st, ignored);
    const SudStatus status = (err == ENOSYS || err == EOPNOTSUPP)
                                 ? SudStatus::unsupported
                                 : SudStatus::prctl_failed;
    set_error(error, status, err);
    return error.status;
  }

  st.owner_tid = tid;
  st.handler = options.handler;
  st.ucontext_handler = options.ucontext_handler;
  st.user_data = options.user_data;
  st.in_handler = 0;
  st.configured = 1;
  st.selector = kAllow;
  compiler_fence();
  return SudStatus::ok;
}

SudStatus rearm_after_fork_child(SudError& error) noexcept {
  error = SudError{};
  ThreadState& st = g_thread_state;
  if (st.configured == 0 ||
      (st.handler == nullptr && st.ucontext_handler == nullptr)) {
    return SudStatus::ok;
  }

  // The fork child resumes inside the inherited SIGSYS callback with the
  // selector in ALLOW. Disable any inherited registration, then enable a
  // fresh SUD registration for this task using the same selector byte.
  st.selector = kAllow;
  compiler_fence();
  (void)raw_syscall5(
      SYS_prctl, static_cast<long>(PR_SET_SYSCALL_USER_DISPATCH),
      static_cast<long>(PR_SYS_DISPATCH_OFF), 0L, 0L, 0L);

  const AllowedRegion region = allowed_region();
  const uintptr_t base = reinterpret_cast<uintptr_t>(region.base);
  const uintptr_t selector_addr =
      reinterpret_cast<uintptr_t>(&st.selector);
  if (base == 0 || (base & 0xfffU) != 0 || region.size != 4096 ||
      (selector_addr >= base && selector_addr < base + region.size)) {
    set_error(error, SudStatus::layout_invalid, 0, region.size);
    return error.status;
  }

  const long tid = raw_syscall0(SYS_gettid);
  if (is_syscall_error(tid)) {
    set_error(error, SudStatus::thread_query_failed, syscall_errno(tid));
    return error.status;
  }

  const long enable = raw_syscall5(
      SYS_prctl, static_cast<long>(PR_SET_SYSCALL_USER_DISPATCH),
      static_cast<long>(PR_SYS_DISPATCH_ON), static_cast<long>(base),
      static_cast<long>(region.size),
      reinterpret_cast<long>(&st.selector));
  if (is_syscall_error(enable)) {
    const int32_t err = syscall_errno(enable);
    const SudStatus status = (err == ENOSYS || err == EOPNOTSUPP)
                                 ? SudStatus::unsupported
                                 : SudStatus::prctl_failed;
    set_error(error, status, err);
    return error.status;
  }

  st.owner_tid = tid;
  st.configured = 1;
  st.selector = kAllow;
  compiler_fence();
  return SudStatus::ok;
}

SudStatus teardown_thread(SudError& error) noexcept {
  error = SudError{};
  ThreadState& st = g_thread_state;

  st.selector = kAllow;
  compiler_fence();

  if (st.configured == 0) {
    return SudStatus::ok;
  }

  SudStatus status = SudStatus::ok;
  int32_t first_errno = 0;

  const long disable = raw_syscall5(
      SYS_prctl, static_cast<long>(PR_SET_SYSCALL_USER_DISPATCH),
      static_cast<long>(PR_SYS_DISPATCH_OFF), 0L, 0L, 0L);
  if (is_syscall_error(disable)) {
    status = SudStatus::teardown_failed;
    first_errno = syscall_errno(disable);
  }

  int32_t alt_errno = 0;
  if (!restore_previous_altstack(st, alt_errno)) {
    if (status == SudStatus::ok) {
      status = SudStatus::teardown_failed;
      first_errno = alt_errno;
    }
  }

  st.configured = 0;
  st.in_handler = 0;
  st.handler = nullptr;
  st.ucontext_handler = nullptr;
  st.user_data = nullptr;
  st.owner_tid = 0;
  st.selector = kAllow;
  compiler_fence();
  if (st.alt_stack_mem != nullptr) {
    ::munmap(st.alt_stack_mem, cider::sud::kDefaultAltStackSize);
    st.alt_stack_mem = nullptr;
  }

  if (status != SudStatus::ok) {
    set_error(error, status, first_errno);
  }
  return status;
}

long allowed_getpid() noexcept { return cider_sud_allowed_getpid(); }

long allowed_syscall(long nr, long a1, long a2, long a3, long a4, long a5,
                     long a6) noexcept {
  return cider_sud_allowed_syscall(nr, a1, a2, a3, a4, a5, a6);
}

}  // namespace cider::sud
