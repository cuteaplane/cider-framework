// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel x86_64 signal / thread / fault-containment
// adapter. Provides the top-level idroid symbols declared in kernel/signals.h
// for the x86_64 Linux host: ThreadHost lifecycle, current_thread(), host
// thread factory, Darwin guest signal state, Mach thread suspend/resume/state
// queries, neutral process entry, and controlled guest word access.
//
// ARM-only probes are disabled; idroid_guest_store32 / idroid_guest_cas32 live
// in guest_memory.S and recover from faults only inside their controlled
// instruction range.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "translated_thread.h"
#include "signals.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include <linux/futex.h>

#include "arch/x86_64/entry/state.h"
#include "arch/x86_64/threads/darwin_state.h"
#include "arch/x86_64/tsd/guest_tsd.h"
#include "darwin.h"
#include "host/linux/sud/selector.h"
#include "ipc.h"
#include "log.h"
#include "mig.h"
#include "pthread_cancel.h"
#include "shm.h"
#include "sigpending.h"
#include "sigwait.h"
#include "upstream/memory/guest_transfer.h"
#include "signal_delivery.h"
#include "guest_signal_state.h"
#include "threads.h"
#include "vm.h"

namespace idroid {
namespace d = darwin;
namespace ss = cider::upstream::signal_state;

// ---------------------------------------------------------------------------
// Globals shared with the dispatch/entry layers.
// ---------------------------------------------------------------------------

extern "C" {
uint32_t g_pending_guest_sigs = 0;
uint8_t g_need_reap_children = 0;
std::atomic<bool> g_sigchld_autoreap{false};
void cider_sud_sigreturn_restorer();
}
static_assert(sizeof(std::atomic<bool>) == 1 && std::atomic<bool>::is_always_lock_free);

namespace {

// Host-TLS ThreadHost pointer. Only guest threads that called thread_prepare()
// have one; host helper threads remain in host mode (nullptr).
thread_local ThreadHost* g_tls_th = nullptr;

constexpr int kMaxLive = 1024;
std::atomic<ThreadHost*> g_live[kMaxLive];

// Retired ThreadHost blocks whose owning thread has exited. A thread cannot
// unmap the block it is running on, so reuse happens on the next thread_prepare.
struct Retired {
  uint64_t base;
  int32_t tid;
};
constexpr int kMaxRetired = 256;
Retired g_retired[kMaxRetired];
int g_nretired = 0;
std::atomic<int> g_retired_lock{0};

struct RetiredHold {
  RetiredHold() {
    while (g_retired_lock.exchange(1, std::memory_order_acquire)) sched_yield();
  }
  ~RetiredHold() { g_retired_lock.store(0, std::memory_order_release); }
};

bool thread_gone(int32_t tid) {
  return syscall(SYS_tgkill, getpid(), tid, 0) != 0 && errno == ESRCH;
}

uint64_t take_retired() {
  RetiredHold h;
  for (int i = 0; i < g_nretired; ++i) {
    if (thread_gone(g_retired[i].tid)) {
      uint64_t base = g_retired[i].base;
      g_retired[i] = g_retired[--g_nretired];
      return base;
    }
  }
  return 0;
}

void live_add(ThreadHost* th) {
  for (auto& slot : g_live) {
    ThreadHost* none = nullptr;
    if (slot.compare_exchange_strong(none, th)) return;
  }
  logf("ikernel: more than %d threads: thread_suspend will not find thread %d", kMaxLive, th->host_tid);
}

void live_remove(ThreadHost* th) {
  for (auto& slot : g_live) {
    ThreadHost* was = th;
    if (slot.compare_exchange_strong(was, nullptr)) return;
  }
}

bool live_has(const ThreadHost* th) {
  for (auto& slot : g_live)
    if (slot.load(std::memory_order_acquire) == th) return true;
  return false;
}

ThreadHost* live_find(uint32_t port) {
  if (!port) return nullptr;
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (th && __atomic_load_n(&th->thread_port, __ATOMIC_ACQUIRE) == port) return th;
  }
  // task_threads can hand out another name for a thread whose own name was dropped:
  // it names the same port, whose stable key the thread keeps.
  uint64_t key = ipc::kobject_key(port, mig::Kobj::kThread);
  if (!key) return nullptr;
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (th && __atomic_load_n(&th->thread_port_key, __ATOMIC_ACQUIRE) == key) return th;
  }
  return nullptr;
}

long futex(int32_t* word, int op, int32_t val, const struct timespec* ts = nullptr) {
  return syscall(SYS_futex, word, op, val, ts, nullptr, 0);
}

int32_t load32(const int32_t* w) { return __atomic_load_n(w, __ATOMIC_SEQ_CST); }

void park(ThreadHost* th, ucontext_t* uc) {
  int saved = errno;
  for (;;) {
    th->stopped_uc = uc;
    __atomic_store_n(&th->stopped, 1, __ATOMIC_SEQ_CST);
    futex(&th->stopped, FUTEX_WAKE_PRIVATE, INT32_MAX);
    for (int32_t c; (c = load32(&th->suspend_count)) > 0;) futex(&th->suspend_count, FUTEX_WAIT_PRIVATE, c);
    __atomic_store_n(&th->stopped, 0, __ATOMIC_SEQ_CST);
    wait_task_hold();
    if (load32(&th->suspend_count) == 0 && !task_held()) break;
  }
  errno = saved;
}

// ---------------------------------------------------------------------------
// Darwin signal number mapping (mirrors proc.cpp's kSigMap; kept local so the
// signal adapter is self-contained for standalone builds).
// ---------------------------------------------------------------------------

constexpr int kSigMap[][2] = {
    {7, 0} /*SIGEMT*/, {10, SIGBUS}, {12, SIGSYS}, {16, SIGURG}, {17, SIGSTOP}, {18, SIGTSTP},
    {19, SIGCONT}, {20, SIGCHLD}, {23, SIGIO}, {29, 0} /*SIGINFO*/, {30, SIGUSR1}, {31, SIGUSR2},
    {21, SIGTTIN}, {22, SIGTTOU}, {24, SIGXCPU}, {25, SIGXFSZ}, {26, SIGVTALRM}, {27, SIGPROF},
    {28, SIGWINCH}};

int darwin_signal_to_linux(int sig) {
  for (auto& m : kSigMap)
    if (m[0] == sig) return m[1];
  return sig;
}

int linux_signal_to_darwin(int sig) {
  for (auto& m : kSigMap)
    if (m[1] == sig && m[1]) return m[0];
  return sig;
}

constexpr int kDeliverableDarwinSigs[] = {
    1 /*SIGHUP*/,  2 /*SIGINT*/,   3 /*SIGQUIT*/,  6 /*SIGABRT*/,  13 /*SIGPIPE*/,
    14 /*SIGALRM*/, 15 /*SIGTERM*/, 16 /*SIGURG*/,  18 /*SIGTSTP*/, 19 /*SIGCONT*/,
    20 /*SIGCHLD*/, 21 /*SIGTTIN*/, 22 /*SIGTTOU*/, 23 /*SIGIO*/,   24 /*SIGXCPU*/,
    25 /*SIGXFSZ*/, 26 /*SIGVTALRM*/, 27 /*SIGPROF*/, 28 /*SIGWINCH*/, 30 /*SIGUSR1*/,
    31 /*SIGUSR2*/,
};

bool is_deliverable_darwin_sig(int dsig) {
  for (int s : kDeliverableDarwinSigs)
    if (s == dsig) return true;
  return false;
}

int deliverable_linux_to_darwin(int lsig) {
  if (lsig == SIGSYS || lsig == SIGSEGV || lsig == SIGBUS || lsig == SIGILL ||
      lsig == SIGTRAP || lsig == SIGFPE || lsig == kDumpSignal || lsig == kSuspendSignal)
    return 0;
  int dsig = linux_signal_to_darwin(lsig);
  return is_deliverable_darwin_sig(dsig) ? dsig : 0;
}

constexpr uint32_t kUncatchableDarwinMask = ss::kUnblockable;

void sync_host_sigmask(uint32_t dmask) {
  sigset_t add{}, del{};
  sigemptyset(&add);
  sigemptyset(&del);
  for (int dsig : kDeliverableDarwinSigs) {
    int lsig = darwin_signal_to_linux(dsig);
    if (lsig <= 0) continue;
    if (dmask & (1u << (dsig - 1))) sigaddset(&add, lsig);
    else sigaddset(&del, lsig);
  }
  pthread_sigmask(SIG_BLOCK, &add, nullptr);
  pthread_sigmask(SIG_UNBLOCK, &del, nullptr);
}

uint32_t read_host_sigmask_darwin() {
  sigset_t cur{};
  sigemptyset(&cur);
  pthread_sigmask(SIG_SETMASK, nullptr, &cur);
  uint32_t dmask = 0;
  for (int dsig : kDeliverableDarwinSigs) {
    int lsig = darwin_signal_to_linux(dsig);
    if (lsig > 0 && sigismember(&cur, lsig) == 1) dmask |= 1u << (dsig - 1);
  }
  return dmask;
}

void apply_darwin_mask_to_sigset(uint32_t dmask, sigset_t* set) {
  for (int dsig : kDeliverableDarwinSigs) {
    int lsig = darwin_signal_to_linux(dsig);
    if (lsig <= 0) continue;
    if (dmask & (1u << (dsig - 1))) sigaddset(set, lsig);
    else sigdelset(set, lsig);
  }
}

#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000
#endif

// 使用原生 rt_sigaction 并显式指定位于 .cider_sud_allowed 页内的 restorer，
// 防止信号在客体态 (selector == BLOCK) 到达时返回到 glibc __restore_rt 触发递归 SIGSYS。
int install_raw_sigaction(int lsig, void (*handler)(int, siginfo_t*, void*),
                          unsigned long flags, uint32_t darwin_mask) {
  struct KernelSigaction {
    void (*handler)(int, siginfo_t*, void*);
    unsigned long flags;
    void (*restorer)();
    uint64_t mask;
  };
  static_assert(sizeof(KernelSigaction) == 32);

  KernelSigaction ksa{};
  ksa.handler = handler;
  ksa.flags = flags | static_cast<unsigned long>(SA_RESTORER);
  ksa.restorer = &cider_sud_sigreturn_restorer;
  ksa.mask = 0;
  for (int dsig : kDeliverableDarwinSigs) {
    if (!(darwin_mask & (1u << (dsig - 1)))) continue;
    int mapped = darwin_signal_to_linux(dsig);
    if (mapped >= 1 && mapped <= 64) {
      ksa.mask |= 1ull << (mapped - 1);
    }
  }
  return static_cast<int>(syscall(SYS_rt_sigaction, lsig, &ksa, nullptr, 8));
}

bool in_sud_allowed_region(uint64_t rip) {
  const auto region = cider::sud::allowed_region();
  const uint64_t base = reinterpret_cast<uint64_t>(region.base);
  return base != 0 && rip >= base && rip < base + region.size;
}

bool in_host_sud_altstack(uint64_t rsp) {
  const auto info = cider::sud::thread_info();
  if (!info.alt_stack_base || info.alt_stack_size == 0) return false;
  const uint64_t base = reinterpret_cast<uint64_t>(info.alt_stack_base);
  return rsp >= base && rsp < base + info.alt_stack_size;
}

struct RestoreSelectorGuard {
  cider::sud::Selector prev;
  explicit RestoreSelectorGuard(cider::sud::Selector p) noexcept : prev(p) {}
  ~RestoreSelectorGuard() noexcept {
    if (prev != cider::sud::Selector::allow) {
      std::atomic_signal_fence(std::memory_order_seq_cst);
      cider::sud::set_selector(prev);
      std::atomic_signal_fence(std::memory_order_seq_cst);
    }
  }
};

void dump_signal_mask(int how) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, kDumpSignal);
  sigaddset(&set, kSuspendSignal);
  sigaddset(&set, kCancelSignal);
  pthread_sigmask(how, &set, nullptr);
}

// ---------------------------------------------------------------------------
// Darwin x86_64 ABI structures needed by guest signal state/restore.
// ---------------------------------------------------------------------------

struct DarwinSigInfo {
  int32_t signo;
  int32_t err;
  int32_t code;
  int32_t pid;
  uint32_t uid;
  int32_t status;
  uint64_t addr;
  uint64_t value;
  int64_t band;
  uint64_t pad[7];
};
static_assert(sizeof(DarwinSigInfo) == 104);

struct DarwinSigAltStack {
  uint64_t ss_sp;
  uint64_t ss_size;
  int32_t ss_flags;
  int32_t _pad;
};
static_assert(sizeof(DarwinSigAltStack) == 24);

struct DarwinUContext64 {
  int32_t uc_onstack;
  uint32_t uc_sigmask;
  DarwinSigAltStack uc_stack;
  uint64_t uc_link;
  uint64_t uc_mcsize;
  uint64_t uc_mcontext;
};
static_assert(sizeof(DarwinUContext64) == 56);
static_assert(__builtin_offsetof(DarwinUContext64, uc_mcontext) == 48);

struct X86ExceptionState64 {
  uint16_t trapno;
  uint16_t cpu;
  uint32_t err;
  uint64_t faultvaddr;
};
static_assert(sizeof(X86ExceptionState64) == 16);

struct X86ThreadState64 {
  uint64_t rax, rbx, rcx, rdx, rdi, rsi, rbp, rsp;
  uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
  uint64_t rip, rflags, cs, fs, gs;
};
static_assert(sizeof(X86ThreadState64) == 168);

struct X86FloatState64 {
  int32_t reserved[2];
  uint8_t fxsave[512];
  int32_t reserved1;
};
static_assert(sizeof(X86FloatState64) == 524);
static_assert(__builtin_offsetof(X86FloatState64, fxsave) == 8);

struct X86MContext64 {
  X86ExceptionState64 es;
  X86ThreadState64 ss;
  X86FloatState64 fs;
};
static_assert(sizeof(X86MContext64) == 712);
static_assert(__builtin_offsetof(X86MContext64, ss) == 16);
static_assert(__builtin_offsetof(X86MContext64, fs) == 184);

using GuestSigAction = ss::Action;
constexpr int kDarwinSaNodefer = ss::kNodefer;
constexpr int kDarwinSaNocldwait = 0x0020;
constexpr int kDarwinSaOnstack = 0x0001;
constexpr int kDarwinSaRestart = 0x0002;
constexpr int kDarwinSaResethand = 0x0004;
constexpr int kDarwinSaSiginfo = 0x0040;
constexpr int kDarwinSsOnstack = 0x0001;
constexpr int kDarwinSsDisable = 0x0004;
constexpr uint64_t kFrameRedZoneBytes = 128;  // Darwin x86_64 red zone below rsp
constexpr uint32_t kUcSetAltStack = 0x40000000u;
constexpr uint32_t kUcResetAltStack = 0x80000000u;

GuestSigAction g_guest_actions[32];
std::atomic<int> g_sigact_lock{0};
std::atomic<bool> g_sigchld_caught{false};
siginfo_t g_pending_siginfo[32];
int32_t g_pending_sender_pid[32];
std::atomic<uint64_t> g_dispatchqueue_offset{0};

// Delivery-loop counters (see signal_delivery.h).
std::atomic<uint64_t> g_stat_queued{0};
std::atomic<uint64_t> g_stat_selected{0};
std::atomic<uint64_t> g_stat_frame_built{0};
std::atomic<uint64_t> g_stat_restored{0};

struct SigActHold {
  SigActHold() {
    while (g_sigact_lock.exchange(1, std::memory_order_acquire)) sched_yield();
  }
  ~SigActHold() { g_sigact_lock.store(0, std::memory_order_release); }
};

// ---------------------------------------------------------------------------
// Controlled guest word fault handler + neutral signal dispatch.
// ---------------------------------------------------------------------------

struct sigaction g_prev_actions[NSIG];
std::atomic<bool> g_prev_valid[NSIG];
std::atomic<int> g_install_state{0};

void chain_signal(int sig, siginfo_t* si, void* ctx) {
  struct sigaction prev{};
  bool have = sig > 0 && sig < NSIG && g_prev_valid[sig].load(std::memory_order_acquire);
  if (have) prev = g_prev_actions[sig];
  if (have) {
    if (prev.sa_flags & SA_SIGINFO) {
      uintptr_t fn_addr = reinterpret_cast<uintptr_t>(prev.sa_sigaction);
      if (fn_addr == 1) return;  // SIG_IGN
      if (fn_addr != 0) {
        prev.sa_sigaction(sig, si, ctx);
        return;
      }
    } else {
      if (prev.sa_handler == SIG_IGN) return;
      if (prev.sa_handler != SIG_DFL) {
        prev.sa_handler(sig);
        return;
      }
    }
  }
  if ((sig == SIGSEGV || sig == SIGBUS || sig == SIGILL) && ctx) {
    const auto* uc = static_cast<const ucontext_t*>(ctx);
    const uint64_t rip = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RIP]);
    const uint64_t rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
    const uint64_t rbp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RBP]);
    const uint64_t rax = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RAX]);
    const uint64_t rdi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDI]);
    const uint64_t rsi = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSI]);
    const uint64_t rdx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDX]);
    const uint64_t rcx = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RCX]);
    const uint64_t faddr = si ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(si->si_addr)) : 0;
    char comm[32] = {};
    const int cfd = ::open("/proc/self/comm", O_RDONLY);
    if (cfd >= 0) {
      const ssize_t n = ::read(cfd, comm, sizeof(comm) - 1);
      ::close(cfd);
      if (n > 0) {
        ssize_t k = n;
        while (k > 0 && (comm[k - 1] == '\n' || comm[k - 1] == '\r')) --k;
        comm[k] = '\0';
      }
    }
    uint64_t bt[10] = {};
    int nbt = 0;
    uint64_t fp = rbp;
    const uint64_t stack_lo = rsp > 0x1000 ? rsp - 0x1000 : 0;
    const uint64_t stack_hi = rsp + 0x200000;
    while (nbt < 10 && fp >= stack_lo && fp + 16 <= stack_hi && (fp & 7) == 0) {
      const uint64_t next_fp = *reinterpret_cast<const uint64_t*>(fp);
      const uint64_t ret_pc = *reinterpret_cast<const uint64_t*>(fp + 8);
      if (!ret_pc) break;
      bt[nbt++] = ret_pc;
      if (next_fp <= fp) break;
      fp = next_fp;
    }
    // 若在无帧指针的 leaf 函数（如 memcpy）中崩溃，回退采集栈顶返回槽以便定位调用者。
    if (nbt == 0 && rsp >= 0x10000 && (rsp & 7) == 0) {
      const auto* sp = reinterpret_cast<const uint64_t*>(rsp);
      for (int i = 0; i < 8; ++i) bt[i] = sp[i];
    }
    logf("ikernel: fatal signal %d in %s (hostpid=%d) rip=%#llx addr=%#llx rax=%#llx rdi=%#llx rsi=%#llx rdx=%#llx rcx=%#llx rbp=%#llx rsp=%#llx bt=[%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx,%#llx]",
         sig, comm[0] ? comm : "?", (int)getpid(),
         (unsigned long long)rip, (unsigned long long)faddr,
         (unsigned long long)rax, (unsigned long long)rdi,
         (unsigned long long)rsi, (unsigned long long)rdx,
         (unsigned long long)rcx, (unsigned long long)rbp,
         (unsigned long long)rsp,
         (unsigned long long)bt[0], (unsigned long long)bt[1],
         (unsigned long long)bt[2], (unsigned long long)bt[3],
         (unsigned long long)bt[4], (unsigned long long)bt[5],
         (unsigned long long)bt[6], (unsigned long long)bt[7]);
  }
  struct sigaction dfl{};
  dfl.sa_handler = SIG_DFL;
  sigemptyset(&dfl.sa_mask);
  sigaction(sig, &dfl, nullptr);
  syscall(SYS_tgkill, getpid(), static_cast<pid_t>(syscall(SYS_gettid)), sig);
}

}  // namespace

// K3 CoW/remote-fault hooks (kernel/memobj.cpp) and the shareable-memory write
// hold (memory_vm.cpp). Weak so the standalone K2 test build (without the
// mounted kernel objects) still links.
namespace vm {
bool write_held(uint64_t addr) __attribute__((weak));
}  // namespace vm
namespace memobj {
bool on_remote_fault(uint64_t addr) __attribute__((weak));
bool handle_write_fault(int sig, int si_code, uint64_t pc, uint64_t addr) __attribute__((weak));
}  // namespace memobj

// Defined below (guest POSIX signal state section); declared here so the host
// signal entry can attempt immediate delivery for a signal that reached the
// thread while it was running guest code.
bool deliver_pending_guest_signal(ThreadHost* th, ucontext_t* uc, bool from_host_signal);

extern "C" ThreadHost* idroid_thread_host_for_enter() { return current_thread(); }

extern "C" void idroid_signal_dispatch(int sig, siginfo_t* si, void* ctx) {
  // 入口先将 SUD selector 切至 ALLOW，确保 handler 内宿主 syscall 不触发递归 SIGSYS，
  // 并在退出前通过 RAII guard 恢复原 selector，再由 cider_sud_sigreturn_restorer 执行 rt_sigreturn。
  const auto prev_sel = cider::sud::current_selector();
  if (prev_sel != cider::sud::Selector::allow) {
    cider::sud::set_selector(cider::sud::Selector::allow);
  }
  RestoreSelectorGuard restore_sel(prev_sel);

  auto* uc = static_cast<ucontext_t*>(ctx);
  if (sig == kCancelSignal) {
    shm::t_signals.fetch_add(1, std::memory_order_relaxed);
    if (uc && g_tls_th) {
      auto& rip = uc->uc_mcontext.gregs[REG_RIP];
      if (static_cast<uint64_t>(rip) >= reinterpret_cast<uint64_t>(idroid_cancel_syscall_lo) &&
          static_cast<uint64_t>(rip) < reinterpret_cast<uint64_t>(idroid_cancel_syscall_hi) &&
          pthread_cancel::should_cancel_active(&g_tls_th->cancel_flags))
        rip = reinterpret_cast<greg_t>(idroid_cancel_syscall_eintr);
    }
    return;
  }
  // Mirror kernel/signals.cpp: before reporting a guest SIGSEGV, let K3
  // handle a write into memory make_shareable holds read-only, lazily realize
  // a cross-task mapping, or turn a write-protected CoW snapshot writable.
  if (sig == SIGSEGV) {
    const int saved_errno = errno;
    const uint64_t faddr =
        si ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(si->si_addr)) : 0;
    const uint64_t fault_pc =
        uc ? static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RIP]) : 0;
    const bool handled =
        (vm::write_held && vm::write_held(faddr)) ||
        (memobj::on_remote_fault && memobj::on_remote_fault(faddr)) ||
        (memobj::handle_write_fault &&
         memobj::handle_write_fault(sig, si ? si->si_code : 0, fault_pc, faddr));
    errno = saved_errno;
    if (handled) return;
  }
  if (uc && (sig == SIGSEGV || sig == SIGBUS)) {
    const uintptr_t pc = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RIP]);
    const uintptr_t lo = reinterpret_cast<uintptr_t>(idroid_guest_word_fault_lo);
    const uintptr_t hi = reinterpret_cast<uintptr_t>(idroid_guest_word_fault_hi);
    if (pc >= lo && pc < hi) {
      uc->uc_mcontext.gregs[REG_RIP] = reinterpret_cast<greg_t>(idroid_guest_word_recover);
      return;
    }
  }
  if (sig == kSuspendSignal) {
    if (uc) {
      if (ThreadHost* th = current_thread()) stop_if_suspended(th, uc);
    }
    return;
  }
  if (sig == kDumpSignal) return;
  if (int dsig = deliverable_linux_to_darwin(sig)) {
    if (dsig == 20 /*SIGCHLD*/ && g_sigchld_autoreap.load(std::memory_order_acquire)) {
      __atomic_store_n(&g_need_reap_children, 1, __ATOMIC_RELEASE);
    }
    if (si) g_pending_siginfo[dsig] = *si;
    g_pending_sender_pid[dsig] = si ? si->si_pid : 0;
    uint32_t bit = 1u << (dsig - 1);
    ThreadHost* th = current_thread();
    if (th) __atomic_fetch_or(&th->pending_sigs, bit, __ATOMIC_RELEASE);
    else __atomic_fetch_or(&g_pending_guest_sigs, bit, __ATOMIC_RELEASE);
    g_stat_queued.fetch_add(1, std::memory_order_relaxed);
    // 仅当信号真正在客体态到达时才立即构建 Darwin 信号帧：
    // x86_64 上宿主 PIE 与 glibc 同样位于 [4 GiB, 2^47) 区间，因此不能仅凭 vm::in_guest(RIP)
    // 判断客体态，必须以进入 handler 前的 SUD selector == BLOCK 为主判据，并排除
    // .cider_sud_allowed 页与 SUD altstack 上的极小过渡窗口。
    if (th && uc && prev_sel == cider::sud::Selector::block) {
      const uint64_t rip = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RIP]);
      const uint64_t rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
      if (vm::in_guest(rip) && !in_sud_allowed_region(rip) && !in_host_sud_altstack(rsp)) {
        (void)deliver_pending_guest_signal(th, uc, true);
      }
    }
    return;
  }
  chain_signal(sig, si, ctx);
}

extern "C" void idroid_signal_entry(int sig, siginfo_t* si, void* ctx) {
  idroid_signal_dispatch(sig, si, ctx);
}

// ---------------------------------------------------------------------------
// ThreadHost lifecycle and host thread factory.
// ---------------------------------------------------------------------------

ThreadHost* current_thread() {
  if (auto* guest = ScopedTranslatedThread::current()) return guest;
  if (g_tls_th && g_tls_th->magic == ThreadHost::kMagic) return g_tls_th;
  return nullptr;
}

ThreadHost* self_thread() { return current_thread(); }

bool thread_registered(const ThreadHost* th) { return live_has(th); }

uint32_t live_threads(LiveThread* out, uint32_t max) {
  if (!out || !max) return 0;
  // Held while the blocks are read: a thread that ends meanwhile keeps its block
  // until this is released, matching the upstream signals.cpp contract.
  RetiredHold h;
  uint32_t n = 0;
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (!th || n >= max) continue;
    uint32_t port = __atomic_load_n(&th->thread_port, __ATOMIC_ACQUIRE);
    if (!port) continue;
    uint64_t key = __atomic_load_n(&th->thread_port_key, __ATOMIC_ACQUIRE);
    if (!key) {
      uint64_t derived = ipc::kobject_key(port, mig::Kobj::kThread);
      if (derived) {
        uint64_t expected = 0;
        key = __atomic_compare_exchange_n(&th->thread_port_key, &expected, derived, false,
                                          __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)
                  ? derived
                  : expected;
      }
    }
    if (key) out[n++] = {port, key};
  }
  return n;
}

ThreadHost* thread_prepare() {
  if (g_tls_th && g_tls_th->magic == ThreadHost::kMagic) return g_tls_th;
  constexpr uint64_t kSize = ThreadHost::kStackSize;
  uint64_t base = take_retired();
  if (!base) {
    auto* raw = static_cast<uint8_t*>(mmap(nullptr, 2 * kSize, PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (raw == MAP_FAILED) fatal("alt stack");
    base = (reinterpret_cast<uint64_t>(raw) + kSize - 1) & ~(kSize - 1);
    if (base > reinterpret_cast<uint64_t>(raw))
      munmap(raw, base - reinterpret_cast<uint64_t>(raw));
    uint64_t end = reinterpret_cast<uint64_t>(raw) + 2 * kSize;
    if (end > base + kSize)
      munmap(reinterpret_cast<void*>(base + kSize), end - base - kSize);
  }
  auto* th = reinterpret_cast<ThreadHost*>(base);
  memset(th, 0, sizeof(ThreadHost));
  th->magic = ThreadHost::kMagic;
  th->host_tid = static_cast<int32_t>(gettid());
  th->cancel_flags = pthread_cancel::kInitialFlags;
  th->altstack_flags = kDarwinSsDisable;
  g_tls_th = th;
  live_add(th);
  // kDumpSignal/kSuspendSignal are blocked by default; guest threads take them
  // while they can run guest code.
  dump_signal_mask(SIG_UNBLOCK);
  return th;
}

void thread_retire() {
  ThreadHost* th = g_tls_th ? g_tls_th : current_thread();
  if (!th) return;
  g_tls_th = nullptr;
  dump_signal_mask(SIG_BLOCK);
  live_remove(th);
  th->magic = 0;
  RetiredHold h;
  if (g_nretired == kMaxRetired) {
    for (int i = 0; i < g_nretired;) {
      if (thread_gone(g_retired[i].tid)) {
        munmap(reinterpret_cast<void*>(g_retired[i].base), ThreadHost::kStackSize);
        g_retired[i] = g_retired[--g_nretired];
      } else {
        ++i;
      }
    }
  }
  if (g_nretired < kMaxRetired)
    g_retired[g_nretired++] = {reinterpret_cast<uint64_t>(th), static_cast<int32_t>(gettid())};
}

void threads_retired_reset() {
  g_retired_lock.store(0);
  for (auto& slot : g_live)
    if (slot.load() != g_tls_th) slot.store(nullptr);
}

int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*main)(void*), void* arg) {
  sigset_t set, old;
  sigemptyset(&set);
  sigaddset(&set, kDumpSignal);
  sigaddset(&set, kSuspendSignal);
  sigaddset(&set, kCancelSignal);
  for (int dsig : kDeliverableDarwinSigs) {
    int lsig = darwin_signal_to_linux(dsig);
    if (lsig > 0) sigaddset(&set, lsig);
  }
  pthread_sigmask(SIG_BLOCK, &set, &old);
  int r = pthread_create(t, attr, main, arg);
  pthread_sigmask(SIG_SETMASK, &old, nullptr);
  return r;
}

void install_signal_handlers() {
  int expected = 0;
  if (!g_install_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) return;

  const unsigned long flags =
      static_cast<unsigned long>(SA_SIGINFO | SA_ONSTACK | SA_NODEFER);
  const int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE, kDumpSignal, kSuspendSignal, kCancelSignal};
  for (int s : sigs) {
    struct sigaction prev{};
    if (sigaction(s, nullptr, &prev) != 0) fatal("sigaction query %d", s);
    g_prev_actions[s] = prev;
    g_prev_valid[s].store(true, std::memory_order_release);
    if (install_raw_sigaction(s, idroid_signal_entry, flags, 0) != 0) fatal("sigaction %d", s);
  }
  pthread_cancel::g_cancel_syscall = idroid_cancel_syscall;
  pthread_cancel::g_wait_cancel_wake = [](uint32_t* word, uint32_t expected) {
    syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, expected, nullptr, nullptr, 0);
  };
  pthread_cancel::g_notify_cancel_wake = [](uint32_t* word) {
    const int saved = errno;
    syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
    errno = saved;
  };
  pthread_cancel::g_drain_cancel_signal = [] {
    sigset_t set{};
    sigemptyset(&set);
    sigaddset(&set, kCancelSignal);
    const timespec zero{};
    while (sigtimedwait(&set, nullptr, &zero) == kCancelSignal || errno == EINTR) {}
  };
  dump_signal_mask(SIG_BLOCK);
}

// ARM-only fast-svc / seccomp paths are not used on x86_64 (SUD handles
// syscalls). Keep the symbols as explicit no-ops rather than fake success.
void install_seccomp() {}

void set_dispatchqueue_offset(uint64_t off) {
  g_dispatchqueue_offset.store(off, std::memory_order_relaxed);
}

bool try_heal_zero_x18_tsd_fault(ucontext_t*, uint64_t, uint64_t) { return false; }

void wait_task_hold() {
  while (task_held() && !thread_ending()) {
    const auto seq = g_task_hold->seq.load(std::memory_order_acquire);
    if (task_held()) ::syscall(SYS_futex, &g_task_hold->seq, FUTEX_WAIT, seq, nullptr, nullptr, 0);
  }
}

void stop_if_suspended(ThreadHost* th, ucontext_t* uc) {
  if (th && uc && (load32(&th->suspend_count) > 0 || task_held())) park(th, uc);
}

// ---------------------------------------------------------------------------
// Mach thread suspend / resume / state / info.
// ---------------------------------------------------------------------------

int thread_suspend_port(uint32_t port) {
  if (auto control = ScopedThreadControl::current()) return control(port, true);
  ThreadHost* th = live_find(port);
  if (!th) {
    logf("ikernel: thread_suspend: no thread of port %#x", port);
    return 4;  // KERN_INVALID_ARGUMENT
  }
  if (th == g_tls_th) return 4;  // suspending oneself: nothing would resume it here
  if (__atomic_fetch_add(&th->suspend_count, 1, __ATOMIC_SEQ_CST) > 0) return 0;
  for (int tries = 0; tries < 500; ++tries) {
    if (load32(&th->stopped)) return 0;
    int32_t in = 1;
    if (__atomic_compare_exchange_n(&th->call_state, &in, 2, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ||
        in == 2)
      return 0;
    if (syscall(SYS_tgkill, getpid(), th->host_tid, kSuspendSignal) != 0 && errno == ESRCH) return 0;
    struct timespec ts = {0, 2 * 1000 * 1000};
    futex(&th->stopped, FUTEX_WAIT_PRIVATE, 0, &ts);
  }
  logf("ikernel: thread_suspend: thread %d did not stop in a second", th->host_tid);
  __atomic_fetch_sub(&th->suspend_count, 1, __ATOMIC_SEQ_CST);
  futex(&th->suspend_count, FUTEX_WAKE_PRIVATE, INT32_MAX);
  return 5;  // KERN_FAILURE
}

int thread_resume_port(uint32_t port) {
  if (auto control = ScopedThreadControl::current()) return control(port, false);
  ThreadHost* th = live_find(port);
  if (!th) return 4;
  for (int32_t c = load32(&th->suspend_count);;) {
    if (c <= 0) return 5;  // KERN_FAILURE: not suspended
    if (__atomic_compare_exchange_n(&th->suspend_count, &c, c - 1, false, __ATOMIC_SEQ_CST,
                                    __ATOMIC_SEQ_CST)) {
      if (c == 1) futex(&th->suspend_count, FUTEX_WAKE_PRIVATE, INT32_MAX);
      return 0;
    }
  }
}

namespace {

void ucontext_to_x86_thread_state(const ucontext_t& uc, X86ThreadState64& s) {
  const auto& g = uc.uc_mcontext.gregs;
  s.rax = static_cast<uint64_t>(g[REG_RAX]);
  s.rbx = static_cast<uint64_t>(g[REG_RBX]);
  s.rcx = static_cast<uint64_t>(g[REG_RCX]);
  s.rdx = static_cast<uint64_t>(g[REG_RDX]);
  s.rdi = static_cast<uint64_t>(g[REG_RDI]);
  s.rsi = static_cast<uint64_t>(g[REG_RSI]);
  s.rbp = static_cast<uint64_t>(g[REG_RBP]);
  s.rsp = static_cast<uint64_t>(g[REG_RSP]);
  s.r8 = static_cast<uint64_t>(g[REG_R8]);
  s.r9 = static_cast<uint64_t>(g[REG_R9]);
  s.r10 = static_cast<uint64_t>(g[REG_R10]);
  s.r11 = static_cast<uint64_t>(g[REG_R11]);
  s.r12 = static_cast<uint64_t>(g[REG_R12]);
  s.r13 = static_cast<uint64_t>(g[REG_R13]);
  s.r14 = static_cast<uint64_t>(g[REG_R14]);
  s.r15 = static_cast<uint64_t>(g[REG_R15]);
  s.rip = static_cast<uint64_t>(g[REG_RIP]);
  s.rflags = (static_cast<uint64_t>(g[REG_EFL]) & 0x00240FD7ull) | 0x202ull;
  s.cs = 0x2b;
  s.fs = 0;
  s.gs = 0;
}

void x86_thread_state_to_ucontext(const X86ThreadState64& s, ucontext_t& uc) {
  auto& g = uc.uc_mcontext.gregs;
  g[REG_RAX] = static_cast<greg_t>(s.rax);
  g[REG_RBX] = static_cast<greg_t>(s.rbx);
  g[REG_RCX] = static_cast<greg_t>(s.rcx);
  g[REG_RDX] = static_cast<greg_t>(s.rdx);
  g[REG_RDI] = static_cast<greg_t>(s.rdi);
  g[REG_RSI] = static_cast<greg_t>(s.rsi);
  g[REG_RBP] = static_cast<greg_t>(s.rbp);
  g[REG_RSP] = static_cast<greg_t>(s.rsp);
  g[REG_R8] = static_cast<greg_t>(s.r8);
  g[REG_R9] = static_cast<greg_t>(s.r9);
  g[REG_R10] = static_cast<greg_t>(s.r10);
  g[REG_R11] = static_cast<greg_t>(s.r11);
  g[REG_R12] = static_cast<greg_t>(s.r12);
  g[REG_R13] = static_cast<greg_t>(s.r13);
  g[REG_R14] = static_cast<greg_t>(s.r14);
  g[REG_R15] = static_cast<greg_t>(s.r15);
  g[REG_RIP] = static_cast<greg_t>(s.rip);
  g[REG_EFL] = static_cast<greg_t>((s.rflags & 0x00240FD7ull) | 0x202ull);
}

}  // namespace

int thread_get_state_port(uint32_t port, uint32_t flavor, uint32_t* out, uint32_t* count) {
  if (!out || !count) return 4;
  ThreadHost* th = live_find(port);
  if (!th) return 4;
  constexpr uint32_t kThreadWords = 42;  // x86_THREAD_STATE64_COUNT
  constexpr uint32_t kFloatWords = 131;  // x86_FLOAT_STATE64_COUNT
  constexpr uint32_t kExcWords = 4;      // x86_EXCEPTION_STATE64_COUNT
  constexpr uint32_t kFlavor64 = 4;      // x86_THREAD_STATE64
  constexpr uint32_t kFlavorUnified = 7; // x86_THREAD_STATE (unified: header + state)
  constexpr uint32_t kUnifiedHead = 2;   // [flavor, count] prefix for the unified form
  const uint32_t need =
      flavor == kFlavor64    ? kThreadWords
      : flavor == 5          ? kFloatWords
      : flavor == 6          ? kExcWords
      : flavor == kFlavorUnified ? kUnifiedHead + kThreadWords
                               : 0;
  if (need == 0 || *count < need) {
    logf("ikernel: thread_get_state: flavor %u count %u", flavor, *count);
    return 4;  // KERN_INVALID_ARGUMENT
  }
  ucontext_t* uc = nullptr;
  bool temp_suspended = false;
  if (th == g_tls_th) {
    uc = th->in_call;
  } else {
    if (load32(&th->suspend_count) <= 0) {
      if (thread_suspend_port(port) != 0) return 5;
      temp_suspended = true;
    }
    uc = load32(&th->stopped) ? th->stopped_uc : __atomic_load_n(&th->in_call, __ATOMIC_ACQUIRE);
  }
  if (!uc) {
    if (temp_suspended) thread_resume_port(port);
    return 5;
  }
  if (flavor == kFlavor64) {
    X86ThreadState64 st{};
    ucontext_to_x86_thread_state(*uc, st);
    memcpy(out, &st, sizeof st);
    *count = kThreadWords;
  } else if (flavor == kFlavorUnified) {
    // x86_THREAD_STATE unified: 32-bit flavor word 4, then the word count, then
    // the same 42-word x86_THREAD_STATE64 image (Apfelkern signals.cpp:755-800).
    X86ThreadState64 st{};
    ucontext_to_x86_thread_state(*uc, st);
    out[0] = kFlavor64;
    out[1] = kThreadWords;
    memcpy(out + kUnifiedHead, &st, sizeof st);
    *count = kUnifiedHead + kThreadWords;
  } else if (flavor == 5) {
    X86FloatState64 fs{};
    if (uc->uc_mcontext.fpregs) memcpy(fs.fxsave, uc->uc_mcontext.fpregs, sizeof fs.fxsave);
    memcpy(out, &fs, sizeof fs);
    *count = kFloatWords;
  } else {
    X86ExceptionState64 es{};
    memcpy(out, &es, sizeof es);
    *count = kExcWords;
  }
  if (temp_suspended) thread_resume_port(port);
  return 0;
}

namespace {

enum class ProcStat { kOk, kGone, kError };

ProcStat read_proc_thread_stat(int32_t host_tid, uint64_t* user_us, uint64_t* sys_us, char* state) {
  char path[64];
  snprintf(path, sizeof path, "/proc/self/task/%d/stat", host_tid);
  int fd;
  do {
    fd = open(path, O_RDONLY | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return (errno == ENOENT || errno == ESRCH) ? ProcStat::kGone : ProcStat::kError;
  char buf[1024];
  size_t total = 0;
  int rerr = 0;
  while (total < sizeof buf - 1) {
    ssize_t n = read(fd, buf + total, sizeof buf - 1 - total);
    if (n > 0) {
      total += static_cast<size_t>(n);
      continue;
    }
    if (n == 0) break;
    if (errno == EINTR) continue;
    rerr = errno;
    break;
  }
  close(fd);
  if (rerr != 0) return (rerr == ENOENT || rerr == ESRCH) ? ProcStat::kGone : ProcStat::kError;
  if (total == 0) return ProcStat::kError;
  buf[total] = 0;
  const char* rp = strrchr(buf, ')');
  if (!rp) return ProcStat::kError;
  char st = 0;
  unsigned long long ut = 0, kt = 0;
  if (sscanf(rp + 1, " %c %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %llu %llu", &st, &ut, &kt) != 3)
    return ProcStat::kError;
  long hz = sysconf(_SC_CLK_TCK);
  if (hz <= 0) hz = 100;
  const uint64_t h = static_cast<uint64_t>(hz);
  auto ticks_to_us = [h](unsigned long long ticks) -> uint64_t {
    return (ticks / h) * 1000000ull + ((ticks % h) * 1000000ull) / h;
  };
  *user_us = ticks_to_us(ut);
  *sys_us = ticks_to_us(kt);
  *state = st;
  return ProcStat::kOk;
}

void read_proc_thread_comm(int32_t host_tid, char out[64]) {
  memset(out, 0, 64);
  char path[64];
  snprintf(path, sizeof path, "/proc/self/task/%d/comm", host_tid);
  int fd;
  do {
    fd = open(path, O_RDONLY | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return;
  ssize_t n;
  do {
    n = read(fd, out, 63);
  } while (n < 0 && errno == EINTR);
  close(fd);
  if (n <= 0) {
    out[0] = 0;
    return;
  }
  out[n] = 0;
  while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = 0;
}

}  // namespace

int thread_info_port(uint32_t port, int32_t flavor, uint32_t* out, uint32_t* count) {
  if (!out || !count) return 4;
  ThreadHost* th = (port && g_tls_th &&
                    __atomic_load_n(&g_tls_th->thread_port, __ATOMIC_ACQUIRE) == port)
                       ? g_tls_th
                       : live_find(port);
  if (!th) return 4;  // KERN_INVALID_ARGUMENT

  const bool self = (th == g_tls_th);
  const int32_t host_tid = th->host_tid;
  const uint64_t tsd = __atomic_load_n(&th->tsd, __ATOMIC_RELAXED);
  const int32_t susp = load32(&th->suspend_count);

  if (flavor == 4) {  // THREAD_IDENTIFIER_INFO (6 words)
    constexpr uint32_t kWords = 6;
    if (*count < kWords) return 4;
    if (!self && thread_gone(host_tid)) return 4;
    const uint64_t dq_off = g_dispatchqueue_offset.load(std::memory_order_relaxed);
    const uint64_t dq = (tsd && dq_off && tsd <= UINT64_MAX - dq_off) ? (tsd + dq_off) : 0;
    uint64_t v[3] = {static_cast<uint64_t>(host_tid), tsd, dq};
    memcpy(out, v, sizeof v);
    return 0;
  }

  if (flavor == 10) {  // THREAD_SCHED_TIMESHARE_INFO (mach/policy.h)
    if (*count < 5 || (!self && thread_gone(host_tid))) return 4;
    const int32_t info[5] = {63, 31, 31, 0, -1};
    memcpy(out, info, sizeof info);
    *count = 5;
    return 0;
  }

  if (flavor == 11 || flavor == 12) {
    const uint32_t pwords = flavor == 12 ? 4u : 5u;
    if (*count < pwords || (!self && thread_gone(host_tid))) return 4;
    return 28;  // KERN_INVALID_POLICY
  }

  if (flavor != 3 && flavor != 5) {
    logf("ikernel: thread_info: flavor %d count %u", flavor, *count);
    return 4;
  }

  const uint32_t need = flavor == 3 ? 10u : 28u;
  if (*count < need) return 4;

  uint64_t user_us = 0, sys_us = 0;
  char st = 'R';
  if (self) {
    struct rusage ru{};
    if (getrusage(RUSAGE_THREAD, &ru) == 0) {
      auto tv_to_us = [](const struct timeval& tv) -> uint64_t {
        if (tv.tv_sec < 0) return 0;
        uint64_t u = tv.tv_usec > 0 ? static_cast<uint64_t>(tv.tv_usec) : 0;
        return static_cast<uint64_t>(tv.tv_sec) * 1000000ull + u;
      };
      user_us = tv_to_us(ru.ru_utime);
      sys_us = tv_to_us(ru.ru_stime);
    } else {
      struct timespec ts{};
      if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0 && ts.tv_sec >= 0) {
        uint64_t ns = ts.tv_nsec > 0 ? static_cast<uint64_t>(ts.tv_nsec) : 0;
        user_us = static_cast<uint64_t>(ts.tv_sec) * 1000000ull + ns / 1000ull;
      }
    }
  } else {
    ProcStat ps = read_proc_thread_stat(host_tid, &user_us, &sys_us, &st);
    if (ps == ProcStat::kGone) return 4;
    if (ps != ProcStat::kOk) return thread_gone(host_tid) ? 4 : 5;
  }

  int32_t run_state = 1;  // TH_STATE_RUNNING
  if (susp > 0 || st == 'T' || st == 't') run_state = 2;       // TH_STATE_STOPPED
  else if (!self && (st == 'S' || st == 'D')) run_state = 3;   // TH_STATE_WAITING

  if (flavor == 3) {  // THREAD_BASIC_INFO (10 words)
    auto split_tv = [](uint64_t us, int32_t* sec, int32_t* usec) {
      uint64_t s = us / 1000000ull;
      *sec = s > static_cast<uint64_t>(INT32_MAX) ? INT32_MAX : static_cast<int32_t>(s);
      *usec = static_cast<int32_t>(us % 1000000ull);
    };
    int32_t info[10] = {};
    split_tv(user_us, &info[0], &info[1]);
    split_tv(sys_us, &info[2], &info[3]);
    info[4] = 0;          // cpu_usage (placeholder)
    info[5] = 1;          // POLICY_TIMESHARE
    info[6] = run_state;  // run_state
    info[7] = 0;          // flags
    info[8] = susp;       // suspend_count
    info[9] = 0;          // sleep_time (placeholder)
    memcpy(out, info, sizeof info);
    *count = 10;
    return 0;
  }

  // THREAD_EXTENDED_INFO (28 words, 112 bytes)
  uint8_t ext[112] = {};
  uint64_t times_ns[2] = {user_us * 1000ull, sys_us * 1000ull};
  int32_t meta[8] = {0, 1 /*POLICY_TIMESHARE*/, run_state, 0, 0, 31, 31, 63};
  memcpy(ext, times_ns, 16);
  memcpy(ext + 16, meta, 32);
  read_proc_thread_comm(host_tid, reinterpret_cast<char*>(ext + 48));
  memcpy(out, ext, sizeof ext);
  *count = 28;
  return 0;
}

// ---------------------------------------------------------------------------
// Guest POSIX signal state.
// ---------------------------------------------------------------------------

int guest_sigaction(int dsig, uint64_t nsa_addr, uint64_t osa_addr) {
  if (dsig < 1 || dsig > 31) return d::EINVAL_;
  if (nsa_addr && (dsig == 9 || dsig == 17)) return d::EINVAL_;
  if (osa_addr && !vm::range_in_guest(osa_addr, 16)) return d::EFAULT_;
  if (nsa_addr && !vm::range_in_guest(nsa_addr, 24)) return d::EFAULT_;

  GuestSigAction old_act{};
  GuestSigAction new_act{};
  if (nsa_addr) {
    const auto* src = reinterpret_cast<const uint8_t*>(nsa_addr);
    memcpy(&new_act.handler, src + 0, 8);
    memcpy(&new_act.trampoline, src + 8, 8);
    memcpy(&new_act.mask, src + 16, 4);
    memcpy(&new_act.flags, src + 20, 4);
    new_act.mask &= ~kUncatchableDarwinMask;
  }

  {
    SigActHold h;
    old_act = g_guest_actions[dsig];
    if (old_act.handler == 0 && is_deliverable_darwin_sig(dsig)) {
      int lsig = darwin_signal_to_linux(dsig);
      struct sigaction cur{};
      if (lsig > 0 && sigaction(lsig, nullptr, &cur) == 0 && cur.sa_handler == SIG_IGN)
        old_act.handler = 1;
    }
    if (nsa_addr) {
      g_guest_actions[dsig] = new_act;
      if (is_deliverable_darwin_sig(dsig)) {
        int lsig = darwin_signal_to_linux(dsig);
        if (lsig > 0) {
          struct sigaction sa{};
          sigemptyset(&sa.sa_mask);
          if (dsig == 20 /*SIGCHLD*/) {
            bool autoreap = (new_act.handler == 1) || ((new_act.flags & kDarwinSaNocldwait) != 0);
            bool caught = (new_act.handler > 1 && new_act.trampoline && vm::in_guest(new_act.trampoline));
            g_sigchld_autoreap.store(autoreap, std::memory_order_release);
            g_sigchld_caught.store(caught, std::memory_order_release);
            if (autoreap) __atomic_store_n(&g_need_reap_children, 1, __ATOMIC_RELEASE);
            if (!caught) {
              sa.sa_handler = SIG_DFL;
              if (new_act.flags & 0x0008) sa.sa_flags |= SA_NOCLDSTOP;
              sigaction(lsig, &sa, nullptr);
            } else {
              unsigned long flags = static_cast<unsigned long>(SA_SIGINFO | SA_ONSTACK);
              if (new_act.flags & kDarwinSaNodefer) flags |= SA_NODEFER;
              if (new_act.flags & 0x0008) flags |= SA_NOCLDSTOP;
              install_raw_sigaction(lsig, idroid_signal_entry, flags, new_act.mask);
            }
          } else if (new_act.handler == 0 || new_act.handler == 1) {
            sa.sa_handler = (new_act.handler == 1) ? SIG_IGN : SIG_DFL;
            sigaction(lsig, &sa, nullptr);
          } else if (new_act.trampoline && vm::in_guest(new_act.trampoline)) {
            unsigned long flags = static_cast<unsigned long>(SA_SIGINFO | SA_ONSTACK);
            if (new_act.flags & kDarwinSaNodefer) flags |= SA_NODEFER;
            install_raw_sigaction(lsig, idroid_signal_entry, flags, new_act.mask);
          }
        }
      }
    }
  }

  if (osa_addr) {
    const auto result = ss::old_action(old_act);
    memcpy(reinterpret_cast<void*>(osa_addr), &result, sizeof(result));
  }
  return 0;
}

int guest_sigprocmask(ThreadHost* th, int how, uint64_t set_addr, uint64_t oset_addr) {
  if (oset_addr && !vm::range_in_guest(oset_addr, 4)) return d::EFAULT_;
  if (set_addr && !vm::range_in_guest(set_addr, 4)) return d::EFAULT_;
  if (set_addr && !ss::valid_mask_op(how)) return d::EINVAL_;
  uint32_t old = th ? th->guest_sigmask : read_host_sigmask_darwin();
  if (oset_addr) memcpy(reinterpret_cast<void*>(oset_addr), &old, 4);
  if (set_addr) {
    uint32_t dmask = 0;
    memcpy(&dmask, reinterpret_cast<const void*>(set_addr), 4);
    uint32_t next = old;
    ss::update_mask(how, old, dmask, next);  // how validated above
    if (th) th->guest_sigmask = next;
    sync_host_sigmask(next);
  }
  return 0;
}

uint32_t guest_sigpending(ThreadHost* th) {
  sigset_t pending{};
  sigpending(&pending);
  return sigpending_set(th ? __atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) : 0,
                        __atomic_load_n(&g_pending_guest_sigs, __ATOMIC_ACQUIRE), pending,
                        th ? th->guest_sigmask : read_host_sigmask_darwin(), [](int sig) {
                          return is_deliverable_darwin_sig(sig) ? darwin_signal_to_linux(sig) : 0;
                        });
}

bool thread_markcancel_port(uint32_t port) {
  return thread_with_port(port, [](ThreadHost* th, void*) {
    if (!pthread_cancel::mark_cancel(&th->cancel_flags)) return;
    if (auto* word = __atomic_load_n(&th->location_wait, __ATOMIC_SEQ_CST)) {
      word->fetch_add(1, std::memory_order_release);
      syscall(SYS_futex, word, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
    }
    if (th != current_thread() && th->host_tid > 0)
      syscall(SYS_tgkill, getpid(), th->host_tid, kCancelSignal);
    pthread_cancel::finish_cancel_wake(&th->cancel_flags);
  }, nullptr);
}

static int cancelable_wait(ThreadHost* th, pollfd* fds, nfds_t count, const timespec* timeout) {
  // Block the wake before checking flags, then reopen it atomically with the wait.
  sigset_t blocked{}, saved{};
  sigemptyset(&blocked);
  sigaddset(&blocked, kCancelSignal);
  pthread_sigmask(SIG_BLOCK, &blocked, &saved);
  int result = -1, error = EINTR;
  if (!th || !pthread_cancel::should_cancel_active(&th->cancel_flags)) {
    threads::BlockingGuard guard;
    result = ppoll(fds, count, timeout, &saved);
    error = errno;
  }
  pthread_sigmask(SIG_SETMASK, &saved, nullptr);
  if (result < 0) errno = error;
  return result;
}

bool guest_cancelable_sleep(ThreadHost* th, const timespec* ts) {
  return cancelable_wait(th, nullptr, 0, ts) < 0 && errno == EINTR;
}

int guest_cancelable_poll(ThreadHost* th, pollfd* fds, nfds_t count, int timeout) {
  if (!th || timeout == 0) return poll(fds, count, timeout);
  timespec ts{timeout / 1000, (timeout % 1000) * 1000000L};
  return cancelable_wait(th, fds, count, timeout < 0 ? nullptr : &ts);
}

int guest_sigwait(ThreadHost* th, uint64_t set_addr, uint64_t sig_addr, bool cancelable) {
  if (!set_addr) return d::EINVAL_;
  uint32_t set;
  if (!cider::upstream::memory::copy_in(&set, set_addr, sizeof set)) return d::EFAULT_;
  set = sigwait::waited(set);
  if (!set) return d::EINVAL_;
  struct Wait {
    ThreadHost* thread;
    int linux_of(int sig) const {
      return is_deliverable_darwin_sig(sig) ? darwin_signal_to_linux(sig) : 0;
    }
    bool ignored(int sig) const {
      uint64_t handler;
      {
        SigActHold lock;
        handler = g_guest_actions[sig].handler;
      }
      struct sigaction act{};
      int host = linux_of(sig);
      return sigwait::ignores(sig, handler, !handler && host > 0 &&
          sigaction(host, nullptr, &act) == 0 && act.sa_handler == SIG_IGN);
    }
    bool interrupted() const {
      return thread && (load32(&thread->terminating) ||
                        pthread_cancel::should_cancel_active(&thread->cancel_flags));
    }
    void dequeued(int sig) const {
      if (sig == 20 && g_sigchld_autoreap.load(std::memory_order_acquire))
        __atomic_store_n(&g_need_reap_children, 1, __ATOMIC_RELEASE);
    }
  } env{th};
  sigset_t blocked{}, saved{};
  sigemptyset(&blocked);
  if (cancelable) sigaddset(&blocked, kCancelSignal);
  for (int sig : kDeliverableDarwinSigs)
    if (int host = env.linux_of(sig); host > 0) sigaddset(&blocked, host);
  pthread_sigmask(SIG_BLOCK, &blocked, &saved);
  int sig;
  {
    threads::BlockingGuard guard;
    sig = sigwait::take(set, th ? &th->pending_sigs : nullptr, &g_pending_guest_sigs, env,
                        cancelable ? kCancelSignal : 0);
  }
  pthread_sigmask(SIG_SETMASK, &saved, nullptr);
  if (sig < 0) return d::err(-sig);
  if (!sig) return d::EINTR_;
  return sig_addr && !cider::upstream::memory::copy_out(sig_addr, &sig, sizeof sig) ? d::EFAULT_ : 0;
}

int guest_sigsuspend(ThreadHost* th, uint32_t dmask) {
  dmask &= ~kUncatchableDarwinMask;
  const uint32_t old_dmask = th ? th->guest_sigmask : read_host_sigmask_darwin();
  sigset_t all_deliv{}, saved_lmask{}, lmask{};
  sigemptyset(&all_deliv);
  sigaddset(&all_deliv, kCancelSignal);
  for (int dsig : kDeliverableDarwinSigs) {
    int lsig = darwin_signal_to_linux(dsig);
    if (lsig > 0) sigaddset(&all_deliv, lsig);
  }
  pthread_sigmask(SIG_BLOCK, &all_deliv, &saved_lmask);
  lmask = saved_lmask;
  apply_darwin_mask_to_sigset(dmask, &lmask);

  for (;;) {
    if (th && (load32(&th->terminating) || pthread_cancel::should_cancel_active(&th->cancel_flags))) {
      pthread_sigmask(SIG_SETMASK, &saved_lmask, nullptr);
      return d::EINTR_;
    }
    uint32_t th_pend = th ? __atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) : 0;
    uint32_t gl_pend = __atomic_load_n(&g_pending_guest_sigs, __ATOMIC_ACQUIRE);
    if (((th_pend | gl_pend) & ~dmask) != 0) {
      if (th) {
        th->sigsuspend_restore_mask = old_dmask;
        th->sigsuspend_temp_mask = dmask;
        th->has_sigsuspend_restore = 1;
      }
      pthread_sigmask(SIG_SETMASK, &saved_lmask, nullptr);
      return d::EINTR_;
    }
    // sigsuspend blocks this thread until a deliverable signal arrives: if we are a
    // constrained workqueue worker, release our runnable slot for the wait so queued
    // constrained work can run (upstream 10075dd BlockingGuard semantics).
    idroid::threads::BlockingGuard blocking_guard;
    ::sigsuspend(&lmask);
  }
}

int guest_masked_poll(ThreadHost* th, uint32_t dmask, pollfd* fds, nfds_t count, int timeout) {
  dmask &= ~kUncatchableDarwinMask;
  const uint32_t old_dmask = th ? th->guest_sigmask : read_host_sigmask_darwin();
  sigset_t all_deliv{}, saved_lmask{}, lmask{};
  sigemptyset(&all_deliv);
  sigaddset(&all_deliv, kCancelSignal);
  for (int dsig : kDeliverableDarwinSigs) {
    int lsig = darwin_signal_to_linux(dsig);
    if (lsig > 0) sigaddset(&all_deliv, lsig);
  }
  pthread_sigmask(SIG_BLOCK, &all_deliv, &saved_lmask);
  lmask = saved_lmask;
  apply_darwin_mask_to_sigset(dmask, &lmask);

  if (th && (load32(&th->terminating) || pthread_cancel::should_cancel_active(&th->cancel_flags))) {
    pthread_sigmask(SIG_SETMASK, &saved_lmask, nullptr);
    errno = EINTR;
    return -1;
  }
  uint32_t th_pend = th ? __atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) : 0;
  uint32_t gl_pend = __atomic_load_n(&g_pending_guest_sigs, __ATOMIC_ACQUIRE);
  if (((th_pend | gl_pend) & ~dmask) != 0) {
    if (th) {
      th->sigsuspend_restore_mask = old_dmask;
      th->sigsuspend_temp_mask = dmask;
      th->has_sigsuspend_restore = 1;
    }
    pthread_sigmask(SIG_SETMASK, &saved_lmask, nullptr);
    errno = EINTR;
    return -1;
  }

  timespec ts{};
  timespec* tsp = nullptr;
  if (timeout >= 0) {
    ts.tv_sec = timeout / 1000;
    ts.tv_nsec = (timeout % 1000) * 1000000L;
    tsp = &ts;
  }
  int rc = 0;
  int saved_errno = 0;
  {
    idroid::threads::BlockingGuard blocking_guard;
    rc = ::ppoll(fds, count, tsp, &lmask);
    saved_errno = errno;
  }
  if (rc < 0 && saved_errno == EINTR && th) {
    th->sigsuspend_restore_mask = old_dmask;
    th->sigsuspend_temp_mask = dmask;
    th->has_sigsuspend_restore = 1;
  }
  pthread_sigmask(SIG_SETMASK, &saved_lmask, nullptr);
  errno = saved_errno;
  return rc;
}

bool thread_ending() {
  ThreadHost* th = current_thread();
  return th && __atomic_load_n(&th->terminating, __ATOMIC_ACQUIRE) != 0;
}

bool thread_with_port(uint32_t port, void (*fn)(ThreadHost* th, void* ctx), void* ctx) {
  if (!fn) return false;
  struct Call { decltype(fn) callback; void* arg; } call{fn, ctx};
  return thread_with_port_key(port, [](ThreadHost* th, uint64_t, void* raw) {
    auto* call = static_cast<Call*>(raw);
    call->callback(th, call->arg);
  }, &call);
}

bool thread_with_port_key(uint32_t port, void (*fn)(ThreadHost*, uint64_t, void*), void* ctx) {
  if (!port || !fn) return false;
  const uint64_t key = ipc::kobject_key(port, mig::Kobj::kThread);
  if (!key) return false;
  ThreadHost* self = current_thread();
  auto matches = [&](ThreadHost* th) {
    const uint64_t k = __atomic_load_n(&th->thread_port_key, __ATOMIC_ACQUIRE);
    return k ? k == key : __atomic_load_n(&th->thread_port, __ATOMIC_ACQUIRE) == port;
  };
  if (self && matches(self)) {
    fn(self, key, ctx);
    return true;
  }
  RetiredHold hold;
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (th && matches(th)) {
      fn(th, key, ctx);
      return true;
    }
  }
  return false;
}

int thread_terminate_port(uint32_t port) {
  if (!port) return 4;  // KERN_INVALID_ARGUMENT
  const uint64_t key = ipc::kobject_key(port, mig::Kobj::kThread);
  if (!key) return 15;  // KERN_INVALID_NAME
  ThreadHost* target = nullptr;
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (!th) continue;
    const uint64_t tk = __atomic_load_n(&th->thread_port_key, __ATOMIC_ACQUIRE);
    if (tk == key || (!tk && __atomic_load_n(&th->thread_port, __ATOMIC_ACQUIRE) == port)) {
      target = th;
      break;
    }
  }
  if (!target) return 4;
  __atomic_store_n(&target->terminating, 1, __ATOMIC_RELEASE);
  if (target != current_thread() && target->host_tid > 0) {
    ::syscall(SYS_tgkill, ::getpid(), target->host_tid, SIGUSR2);
  }
  return 0;
}

int guest_sigaltstack(ThreadHost* th, uint64_t nss_addr, uint64_t oss_addr) {
  if (oss_addr && !vm::range_in_guest(oss_addr, sizeof(DarwinSigAltStack))) return d::EFAULT_;
  if (nss_addr && !vm::range_in_guest(nss_addr, sizeof(DarwinSigAltStack))) return d::EFAULT_;
  if (oss_addr) {
    DarwinSigAltStack oss{};
    if (th) {
      oss.ss_sp = th->altstack_sp;
      oss.ss_size = th->altstack_size;
      oss.ss_flags = th->altstack_flags | (th->on_altstack ? kDarwinSsOnstack : 0);
    } else {
      oss.ss_flags = kDarwinSsDisable;
    }
    memcpy(reinterpret_cast<void*>(oss_addr), &oss, sizeof oss);
  }
  if (nss_addr && th) {
    if (th->on_altstack) return d::EPERM_;
    DarwinSigAltStack nss{};
    memcpy(&nss, reinterpret_cast<const void*>(nss_addr), sizeof nss);
    if (nss.ss_flags & ~kDarwinSsDisable) return d::EINVAL_;
    if (nss.ss_flags & kDarwinSsDisable) {
      th->altstack_sp = 0;
      th->altstack_size = 0;
      th->altstack_flags = kDarwinSsDisable;
    } else {
      if (nss.ss_size < 32768) return d::ENOMEM_;
      th->altstack_sp = nss.ss_sp;
      th->altstack_size = nss.ss_size;
      th->altstack_flags = 0;
    }
  }
  return 0;
}

bool guest_sigreturn(ThreadHost* th, ucontext_t* uc, uint64_t uctx_addr, int infostyle,
                     int* err_out) {
  *err_out = 0;
  if (uctx_addr == 0) {
    uint32_t style = static_cast<uint32_t>(infostyle);
    if (th) {
      if (style == kUcSetAltStack) th->on_altstack = 1;
      else if (style == kUcResetAltStack) th->on_altstack = 0;
    }
    return false;
  }
  if (!uc || !vm::range_in_guest(uctx_addr, sizeof(DarwinUContext64))) {
    *err_out = d::EFAULT_;
    return false;
  }
  DarwinUContext64 duc{};
  memcpy(&duc, reinterpret_cast<const void*>(uctx_addr), sizeof duc);
  if (!vm::range_in_guest(duc.uc_mcontext, sizeof(X86MContext64))) {
    *err_out = d::EFAULT_;
    return false;
  }
  X86MContext64 dmc{};
  memcpy(&dmc, reinterpret_cast<const void*>(duc.uc_mcontext), sizeof dmc);
  if (!vm::in_guest(dmc.ss.rip)) {
    *err_out = d::EINVAL_;
    return false;
  }
  x86_thread_state_to_ucontext(dmc.ss, *uc);
  if (uc->uc_mcontext.fpregs) memcpy(uc->uc_mcontext.fpregs, dmc.fs.fxsave, sizeof dmc.fs.fxsave);
  uint32_t restored_mask = duc.uc_sigmask & ~kUncatchableDarwinMask;
  if (th) {
    th->on_altstack = (duc.uc_onstack != 0) ? 1 : 0;
    th->guest_sigmask = restored_mask;
  }
  sync_host_sigmask(restored_mask);
  apply_darwin_mask_to_sigset(restored_mask, &uc->uc_sigmask);
  g_stat_restored.fetch_add(1, std::memory_order_relaxed);
  return true;
}

bool guest_signal_is_caught(int dsig) {
  if (dsig < 1 || dsig > 31 || !is_deliverable_darwin_sig(dsig)) return false;
  SigActHold h;
  return g_guest_actions[dsig].handler > 1 && g_guest_actions[dsig].trampoline != 0;
}

bool guest_signal_for_host(int dsig) {
  if (!is_deliverable_darwin_sig(dsig)) return false;
  SigActHold h;
  const uint64_t handler = g_guest_actions[dsig].handler;
  if (!handler && (dsig == 18 || dsig == 21 || dsig == 22)) return false;
  struct sigaction act{};
  const int sig = darwin_signal_to_linux(dsig);
  return !sigwait::ignores(dsig, handler, !handler && sig > 0 &&
                           sigaction(sig, nullptr, &act) == 0 && act.sa_handler == SIG_IGN);
}

bool guest_signal_has_pending(ThreadHost* th) {
  uint32_t mask = th ? th->guest_sigmask : 0;
  uint32_t th_pend = th ? __atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) : 0;
  uint32_t gl_pend = __atomic_load_n(&g_pending_guest_sigs, __ATOMIC_ACQUIRE);
  return ((th_pend | gl_pend) & ~mask) != 0;
}

// ---------------------------------------------------------------------------
// Guest signal delivery closed loop (see signal_delivery.h).
// ---------------------------------------------------------------------------

SignalDeliveryStats signal_delivery_stats() {
  SignalDeliveryStats s{};
  s.queued = g_stat_queued.load(std::memory_order_relaxed);
  s.selected = g_stat_selected.load(std::memory_order_relaxed);
  s.frame_built = g_stat_frame_built.load(std::memory_order_relaxed);
  s.restored = g_stat_restored.load(std::memory_order_relaxed);
  return s;
}

void signal_delivery_reset_stats() {
  g_stat_queued.store(0, std::memory_order_relaxed);
  g_stat_selected.store(0, std::memory_order_relaxed);
  g_stat_frame_built.store(0, std::memory_order_relaxed);
  g_stat_restored.store(0, std::memory_order_relaxed);
}

bool deliver_pending_guest_signal(ThreadHost* th, ucontext_t* uc, bool from_host_signal) {
  namespace arch_threads = cider::arch::x86_64::threads;
  if (!th || !uc) return false;

  const bool from_sigsuspend = th->has_sigsuspend_restore != 0;
  const uint32_t check_mask = from_sigsuspend ? th->sigsuspend_temp_mask : th->guest_sigmask;
  const uint32_t restore_mask = from_sigsuspend ? th->sigsuspend_restore_mask : th->guest_sigmask;
  const bool can_restart = th->can_restart != 0;
  th->can_restart = 0;

  const uint32_t th_pend = __atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE);
  const uint32_t gl_pend = __atomic_load_n(&g_pending_guest_sigs, __ATOMIC_ACQUIRE);
  const uint32_t avail = (th_pend | gl_pend) & ~check_mask;
  if (!avail) {
    if (from_sigsuspend) th->has_sigsuspend_restore = 0;
    return false;
  }
  g_stat_selected.fetch_add(1, std::memory_order_relaxed);

  bool delivered = false;
  for (int dsig = 1; dsig <= 31; ++dsig) {
    const uint32_t bit = 1u << (dsig - 1);
    if (!(avail & bit)) continue;

    bool claimed = false;
    bool claimed_from_thread = false;
    if (th_pend & bit) {
      if (__atomic_fetch_and(&th->pending_sigs, ~bit, __ATOMIC_ACQ_REL) & bit) {
        claimed = true;
        claimed_from_thread = true;
      }
    }
    if (!claimed && (gl_pend & bit)) {
      if (__atomic_fetch_and(&g_pending_guest_sigs, ~bit, __ATOMIC_ACQ_REL) & bit) claimed = true;
    }
    if (!claimed) continue;

    auto requeue_claimed = [&]() {
      if (claimed_from_thread) {
        __atomic_fetch_or(&th->pending_sigs, bit, __ATOMIC_RELEASE);
      } else {
        __atomic_fetch_or(&g_pending_guest_sigs, bit, __ATOMIC_RELEASE);
      }
    };

    GuestSigAction act{};
    siginfo_t ls{};
    int32_t sender_pid = 0;
    {
      SigActHold h;
      act = g_guest_actions[dsig];
      ls = g_pending_siginfo[dsig];
      sender_pid = g_pending_sender_pid[dsig];
    }
    if (act.handler <= 1 || !act.trampoline || !vm::in_guest(act.trampoline)) continue;

    const uint64_t frame_bytes = sizeof(arch_threads::DarwinSigFrame);
    bool use_alt = (act.flags & kDarwinSaOnstack) != 0 &&
                   (th->altstack_flags & kDarwinSsDisable) == 0 && !th->on_altstack &&
                   th->altstack_sp != 0 && th->altstack_size >= frame_bytes + 128;
    uint64_t frame_addr = 0;
    if (use_alt) {
      const uint64_t top = th->altstack_sp + th->altstack_size;
      frame_addr = (top - frame_bytes) & ~15ull;
      if (frame_addr < th->altstack_sp || !vm::range_in_guest(frame_addr - 8, frame_bytes + 8))
        use_alt = false;
    }
    if (!use_alt) {
      const uint64_t host_rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
      if (host_rsp < kFrameRedZoneBytes + frame_bytes) {
        requeue_claimed();
        continue;
      }
      const uint64_t top = host_rsp - kFrameRedZoneBytes;
      frame_addr = (top - frame_bytes) & ~15ull;
      if (!vm::range_in_guest(frame_addr - 8, frame_bytes + 8)) {
        requeue_claimed();
        continue;
      }
    }
    if (uc->uc_mcontext.fpregs == nullptr) {
      requeue_claimed();
      continue;
    }

    // A syscall that returned EINTR with SA_RESTART set is rewound to the
    // interrupted `syscall` before the (rewound) context is captured in the
    // frame, so sigreturn resumes the restartable system call.
    if (can_restart && (act.flags & kDarwinSaRestart)) {
      uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(th->restart_pc);
      uc->uc_mcontext.gregs[REG_RAX] = static_cast<greg_t>(th->restart_x16);
      uc->uc_mcontext.gregs[REG_EFL] = static_cast<greg_t>(th->restart_pstate);
    }

    arch_threads::DarwinSigInfo si{};
    si.signo = dsig;
    si.err = ls.si_errno ? d::err(ls.si_errno) : 0;
    si.code = ls.si_code;
    si.pid = sender_pid;
    si.uid = ls.si_uid;
    si.status = ls.si_status;
    si.addr = 0;
    si.value = 0;
    si.band = 0;

    arch_threads::SignalFrameBuildOptions opts{};
    opts.handler_rip = act.handler;
    opts.trampoline_rip = act.trampoline;
    opts.sigreturn_token = 0;
    opts.guest_frame_address = frame_addr;
    opts.handler_sp = 0;  // frame_addr - 8: rsp % 16 == 8 at handler entry
    opts.altstack_sp = th->altstack_sp;
    opts.altstack_size = th->altstack_size;
    opts.altstack_flags = th->altstack_flags;
    opts.saved_sigmask = restore_mask;
    opts.infostyle = (act.flags & kDarwinSaSiginfo) ? arch_threads::kDarwinUcFlavor
                                                    : arch_threads::kDarwinUcTrad;
    opts.use_altstack = use_alt;
    opts.rewrite_host_context = true;

    arch_threads::SignalFrameBuildResult res{};
    arch_threads::SignalFrameError ferr{};
    if (!arch_threads::build_guest_signal_frame(
            *uc, si, opts,
            reinterpret_cast<arch_threads::DarwinSigFrame*>(
                static_cast<uintptr_t>(frame_addr)),
            res, &ferr)) {
      requeue_claimed();
      continue;
    }
    if (act.flags & kDarwinSaResethand) {
      SigActHold h;
      g_guest_actions[dsig] = {};
      if (dsig == 20) {
        g_sigchld_autoreap.store(false, std::memory_order_release);
        g_sigchld_caught.store(false, std::memory_order_release);
      }
      int lsig = darwin_signal_to_linux(dsig);
      if (lsig > 0) signal(lsig, SIG_DFL);
    }
    // x86_64 enters the handler as a called function: a dummy return address
    // sits just below the frame (the trampoline never returns through it).
    if (frame_addr >= sizeof(uint64_t)) {
      const uint64_t zero = 0;
      memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(frame_addr - sizeof(uint64_t))),
             &zero, sizeof(uint64_t));
    }

    const uint32_t new_dmask = ss::handler_mask(restore_mask, act, dsig);
    th->guest_sigmask = new_dmask;
    if (use_alt) th->on_altstack = 1;
    apply_darwin_mask_to_sigset(new_dmask, &uc->uc_sigmask);
    if (!from_host_signal) {
      sync_host_sigmask(new_dmask);
    }
    th->has_sigsuspend_restore = 0;
    g_stat_frame_built.fetch_add(1, std::memory_order_relaxed);
    delivered = true;
    break;  // one signal per return, matching the reference ordering
  }
  if (!delivered && from_sigsuspend) th->has_sigsuspend_restore = 0;
  return delivered;
}

bool guest_sigchld_autoreap() { return g_sigchld_autoreap.load(std::memory_order_acquire); }

void guest_signals_set_mask(ThreadHost* th, uint32_t dmask) {
  dmask &= ~kUncatchableDarwinMask;
  if (th) th->guest_sigmask = dmask;
  sync_host_sigmask(dmask);
}

void guest_signals_reset_default(uint32_t dmask) {
  SigActHold h;
  for (int dsig : kDeliverableDarwinSigs) {
    if (!(dmask & (1u << (dsig - 1)))) continue;
    g_guest_actions[dsig] = {};
    if (dsig == 20) {
      g_sigchld_autoreap.store(false, std::memory_order_release);
      g_sigchld_caught.store(false, std::memory_order_release);
    }
    int lsig = darwin_signal_to_linux(dsig);
    if (lsig > 0) signal(lsig, SIG_DFL);
  }
}

void guest_signals_on_fork(ThreadHost* th) {
  g_sigact_lock.store(0, std::memory_order_relaxed);
  __atomic_store_n(&g_pending_guest_sigs, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&g_need_reap_children, 0, __ATOMIC_RELAXED);
  memset(g_pending_sender_pid, 0, sizeof g_pending_sender_pid);
  if (th) {
    th->pending_sigs = 0;
    th->cancel_flags = pthread_cancel::kInitialFlags;
    th->has_sigsuspend_restore = 0;
    th->can_restart = 0;
    th->thread_port_key = 0;
  }
}

void guest_signals_on_exec(ThreadHost* th) {
  g_dispatchqueue_offset.store(0, std::memory_order_relaxed);
  {
    SigActHold h;
    for (int dsig = 1; dsig <= 31; ++dsig) {
      if (g_guest_actions[dsig].handler > 1) {
        g_guest_actions[dsig] = {};
        if (dsig == 20) {
          g_sigchld_autoreap.store(false, std::memory_order_release);
          g_sigchld_caught.store(false, std::memory_order_release);
        }
        if (is_deliverable_darwin_sig(dsig)) {
          int lsig = darwin_signal_to_linux(dsig);
          if (lsig > 0) signal(lsig, SIG_DFL);
        }
      }
    }
  }
  __atomic_store_n(&g_pending_guest_sigs, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&g_need_reap_children, 0, __ATOMIC_RELAXED);
  memset(g_pending_sender_pid, 0, sizeof g_pending_sender_pid);
  if (th) {
    th->pending_sigs = 0;
    th->cancel_flags = pthread_cancel::kInitialFlags;
    th->has_sigsuspend_restore = 0;
    th->can_restart = 0;
    th->on_altstack = 0;
    th->altstack_sp = 0;
    th->altstack_size = 0;
    th->altstack_flags = kDarwinSsDisable;
    th->thread_port_key = 0;
  }
}

// ---------------------------------------------------------------------------
// ARM-specific probes / diagnostics are disabled on x86_64.
// ---------------------------------------------------------------------------

uint32_t g_probe_after = 2000;

void probe_add(uint64_t, int, int, int64_t, int64_t) {}
void probes_arm() {}
void probes_before_fork() {}
void probes_after_fork() {}
void poke_add(uint64_t, uint32_t) {}
void probes_enable(bool) {}
bool probes_configured() { return false; }
void probe_tick() {}

void log_guest_frames(uint64_t fp) {
  for (int i = 0; i < 24 && fp && !(fp & 7); ++i) {
    if (!vm::range_in_guest(fp, 16)) break;
    uint64_t f[2];
    memcpy(f, reinterpret_cast<const void*>(fp), sizeof f);
    logf("  frame %2d %#llx", i, (unsigned long long)f[1]);
    if (!f[0] || f[0] <= fp) break;
    fp = f[0];
  }
}

void log_crash_messages() {}

// ---------------------------------------------------------------------------
// Neutral x86_64 guest entry.
// ---------------------------------------------------------------------------

[[noreturn]] void enter_process(uint64_t pc, uint64_t sp) {
  // A new guest image starts with a valid guest TSD page. The first process
  // gets one from the boot path; after execve the old image's TSD is gone
  // (K6 reset_after_fork clears it), so allocate a fresh zeroed page and bind
  // %gs before entering the on-disk dyld. dyld/libsystem read %gs:0x8 on entry.
  ThreadHost* th = current_thread();
  uint64_t tsd_base = th != nullptr ? th->tsd : 0;
  if (tsd_base == 0) {
    void* tsd_page = mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tsd_page == MAP_FAILED) {
      logf("ikernel: enter_process: guest TSD mmap failed: errno %d", errno);
      _exit(126);
    }
    tsd_base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tsd_page));
    *static_cast<uint64_t*>(tsd_page) = tsd_base;  // gs:0 self pointer
    if (th != nullptr) th->tsd = tsd_base;
  }
  int gs_err = 0;
  uint64_t gs_now = 0;
  if (!cider::arch::x86_64::tsd::read_gs_base(gs_now, &gs_err) || gs_now != tsd_base) {
    if (!cider::arch::x86_64::tsd::write_gs_base(tsd_base, &gs_err)) {
      logf("ikernel: enter_process: bind guest %%gs failed: errno %d", gs_err);
      _exit(126);
    }
  }

  cider::api::EnterRequest req{};
  req.contract_version = cider::api::kExecContractVersion;
  req.arch_slice = cider::api::ArchSlice::x86_64;
  req.flags = cider::api::kEnterFlagNone;
  req.entry_rip = pc;
  req.stack_pointer = sp;
  req.status_flags = 0x2;  // reserved RFLAGS bit 1; arithmetic flags clear
  req.tsd_base = tsd_base;
  req.args = {};
  cider::arch::x86_64::entry::GuestExit exit{};
  cider::api::ExecError err{};
  // Host syscalls inside enter_guest setup stay ALLOW; the guest entry flips
  // to BLOCK so every guest syscall is intercepted by the A2 SUD handler.
  cider::sud::set_selector(cider::sud::Selector::block);
  const cider::api::ExecStatus st = cider::arch::x86_64::entry::enter_guest(
      req, exit, err, cider::arch::x86_64::entry::EntryMode::process_start);
  cider::sud::set_selector(cider::sud::Selector::allow);
  if (st != cider::api::ExecStatus::ok) {
    logf("ikernel: enter_process(%#llx, %#llx) failed: status=%d host_errno=%d detail=%llu",
         (unsigned long long)pc, (unsigned long long)sp, static_cast<int>(st), err.host_errno,
         (unsigned long long)err.detail);
    _exit(126);
  }
  // The guest returned through A1's return stub; upstream entry never returns.
  _exit(0);
}

}  // namespace idroid

// Deferred delivery point for the syscall-return path: the SUD/entry return
// seam (ports/upstream/boot/sud_syscall_handler after trap::dispatch) calls this
// with the ucontext that is about to resume the guest. Signals queued while the
// thread was inside a host syscall are turned into Darwin frames here.
extern "C" int idroid_deliver_pending_signals(idroid::ThreadHost* th, void* uc_raw) {
  auto* uc = static_cast<ucontext_t*>(uc_raw);
  const bool delivered = idroid::deliver_pending_guest_signal(
      th, uc, /*from_host_signal=*/false);
  // sud_syscall_handler 运行在 SIGSYS 信号处理器内，rt_sigreturn 会用 uc->uc_sigmask
  // 覆盖线程掩码；此处将 th->guest_sigmask 同步至 uc->uc_sigmask，确保 sigprocmask /
  // sigreturn / 延迟投递后的屏蔽位在回到客体态后持久生效。
  if (th && uc) {
    idroid::apply_darwin_mask_to_sigset(th->guest_sigmask, &uc->uc_sigmask);
  }
  return delivered ? 1 : 0;
}

extern "C" int idroid_guest_write(void* dst, const void* src, size_t n) {
  if (n == 0) return 0;
  if (!dst || !src) return -1;
  const uint64_t addr = reinterpret_cast<uintptr_t>(dst);
  if (!idroid::vm::range_in_guest(addr, n)) return -1;
  std::memcpy(dst, src, n);
  return 0;
}

extern "C" void idroid_enter_guest_regs(const uint64_t* regs) __attribute__((noreturn));
extern "C" void idroid_enter_guest_regs(const uint64_t* regs) {
  if (!regs) _exit(126);
  // Upstream GuestRegs layout: x[0..7], sp at [8], pc at [9], x18 at [10].
  idroid::enter_process(regs[9], regs[8]);
}

extern "C" [[noreturn]] void idroid_enter_process(uint64_t pc, uint64_t sp) {
  idroid::enter_process(pc, sp);
}
