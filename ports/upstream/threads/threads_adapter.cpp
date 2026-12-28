// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework K6 (threads): x86_64 implementation of idroid::threads.
//
// Replaces upstream kernel/threads.cpp (ARM thread state and entry) with an
// x86_64 adapter that keeps the upstream registration, pthread creation,
// termination, workqueue, QoS, fork/exec reset and kevent request semantics:
//   - K2 ThreadHost lifecycle, host thread factory and guest signal masks;
//   - A6 %gs guest TSD binding (ports/arch/x86_64/tsd);
//   - A1 call_frame guest entry for thread/wqthread upcalls;
//   - K3 vm, IPC kernel-object ports and K4/kevent workqueue hooks.
// Unsupported workqueue operations return ENOTSUP rather than faking a wakeup.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "threads.h"

#include <linux/futex.h>
#include <pthread.h>
#include <semaphore.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <new>

#include "arch/x86_64/entry/state.h"
#include "arch/x86_64/threads/guest_thread.h"
#include "arch/x86_64/tsd/guest_tsd.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "host/linux/sud/selector.h"
#include "ipc.h"
#include "kevent.h"
#include "lock.h"
#include "log.h"
#include "signals.h"
#include "upstream/threads/pthread_start_abi.h"
#include "upstream/threads/threads_adapter.h"
#include "vm.h"

#if !defined(__x86_64__)
#error "K6 threads adapter implements the x86_64 host backend"
#endif

// Arms Linux syscall-user-dispatch for the calling host thread with a handler
// that routes guest BSD/Mach traps to idroid::trap::dispatch(), returning
// non-zero on success. In the mounted `cider` build this is defined by
// ports/upstream/dispatch/thread_sud.cpp; the standalone K6 test links a stub
// in test_stubs.cpp that returns 0 (its upcall code is ordinary host code and
// makes no guest syscalls, so it runs without SUD, unchanged). This is a strong
// reference so the dispatch object is pulled into the `cider` link.
extern "C" int cider_host_thread_sud_begin(void);


namespace idroid::threads {

Registration g_reg;
bool g_qos_nice = true;

// --- Workqueue concurrency tuning/test hooks (declared in threads.h) ----------
// g_max_active_constrained_override: 0 -> derive the runnable cap from the online
//   CPU count; g_fail_worker_create_count: >0 -> simulate a create_host_thread()
//   failure so the K6 test can exercise the create-failure rollback path.
int g_max_active_constrained_override = 0;
int g_fail_worker_create_count = 0;

namespace {

int g_base_nice = 0;                 // the process's niceness at its start (inherited by forks)
bool g_nice_usable = false;          // qos_nice_init found it may go back to g_base_nice
thread_local int t_nice = INT_MIN;   // the delta this thread has (INT_MIN: not set here)

long futex(void* addr, int op, int val, const struct timespec* ts = nullptr) {
  return futex_call(addr, op, val, ts);
}

void set_nice_delta(int delta) {
  if (!g_nice_usable || delta == t_nice) return;
  if (setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), g_base_nice + delta) == 0)
    t_nice = delta;
}

// Minimum host pthread stack for a guest thread.
//
// glibc's __pthread_create_2_1 rejects a request whose (stack + guard) cannot
// hold the executable's static TLS plus MINIMAL_REST_STACK and the guard page.
// The cider binary has ~0x48320 bytes of PT_TLS (memobj::g_maps_chunk,
// mig::serve::text/live/names, proc::poll_children::kids, ...), so Darwin's
// requested 64 KiB host stacks are far too small: pthread_create returns
// EINVAL(22) before any clone, spawn() maps it to EAGAIN(35), libdispatch aborts
// with "Unable to create signal thread" (ud2 @ __dispatch_queue_cleanup2) and
// the workqueue logs "thread failed". Raise every host thread to at least 1 MiB
// so real host threads are created. Callers may request more, not less.
constexpr std::size_t kMinHostThreadStack = 1024 * 1024;  // 1 MiB

std::size_t host_thread_stack_size(std::size_t requested) {
  std::size_t size = requested < kMinHostThreadStack ? kMinHostThreadStack : requested;
  if (size < static_cast<std::size_t>(PTHREAD_STACK_MIN))
    size = static_cast<std::size_t>(PTHREAD_STACK_MIN);
  return size;
}

// Initialises a detached host-thread attribute whose stack is clamped to the
// safe floor above (keeping the caller's requested size when it is already
// large enough).
void init_host_thread_attr(pthread_attr_t* attr, std::size_t requested_stack) {
  (void)pthread_attr_init(attr);
  (void)pthread_attr_setdetachstate(attr, PTHREAD_CREATE_DETACHED);
  (void)pthread_attr_setstacksize(attr, host_thread_stack_size(requested_stack));
}

}  // namespace

void qos_nice_init() {
  errno = 0;
  const int base = getpriority(PRIO_PROCESS, 0);
  if (base == -1 && errno) return;
  // Going back up to the base takes RLIMIT_NICE (Android's init gives every process 40).
  struct rlimit rl = {};
  if (getrlimit(RLIMIT_NICE, &rl) != 0) return;
  const bool back = rl.rlim_cur == RLIM_INFINITY || 20 - static_cast<long>(rl.rlim_cur) <= base;
  g_base_nice = base;
  g_nice_usable = g_qos_nice && back;
  if (g_qos_nice && !back)
    logf("ikernel: QoS niceness off: RLIMIT_NICE %ld would not let a thread back to nice %d",
         static_cast<long>(rl.rlim_cur), base);
}

// Milder than Android's own background (+10): XNU lends a waiter's QoS to the thread it waits
// on, which nothing here does, so a screen thread waiting on background work still gets it
// done at a third of a processor's share under full load, not a tenth.
constexpr int kNiceBackground = 6, kNiceUtility = 2;

void qos_nice_apply(uint32_t qos) {
  set_nice_delta(qos == 1 || qos == 2 ? kNiceBackground : qos == 3 ? kNiceUtility : 0);
}

void qos_nice_background(bool background) { set_nice_delta(background ? kNiceBackground : 0); }

namespace {

struct Worker;
thread_local Worker* t_worker = nullptr;
std::atomic<uint32_t> g_worker_open_signals{0};
// Live worker host-thread count (defined with the workqueue state below; used by
// host_thread_main and kill_others).
extern std::atomic<int> g_active_workers;

struct Start {
  GuestRegs regs;
  uint32_t port = 0;
  uint64_t port_key = 0;
  uint32_t kevent_flags = 0;  // workqueue start: registers are built on the new thread
  Worker* worker = nullptr;
  uint32_t sigmask = 0;       // creator's Darwin signal mask (ordinary pthreads)
  sem_t* ready = nullptr;     // only bsdthread_create waits for a live thread port
  bool suspended = false;     // PTHREAD_START_SUSPENDED: held until thread_resume
  uint32_t initial_policy_state = 0;
};

bool park_until_request(Worker* w);
bool wq_start_regs(Worker* w, uint32_t flags, GuestRegs* r);
void sync_worker_port(ThreadHost* th, Worker* w);

cider::arch::x86_64::threads::GuestThreadEntry entry_from_guest_regs(const GuestRegs& r) {
  cider::arch::x86_64::threads::GuestThreadEntry e{};
  e.rdi = r.x[0];
  e.rsi = r.x[1];
  e.rdx = r.x[2];
  e.rcx = r.x[3];
  e.r8 = r.x[4];
  e.r9 = r.x[5];
  e.rsp = r.sp;
  e.rip = r.pc;
  e.rflags = 0x202;
  e.gs_base = r.gs_base;
  return e;
}

void publish_tsd_port(const GuestRegs& r, uint32_t port) {
  if (!r.gs_base) return;
  const uint64_t addr = r.gs_base + g_reg.mach_thread_self_offset;
  if (!addr) return;
  // Checked 32-bit store (K2 guest_memory.S) recovers on a bad guest TSD slot.
  (void)idroid_guest_store32(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), port);
}

// Enter guest code on this host thread through the A1 thread_entry (the Darwin
// bsdthread_create/workqueue ABI: rsp % 16 == 0 at the thread-start stub), with
// the SUD selector held at BLOCK for exactly the duration of the guest invocation so
// that every guest syscall traps to the per-thread dispatcher installed by
// cider_host_thread_sud_begin(). This is the x86_64 port of enter_guest_thread()
// plus the SUD bracket; the guest %gs TSD rebind happens first with the selector
// ALLOW (it may issue a host arch_prctl and must never be intercepted itself).
// When `sud_armed` is false (standalone K6 test with no dispatch bridge) this is
// behaviourally identical to enter_guest_thread().
bool enter_guest_thread_dispatch(const cider::arch::x86_64::threads::GuestThreadEntry& entry,
                                 bool sud_armed, uint64_t* saved_host_gs, int* host_errno) {
  namespace entry_ns = cider::arch::x86_64::entry;
  if (saved_host_gs != nullptr) *saved_host_gs = 0;
  if (host_errno != nullptr) *host_errno = 0;

  uint64_t saved_gs = 0;
  int err = 0;
  if (!cider::arch::x86_64::tsd::read_gs_base(saved_gs, &err)) {
    if (host_errno != nullptr) *host_errno = err;
    return false;
  }
  if (entry.gs_base != 0 && !cider::arch::x86_64::tsd::write_gs_base(entry.gs_base, &err)) {
    if (host_errno != nullptr) *host_errno = err;
    return false;
  }

  cider::api::EnterRequest req{};
  req.contract_version = cider::api::kExecContractVersion;
  req.arch_slice = cider::api::ArchSlice::x86_64;
  req.flags = cider::api::kEnterFlagNone;
  req.entry_rip = entry.rip;
  req.stack_pointer = entry.rsp;
  req.status_flags = entry.rflags ? entry.rflags : 0x202;
  req.tsd_base = entry.gs_base;
  req.args[0] = entry.rdi;
  req.args[1] = entry.rsi;
  req.args[2] = entry.rdx;
  req.args[3] = entry.rcx;
  req.args[4] = entry.r8;
  req.args[5] = entry.r9;

  entry_ns::GuestExit exit{};
  cider::api::ExecError error{};
  // No host syscall may run between selector==BLOCK and the guest's first
  // instruction; the %gs bind above already completed under ALLOW.
  if (sud_armed) cider::sud::set_selector(cider::sud::Selector::block);
  const cider::api::ExecStatus st =
      entry_ns::enter_guest(req, exit, error, entry_ns::EntryMode::thread_entry);
  if (sud_armed) cider::sud::set_selector(cider::sud::Selector::allow);
  if (saved_host_gs != nullptr) *saved_host_gs = saved_gs;
  if (st != cider::api::ExecStatus::ok) {
    if (host_errno != nullptr) *host_errno = error.host_errno;
    (void)cider::arch::x86_64::tsd::write_gs_base(saved_gs, nullptr);
    return false;
  }
  return true;
}

void* host_thread_main(void* arg) {
  Start s = *static_cast<Start*>(arg);
  delete static_cast<Start*>(arg);
  ThreadHost* th = thread_prepare();
  guest_signals_set_mask(th, s.worker ? kWorkerSigmask : s.sigmask);
  th->thread_port_key = s.port_key;
  __atomic_store_n(&th->thread_port, s.port, __ATOMIC_RELEASE);
  ILOG(kTrap, "  thread port %#x is host tid %d", s.port, th->host_tid);
  // A thread made by a background worker has its niceness: a plain thread starts at the
  // process's own (a worker's is set as it takes its work).
  if (!s.worker) {
    th->qos_policy_state = s.initial_policy_state;
    set_nice_delta(qos_nice::effective_nice_delta(s.initial_policy_state));
  }
  if (s.worker) {
    t_worker = s.worker;
    g_active_workers.fetch_add(1, std::memory_order_acq_rel);
    // A new workqueue thread: build its upcall here, where waiting is allowed.
    bool first = true;
    bool drained = false;
    while (!wq_start_regs(s.worker, s.kevent_flags, &s.regs)) {
      if (!park_until_request(s.worker)) {
        drained = true;  // exec is draining the old generation: never run guest code
        break;
      }
      sync_worker_port(th, s.worker);
      first = false;
      s.kevent_flags = 0;
    }
    (void)first;
    if (drained) {
      t_worker = nullptr;
      g_active_workers.fetch_sub(1, std::memory_order_acq_rel);
      thread_retire();
      pthread_exit(nullptr);
    }
  }
  th->tsd = s.regs.gs_base;
  // XNU writes the thread's port into its TSD slot along with the TSD base.
  publish_tsd_port(s.regs, th->thread_port);
  // pthread_create_suspended_np: the creator sets the thread up and thread_resume's it. The
  // count is up before the creator learns of the thread, so its thread_resume finds it. A thread
  // the live table has no room for cannot be found, so it could never be resumed: it starts at
  // once (as every thread did before), rather than wait for ever.
  const bool hold = s.suspended && thread_registered(th);
  if (hold) {
    __atomic_store_n(&th->unstarted, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&th->suspend_count, 1, __ATOMIC_SEQ_CST);
  }
  if (s.ready) sem_post(s.ready);
  for (int32_t c; hold && (c = __atomic_load_n(&th->suspend_count, __ATOMIC_SEQ_CST)) > 0;)
    futex(&th->suspend_count, FUTEX_WAIT_PRIVATE, c);
  if (hold) {
    while (__atomic_exchange_n(&th->startup_lock, 1, __ATOMIC_ACQUIRE)) sched_yield();
    __atomic_store_n(&th->unstarted, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&th->startup_lock, 0, __ATOMIC_RELEASE);
  }
  wait_task_hold();
  // Arm per-thread syscall-user-dispatch with the guest dispatcher before running
  // guest code, so this thread's guest syscalls (bsdthread_terminate included) are
  // routed to the ikernel instead of executing as raw Linux syscalls. The stub in
  // the standalone K6 test returns 0 (no SUD) and leaves upcalls unchanged.
  const bool sud_armed = cider_host_thread_sud_begin() != 0;
  uint64_t saved_host_gs = 0;
  int err = 0;
  const auto entry = entry_from_guest_regs(s.regs);
  if (!enter_guest_thread_dispatch(entry, sud_armed, &saved_host_gs, &err)) {
    logf("ikernel: thread port %#x entry failed (errno %d)", s.port, err);
    (void)cider::arch::x86_64::tsd::restore_host_gs(saved_host_gs);
    if (s.worker) g_active_workers.fetch_sub(1, std::memory_order_acq_rel);
    thread_retire();
    pthread_exit(nullptr);
  }
  // Guest code returned to the A1 return stub: restore the host GS base and end the host
  // thread. (In production _pthread_start/_pthread_wqthread terminate via bsdthread_terminate
  // or park inside workq_kernreturn and never reach here.)
  (void)cider::arch::x86_64::tsd::restore_host_gs(saved_host_gs);
  if (s.worker) g_active_workers.fetch_sub(1, std::memory_order_acq_rel);
  t_worker = nullptr;
  thread_retire();
  pthread_exit(nullptr);
}

// ---- workqueue ------------------------------------------------------------------

constexpr uint64_t kWqStackSize = 512 * 1024;
constexpr uint64_t kPthreadTOffset = 12 * 1024;

struct Request {
  uint32_t upcall_flags;  // priority and overcommit bits; KEVENT for event delivery
  uint64_t wl_id = 0;     // WORKLOOP: the workloop to serve
};
constexpr uint32_t kFlagWorkloop = 0x00400000;  // WQ_FLAG_THREAD_WORKLOOP
constexpr uint32_t kFlagKevent = 0x00080000;
constexpr uint32_t kFlagManager = 0x00100000;  // WQ_FLAG_THREAD_EVENT_MANAGER
constexpr uint64_t kKeventListLen = 16, kKevSize = 72, kKeventDataSize = 32 * 1024;
std::atomic<bool> g_kevent_requested[2];  // [0] normal, [1] manager
std::atomic<bool> g_manager_busy{false};  // one event manager thread at a time
// Set by the ARM64 runtime: the guest runs its own thread service, so Cider's
// x86 host workqueue workers must not be spawned.
std::atomic<bool> g_host_workqueue_suspended{false};
// Use the current task's shared notification word once IPC is initialized.
// Never cache a parent's word across become_task() in a forked child.
std::atomic<uint32_t> g_workqueue_seq{0};
static_assert(std::atomic<uint32_t>::is_always_lock_free &&
              sizeof(g_workqueue_seq) == sizeof(uint32_t));
thread_local bool t_collecting = false;

std::atomic<uint32_t>* wake_word() noexcept {
  auto* task = ipc::translated_wake();
  return task ? &task->word : &g_workqueue_seq;
}

void notify_workqueue() {
  // Collection may itself re-request service. Never wake ourselves in a
  // tight loop. A producer on another thread still advances the sequence.
  if (t_collecting) return;
  auto* word = wake_word();
  if (word->fetch_add(ipc::TranslatedWake::work, std::memory_order_release) &
      ipc::TranslatedWake::armed) {
    const int saved = errno;
    futex(word, word == &g_workqueue_seq ? FUTEX_WAKE_PRIVATE : FUTEX_WAKE, 1);
    errno = saved;
  }
}

std::atomic<uint64_t> g_workers_started{0};
std::atomic<uint64_t> g_worker_start_failures{0};
bool g_pending_exec = false;  // kill_others() ran; reset_after_fork() clears the old TSD

// --- Old-generation worker drain (POSIX_SPAWN_SETEXEC / execve) ---------------
// kill_others() stops accepting new workqueue requests and retires the old
// image's worker threads before the new image reuses the process. New work is
// refused so a request of the new image can never wake an idle worker whose
// guest stack the exec is about to unmap (the xpcproxy -> park_worker fault in
// the reference notes). g_active_workers counts live worker host threads.
std::atomic<bool> g_wq_draining{false};
std::atomic<int> g_active_workers{0};
std::atomic<uint32_t> g_kill_timeout_ms{2000};
std::atomic<uint64_t> g_last_kill_stopped{0};
std::atomic<int> g_last_kill_active{0};
std::atomic<bool> g_last_kill_timed_out{false};

struct Worker {
  uint64_t stack_base = 0;  // guard page at stack_base
  uint64_t map_size = 0;    // mapping length (for the create-failure rollback)
  uint32_t port = 0;
  uint64_t port_key = 0;
  std::atomic<int> wake{0};
  Request req{};
  Worker* next_idle = nullptr;
  uint64_t serving_wl = 0;
  bool constrained = false;  // counted in g_constrained while it runs its request
  bool blocked = false;      // temporarily outside g_active_constrained while in BlockingGuard
};

// Collects idle workers to wake after releasing g_wq_lock so SYS_futex(FUTEX_WAKE)
// never runs while holding g_wq_lock and never races with returning workers trying
// to lock it (the "out-of-lock wake" of the upstream 10075dd concurrency change).
struct WakeBatch {
  Worker* workers[64];
  int count = 0;

  static void wake_one(Worker* w) {
    w->wake.store(1, std::memory_order_release);
    futex(&w->wake, FUTEX_WAKE_PRIVATE, 1);
  }

  void push(Worker* w) {
    if (count < 64) workers[count++] = w;
    else wake_one(w);
  }

  void flush() {
    for (int i = 0; i < count; ++i) wake_one(workers[i]);
    count = 0;
  }
};

Lock g_wq_lock;
Worker* g_idle = nullptr;
constexpr int kMaxWorkers = 4096;
int g_nworkers = 0;

// XNU's admission: constrained requests (neither overcommit nor event delivery) run on
// at most wq_max_constrained_threads (WORKQUEUE_MAXTHREADS / 8) threads, blocked ones
// included; the rest wait until one of those threads returns. Without the bound a work
// item that keeps re-queueing itself while others block starts a thread each time.
constexpr int kMaxConstrained = 64;
constexpr int kMaxThreads = 512;  // WORKQUEUE_MAXTHREADS
int g_constrained = 0;
std::atomic<int> g_active_constrained{0};  // runnable constrained workers (excludes BlockingGuard)
constexpr int kMaxPending = 1024;
Request g_pending[kMaxPending];
int g_npending = 0;

// XNU's admission: constrained requests run on at most kMaxConstrained threads
// (blocked ones included) and at most ncpu runnable at once (wq_thactive_count);
// a worker parked in BlockingGuard releases its runnable slot so queued work still
// runs without spawning dozens of runnable workers during dispatch_apply bursts.
int max_active_constrained() {
  int cap = g_max_active_constrained_override > 0 ? g_max_active_constrained_override
                                                  : cpu_topo::info().total;
  if (cap < 2) cap = 2;
  if (cap > kMaxConstrained) cap = kMaxConstrained;
  return cap;
}

bool is_constrained(const Request& rq) {
  return !(rq.upcall_flags & (0x00010000 /*OVERCOMMIT*/ | kFlagKevent | kFlagWorkloop | kFlagManager));
}

uint32_t upcall_from_priority(uint64_t pp) {
  uint32_t qos_bits = static_cast<uint32_t>((pp >> 8) & 0x3fff);
  uint32_t qos = qos_bits ? static_cast<uint32_t>(__builtin_ctz(qos_bits)) + 1 : 4;  // default
  uint32_t f = 0x00040000 /*NEWSPI*/ | 0x00004000 /*PRIO_QOS*/ | (qos & 0xfff);
  if (pp & 0x80000000ull) f |= 0x00010000;  // OVERCOMMIT
  // The cooperative pool (Swift concurrency): the worker must come up marked as such,
  // or libdispatch drains the ordinary root queue of that QoS and the tasks never run.
  if (pp & 0x08000000ull) f |= 0x01000000;  // _PTHREAD_PRIORITY_COOPERATIVE_FLAG -> WQ_FLAG_THREAD_COOPERATIVE
  return f;
}

// Registers for entering _pthread_wqthread on a worker's stack. For a KEVENT upcall the
// events go below the pthread_t, their message data below them (xnu's layout), and
// `changes` (from THREAD_KEVENT_RETURN) are applied first. Returns false when a KEVENT
// upcall finds nothing to deliver.
bool wq_regs(const Worker& w, uint32_t flags, bool reuse, GuestRegs* out, uint64_t changes = 0,
             int nchanges = 0) {
  uint64_t self = w.stack_base + kWqStackSize + vm::kPage + kPthreadTOffset;
  GuestRegs r{};
  r.pc = g_reg.wqthread;
  r.x[0] = self;
  r.x[1] = w.port;
  r.x[2] = w.stack_base + vm::kPage;  // stack bottom (above the guard)
  r.x[3] = 0;
  r.x[5] = 0;
  r.sp = self & ~15ull;
  if (flags & kFlagWorkloop) {
    uint64_t list = self - kKeventListLen * kKevSize;
    uint64_t data = list - kKeventDataSize - 16;
    uint64_t left = 0;
    uint64_t id = w.serving_wl ? w.serving_wl : w.req.wl_id;
    int n = kevent::workloop_collect(id, changes, nchanges, list, data, kKeventDataSize, &left,
                                     reuse && w.serving_wl == id, w.port);
    if (n <= 0) {
      const_cast<Worker&>(w).serving_wl = 0;
      return false;
    }
    const_cast<Worker&>(w).serving_wl = id;
    r.x[3] = list;
    r.x[5] = static_cast<uint64_t>(n);
    r.sp = (data + left) & ~15ull;
  } else if (flags & kFlagKevent) {
    bool manager = flags & kFlagManager;
    uint64_t list = self - kKeventListLen * kKevSize;
    uint64_t data = list - kKeventDataSize;
    uint64_t left = 0;
    int n;
    if (manager) {
      // The event manager is exclusive: the thread that holds it (serving_wl == ~0)
      // keeps it until a collection finds nothing; others deliver nothing.
      if (w.serving_wl != ~0ull) {
        bool expected = false;
        if (!g_manager_busy.compare_exchange_strong(expected, true)) {
          // The busy manager rescans when it finishes; this request is spent (left set,
          // it would swallow every later manager request).
          g_kevent_requested[1].store(false);
          return false;
        }
      }
      const_cast<Worker&>(w).serving_wl = ~0ull;  // marks the manager thread
      g_kevent_requested[1].store(false);
      n = kevent::workq_collect(changes, nchanges, list, data, kKeventDataSize, &left, true);
      if (n <= 0) {
        const_cast<Worker&>(w).serving_wl = 0;
        g_manager_busy.store(false);
        if (kevent::workq_pending(true)) kevent_request(true);
        return false;
      }
    } else {
      g_kevent_requested[0].store(false);
      bool pending = false;
      n = kevent::workq_collect(changes, nchanges, list, data, kKeventDataSize, &left, false,
                                &pending);
      if (pending) kevent_request(false);
      if (n <= 0) return false;
    }
    r.x[3] = list;
    r.x[5] = static_cast<uint64_t>(n);
    r.sp = (data + left) & ~15ull;
  } else if (nchanges) {
    kevent::workq_apply(changes, nchanges);
  }
  r.x[4] = flags | 0x00200000 /*TSD_BASE_SET*/ | (reuse ? 0x00020000 /*REUSE*/ : 0);
  r.gs_base = self + g_reg.tsd_offset;
  *out = r;
  // (On the worker's own thread: its start, or its return for more work.) The manager
  // thread carries no QoS: the process's own niceness.
  qos_nice_apply((flags & 0x00004000 /*PRIO_QOS*/) ? (flags & 0xfff) : 0);
  return true;
}

Worker* new_worker() {
  uint64_t size = kWqStackSize + vm::kPage + kPthreadTOffset + g_reg.pthread_size;
  uint64_t base = 0x170000000ull;
  if (g_nworkers >= kMaxWorkers) return nullptr;
  if (vm::map_anon(&base, size, 0, 1 /*ANYWHERE*/, 3) != 0) return nullptr;
  vm::protect(base, vm::kPage, 0);  // guard
  auto* w = new Worker{};
  w->stack_base = base;
  w->map_size = size;
  w->port = ipc::kobject_port(mig::Kobj::kThread, 0);
  w->port_key = ipc::kobject_key(w->port, mig::Kobj::kThread);
  ++g_nworkers;
  return w;
}

// Called with g_wq_lock held: hands the request to an idle worker (queued into
// `batch` to wake after unlock) or starts a new worker thread.
void start_worker(const Request& rq, WakeBatch* batch) {
  const auto discard_request = [&] {
    // A worker normally clears this latch on collection. If this request
    // will never reach a worker, release it here so a new wake can retry.
    const uint32_t flags = rq.upcall_flags;
    if ((flags & (kFlagKevent | kFlagWorkloop)) == kFlagKevent)
      g_kevent_requested[(flags & kFlagManager) != 0].store(false);
  };
  if (g_host_workqueue_suspended.load(std::memory_order_acquire)) {
    ILOG(kTrap, "ikernel: workqueue: request refused while host workqueue suspended");
    return discard_request();
  }
  if (g_wq_draining.load(std::memory_order_acquire)) {
    // kill_others() is retiring the old image: a request of the new image must
    // not wake an idle worker whose guest stack the exec is about to unmap.
    logf("ikernel: workqueue: request refused during exec drain");
    return discard_request();
  }
  const bool constrained = is_constrained(rq);
  const int max_act = max_active_constrained();
  if (constrained && (g_constrained >= kMaxConstrained ||
                      g_active_constrained.load(std::memory_order_seq_cst) >= max_act)) {
    if (g_npending < kMaxPending) {
      g_pending[g_npending++] = rq;
      // Dekker re-check against BlockingGuard's lock-free decrement of g_active_constrained.
      if (g_constrained < kMaxConstrained &&
          g_active_constrained.load(std::memory_order_seq_cst) < max_act) {
        --g_npending;
      } else {
        return;
      }
    } else {
      logf("ikernel: workqueue: constrained request dropped (queue full)");
      return discard_request();
    }
  }
  if (!g_idle && g_nworkers - (g_idle ? 1 : 0) >= kMaxThreads) {
    if (g_npending < kMaxPending) g_pending[g_npending++] = rq;
    else discard_request();
    return;
  }
  if (constrained) {
    ++g_constrained;
    g_active_constrained.fetch_add(1, std::memory_order_seq_cst);
  }
  if (Worker* w = g_idle) {
    g_idle = w->next_idle;
    w->constrained = constrained;
    w->blocked = false;
    w->req = rq;
    batch->push(w);
    return;
  }
  Worker* w = new_worker();
  if (!w) {
    if (constrained) {
      --g_constrained;
      g_active_constrained.fetch_sub(1, std::memory_order_seq_cst);
    }
    g_worker_start_failures.fetch_add(1, std::memory_order_relaxed);
    logf("ikernel: workqueue: no worker available");
    return discard_request();
  }
  const uint32_t init_port = w->port;
  auto* s = new Start{};
  s->port = init_port;
  s->port_key = w->port_key;
  s->kevent_flags = rq.upcall_flags;
  s->worker = w;
  w->constrained = constrained;
  w->blocked = false;
  w->req = rq;
  pthread_attr_t attr;
  init_host_thread_attr(&attr, 64 * 1024);
  pthread_t t;
  int create_err = 0;
  if (g_fail_worker_create_count > 0) {
    --g_fail_worker_create_count;
    create_err = EAGAIN;
  } else {
    create_err = create_host_thread(&t, &attr, host_thread_main, s);
  }
  if (create_err != 0) {
    // Roll back everything new_worker() set up so a failed start leaves no
    // half-live worker (stack, kobject port, slot) behind.
    delete s;
    if (constrained) {
      --g_constrained;
      g_active_constrained.fetch_sub(1, std::memory_order_seq_cst);
    }
    ipc::kobject_destroy(w->port);
    ipc::port_deallocate(w->port);
    vm::deallocate(w->stack_base, w->map_size);
    --g_nworkers;
    delete w;
    g_worker_start_failures.fetch_add(1, std::memory_order_relaxed);
    logf("ikernel: workqueue: thread failed");
    discard_request();
  } else {
    g_workers_started.fetch_add(1, std::memory_order_relaxed);
  }
  pthread_attr_destroy(&attr);
  ILOG(kTrap, "  workq: new worker port %#x flags %#x", init_port, rq.upcall_flags);
}

// Ensures a workqueue worker still carries a live send right to its thread kobject and keeps
// w->port (and any active workloop servicer/owner record) synchronized with th->thread_port
// if the guest dropped its send right or M_thread_self_trap restored a new port name.
void sync_worker_port(ThreadHost* th, Worker* w) {
  uint32_t old_port = w->port;
  uint32_t cur = th->thread_port;
  uint64_t cur_key = cur ? ipc::kobject_key(cur, mig::Kobj::kThread) : 0;
  if (!w->port_key || cur_key != w->port_key) {
    cur = ipc::kobject_copyout_send(w->port_key, mig::Kobj::kThread);
    if (!cur) {
      if (cur_key && cur_key == th->thread_port_key) {
        cur = th->thread_port;
        w->port_key = cur_key;
      } else {
        cur = ipc::kobject_port(mig::Kobj::kThread, 0);
        w->port_key = ipc::kobject_key(cur, mig::Kobj::kThread);
      }
    }
    th->thread_port_key = w->port_key;
    __atomic_store_n(&th->thread_port, cur, __ATOMIC_RELEASE);
  }
  if (old_port != cur) {
    if (w->serving_wl && w->serving_wl != ~0ull)
      kevent::workloop_rebind_thread(w->serving_wl, old_port, cur);
    w->port = cur;
  }
}

// Blocks until start_worker hands this worker a request (w->req). Returns false
// when the queue is draining for exec (kill_others): the caller must retire the
// worker without ever running guest code again.
bool park_until_request(Worker* w) {
  t_constrained_worker = false;
  for (;;) {
    {
      Hold h(g_wq_lock);
      if (w->constrained) {
        --g_constrained;
        if (!w->blocked) g_active_constrained.fetch_sub(1, std::memory_order_seq_cst);
        w->constrained = false;
        w->blocked = false;
      }
      if (g_wq_draining.load(std::memory_order_acquire)) return false;
      const int max_act = max_active_constrained();
      // A waiting request this thread may run: take it instead of parking.
      for (int i = 0; i < g_npending; ++i) {
        bool c = is_constrained(g_pending[i]);
        if (c && (g_constrained >= kMaxConstrained ||
                  g_active_constrained.load(std::memory_order_seq_cst) >= max_act))
          continue;
        w->req = g_pending[i];
        for (int k = i + 1; k < g_npending; ++k) g_pending[k - 1] = g_pending[k];
        --g_npending;
        if (c) {
          ++g_constrained;
          g_active_constrained.fetch_add(1, std::memory_order_seq_cst);
        }
        w->constrained = c;
        w->blocked = false;
        t_constrained_worker = c;
        return true;
      }
      w->wake.store(0, std::memory_order_relaxed);
      w->next_idle = g_idle;
      g_idle = w;
    }
    while (w->wake.load(std::memory_order_acquire) == 0 &&
           !g_wq_draining.load(std::memory_order_acquire))
      futex(&w->wake, FUTEX_WAIT_PRIVATE, 0);
    if (g_wq_draining.load(std::memory_order_acquire)) {
      Hold h(g_wq_lock);
      if (w->constrained) {
        --g_constrained;
        if (!w->blocked) g_active_constrained.fetch_sub(1, std::memory_order_seq_cst);
        w->constrained = false;
        w->blocked = false;
      }
      Worker** pp = &g_idle;
      while (*pp != nullptr && *pp != w) pp = &(*pp)->next_idle;
      if (*pp == w) *pp = w->next_idle;
      w->next_idle = nullptr;
      return false;
    }
    if (w->wake.load(std::memory_order_acquire) != 0) {
      t_constrained_worker = w->constrained;
      return true;
    }
  }
}

// Blocks a worker that was parked inside a guest syscall (park_worker, running
// on the SUD alt stack) so it never resumes on a stack the exec is unmapping.
// kill_others() times out on such a worker rather than risk unmapping under it.
[[noreturn]] void park_forever() {
  for (;;) {
    struct timespec ts = {1, 0};
    nanosleep(&ts, nullptr);
  }
}

// A constrained worker blocks on a host wait: release its runnable slot and let a
// queued constrained request fill it ("yield the slot"), then wake out of lock.
void wake_pending_after_block() {
  const int saved_errno = errno;
  WakeBatch batch;
  {
    Hold h(g_wq_lock);
    const int max_act = max_active_constrained();
    if (!g_idle && g_nworkers - (g_idle ? 1 : 0) >= kMaxThreads) {
      errno = saved_errno;
      return;
    }
    for (int i = 0; i < g_npending; ++i) {
      bool c = is_constrained(g_pending[i]);
      if (c && (g_constrained >= kMaxConstrained ||
                g_active_constrained.load(std::memory_order_seq_cst) >= max_act))
        continue;
      Request rq = g_pending[i];
      for (int k = i + 1; k < g_npending; ++k) g_pending[k - 1] = g_pending[k];
      --g_npending;
      start_worker(rq, &batch);
      break;
    }
  }
  batch.flush();
  errno = saved_errno;
}

void blocking_enter_impl(bool* active) {
  Worker* w = t_worker;
  if (!w || !w->constrained || w->blocked) return;
  w->blocked = true;
  *active = true;
  g_active_constrained.fetch_sub(1, std::memory_order_seq_cst);
  // Let queued constrained work fill the freed runnable slot (locks internally,
  // cheap no-op when nothing is pending).
  wake_pending_after_block();
}

void blocking_leave_impl(bool active) {
  if (!active) return;
  Worker* w = t_worker;
  if (!w || !w->blocked) return;
  w->blocked = false;
  if (w->constrained) g_active_constrained.fetch_add(1, std::memory_order_seq_cst);
}

struct BlockingHookInit {
  BlockingHookInit() {
    g_blocking_enter = blocking_enter_impl;
    g_blocking_leave = blocking_leave_impl;
  }
} g_blocking_hook_init;

bool wq_start_regs(Worker* w, uint32_t flags, GuestRegs* r) {
  t_constrained_worker = w->constrained;
  if (!flags) flags = w->req.upcall_flags;
  return wq_regs(*w, flags, false, r);
}

// Rewrites the saved x86_64 guest context to enter _pthread_wqthread again with
// the new upcall registers (upstream restart()). On x86_64 the six SysV
// argument registers are loaded from GuestRegs::x[0..5] and %gs is bound to
// the guest TSD base.
void restart(trap::Ctx& c, const GuestRegs& r) {
  if (c.uc != nullptr) {
    const auto entry = entry_from_guest_regs(r);
    (void)cider::arch::x86_64::threads::apply_entry_to_ucontext(*c.uc, entry);
  }
  if (c.th != nullptr) {
    c.th->tsd = r.gs_base;
    publish_tsd_port(r, c.th->thread_port);
  }
  if (r.gs_base != 0) (void)cider::arch::x86_64::tsd::write_gs_base(r.gs_base);
}

// WQOPS_THREAD_RETURN / THREAD_KEVENT_RETURN: apply returned changes, deliver more
// events at once if there are some, else park until a request arrives and restart
// _pthread_wqthread with REUSE by rewriting the saved context. Returns false when
// called from a non-workqueue thread (or a forked child whose worker table was reset).
bool park_worker(trap::Ctx& c, uint64_t changes, int nchanges, bool kevent_thread, bool workloop,
                 GuestRegs* restarted) {
  Worker* w = t_worker;
  if (!w || !c.th) return false;
  sync_worker_port(c.th, w);
  const uint32_t closed = c.th->guest_sigmask | (kWorkerSigmask & ~g_worker_open_signals.load());
  if (closed != c.th->guest_sigmask) guest_signals_set_mask(c.th, closed);
  ipc::thread_set_voucher_by_key(w->port_key, 0);
  GuestRegs r;
  if (workloop) {
    // Same workloop again if it still has work (its changes applied first).
    if (wq_regs(*w, w->req.upcall_flags | kFlagWorkloop | kFlagKevent, true, &r, changes, nchanges)) {
      restart(c, r);
      if (restarted) *restarted = r;
      return true;
    }
    w->serving_wl = 0;
    while (true) {
      if (!park_until_request(w)) park_forever();
      sync_worker_port(c.th, w);
      if (wq_regs(*w, w->req.upcall_flags, true, &r)) break;
    }
    restart(c, r);
    if (restarted) *restarted = r;
    return true;
  }
  if (kevent_thread && wq_regs(*w, w->req.upcall_flags | kFlagKevent, true, &r, changes, nchanges)) {
    // more events of the same kind: deliver at once
    restart(c, r);
    if (restarted) *restarted = r;
    return true;
  }
  if (!kevent_thread && nchanges) {
    GuestRegs ignored;
    wq_regs(*w, 0, true, &ignored, changes, nchanges);
  }
  while (true) {
    if (!park_until_request(w)) park_forever();
    sync_worker_port(c.th, w);
    if (wq_regs(*w, w->req.upcall_flags, true, &r)) break;
  }
  restart(c, r);
  if (restarted) *restarted = r;
  return true;
}

int64_t now_ms() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

// Under the workqueue lock: wake every idle worker so those parked on the
// pthread-start path observe the drain and exit.
void wake_all_idle() {
  Hold h(g_wq_lock);
  for (Worker* w = g_idle; w != nullptr; w = w->next_idle) {
    w->wake.store(1, std::memory_order_release);
    futex(&w->wake, FUTEX_WAKE_PRIVATE, INT_MAX);
  }
}

}  // namespace

int active_constrained_count() { return g_active_constrained.load(std::memory_order_seq_cst); }

int worker_count() {
  Hold h(g_wq_lock);
  return g_nworkers;
}

void workloop_request(uint64_t id, int32_t qos) {
  // Called with the kevent lock held; one request per idle workloop (it is marked as
  // being served when a thread collects it).
  if (g_host_workqueue_suspended.load(std::memory_order_acquire)) return notify_workqueue();
  uint32_t q = 4;
  uint32_t qos_bits = static_cast<uint32_t>((static_cast<uint32_t>(qos) >> 8) & 0x3fff);
  if (qos_bits) q = static_cast<uint32_t>(__builtin_ctz(qos_bits)) + 1;
  ILOG(kTrap, "  workq: workloop %#llx request qos %u", (unsigned long long)id, q);
  WakeBatch batch;
  {
    Hold h(g_wq_lock);
    Request rq{0x00040000 | 0x00004000 | q | kFlagKevent | kFlagWorkloop, id};
    start_worker(rq, &batch);
  }
  batch.flush();
}

void reset_after_fork() {
  t_worker = nullptr;
  t_collecting = false;
  g_workqueue_seq.store(0, std::memory_order_relaxed);
  // The child's one thread may be a background worker's copy: the process's own niceness.
  t_nice = INT_MIN;
  qos_nice_apply(0);
  new (&g_wq_lock) Lock();
  g_idle = nullptr;
  g_nworkers = 0;
  g_constrained = 0;
  g_active_constrained.store(0, std::memory_order_relaxed);
  g_npending = 0;
  g_kevent_requested[0].store(false);
  g_kevent_requested[1].store(false);
  g_manager_busy.store(false);  // The parent's event manager cannot collect for the child.
  // New generation: accept work again and forget the old image's live-worker count
  // (a forked child, or the exec'd image, owns only this thread).
  g_wq_draining.store(false, std::memory_order_release);
  g_active_workers.store(0, std::memory_order_release);
  threads_retired_reset();
  if (g_pending_exec) {
    // exec: the new image starts with no guest TSD / %gs base (the old image's
    // libpthread state is gone).
    g_pending_exec = false;
    if (ThreadHost* th = current_thread()) {
      th->tsd = 0;
      (void)cider::arch::x86_64::tsd::write_gs_base(0);
    }
  } else {
    // fork: the child's surviving thread keeps its inherited guest TSD; re-assert
    // the %gs base so it matches ThreadHost::tsd.
    if (ThreadHost* th = current_thread(); th != nullptr && th->tsd != 0)
      (void)cider::arch::x86_64::tsd::write_gs_base(th->tsd);
    // Linux does not carry the parent's SUD registration into the child task.
    // Re-arm it here (inside the inherited SIGSYS callback) so guest syscalls
    // in the child continue to dispatch instead of executing as raw Linux
    // syscalls. No-op for threads that were never SUD-prepared.
    (void)cider::sud::rearm_after_fork_child();
  }
}

void kill_others() {
  // exec keeps only the calling thread; the old image's worker threads must not
  // run again (their guest stacks are about to be unmapped by the exec). Stop
  // accepting new workqueue requests, wake and retire the idle workers, and wait
  // (bounded) for the old-generation worker host threads to leave. reset_after_fork
  // follows once this returns.
  t_worker = nullptr;
  t_nice = INT_MIN;
  const bool already_draining = g_wq_draining.exchange(true, std::memory_order_acq_rel);
  g_pending_exec = true;
  if (already_draining) return;

  const int start_active = g_active_workers.load(std::memory_order_acquire);
  wake_all_idle();
  const uint32_t timeout_ms = g_kill_timeout_ms.load(std::memory_order_relaxed);
  const int64_t deadline = now_ms() + static_cast<int64_t>(timeout_ms);
  int remaining = start_active;
  while (start_active > 0) {
    remaining = g_active_workers.load(std::memory_order_acquire);
    if (remaining <= 0) {
      remaining = 0;
      break;
    }
    if (now_ms() >= deadline) break;
    wake_all_idle();
    struct timespec ts = {0, 2 * 1000 * 1000};
    nanosleep(&ts, nullptr);
  }
  const uint64_t stopped =
      start_active > remaining ? static_cast<uint64_t>(start_active - remaining) : 0;
  g_last_kill_stopped.store(stopped, std::memory_order_relaxed);
  g_last_kill_active.store(remaining, std::memory_order_relaxed);
  g_last_kill_timed_out.store(remaining > 0, std::memory_order_relaxed);
  if (remaining > 0)
    ILOG(kMissing, "execve: %d old worker thread(s) did not stop within %u ms", remaining,
         timeout_ms);
  else
    ILOG(kTrap, "execve: retired %llu old worker thread(s)", (unsigned long long)stopped);
  // 重置旧镜像的 workqueue 状态与主线程 guest TSD/%gs，同时保持 g_wq_draining=true，
  // 直到新镜像调用 bsdthread_register() -> threads::registered() 恢复接收请求。
  // 注意：必须在 kill_others() 内清除 g_pending_exec 并重置 %gs，避免 posix_spawn(SETEXEC)
  // 未调用 reset_after_fork() 时将 g_pending_exec=true 泄漏给后续 fork() 子进程，
  // 导致子进程误清 %gs 且跳过 SUD rearm_after_fork_child()。
  {
    Hold h(g_wq_lock);
    g_idle = nullptr;
    g_nworkers = 0;
    g_constrained = 0;
    g_active_constrained.store(0, std::memory_order_relaxed);
    g_npending = 0;
    g_kevent_requested[0].store(false);
    g_kevent_requested[1].store(false);
    g_manager_busy.store(false);
  }
  g_active_workers.store(0, std::memory_order_release);
  threads_retired_reset();
  g_pending_exec = false;
  if (ThreadHost* th = current_thread()) {
    th->tsd = 0;
    (void)cider::arch::x86_64::tsd::write_gs_base(0);
  }
}

void kevent_request(bool manager) {
  if (g_host_workqueue_suspended.load(std::memory_order_acquire)) return notify_workqueue();
  if (manager && g_manager_busy.load()) return;  // the busy manager collects on return
  bool expected = false;
  if (!g_kevent_requested[manager].compare_exchange_strong(expected, true)) return;
  ILOG(kTrap, "  workq: kevent request%s", manager ? " (manager)" : "");
  WakeBatch batch;
  {
    Hold h(g_wq_lock);
    // The manager thread carries no QoS; a kevent thread runs at default QoS (4).
    Request rq{};
    rq.upcall_flags = manager ? (0x00040000 | kFlagKevent | kFlagManager)
                              : (0x00040000 | 0x00004000 | 4 | kFlagKevent);
    start_worker(rq, &batch);
  }
  batch.flush();
}

int allow_worker_signals(uint32_t mask) {
  if (mask & ~kWorkerSigmask) return darwin::EINVAL_;
  g_worker_open_signals.fetch_or(mask);
  return 0;
}

void registered() {
  Hold h(g_wq_lock);
  g_wq_draining.store(false, std::memory_order_release);
}

void qos_nice_set_self(qos_nice::SetSelfAction act) { (void)act; }

void qos_nice_reset_self(uint32_t initial_qos) {
  if (auto* th = current_thread())
    th->qos_policy_state = qos_nice::pack_state(initial_qos, false, false);
  qos_nice_apply(initial_qos);
}

bool qos_nice_apply_policy(uint32_t port, qos_nice::PolicyAction act) {
  (void)act;
  return thread_with_port(port, [](ThreadHost*, void*) {}, nullptr);
}

int spawn_state(const GuestState& st, uint32_t port) {
  GuestRegs r{};
  for (int i = 0; i < 8; ++i) r.x[i] = st.x[i];
  r.sp = st.sp;
  r.pc = st.pc;
  return spawn(r, port, false, 0);
}

int spawn(const GuestRegs& r, uint32_t port, bool suspended, uint32_t initial_policy_state) {
  sem_t ready;
  if (sem_init(&ready, 0, 0)) return errno;
  auto* s = new Start{};
  s->regs = r;
  s->port = port;
  s->port_key = ipc::kobject_key(port, mig::Kobj::kThread);
  s->ready = &ready;
  s->suspended = suspended;
  s->initial_policy_state = initial_policy_state;
  if (ThreadHost* cur = current_thread()) s->sigmask = cur->guest_sigmask;
  pthread_attr_t attr;
  init_host_thread_attr(&attr, 64 * 1024);
  pthread_t t;
  int err = create_host_thread(&t, &attr, host_thread_main, s);
  pthread_attr_destroy(&attr);
  if (err) {
    delete s;
  } else {
    // A decoder may query the port as soon as pthread_create returns. The host pthread
    // existing is not enough: thread_prepare must have registered it and the child must
    // have published both its port and the TSD slot pthread_join reads.
    while (sem_wait(&ready))
      if (errno != EINTR) fatal("waiting for guest thread");
  }
  sem_destroy(&ready);
  return err;
}

// bsdthread_register(thread_start, wqthread, pthread_size, data, data_size, ...)
trap::Sys bsdthread_register(trap::Ctx& c, const uint64_t* a) {
  (void)c;
  g_reg.thread_start = a[0];
  g_reg.wqthread = a[1];
  g_reg.pthread_size = a[2];
  g_reg.dispatchqueue_offset = a[5];
  if (a[3] && a[4] >= 16 && vm::range_in_guest(a[3], 16)) {
    const void* p = reinterpret_cast<const void*>(static_cast<uintptr_t>(a[3] + 8));
    memcpy(&g_reg.dispatchqueue_offset, p, 8);
  }
  set_dispatchqueue_offset(g_reg.dispatchqueue_offset);
  if (a[3] && a[4] >= 56 && vm::range_in_guest(a[3], 56)) {
    const uint8_t* data = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(a[3]));
    memcpy(&g_reg.tsd_offset, data + 24, 4);
    memcpy(&g_reg.mach_thread_self_offset, data + 32, 4);
    // main_qos: the main thread's QoS as a pthread priority. A thread without one is
    // given the legacy class when it registers (qos_class_main() is then
    // QOS_CLASS_DEFAULT, never unspecified).
    uint64_t main_qos = (1ull << (8 + 4 - 1)) | 0xffull;
    uint64_t hint = 0x16f000000ull;
    memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(a[3] + 16)), &main_qos, 8);
    memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(a[3] + 40)), &hint, 8);
    uint32_t policy = 0x100u;  // ulock-based mutexes, first-fit
    memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(a[3] + 48)), &policy, 4);
  }
  // FINEPRIO | BSDTHREADCTL | SETSELF | QOS_MAINTENANCE | DISPATCHFUNC | KEVENT |
  // QOS_DEFAULT | WORKLOOP
  return trap::Sys::ok(0x400000DF);
}

// bsdthread_create(func, func_arg, stack, pthread, flags)
trap::Sys bsdthread_create(trap::Ctx& c, const uint64_t* a) {
  (void)c;
  namespace ps = cider::upstream::pthread_start;
  const ps::Flags flags{static_cast<uint32_t>(a[4])};
  if (!flags.custom()) return trap::Sys::fail(darwin::EINVAL_);
  const bool suspended = flags.suspended();
  uint32_t port = ipc::kobject_port(mig::Kobj::kThread, 0);
  GuestRegs r{};
  r.pc = g_reg.thread_start;
  const auto entry = ps::arguments(a[3], port, a[0], a[1], a[2], flags);
  for (size_t i = 0; i < entry.size(); ++i) r.x[i] = entry[i];
  r.sp = a[2];
  r.gs_base = a[3] + g_reg.tsd_offset;
  ILOG(kTrap, "  bsdthread_create: port %#x pthread %#llx flags %#x", port,
       (unsigned long long)a[3], flags.upcall());
  if (int err = spawn(r, port, suspended, qos_nice::decode_bsdthread_create_state(a[4]))) {
    ipc::kobject_destroy(port);
    ipc::port_deallocate(port);
    return trap::Sys::fail(darwin::err(err));
  }
  return trap::Sys::ok(a[3]);
}

// bsdthread_terminate(stackaddr, size, kthport, sem)
trap::Sys bsdthread_terminate(trap::Ctx&, const uint64_t* a) {
  // The guest terminates the calling thread here. The host teardown below (vm
  // deallocation, semaphore signalling and pthread_exit) issues host syscalls, so
  // run with the SUD selector ALLOW: in production this already holds because the
  // caller entered through the syscall dispatcher, but a direct invocation must
  // not leave those host syscalls trapped. This is the path the guest's
  // __pthread_terminate reaches; when it returns, libpthread aborts with
  // "thread didn't terminate", so this must never fall back to the guest.
  cider::sud::ScopedAllow sud_allow;
  if (a[0] && a[1]) vm::deallocate(a[0], a[1]);
  if (a[3]) ipc::semaphore_signal(static_cast<uint32_t>(a[3]), false);
  // The thread is gone: so is its port, and the right libpthread kept for it (a[2]) is
  // released, as XNU does here.
  if (a[2]) {
    ipc::kobject_destroy(static_cast<uint32_t>(a[2]));
    ipc::port_deallocate(static_cast<uint32_t>(a[2]));
  }
  if (static_cast<pid_t>(syscall(SYS_gettid)) == getpid()) {
    // The main thread (dispatch_main): a host leader that exits turns the process into
    // a zombie in /proc while its threads run on. Park it instead.
    while (true) pause();
  }
  // A worker thread leaving through the guest (a workqueue upcall that ends) must
  // drop its live count so a later kill_others() does not wait on it, and release
  // its runnable constrained slot so queued constrained work can run.
  if (t_worker != nullptr) {
    bool need_wake = false;
    {
      Hold h(g_wq_lock);
      if (t_worker->constrained) {
        --g_constrained;
        if (!t_worker->blocked) g_active_constrained.fetch_sub(1, std::memory_order_seq_cst);
        t_worker->constrained = false;
        t_worker->blocked = false;
        need_wake = true;
      }
      // 正常退出时归还 g_nworkers 名额，避免长跑会话累计创建达到 kMaxThreads(512) 后
      // 即使活跃线程很少、无空闲 worker 时新请求永久排队。
      if (g_nworkers > 0) --g_nworkers;
      if (g_npending > 0) need_wake = true;
    }
    delete t_worker;
    t_constrained_worker = false;
    if (need_wake) wake_pending_after_block();
    g_active_workers.fetch_sub(1, std::memory_order_acq_rel);
  }
  t_worker = nullptr;
  thread_retire();
  pthread_exit(nullptr);
}

namespace {

// BSDTHREAD_CTL_QOS_MAX_PARALLELISM (cmd 0x800) validation matching XNU's
// bsdthread_get_max_parallelism. The mounted kernel's bsd.cpp uses cpu_topo;
// this adapter keeps the same contract without pulling ARM sysfs helpers.
int qos_max_parallelism(uint64_t qos, uint64_t flags) {
  constexpr uint64_t kCountLogical = 0x1;
  constexpr uint64_t kRealtime = 0x2;
  constexpr uint64_t kClusterShared = 0x4;
  if (flags & ~(kCountLogical | kRealtime | kClusterShared)) return -1;
  if (flags & kClusterShared) return -2;
  long ncpu = sysconf(_SC_NPROCESSORS_CONF);
  const int total = ncpu > 0 ? static_cast<int>(ncpu) : 1;
  if (flags & kRealtime) return qos == 0 ? total : -1;
  if (qos < 1 || qos > 6) return -1;
  return total;
}

}  // namespace

// bsdthread_ctl(cmd, arg1, arg2, arg3)
trap::Sys bsdthread_ctl(trap::Ctx& c, const uint64_t* a) {
  (void)c;
  // BSDTHREAD_CTL_QOS_MAX_PARALLELISM (0x800) so pthread_qos_max_parallelism /
  // pthread_time_constraint_max_parallelism and os_workgroup_max_parallel_threads
  // receive non-zero core counts matching XNU.
  if (a[0] == 0x800 /*BSDTHREAD_CTL_QOS_MAX_PARALLELISM*/) {
    if (a[3] != 0) return trap::Sys::fail(darwin::EINVAL_);
    int n = qos_max_parallelism(a[1], a[2]);
    if (n == -2) return trap::Sys::fail(darwin::ENOTSUP_);
    return n < 0 ? trap::Sys::fail(darwin::EINVAL_) : trap::Sys::ok(static_cast<uint64_t>(n));
  }
  return trap::Sys::ok();
}

trap::Sys workq_open(trap::Ctx& c, const uint64_t* a) {
  (void)c;
  (void)a;
  return trap::Sys::ok();
}

// workq_kernreturn(options, item, affinity, prio)
trap::Sys workq_kernreturn(trap::Ctx& c, const uint64_t* a) {
  uint32_t op = static_cast<uint32_t>(a[0]);
  switch (op) {
    case 0x020:  // WQOPS_QUEUE_REQTHREADS(n = a[2], priority = a[3])
    case 0x030: {
      int n = static_cast<int>(a[2]);
      Request rq{};
      rq.upcall_flags = upcall_from_priority(a[3]);
      WakeBatch batch;
      {
        Hold h(g_wq_lock);
        for (int i = 0; i < n; ++i) start_worker(rq, &batch);
      }
      batch.flush();
      return trap::Sys::ok();
    }
    case 0x004: {  // WQOPS_THREAD_RETURN: park; never returns to the caller's old frame
      GuestRegs r{};
      if (!park_worker(c, 0, 0, false, false, &r)) return trap::Sys::fail(darwin::EINVAL_);
      return trap::Sys::ok(0, r.x[2]);
    }
    case 0x100: {  // WQOPS_THREAD_WORKLOOP_RETURN(eventlist, nevents)
      GuestRegs r{};
      if (!park_worker(c, a[1], static_cast<int>(a[2]), false, true, &r))
        return trap::Sys::fail(darwin::EINVAL_);
      return trap::Sys::ok(0, r.x[2]);
    }
    case 0x040: {  // WQOPS_THREAD_KEVENT_RETURN(eventlist, nevents)
      GuestRegs r{};
      if (!park_worker(c, a[1], static_cast<int>(a[2]), true, false, &r))
        return trap::Sys::fail(darwin::EINVAL_);
      return trap::Sys::ok(0, r.x[2]);
    }
    case 0x010:  // QUEUE_NEWSPISUPP
    case 0x080:  // SET_EVENT_MANAGER_PRIORITY
    case 0x400:  // SETUP_DISPATCH
      return trap::Sys::ok();
    case 0x200:  // SHOULD_NARROW
      return trap::Sys::ok(0);
    default:
      ILOG(kMissing, "workq_kernreturn op %#x", op);
      return trap::Sys::fail(darwin::ENOTSUP_);
  }
}

}  // namespace idroid::threads

namespace cider::upstream::threads {

WorkqStats workq_stats() noexcept {
  using namespace idroid::threads;
  using idroid::Hold;
  WorkqStats st{};
  // g_wq_lock is a kernel Lock; take it briefly to read the worker table.
  {
    Hold h(g_wq_lock);
    st.workers = g_nworkers;
    st.constrained = g_constrained;
    st.pending = g_npending;
    for (Worker* w = g_idle; w != nullptr; w = w->next_idle) ++st.idle;
  }
  st.kevent_requested_normal = g_kevent_requested[0].load();
  st.kevent_requested_manager = g_kevent_requested[1].load();
  st.manager_busy = g_manager_busy.load();
  st.workers_started = g_workers_started.load();
  st.worker_start_failures = g_worker_start_failures.load();
  return st;
}

KillStats kill_stats() noexcept {
  using namespace idroid::threads;
  KillStats st{};
  st.draining = g_wq_draining.load(std::memory_order_acquire);
  st.active = g_active_workers.load(std::memory_order_acquire);
  st.last_stopped = g_last_kill_stopped.load(std::memory_order_relaxed);
  st.last_active = g_last_kill_active.load(std::memory_order_relaxed);
  st.timed_out = g_last_kill_timed_out.load(std::memory_order_relaxed);
  return st;
}

void set_kill_timeout_ms(uint32_t ms) noexcept {
  using namespace idroid::threads;
  g_kill_timeout_ms.store(ms == 0 ? 1 : ms, std::memory_order_relaxed);
}

void set_host_workqueue_suspended(bool suspended) noexcept {
  using namespace idroid::threads;
  g_host_workqueue_suspended.store(suspended, std::memory_order_release);
}

WorkqueueWait::WorkqueueWait() noexcept
    : word_(idroid::threads::wake_word()),
      snapshot_(word_->load(std::memory_order_acquire)),
      collecting_(idroid::threads::t_collecting) {
  idroid::threads::t_collecting = true;
}

WorkqueueWait::~WorkqueueWait() {
  idroid::threads::t_collecting = collecting_;
}

int WorkqueueWait::wait_until(const timespec& absolute) const noexcept {
  using namespace idroid::threads;
  using Wake = idroid::ipc::TranslatedWake;
  uint32_t expected = snapshot_;
  const uint32_t armed = snapshot_ | Wake::armed;
  if ((expected & (Wake::armed | Wake::receive)) || !word_->compare_exchange_strong(
          expected, armed, std::memory_order_acq_rel)) {
    // A failed arm returns the new value in expected. Consume a reply
    // posted during collection too, before the scheduler rechecks ports.
    if (expected & Wake::receive)
      word_->fetch_and(~Wake::receive, std::memory_order_acquire);
    return 0;
  }

  // FUTEX_WAIT_BITSET compares again in the kernel, closing the window
  // between arming and sleeping. Signals do not restart a relative delay.
  const int saved = errno;
  const int op = word_ == &g_workqueue_seq ? FUTEX_WAIT_BITSET_PRIVATE : FUTEX_WAIT_BITSET;
  int result;
  do {
    result = syscall(SYS_futex, word_, op, armed,
                     &absolute, nullptr, FUTEX_BITSET_MATCH_ANY) == 0 ? 0 : errno;
  } while (result == EINTR);
  word_->fetch_and(~(Wake::armed | Wake::receive), std::memory_order_acquire);
  errno = saved;
  return result == EAGAIN ? 0 : result;
}

int debug_set_active_workers(int active) noexcept {
  using namespace idroid::threads;
  if (active < 0) active = 0;
  return g_active_workers.exchange(active, std::memory_order_acq_rel);
}

std::size_t debug_host_thread_stack_size(std::size_t requested) noexcept {
  using namespace idroid::threads;
  return host_thread_stack_size(requested);
}

}  // namespace cider::upstream::threads
