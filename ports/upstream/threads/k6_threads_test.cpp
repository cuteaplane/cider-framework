// SPDX-License-Identifier: GPL-3.0-or-later
//
// K6 (threads) standalone verification:
//   - bsdthread_register / bsdthread_ctl / workq_open argument handling;
//   - bsdthread_create port uniqueness, pre-return publication in the guest
//     TSD slot, x86_64 entry arguments and %gs binding;
//   - PTHREAD_START_SUSPENDED hold and thread_resume_port release;
//   - bsdthread_terminate retirement and semaphore signalling;
//   - kevent/workloop worker startup, worker %gs and restart context rewrite;
//   - workq_kernreturn explicit ENOTSUP/EINVAL for unsupported/non-worker ops
//     and worker-start failure (no fake wakeup);
//   - fork reset of worker state and guest %gs reassertion;
//   - QoS niceness entry points;
//   - workqueue concurrency (upstream 10075dd9): BlockingGuard paired enter/leave
//     slot accounting and wake-of-fill-worker, the ncpu runnable-constrained cap,
//     WakeBatch out-of-lock wake of an idle worker, and pthread_create-failure
//     rollback (no leaked worker/port/stack/runnable-slot).

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "threads.h"

#include <pthread.h>
#include <semaphore.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <new>

#include "arch/x86_64/tsd/guest_tsd.h"
#include "darwin.h"
#include "signals.h"
#include "test_stubs.h"
#include "upstream/threads/threads_adapter.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

// Guest-side thread-entry trampolines (guest_thread_entry_probe.S), registered
// as the Darwin thread entries. Each is entered through A1 thread_entry with
// rsp % 16 == 0, records that alignment, performs a 16-byte `movaps` stack
// spill (which would SIGSEGV if the entry stack were misaligned by 8, i.e. the
// old call_frame behaviour), then calls the corresponding C observer with a
// correct SysV frame. The probe symbols let the tests prove the alignment.
// Declared at global scope so they keep the C linkage of the assembly symbols.
extern "C" {
void k6_thread_start_entry();
void k6_wqthread_entry();
extern uint64_t k6_probe_entry_rsp;
extern uint64_t k6_probe_rsp_mod16;
extern uint64_t k6_probe_movaps_ok;
extern uint64_t k6_probe_movaps_out[2];
}

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    ++g_checks;                                                              \
    if (!(cond)) {                                                           \
      ++g_failures;                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
    }                                                                        \
  } while (0)

constexpr uint32_t kFlagCustom = 0x01000000;
constexpr uint32_t kFlagSuspended = 0x20000000;
constexpr uint32_t kFlagTsdBaseSet = 0x10000000;
constexpr uint32_t kFlagWorkloop = 0x00400000;
constexpr uint32_t kFlagKevent = 0x00080000;
constexpr uint32_t kFlagManager = 0x00100000;
constexpr uint32_t kFlagTsdSetUpcall = 0x00200000;
constexpr uint32_t kFlagReuse = 0x00020000;

struct ThreadObs {
  std::atomic<uint64_t> self{0};
  std::atomic<uint64_t> port{0};
  std::atomic<uint64_t> func{0};
  std::atomic<uint64_t> arg{0};
  std::atomic<uint64_t> stack{0};
  std::atomic<uint64_t> flags{0};
  std::atomic<uint64_t> gs_self{0};
  std::atomic<uint64_t> gs_port{0};
  std::atomic<int> calls{0};
  std::atomic<bool> entered{false};
  std::atomic<bool> done{false};
  std::atomic<bool> func_ran{false};
  std::atomic<idroid::ThreadHost*> th{nullptr};
};

ThreadObs g_tobs[4];

struct WqObs {
  std::atomic<int> calls{0};
  std::atomic<uint64_t> self{0};
  std::atomic<uint64_t> port{0};
  std::atomic<uint64_t> stack_bottom{0};
  std::atomic<uint64_t> list{0};
  std::atomic<uint64_t> flags{0};
  std::atomic<uint64_t> nevents{0};
  std::atomic<uint64_t> gs_self{0};
  std::atomic<uint64_t> gs_port{0};
  std::atomic<bool> done{false};
  std::atomic<bool> restart_checked{false};
  std::atomic<int> restart_err{-1};
  std::atomic<uint64_t> restart_v1{0};
  std::atomic<uint64_t> restart_rip{0};
  std::atomic<uint64_t> restart_rdi{0};
  std::atomic<uint64_t> restart_rsi{0};
  std::atomic<uint64_t> restart_rdx{0};
  std::atomic<uint64_t> restart_rcx{0};
  std::atomic<uint64_t> restart_r8{0};
  std::atomic<uint64_t> restart_r9{0};
  std::atomic<uint64_t> restart_r10{0};
  std::atomic<uint64_t> restart_rsp{0};
  std::atomic<uint64_t> restart_rax{0};
};

WqObs g_wq;
std::atomic<bool> g_do_restart{false};

// Workqueue-termination probe: when set, the upcall worker terminates itself
// through bsdthread_terminate (as the guest libpthread does from __pthread_terminate)
// instead of returning. g_wq_terminate_called records that the call was reached;
// g_wq_returned_after_terminate would only become true if bsdthread_terminate
// wrongly returned to the guest call point.
std::atomic<bool> g_wq_terminate{false};
std::atomic<bool> g_wq_terminate_called{false};
std::atomic<bool> g_wq_returned_after_terminate{false};

// --- Workqueue concurrency-feature coordination (upstream 10075dd9) ----------
// Deterministic host<->guest handshakes for the BlockingGuard / runnable-cap /
// WakeBatch / create-rollback tests. The guest upcalls (test_wqthread) run on
// real host worker threads; semaphores sequence the observations so no test
// depends on an unstable sleep to "hope" a worker reached a state.
std::atomic<int> g_conc_mode{0};      // 0=plain; 2=guard actor; 3=held occupier; 4=fill worker; 5=cap prober
std::atomic<int> g_conc_active_enter{-1};  // g_active_constrained seen inside the guard
std::atomic<int> g_conc_active_noop{-1};   // ... seen with a may_block=false guard
std::atomic<int> g_cap_done{0};            // cap-prober upcalls that actually ran to completion
sem_t g_conc_ready;     // actor reached its guest, before blocking
sem_t g_conc_held;      // held occupier reached its guest
sem_t g_conc_go;        // main -> actor: enter the blocking region
sem_t g_conc_entered;   // actor: blocking region entered (slot released)
sem_t g_conc_release;   // main -> actor: leave the blocking region
sem_t g_conc_left;      // actor: blocking region left (slot re-accounted)
sem_t g_conc_fill_run;  // fill worker: running (woken from the queued request)
sem_t g_conc_fill_done; // main -> fill worker: finish
sem_t g_conc_hold;      // held occupier wait / main releases it

void conc_sem_init() {
  sem_init(&g_conc_ready, 0, 0);
  sem_init(&g_conc_held, 0, 0);
  sem_init(&g_conc_go, 0, 0);
  sem_init(&g_conc_entered, 0, 0);
  sem_init(&g_conc_release, 0, 0);
  sem_init(&g_conc_left, 0, 0);
  sem_init(&g_conc_fill_run, 0, 0);
  sem_init(&g_conc_fill_done, 0, 0);
  sem_init(&g_conc_hold, 0, 0);
}

void conc_sem_wait(sem_t* s) {
  while (sem_wait(s) != 0 && errno == EINTR) {
  }
}

// Waits (bounded) until no worker host thread this test started is still live.
// Done before every reset_after_fork() so a late-decrementing worker cannot race
// the counter reset and corrupt g_active_workers for a following test.
void drain_workers(int timeout_ms = 3000) {
  for (int i = 0; i < timeout_ms; ++i) {
    if (cider::upstream::threads::kill_stats().active == 0) return;
    struct timespec ts{0, 1000 * 1000};
    nanosleep(&ts, nullptr);
  }
}

bool wait_for(const std::atomic<bool>& flag, int timeout_ms = 3000) {
  for (int i = 0; i < timeout_ms; ++i) {
    if (flag.load(std::memory_order_acquire)) return true;
    struct timespec ts{0, 1000 * 1000};
    nanosleep(&ts, nullptr);
  }
  return flag.load(std::memory_order_acquire);
}

template <typename F>
bool wait_until(F&& fn, int timeout_ms = 3000) {
  for (int i = 0; i < timeout_ms; ++i) {
    if (fn()) return true;
    struct timespec ts{0, 1000 * 1000};
    nanosleep(&ts, nullptr);
  }
  return fn();
}

void reset_obs() {
  for (auto& o : g_tobs) new (&o) ThreadObs();
  new (&g_wq) WqObs();
  g_do_restart.store(false);
  g_wq_terminate.store(false);
  g_wq_terminate_called.store(false);
  g_wq_returned_after_terminate.store(false);
}

void* map_region(size_t size) {
  void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? nullptr : p;
}

uint64_t alloc_guest_stack() {
  auto* base = static_cast<uint8_t*>(map_region(64 * 1024));
  if (!base) return 0;
  return reinterpret_cast<uint64_t>(base + 64 * 1024);
}

uint64_t alloc_tsd(uint64_t marker) {
  auto* p = static_cast<uint8_t*>(map_region(0x4000));
  if (!p) return 0;
  *reinterpret_cast<uint64_t*>(p) = marker;
  return reinterpret_cast<uint64_t>(p);
}

// --- guest code entered by A1 call_frame -------------------------------------

extern "C" void guest_noop(void* arg) {
  auto* obs = static_cast<ThreadObs*>(arg);
  if (obs) obs->func_ran.store(true, std::memory_order_release);
}

extern "C" void test_thread_start(uint64_t self, uint64_t port, uint64_t func, uint64_t arg,
                                  uint64_t stack, uint64_t flags) {
  auto* obs = reinterpret_cast<ThreadObs*>(static_cast<uintptr_t>(arg));
  uint64_t gs_self = 0;
  uint64_t gs_port = 0;
  __asm__ __volatile__("movq %%gs:0, %0" : "=r"(gs_self) :: "memory");
  __asm__ __volatile__("movq %%gs:0x108, %0" : "=r"(gs_port) :: "memory");
  if (obs) {
    obs->self.store(self);
    obs->port.store(port);
    obs->func.store(func);
    obs->arg.store(arg);
    obs->stack.store(stack);
    obs->flags.store(flags);
    obs->gs_self.store(gs_self);
    obs->gs_port.store(gs_port);
    obs->th.store(idroid::current_thread());
    obs->calls.fetch_add(1);
    obs->entered.store(true, std::memory_order_release);
    if (func) {
      auto fn = reinterpret_cast<void (*)(void*)>(static_cast<uintptr_t>(func));
      fn(reinterpret_cast<void*>(static_cast<uintptr_t>(arg)));
    }
    obs->done.store(true, std::memory_order_release);
  }
}

extern "C" void guest_terminate_body(void* arg) {
  auto* obs = static_cast<ThreadObs*>(arg);
  if (!obs) return;
  obs->th.store(idroid::current_thread());
  obs->calls.fetch_add(1);
  obs->entered.store(true, std::memory_order_release);
  uint64_t a[9] = {0, 0, 0, 0x77, 0, 0, 0, 0, 0};
  idroid::trap::Ctx c{};
  (void)idroid::threads::bsdthread_terminate(c, a);
}

extern "C" void test_wqthread(uint64_t self, uint64_t port, uint64_t stack_bottom, uint64_t list,
                              uint64_t flags, uint64_t nevents) {
  // Concurrency-feature guest body (mode != 0). Runs on a real constrained
  // worker host thread with t_constrained_worker already set true by the
  // adapter, which is exactly the thread-local BlockingGuard checks.
  const int conc_mode = g_conc_mode.load(std::memory_order_acquire);
  if (conc_mode == 2) {
    // Blocking-guard actor: gate on the main thread, then enter a blocking wait.
    using namespace idroid::threads;
    sem_post(&g_conc_ready);
    conc_sem_wait(&g_conc_go);
    {
      BlockingGuard guard;  // releases the runnable slot on construction
      g_conc_active_enter.store(active_constrained_count(), std::memory_order_release);
      {
        BlockingGuard noop(false);  // may_block=false must be inert
        g_conc_active_noop.store(active_constrained_count(), std::memory_order_release);
      }
      sem_post(&g_conc_entered);
      conc_sem_wait(&g_conc_release);  // stay blocked so the slot stays released
    }
    sem_post(&g_conc_left);  // destructor re-accounted the slot
    return;
  }
  if (conc_mode == 3) {
    // Held occupier: occupies a runnable slot without blocking (stays alive).
    sem_post(&g_conc_held);
    conc_sem_wait(&g_conc_hold);
    return;
  }
  if (conc_mode == 4) {
    // Fill worker: the queued request that was woken into the freed slot.
    sem_post(&g_conc_fill_run);
    conc_sem_wait(&g_conc_fill_done);
    return;
  }
  if (conc_mode == 5) {
    // Cap prober: run and record completion so the test knows every admitted
    // worker really started (its g_active_workers increment already happened).
    g_cap_done.fetch_add(1, std::memory_order_acq_rel);
    return;
  }
  const uint64_t marker = 0xfeedfacecafebeefull;
  uint64_t gs_self = 0;
  uint64_t gs_port = 0;
  __asm__ __volatile__("movq %0, %%gs:0" : : "r"(marker) : "memory");
  __asm__ __volatile__("movq %%gs:0, %0" : "=r"(gs_self) :: "memory");
  __asm__ __volatile__("movq %%gs:0x108, %0" : "=r"(gs_port) :: "memory");
  g_wq.self.store(self);
  g_wq.port.store(port);
  g_wq.stack_bottom.store(stack_bottom);
  g_wq.list.store(list);
  g_wq.flags.store(flags);
  g_wq.nevents.store(nevents);
  g_wq.gs_self.store(gs_self);
  g_wq.gs_port.store(gs_port);
  g_wq.calls.fetch_add(1, std::memory_order_relaxed);

  if (g_wq_terminate.load(std::memory_order_acquire)) {
    // Model the guest libpthread's __pthread_terminate: end this workqueue
    // worker through bsdthread_terminate. The call must terminate the host
    // thread and never return to this guest call point.
    g_wq_terminate_called.store(true, std::memory_order_release);
    uint64_t ta[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    idroid::trap::Ctx tc{};
    (void)idroid::threads::bsdthread_terminate(tc, ta);
    g_wq_returned_after_terminate.store(true, std::memory_order_release);
  }

  if (g_do_restart.load(std::memory_order_acquire)) {
    uint64_t a[9] = {0x040 /*WQOPS_THREAD_KEVENT_RETURN*/, 0, 0, 0, 0, 0, 0, 0, 0};
    ucontext_t uc{};
    idroid::trap::Ctx c{&uc, idroid::current_thread()};
    const idroid::trap::Sys r = idroid::threads::workq_kernreturn(c, a);
    g_wq.restart_err.store(r.err);
    g_wq.restart_v1.store(r.v1);
    g_wq.restart_rip.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RIP]));
    g_wq.restart_rdi.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RDI]));
    g_wq.restart_rsi.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RSI]));
    g_wq.restart_rdx.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RDX]));
    g_wq.restart_rcx.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RCX]));
    g_wq.restart_r8.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_R8]));
    g_wq.restart_r9.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_R9]));
    g_wq.restart_r10.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_R10]));
    g_wq.restart_rsp.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RSP]));
    g_wq.restart_rax.store(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RAX]));
    g_wq.restart_checked.store(true, std::memory_order_release);
  }
  g_wq.done.store(true, std::memory_order_release);
}

// --- tests -------------------------------------------------------------------

void setup_registration() {
  using namespace idroid::threads;
  g_reg = Registration{};
  g_reg.tsd_offset = 0x100;
  g_reg.mach_thread_self_offset = 0x108;
  g_reg.pthread_size = 0x4000;
  g_reg.thread_start = reinterpret_cast<uint64_t>(&k6_thread_start_entry);
  g_reg.wqthread = reinterpret_cast<uint64_t>(&k6_wqthread_entry);
}

void test_registration() {
  using namespace idroid::threads;
  setup_registration();
  idroid::trap::Ctx c{};
  uint64_t a[9] = {0x1111, 0x2222, 0x3333, 0, 0, 0x4444, 0, 0, 0};
  const auto r = bsdthread_register(c, a);
  CHECK(r.err == 0);
  CHECK(r.v0 == 0x400000DFull);
  CHECK(g_reg.thread_start == 0x1111);
  CHECK(g_reg.wqthread == 0x2222);
  CHECK(g_reg.pthread_size == 0x3333);
  CHECK(g_reg.dispatchqueue_offset == 0x4444);

  // Data block path at a guest-range address (20 GiB): tsd/mach offsets and
  // the main_qos/hint/policy fields XNU writes back.
  void* block = mmap(reinterpret_cast<void*>(0x500000000ull), 0x1000, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (block != MAP_FAILED) {
    auto* d = static_cast<uint8_t*>(block);
    uint32_t tsd_off = 0x180;
    uint32_t mach_off = 0x1c0;
    std::memcpy(d + 24, &tsd_off, 4);
    std::memcpy(d + 32, &mach_off, 4);
    uint64_t a2[9] = {0x10, 0x20, 0x30, reinterpret_cast<uint64_t>(d), 56, 0x40, 0, 0, 0};
    const auto r2 = bsdthread_register(c, a2);
    CHECK(r2.err == 0);
    CHECK(g_reg.tsd_offset == 0x180);
    CHECK(g_reg.mach_thread_self_offset == 0x1c0);
    uint64_t main_qos = 0;
    uint64_t hint = 0;
    uint32_t policy = 0;
    std::memcpy(&main_qos, d + 16, 8);
    std::memcpy(&hint, d + 40, 8);
    std::memcpy(&policy, d + 48, 4);
    CHECK(main_qos == ((1ull << 11) | 0xffull));
    CHECK(hint == 0x16f000000ull);
    CHECK(policy == 0x100u);
    munmap(block, 0x1000);
  }
  setup_registration();
}

void test_thread_ctl_and_workq_open() {
  using namespace idroid::threads;
  idroid::trap::Ctx c{};
  uint64_t a[9] = {0x800, 4, 1, 0, 0, 0, 0, 0, 0};
  const auto r = bsdthread_ctl(c, a);
  CHECK(r.err == 0);
  CHECK(r.v0 >= 1);
  uint64_t bad[9] = {0x800, 4, 1, 1, 0, 0, 0, 0, 0};
  CHECK(bsdthread_ctl(c, bad).err == idroid::darwin::EINVAL_);
  uint64_t cluster[9] = {0x800, 4, 4, 0, 0, 0, 0, 0, 0};
  CHECK(bsdthread_ctl(c, cluster).err == idroid::darwin::ENOTSUP_);
  uint64_t other[9] = {0x123, 0, 0, 0, 0, 0, 0, 0, 0};
  CHECK(bsdthread_ctl(c, other).err == 0);
  uint64_t wq[9] = {};
  const auto w = workq_open(c, wq);
  CHECK(w.err == 0);
}

void test_bsdthread_create_and_gs() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  const auto before = cider::k6_test::stubs().kobject_port_calls.load();

  // Bad flags (missing PTHREAD_START_CUSTOM) is rejected before allocating.
  idroid::trap::Ctx c{};
  uint64_t bad[9] = {reinterpret_cast<uint64_t>(&guest_noop), 0, 0, 0, 0, 0, 0, 0, 0};
  const auto bad_r = bsdthread_create(c, bad);
  CHECK(bad_r.err == idroid::darwin::EINVAL_);
  CHECK(cider::k6_test::stubs().kobject_port_calls.load() == before);

  uint64_t tsd_blocks[2] = {};
  uint64_t stack_tops[2] = {};
  uint64_t ports[2] = {};
  for (int i = 0; i < 2; ++i) {
    tsd_blocks[i] = alloc_tsd(0x1122334455667788ull + static_cast<uint64_t>(i));
    stack_tops[i] = alloc_guest_stack();
    CHECK(tsd_blocks[i] != 0);
    CHECK(stack_tops[i] != 0);
    const uint64_t pthread = tsd_blocks[i] - g_reg.tsd_offset;  // gs_base = tsd_blocks[i]
    uint64_t a[9] = {reinterpret_cast<uint64_t>(&guest_noop),
                     reinterpret_cast<uint64_t>(&g_tobs[i]), stack_tops[i], pthread,
                     kFlagCustom, 0, 0, 0, 0};
    const auto r = bsdthread_create(c, a);
    CHECK(r.err == 0);
    CHECK(r.v0 == pthread);
    // The thread port is published in the guest TSD slot before returning.
    const uint32_t published =
        *reinterpret_cast<volatile uint32_t*>(static_cast<uintptr_t>(
            tsd_blocks[i] + g_reg.mach_thread_self_offset));
    CHECK(published != 0);
    ports[i] = published;
  }
  CHECK(ports[0] != ports[1]);  // unique kernel-object ports per thread
  for (int i = 0; i < 2; ++i) {
    CHECK(wait_for(g_tobs[i].done));
    CHECK(g_tobs[i].calls.load() == 1);
    CHECK(g_tobs[i].port.load() == ports[i]);
    CHECK(g_tobs[i].self.load() == tsd_blocks[i] - g_reg.tsd_offset);
    CHECK(g_tobs[i].func.load() == reinterpret_cast<uint64_t>(&guest_noop));
    CHECK(g_tobs[i].arg.load() == reinterpret_cast<uint64_t>(&g_tobs[i]));
    CHECK(g_tobs[i].stack.load() == stack_tops[i]);
    CHECK(g_tobs[i].flags.load() == (kFlagCustom | kFlagTsdBaseSet));
    CHECK(g_tobs[i].gs_self.load() == (0x1122334455667788ull + static_cast<uint64_t>(i)));
    CHECK(g_tobs[i].gs_port.load() == ports[i]);
    CHECK(g_tobs[i].func_ran.load());
    CHECK(g_tobs[i].th.load() != nullptr);
  }

  // PTHREAD_START_SUSPENDED: guest does not run until thread_resume_port.
  ThreadObs& s = g_tobs[2];
  uint64_t tsd = alloc_tsd(0xaabbccddeeff0011ull);
  uint64_t stack_top = alloc_guest_stack();
  const uint64_t pthread = tsd - g_reg.tsd_offset;
  uint64_t sa[9] = {reinterpret_cast<uint64_t>(&guest_noop),
                    reinterpret_cast<uint64_t>(&s), stack_top, pthread,
                    kFlagCustom | kFlagSuspended, 0, 0, 0, 0};
  const auto sr = bsdthread_create(c, sa);
  CHECK(sr.err == 0);
  const uint32_t sport =
      *reinterpret_cast<volatile uint32_t*>(static_cast<uintptr_t>(
          tsd + g_reg.mach_thread_self_offset));
  CHECK(sport != 0);
  struct timespec short_wait{0, 20 * 1000 * 1000};
  nanosleep(&short_wait, nullptr);
  CHECK(!s.entered.load());
  CHECK(idroid::thread_resume_port(sport) == 0);
  CHECK(wait_for(s.done));
  CHECK(s.flags.load() == (kFlagCustom | kFlagTsdBaseSet));
  CHECK(s.gs_port.load() == sport);
}

void test_bsdthread_terminate() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  const int sem_before = cider::k6_test::stubs().semaphore_signal_calls.load();
  ThreadObs& t = g_tobs[3];
  uint64_t tsd = alloc_tsd(0x1234abcd5678ef01ull);
  uint64_t stack_top = alloc_guest_stack();
  const uint64_t pthread = tsd - g_reg.tsd_offset;
  uint64_t a[9] = {reinterpret_cast<uint64_t>(&guest_terminate_body),
                   reinterpret_cast<uint64_t>(&t), stack_top, pthread,
                   kFlagCustom, 0, 0, 0, 0};
  idroid::trap::Ctx c{};
  const auto r = bsdthread_create(c, a);
  CHECK(r.err == 0);
  CHECK(wait_for(t.entered));
  idroid::ThreadHost* th = t.th.load();
  CHECK(th != nullptr);
  CHECK(wait_until([&] { return !idroid::thread_registered(th); }));
  CHECK(cider::k6_test::stubs().semaphore_signal_calls.load() >= sem_before + 1);
  CHECK(cider::k6_test::stubs().last_semaphore.load() == 0x77u);
}

void test_workqueue() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();

  // Unsupported op and non-worker thread return are explicit errors.
  idroid::trap::Ctx c{};
  uint64_t unknown[9] = {0x999, 0, 0, 0, 0, 0, 0, 0, 0};
  CHECK(workq_kernreturn(c, unknown).err == idroid::darwin::ENOTSUP_);
  uint64_t ret[9] = {0x004, 0, 0, 0, 0, 0, 0, 0, 0};
  CHECK(workq_kernreturn(c, ret).err == idroid::darwin::EINVAL_);

  // Normal kevent worker: one event delivered to _pthread_wqthread.
  st.wq_collect_events.store(1);
  st.wq_collect_pending.store(false);
  const uint32_t worker_port = st.next_port.load();
  kevent_request(false);
  CHECK(wait_for(g_wq.done));
  CHECK(g_wq.calls.load() == 1);
  CHECK(g_wq.port.load() == worker_port);
  CHECK(g_wq.self.load() != 0);
  CHECK(g_wq.stack_bottom.load() != 0);
  CHECK(g_wq.list.load() != 0);
  CHECK(g_wq.nevents.load() == 1);
  CHECK((g_wq.flags.load() & kFlagKevent) != 0);
  CHECK((g_wq.flags.load() & kFlagTsdSetUpcall) != 0);
  CHECK((g_wq.flags.load() & 0xfffu) == 4u);
  CHECK(g_wq.gs_self.load() == 0xfeedfacecafebeefull);
  CHECK(g_wq.gs_port.load() == worker_port);
  CHECK(st.wq_collect_calls.load() >= 1);

  // Workloop request with qos bits (0x200 -> qos 2).
  reset_obs();
  st.wl_collect_events.store(1);
  workloop_request(0xabcull, 0x200);
  CHECK(wait_for(g_wq.done));
  CHECK(g_wq.nevents.load() == 1);
  CHECK((g_wq.flags.load() & kFlagWorkloop) != 0);
  CHECK((g_wq.flags.load() & kFlagKevent) != 0);
  CHECK((g_wq.flags.load() & 0xfffu) == 2u);
  CHECK(st.wl_collect_calls.load() >= 1);

  // Restart contract: THREAD_KEVENT_RETURN with deliverable events rewrites
  // the saved x86_64 context to re-enter _pthread_wqthread with REUSE.
  reset_obs();
  g_do_restart.store(true);
  st.worker_voucher.store(0x123);
  st.wq_collect_events.store(1);
  kevent_request(false);
  CHECK(wait_for(g_wq.done));
  CHECK(g_wq.restart_checked.load());
  CHECK(st.worker_voucher.load() == 0);
  CHECK(g_wq.restart_err.load() == 0);
  CHECK(g_wq.restart_rip.load() == reinterpret_cast<uint64_t>(&k6_wqthread_entry));
  CHECK(g_wq.restart_rdi.load() == g_wq.self.load());
  CHECK(g_wq.restart_rsi.load() == g_wq.port.load());
  CHECK(g_wq.restart_rdx.load() == g_wq.stack_bottom.load());
  CHECK(g_wq.restart_rcx.load() != 0);
  CHECK((g_wq.restart_r8.load() & kFlagKevent) != 0);
  CHECK((g_wq.restart_r8.load() & kFlagTsdSetUpcall) != 0);
  CHECK((g_wq.restart_r8.load() & kFlagReuse) != 0);
  CHECK(g_wq.restart_r9.load() == 1);
  CHECK(g_wq.restart_r10.load() == g_wq.restart_rcx.load());
  CHECK(g_wq.restart_rsp.load() != 0);
  CHECK(g_wq.restart_rax.load() == 0);
  CHECK(g_wq.restart_v1.load() == g_wq.stack_bottom.load());

  // Manager request path (no QoS, manager flag).
  reset_obs();
  g_do_restart.store(false);
  st.wq_collect_events.store(1);
  kevent_request(true);
  CHECK(wait_for(g_wq.done));
  CHECK((g_wq.flags.load() & kFlagManager) != 0);
  CHECK((g_wq.flags.load() & 0xfffu) == 0u);
  CHECK(st.wq_collect_manager_calls.load() >= 1);

  // kevent_request with no deliverable events parks an idle worker.
  reset_obs();
  st.wq_collect_events.store(0);
  const auto before_idle = cider::upstream::threads::workq_stats();
  kevent_request(false);
  CHECK(wait_until([&] {
    auto s = cider::upstream::threads::workq_stats();
    return s.workers >= before_idle.workers + 1 && s.idle >= 1;
  }));
  CHECK(!g_wq.done.load());

  // QUEUE_REQTHREADS starts guest _pthread_wqthread upcalls directly (no KEVENT).
  idroid::threads::reset_after_fork();
  reset_obs();
  const auto before = cider::upstream::threads::workq_stats();
  uint64_t req[9] = {0x020, 0, 2, 0x80000000ull /*OVERCOMMIT*/, 0, 0, 0, 0, 0};
  CHECK(workq_kernreturn(c, req).err == 0);
  CHECK(wait_until([&] {
    auto s = cider::upstream::threads::workq_stats();
    return s.workers >= before.workers + 2 && g_wq.done.load();
  }));
  CHECK(g_wq.calls.load() >= 1);
  CHECK(g_wq.nevents.load() == 0);
  CHECK((g_wq.flags.load() & kFlagKevent) == 0);
  CHECK((g_wq.flags.load() & 0x00010000u) != 0);  // OVERCOMMIT
  CHECK((g_wq.flags.load() & kFlagTsdSetUpcall) != 0);

  // Worker allocation failure is explicit: no worker, no fake wakeup.
  idroid::threads::reset_after_fork();
  reset_obs();
  const auto base = cider::upstream::threads::workq_stats();
  st.fail_map_anon.store(true);
  kevent_request(false);
  const auto failed = cider::upstream::threads::workq_stats();
  CHECK(failed.workers == base.workers);
  CHECK(failed.worker_start_failures == base.worker_start_failures + 1);
  CHECK(!g_wq.done.load());
  st.fail_map_anon.store(false);
  idroid::threads::reset_after_fork();
}

// Bug 1 regression: the adapter's host-thread stack floor must clear the binary's
// static TLS so pthread_create does not fail with EINVAL/EAGAIN. Prove the clamp
// and that a thread created at the clamped size is a live thread with that stack.
void test_host_thread_stack() {
  const std::size_t clamped =
      cider::upstream::threads::debug_host_thread_stack_size(64 * 1024);
  CHECK(clamped >= 1024u * 1024u);  // a 64 KiB request is raised to >= 1 MiB
  CHECK(clamped >= static_cast<std::size_t>(PTHREAD_STACK_MIN));
  // An already-large request is preserved, never shrunk.
  CHECK(cider::upstream::threads::debug_host_thread_stack_size(4 * 1024 * 1024) >=
        4u * 1024u * 1024u);

  struct Obs {
    std::atomic<int> ran{0};
  } obs;
  auto fn = [](void* p) -> void* {
    static_cast<Obs*>(p)->ran.fetch_add(1);
    return nullptr;
  };
  pthread_attr_t attr;
  CHECK(pthread_attr_init(&attr) == 0);
  CHECK(pthread_attr_setstacksize(&attr, clamped) == 0);
  pthread_t t;
  const int rc = idroid::create_host_thread(&t, &attr, fn, &obs);
  CHECK(rc == 0);  // created live: no EINVAL(22)/EAGAIN(35)
  if (rc == 0) {
    pthread_attr_t got;
    if (pthread_getattr_np(t, &got) == 0) {
      std::size_t sz = 0;
      (void)pthread_attr_getstacksize(&got, &sz);
      CHECK(sz >= 1024u * 1024u);  // the running thread really has a >= 1 MiB stack
      pthread_attr_destroy(&got);
    }
    CHECK(pthread_join(t, nullptr) == 0);
    CHECK(obs.ran.load() == 1);  // the thread actually ran
  }
  pthread_attr_destroy(&attr);
}

// Bug 2 regression: a workqueue thread that exits through bsdthread_terminate (the
// guest libpthread __pthread_terminate path) terminates and never returns to its
// guest call point, and the worker drops its live count.
void test_workqueue_terminate() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  idroid::threads::reset_after_fork();  // clean: active == 0, draining == false
  st.wq_collect_events.store(1);
  st.wq_collect_pending.store(false);
  g_wq_terminate.store(true);
  const int active_before = cider::upstream::threads::kill_stats().active;
  kevent_request(false);
  CHECK(wait_for(g_wq_terminate_called));        // worker reached bsdthread_terminate
  struct timespec settle{0, 50 * 1000 * 1000};
  nanosleep(&settle, nullptr);
  CHECK(!g_wq_returned_after_terminate.load());  // never returned to the guest frame
  CHECK(wait_until([&] {
    return cider::upstream::threads::kill_stats().active <= active_before;
  }));
  g_wq_terminate.store(false);
  idroid::threads::reset_after_fork();
}

// M2 stack-alignment regression: a Darwin thread entry is really entered through
// the guest assembly stub (guest_thread_entry_probe.S, mirroring
// `_thread_start`/`_start_wqthread`) with rsp % 16 == 0 at its first
// instruction, and a 16-byte `movaps` spill onto the entry stack does not fault.
// Covers both the bsdthread_create (`_thread_start`) and workqueue
// (`_start_wqthread`) entries.
void test_thread_entry_alignment() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();

  auto reset_probe = [] {
    k6_probe_entry_rsp = 0xffffffffffffffffull;
    k6_probe_rsp_mod16 = 0xffffffffffffffffull;
    k6_probe_movaps_ok = 0;
    k6_probe_movaps_out[0] = 0;
    k6_probe_movaps_out[1] = 0;
  };
  auto check_probe = [] {
    CHECK(k6_probe_entry_rsp != 0xffffffffffffffffull);
    CHECK((k6_probe_entry_rsp & 0xFull) == 0);  // observed entry rsp is 16-aligned
    CHECK(k6_probe_rsp_mod16 == 0);             // rsp % 16 == 0 at first instruction
    CHECK(k6_probe_movaps_ok == 1);             // aligned movaps spill did not fault
    CHECK(k6_probe_movaps_out[0] == 0x0123456789abcdefull);
    CHECK(k6_probe_movaps_out[1] == 0xfedcba9876543210ull);
  };

  // 1) bsdthread_create -> `_thread_start` entry.
  reset_probe();
  ThreadObs& t = g_tobs[0];
  uint64_t tsd = alloc_tsd(0x0f0e0d0c0b0a0908ull);
  uint64_t stack_top = alloc_guest_stack();
  CHECK(tsd != 0 && stack_top != 0);
  const uint64_t pthread = tsd - g_reg.tsd_offset;
  uint64_t a[9] = {reinterpret_cast<uint64_t>(&guest_noop),
                   reinterpret_cast<uint64_t>(&t), stack_top, pthread,
                   kFlagCustom, 0, 0, 0, 0};
  idroid::trap::Ctx c{};
  CHECK(bsdthread_create(c, a).err == 0);
  CHECK(wait_for(t.done));
  CHECK(t.entered.load());
  check_probe();

  // 2) workqueue -> `_start_wqthread` entry.
  idroid::threads::reset_after_fork();
  reset_obs();
  st.wq_collect_events.store(1);
  st.wq_collect_pending.store(false);
  reset_probe();
  kevent_request(false);
  CHECK(wait_for(g_wq.done));
  CHECK(g_wq.calls.load() >= 1);
  check_probe();

  idroid::threads::reset_after_fork();
}

void test_fork_reset() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  st.wq_collect_events.store(0);
  // Build non-zero parent workqueue state (one idle worker).
  kevent_request(false);
  CHECK(wait_until([] {
    auto s = cider::upstream::threads::workq_stats();
    return s.workers >= 1 && s.idle >= 1;
  }));
  const pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    idroid::threads::reset_after_fork();
    const auto s = cider::upstream::threads::workq_stats();
    bool ok = s.workers == 0 && s.idle == 0 && s.constrained == 0 && s.pending == 0 &&
              !s.kevent_requested_normal && !s.kevent_requested_manager && !s.manager_busy;
    idroid::ThreadHost* th = idroid::current_thread();
    uint64_t gs = 0;
    const bool gs_ok = cider::arch::x86_64::tsd::read_gs_base(gs);
    if (th != nullptr && th->tsd != 0) ok = ok && gs_ok && gs == th->tsd;
    _exit(ok ? 0 : 1);
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  idroid::threads::reset_after_fork();
  const auto s = cider::upstream::threads::workq_stats();
  CHECK(s.workers == 0 && s.idle == 0 && s.constrained == 0 && s.pending == 0);
  CHECK(!s.kevent_requested_normal && !s.kevent_requested_manager && !s.manager_busy);
}

void test_exec_reset() {
  using namespace idroid::threads;
  idroid::ThreadHost* th = idroid::current_thread();
  CHECK(th != nullptr);
  if (!th) return;
  th->tsd = 0x1234000ull;
  int err = 0;
  CHECK(cider::arch::x86_64::tsd::write_gs_base(th->tsd, &err));
  // execve path: kill_others() then reset_after_fork() drops the old TSD/%gs.
  kill_others();
  reset_after_fork();
  CHECK(th->tsd == 0);
  uint64_t gs = ~0ull;
  CHECK(cider::arch::x86_64::tsd::read_gs_base(gs, &err));
  CHECK(gs == 0);
  // Restore the main test thread's guest TSD for any later checks.
  th->tsd = 0x1234000ull;
  CHECK(cider::arch::x86_64::tsd::write_gs_base(th->tsd, &err));
}

void test_kill_others_drain() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  idroid::threads::reset_after_fork();  // clean slate: draining=false, active=0
  st.wq_collect_events.store(0);
  st.wq_collect_pending.store(false);
  st.wl_collect_events.store(0);

  // Request several idle workloop workers (each parks on the pthread-start path;
  // a request may reuse one that already parked, so the exact count is not fixed).
  const int kW = 4;
  for (int i = 0; i < kW; ++i) workloop_request(0x9000ull + static_cast<uint64_t>(i), 0x200);
  CHECK(wait_until([] {
    auto s = cider::upstream::threads::workq_stats();
    return s.idle >= 1;
  }));
  const int active_before = cider::upstream::threads::kill_stats().active;
  CHECK(active_before >= 1);

  // kill_others refuses new work and retires the idle workers within the timeout.
  cider::upstream::threads::set_kill_timeout_ms(3000);
  idroid::threads::kill_others();
  const auto ks = cider::upstream::threads::kill_stats();
  CHECK(ks.draining);
  CHECK(!ks.timed_out);
  CHECK(ks.active == 0);
  CHECK(ks.last_stopped >= static_cast<uint64_t>(active_before));

  // A new workqueue request is refused after the drain: no new worker is started.
  const auto before = cider::upstream::threads::workq_stats();
  kevent_request(false);
  const auto after = cider::upstream::threads::workq_stats();
  CHECK(after.workers == before.workers);

  // The next image (reset_after_fork) clears the drain and rebuilds the queue.
  idroid::threads::reset_after_fork();
  const auto rs = cider::upstream::threads::kill_stats();
  CHECK(!rs.draining);
  CHECK(rs.active == 0);
  reset_obs();
  st.wq_collect_events.store(1);
  kevent_request(false);
  CHECK(wait_for(g_wq.done));  // work is accepted again once the drain clears

  // --- timeout protection: a still-active worker bounds the wait ----------
  idroid::threads::reset_after_fork();
  st.wq_collect_events.store(0);
  cider::upstream::threads::set_kill_timeout_ms(150);
  (void)cider::upstream::threads::debug_set_active_workers(1);
  struct timespec t0{};
  clock_gettime(CLOCK_MONOTONIC, &t0);
  idroid::threads::kill_others();
  struct timespec t1{};
  clock_gettime(CLOCK_MONOTONIC, &t1);
  const int64_t elapsed_ms = static_cast<int64_t>(t1.tv_sec - t0.tv_sec) * 1000 +
                             (t1.tv_nsec - t0.tv_nsec) / 1000000;
  const auto to = cider::upstream::threads::kill_stats();
  CHECK(to.timed_out);
  // The old image timed out with one worker. Its count is retired before
  // kill_others returns, independently of the saved drain statistics.
  CHECK(to.last_active == 1);
  CHECK(to.last_stopped == 0);
  CHECK(to.active == 0);
  CHECK(elapsed_ms >= 100 && elapsed_ms < 2000);  // bounded: it did not hang
  cider::upstream::threads::debug_set_active_workers(0);
  idroid::threads::reset_after_fork();
  cider::upstream::threads::set_kill_timeout_ms(2000);
}

// ============================ concurrency features ==========================
// Deterministic coverage for the workqueue-concurrency semantics ported from
// upstream 10075dd9 into ports/upstream/threads/threads_adapter.cpp.
//
// BlockingGuard: a constrained worker that enters a blocking host wait must
// release its runnable concurrency slot (so queued work can run), and re-acquire
// it on leaving. A may_block=false guard, or a non-constrained thread, is inert.
void test_blocking_guard_accounting() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  idroid::threads::reset_after_fork();
  g_conc_mode.store(2);
  g_conc_active_enter.store(-1);
  g_conc_active_noop.store(-1);
  g_max_active_constrained_override = 2;

  // The adapter registers the paired enter/leave hooks at load time.
  CHECK(g_blocking_enter != nullptr);
  CHECK(g_blocking_leave != nullptr);

  // A non-constrained thread (the main thread: t_constrained_worker is false)
  // must never invoke the hooks; the guard is inert and cannot crash.
  {
    BlockingGuard inert;
  }
  CHECK(active_constrained_count() == 0);

  st.wq_collect_events.store(0);
  st.wq_collect_pending.store(false);
  idroid::trap::Ctx c{};
  uint64_t req[9] = {0x020, 0, 1, 0x100, 0, 0, 0, 0, 0};  // 1 constrained request
  CHECK(workq_kernreturn(c, req).err == 0);
  // Admitted synchronously: one runnable constrained worker, cap 2 not reached.
  CHECK(active_constrained_count() == 1);
  CHECK(cider::upstream::threads::workq_stats().pending == 0);

  conc_sem_wait(&g_conc_ready);            // actor is in its guest, before blocking
  CHECK(active_constrained_count() == 1);  // ... still runnable and counted

  sem_post(&g_conc_go);                    // enter the blocking region
  conc_sem_wait(&g_conc_entered);
  CHECK(g_conc_active_enter.load() == 0);  // entering released the runnable slot
  CHECK(g_conc_active_noop.load() == 0);   // may_block=false guard changed nothing
  CHECK(active_constrained_count() == 0);  // observed from the main thread too

  sem_post(&g_conc_release);
  conc_sem_wait(&g_conc_left);
  CHECK(active_constrained_count() == 1);  // leaving re-accounted the slot

  drain_workers();
  g_conc_mode.store(0);
  g_max_active_constrained_override = 0;
  idroid::threads::reset_after_fork();
}

// BlockingGuard + WakeBatch: a constrained worker that blocks frees the only
// runnable slot and the queued constrained request is woken (out-of-lock batch
// wake in wake_pending_after_block) to fill it, instead of staying stranded.
void test_blocking_guard_fill_worker() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  idroid::threads::reset_after_fork();
  g_max_active_constrained_override = 2;  // cap 2 (the adapter clamps the cap to >= 2)

  st.wq_collect_events.store(0);
  st.wq_collect_pending.store(false);
  idroid::trap::Ctx c{};
  uint64_t one[9] = {0x020, 0, 1, 0x100, 0, 0, 0, 0, 0};  // one constrained request

  // Admit the actor (fills slot 1/2). Wait until it has actually entered its
  // guest and read its role before switching the mode for the next request.
  g_conc_mode.store(2);  // actor
  CHECK(workq_kernreturn(c, one).err == 0);
  conc_sem_wait(&g_conc_ready);
  CHECK(active_constrained_count() == 1);

  // Admit a held occupier (fills slot 2/2) and confirm it entered.
  g_conc_mode.store(3);  // held occupier
  CHECK(workq_kernreturn(c, one).err == 0);
  conc_sem_wait(&g_conc_held);
  CHECK(active_constrained_count() == 2);  // both runnable slots occupied

  // A third constrained request cannot run: it waits in the pending queue.
  g_conc_mode.store(4);  // fill worker (this is the request that must be woken)
  CHECK(workq_kernreturn(c, one).err == 0);
  CHECK(active_constrained_count() == 2);
  CHECK(cider::upstream::threads::workq_stats().pending == 1);
  CHECK(cider::upstream::threads::workq_stats().workers == 2);

  // The actor now blocks: it frees its runnable slot and wake_pending_after_block
  // wakes the queued request into it (out-of-lock WakeBatch), so a fill worker runs
  // without exceeding the cap.
  sem_post(&g_conc_go);
  conc_sem_wait(&g_conc_fill_run);  // the queued request was woken and is running
  CHECK(active_constrained_count() == 2);                       // slot refilled, cap held
  CHECK(cider::upstream::threads::workq_stats().pending == 0);  // no longer queued
  CHECK(cider::upstream::threads::workq_stats().workers == 3);  // fill worker started

  // When the actor leaves blocking it re-accounts its slot (soft cap may exceed 2).
  conc_sem_wait(&g_conc_entered);
  sem_post(&g_conc_release);
  conc_sem_wait(&g_conc_left);
  CHECK(active_constrained_count() == 3);

  // Let the held occupier and the fill worker retire, then clean up.
  sem_post(&g_conc_hold);
  sem_post(&g_conc_fill_done);
  drain_workers();
  g_conc_mode.store(0);
  g_max_active_constrained_override = 0;
  idroid::threads::reset_after_fork();
}

// ncpu runnable cap: with more constrained requests than the cap, exactly `cap`
// workers are runnable and the rest wait in the pending queue; the admission is
// re-checked for several caps and never over-admits.
void test_ncpu_runnable_cap() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  st.wq_collect_events.store(0);
  st.wq_collect_pending.store(false);
  g_conc_mode.store(0);
  idroid::trap::Ctx c{};
  for (int cap = 2; cap <= 4; ++cap) {
    idroid::threads::reset_after_fork();
    const auto before = cider::upstream::threads::workq_stats();
    g_max_active_constrained_override = cap;
    g_cap_done.store(0);
    g_conc_mode.store(5);  // cap prober: records that each admitted worker ran
    const int extra = 3;
    uint64_t req[9] = {0x020, 0, static_cast<uint64_t>(cap + extra), 0x100, 0, 0, 0, 0, 0};
    CHECK(workq_kernreturn(c, req).err == 0);
    const auto s = cider::upstream::threads::workq_stats();
    CHECK(active_constrained_count() == cap);   // runnable workers == cap
    CHECK(s.constrained == cap);                // live constrained == cap
    CHECK(s.pending == extra);                  // the surplus queued, not admitted
    CHECK(s.workers == cap);                    // exactly cap worker threads
    CHECK(s.workers_started == before.workers_started + static_cast<uint64_t>(cap));
    // Every admitted worker really started (so its live-count increment has
    // happened), then wait for them to retire before the next reset.
    CHECK(wait_until([&] { return g_cap_done.load() == cap; }));
    drain_workers();
    g_conc_mode.store(0);
  }
  g_max_active_constrained_override = 0;
  idroid::threads::reset_after_fork();
}

// pthread_create failure rollback: a failed worker start must undo everything
// new_worker() set up (constrained slot, active worker slot, kobject port, stack
// mapping) so no g_active_constride / worker / port / stack leaks.
void test_create_failure_rollback() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  idroid::threads::reset_after_fork();
  g_max_active_constrained_override = 8;
  const auto before = cider::upstream::threads::workq_stats();
  const int port_before = st.kobject_port_calls.load();
  const int destroy_before = st.kobject_destroy_calls.load();
  const int dealloc_port_before = st.port_deallocate_calls.load();
  const int dealloc_vm_before = st.deallocate_calls.load();

  g_fail_worker_create_count = 3;  // simulate 3 pthread_create failures
  idroid::trap::Ctx c{};
  uint64_t req[9] = {0x020, 0, 3, 0x100, 0, 0, 0, 0, 0};
  CHECK(workq_kernreturn(c, req).err == 0);
  CHECK(g_fail_worker_create_count == 0);  // every simulated failure consumed

  const auto after = cider::upstream::threads::workq_stats();
  CHECK(active_constrained_count() == 0);  // no runnable slot leaked
  CHECK(after.constrained == 0);           // no constrained slot leaked
  CHECK(after.pending == 0);               // nothing wrongly queued
  CHECK(after.workers == before.workers);  // no half-live worker retained
  CHECK(after.worker_start_failures == before.worker_start_failures + 3);
  CHECK(after.workers_started == before.workers_started);  // not counted as started
  CHECK(st.kobject_port_calls.load() == port_before + 3);       // ports allocated
  CHECK(st.kobject_destroy_calls.load() == destroy_before + 3); // ... and released
  CHECK(st.port_deallocate_calls.load() == dealloc_port_before + 3);
  CHECK(st.deallocate_calls.load() == dealloc_vm_before + 3);   // stack unmapped

  g_max_active_constrained_override = 0;
  idroid::threads::reset_after_fork();
}

// Dropping a kevent request must allow the next notification to start a
// worker for the same queue. Exercise the normal queue and manager separately.
void test_kevent_retries_after_create_failure() {
  using namespace idroid::threads;
  auto& st = cider::k6_test::stubs();
  const bool queues[] = {false, true};
  for (bool manager : queues) {
    reset_obs();
    reset_after_fork();
    setup_registration();
    st.wq_collect_events.store(1);
    st.wq_collect_pending.store(false);
    const auto before = cider::upstream::threads::workq_stats();

    g_fail_worker_create_count = 1;
    kevent_request(manager);
    const auto failed = cider::upstream::threads::workq_stats();
    CHECK(failed.worker_start_failures == before.worker_start_failures + 1);
    CHECK(failed.pending == 0);
    CHECK(!failed.kevent_requested_normal && !failed.kevent_requested_manager);

    kevent_request(manager);
    CHECK(wait_for(g_wq.done));
    CHECK(g_wq.calls.load() == 1);
    CHECK(g_wq.nevents.load() == 1);
    CHECK(((g_wq.flags.load() & kFlagManager) != 0) == manager);
    drain_workers();
    reset_after_fork();
  }
}

// WakeBatch idle reuse: a request that finds an idle worker records it in a
// WakeBatch and flushes the futex wake after dropping g_wq_lock, so the parked
// worker resumes and runs the new upcall (no lost/double wake), reusing the
// existing host thread rather than spawning a second one.
void test_wakebatch_idle_reuse() {
  using namespace idroid::threads;
  reset_obs();
  setup_registration();
  auto& st = cider::k6_test::stubs();
  idroid::threads::reset_after_fork();
  g_conc_mode.store(0);
  st.wq_collect_events.store(0);
  st.wq_collect_pending.store(false);

  // Park one idle worker (a kevent request with nothing to collect).
  kevent_request(false);
  CHECK(wait_until([] {
    auto s = cider::upstream::threads::workq_stats();
    return s.workers == 1 && s.idle == 1;
  }));
  CHECK(cider::upstream::threads::workq_stats().workers == 1);
  CHECK(cider::upstream::threads::workq_stats().idle == 1);
  CHECK(cider::upstream::threads::kill_stats().active >= 1);  // the host thread is live

  // A constrained request must reuse that idle worker (WakeBatch push+flush):
  // it wakes to run the guest upcall instead of a new worker being created.
  idroid::trap::Ctx c{};
  uint64_t req[9] = {0x020, 0, 1, 0x100, 0, 0, 0, 0, 0};
  CHECK(workq_kernreturn(c, req).err == 0);
  CHECK(wait_for(g_wq.done));  // the reused worker ran test_wqthread
  const auto after = cider::upstream::threads::workq_stats();
  CHECK(after.workers == 1);               // the existing worker was reused
  CHECK(after.idle == 0);                  // it left the idle pool
  CHECK(active_constrained_count() == 1);  // its runnable slot is accounted

  drain_workers();
  idroid::threads::reset_after_fork();
}

void test_qos() {
  using namespace idroid::threads;
  CHECK(g_qos_nice);
  qos_nice_init();
  for (uint32_t q = 0; q <= 6; ++q) qos_nice_apply(q);
  qos_nice_background(true);
  qos_nice_background(false);
  g_qos_nice = false;
  qos_nice_init();
  qos_nice_apply(1);
  g_qos_nice = true;
  qos_nice_init();
}

}  // namespace

int main() {
  // Main thread gets a ThreadHost and a guest %gs TSD base for fork reset.
  idroid::ThreadHost* main_th = idroid::thread_prepare();
  CHECK(main_th != nullptr);
  uint64_t main_tsd = alloc_tsd(0x5a5a5a5a12345678ull);
  CHECK(main_tsd != 0);
  main_th->tsd = main_tsd;
  int gs_err = 0;
  CHECK(cider::arch::x86_64::tsd::write_gs_base(main_tsd, &gs_err));

  conc_sem_init();

  test_registration();
  test_thread_ctl_and_workq_open();
  test_host_thread_stack();
  test_bsdthread_create_and_gs();
  test_bsdthread_terminate();
  test_workqueue();
  test_workqueue_terminate();
  test_thread_entry_alignment();
  test_fork_reset();
  test_exec_reset();
  test_kill_others_drain();
  test_blocking_guard_accounting();
  test_blocking_guard_fill_worker();
  test_ncpu_runnable_cap();
  test_create_failure_rollback();
  test_kevent_retries_after_create_failure();
  test_wakebatch_idle_reuse();
  test_qos();

  std::printf("k6_threads_test: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
