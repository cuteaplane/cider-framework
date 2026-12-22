// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: A2 (sud) verification tests.
//
// Coverage:
// - Single-threaded Darwin-like syscall interception: exact hit counts,
//   modified RAX and BSD carry (CF), selector == BLOCK on return, next call
//   still intercepted, allowed-page host syscalls do not trap, alternate
//   signal stack is active, no recursive/unexpected SIGSYS.
// - Two concurrent threads each issuing 10,000 intercepted syscalls with
//   independent per-thread selectors, callback contexts and alt stacks.
// - New thread registration and fork-child re-registration.
// - ucontext_handler opt-in callback that edits the real SIGSYS ucontext_t
//   directly without the SyscallFrame snapshot copy.
// - Teardown restores the selector and leaves host syscalls usable.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "host/linux/sud/selector.h"

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

using cider::sud::Selector;
using cider::sud::SudError;
using cider::sud::SudStatus;
using cider::sud::SyscallFrame;

extern "C" long a2_guest_syscall(unsigned long nr, unsigned long a1,
                                 unsigned long a2, unsigned long a3,
                                 unsigned long a4, unsigned long* out_flags);

namespace {

constexpr uint64_t kDarwinWrite = 0x2000004ULL;
constexpr uint64_t kReturnBase = 0x50000000ULL;
constexpr uint64_t kMagicA = 0xA1B2C3D4E5F60718ULL;
constexpr uint64_t kMagicB = 0xB1C2D3E4F5061728ULL;
constexpr uint64_t kArg3 = 0x3333ULL;
constexpr uint64_t kArg4 = 0x4444ULL;
constexpr int kThreadCalls = 10000;
constexpr int kForkCalls = 512;

int g_failures = 0;

void check(bool ok, const char* expr, int line) {
  if (!ok) {
    ++g_failures;
    std::printf("  [FAIL] line %d: %s\n", line, expr);
  }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

struct WorkerCtx {
  uint64_t magic = 0;
  uint64_t alt_lo = 0;
  uint64_t alt_hi = 0;
  uint64_t allowed_lo = 0;
  uint64_t allowed_hi = 0;
  volatile uint64_t hits = 0;
  volatile uint64_t bad_frames = 0;
  volatile uint64_t bad_altstack = 0;
  volatile uint64_t bad_rip = 0;
  volatile uint64_t last_rip = 0;
  volatile uint64_t last_si_call_addr = 0;
  volatile uint64_t last_rsp = 0;
};

void sud_test_handler(SyscallFrame& frame, void* user_data) {
  auto* ctx = static_cast<WorkerCtx*>(user_data);
  if (ctx == nullptr) {
    return;
  }

  uint64_t bad = ctx->bad_frames;
  if (frame.siginfo_code != SYS_USER_DISPATCH) {
    ++bad;
  }
  if (frame.rax != kDarwinWrite || frame.rdi != ctx->magic ||
      frame.rdx != kArg3 || frame.r10 != kArg4) {
    ++bad;
  }
  if (frame.rsi > static_cast<uint64_t>(kThreadCalls + 8)) {
    ++bad;
  }
  if (frame.rip == 0 || frame.rsp == 0) {
    ++bad;
  }
  ctx->bad_frames = bad;

  const uintptr_t frame_addr = reinterpret_cast<uintptr_t>(&frame);
  if (frame_addr < ctx->alt_lo || frame_addr >= ctx->alt_hi) {
    const uint64_t n = ctx->bad_altstack;
    ctx->bad_altstack = n + 1;
  }

  if (frame.rip >= ctx->allowed_lo && frame.rip < ctx->allowed_hi) {
    const uint64_t n = ctx->bad_rip;
    ctx->bad_rip = n + 1;
  }
  ctx->last_rip = frame.rip;
  ctx->last_si_call_addr = frame.siginfo_call_addr;
  ctx->last_rsp = frame.rsp;

  // Emulate a Darwin BSD syscall returning value0 = kReturnBase + i and
  // setting the ABI carry flag (CF, RFLAGS bit 0).
  frame.rax = kReturnBase + frame.rsi;
  frame.rflags |= 1ULL;

  const uint64_t h = ctx->hits;
  ctx->hits = h + 1;
}

bool run_single_thread(WorkerCtx& ctx) {
  std::printf("\n=== A2 test 1: single-thread SUD interception ===\n");

  const auto allowed = cider::sud::allowed_region();
  const uintptr_t allowed_lo = reinterpret_cast<uintptr_t>(allowed.base);
  const uintptr_t allowed_hi = allowed_lo + allowed.size;
  CHECK(allowed.base != nullptr);
  CHECK(allowed.size == 4096);
  CHECK((allowed_lo & 0xfffU) == 0);

  ctx.magic = kMagicA;
  ctx.allowed_lo = allowed_lo;
  ctx.allowed_hi = allowed_hi;

  SudError err{};
  const SudStatus ps =
      cider::sud::prepare_thread({&sud_test_handler, &ctx}, err);
  if (ps != SudStatus::ok) {
    std::printf("  prepare_thread failed: status=%d errno=%d\n",
                static_cast<int>(ps), err.host_errno);
    CHECK(ps == SudStatus::ok);
    return false;
  }
  CHECK(err.status == SudStatus::ok);

  auto info = cider::sud::thread_info();
  CHECK(info.prepared);
  CHECK(info.selector == Selector::allow);
  CHECK(info.selector_address != nullptr);
  CHECK(info.alt_stack_base != nullptr);
  CHECK(info.alt_stack_size >= 8192);
  CHECK(info.selector_address == cider::sud::selector_address());

  const uintptr_t sel_addr =
      reinterpret_cast<uintptr_t>(info.selector_address);
  CHECK(sel_addr < allowed_lo || sel_addr >= allowed_hi);

  ctx.alt_lo = reinterpret_cast<uintptr_t>(info.alt_stack_base);
  ctx.alt_hi = ctx.alt_lo + info.alt_stack_size;

  const long pid_before = cider::sud::allowed_getpid();
  const long tid_before =
      cider::sud::allowed_syscall(SYS_gettid, 0, 0, 0, 0, 0, 0);
  CHECK(pid_before > 0);
  CHECK(tid_before > 0);
  CHECK(ctx.hits == 0);

  cider::sud::set_selector(Selector::block);

  uint64_t mismatches = 0;
  uint64_t flag_misses = 0;
  for (int i = 0; i < kThreadCalls; ++i) {
    unsigned long flags = 0;
    const long ret =
        a2_guest_syscall(kDarwinWrite, ctx.magic,
                         static_cast<unsigned long>(i), kArg3, kArg4, &flags);
    if (ret != static_cast<long>(kReturnBase + static_cast<uint64_t>(i))) {
      ++mismatches;
      break;
    }
    if ((flags & 1UL) == 0) {
      ++flag_misses;
      break;
    }
  }

  const auto selector_after_loop = cider::sud::current_selector();
  const uint64_t hits_after_loop = ctx.hits;

  unsigned long next_flags = 0;
  const long next_ret = a2_guest_syscall(
      kDarwinWrite, ctx.magic, static_cast<unsigned long>(kThreadCalls), kArg3,
      kArg4, &next_flags);
  const uint64_t hits_after_next = ctx.hits;

  // Host syscalls executed from the allowed page must bypass interception.
  const long pid_in_block = cider::sud::allowed_getpid();
  const uint64_t hits_after_allowed_pid = ctx.hits;
  const long tid_in_block =
      cider::sud::allowed_syscall(SYS_gettid, 0, 0, 0, 0, 0, 0);
  const uint64_t hits_after_allowed_syscall = ctx.hits;
  const auto selector_final = cider::sud::current_selector();

  cider::sud::set_selector(Selector::allow);
  const auto end_info = cider::sud::thread_info();

  std::printf(
      "  hits=%llu (loop=%llu next=%llu allowed_pid=%llu allowed_sys=%llu) "
      "mismatches=%llu flag_misses=%llu bad_frames=%llu bad_alt=%llu "
      "bad_rip=%llu sel_after_loop=%d sel_final=%d\n",
      static_cast<unsigned long long>(ctx.hits),
      static_cast<unsigned long long>(hits_after_loop),
      static_cast<unsigned long long>(hits_after_next),
      static_cast<unsigned long long>(hits_after_allowed_pid),
      static_cast<unsigned long long>(hits_after_allowed_syscall),
      static_cast<unsigned long long>(mismatches),
      static_cast<unsigned long long>(flag_misses),
      static_cast<unsigned long long>(ctx.bad_frames),
      static_cast<unsigned long long>(ctx.bad_altstack),
      static_cast<unsigned long long>(ctx.bad_rip),
      static_cast<int>(selector_after_loop),
      static_cast<int>(selector_final));
  std::printf(
      "  next_ret=0x%llx next_cf=%d pid_ok=%d tid_ok=%d "
      "module_handled=%llu recursion=%llu unexpected=%llu "
      "last_rip=0x%llx last_si_call_addr=0x%llx alt=[0x%llx,0x%llx) "
      "sel_addr=0x%llx\n",
      static_cast<unsigned long long>(next_ret),
      static_cast<int>(next_flags & 1UL),
      static_cast<int>(pid_in_block == pid_before && pid_in_block > 0),
      static_cast<int>(tid_in_block == tid_before && tid_in_block > 0),
      static_cast<unsigned long long>(end_info.handled_count),
      static_cast<unsigned long long>(end_info.recursion_count),
      static_cast<unsigned long long>(end_info.unexpected_count),
      static_cast<unsigned long long>(ctx.last_rip),
      static_cast<unsigned long long>(ctx.last_si_call_addr),
      static_cast<unsigned long long>(ctx.alt_lo),
      static_cast<unsigned long long>(ctx.alt_hi),
      static_cast<unsigned long long>(sel_addr));

  CHECK(mismatches == 0);
  CHECK(flag_misses == 0);
  CHECK(selector_after_loop == Selector::block);
  CHECK(selector_final == Selector::block);
  CHECK(hits_after_loop == static_cast<uint64_t>(kThreadCalls));
  CHECK(hits_after_next == static_cast<uint64_t>(kThreadCalls + 1));
  CHECK(hits_after_allowed_pid == hits_after_next);
  CHECK(hits_after_allowed_syscall == hits_after_next);
  CHECK(next_ret == static_cast<long>(kReturnBase + kThreadCalls));
  CHECK((next_flags & 1UL) != 0);
  CHECK(pid_in_block == pid_before && pid_in_block > 0);
  CHECK(tid_in_block == tid_before && tid_in_block > 0);
  CHECK(ctx.hits == static_cast<uint64_t>(kThreadCalls + 1));
  CHECK(ctx.bad_frames == 0);
  CHECK(ctx.bad_altstack == 0);
  CHECK(ctx.bad_rip == 0);
  CHECK(ctx.last_rip != 0);
  CHECK(end_info.handled_count == static_cast<uint64_t>(kThreadCalls + 1));
  CHECK(end_info.recursion_count == 0);
  CHECK(end_info.unexpected_count == 0);

  // Idempotent prepare on the same thread keeps the existing registration and
  // counters while updating the callback.
  SudError err2{};
  const SudStatus ps2 =
      cider::sud::prepare_thread({&sud_test_handler, &ctx}, err2);
  CHECK(ps2 == SudStatus::ok);
  CHECK(cider::sud::thread_info().handled_count ==
        static_cast<uint64_t>(kThreadCalls + 1));
  CHECK(cider::sud::current_selector() == Selector::allow);
  return true;
}

struct ConcurrentResult {
  bool prepare_ok = false;
  int32_t prepare_errno = 0;
  bool pre_prepared = true;
  bool pre_selector_allow = false;
  uint64_t magic = 0;
  uint64_t hits = 0;
  uint64_t mismatches = 0;
  uint64_t flag_misses = 0;
  uint64_t bad_frames = 0;
  uint64_t bad_altstack = 0;
  uint64_t bad_rip = 0;
  int selector_after_loop = -1;
  int selector_final = -1;
  uint64_t hits_after_loop = 0;
  uint64_t hits_after_next = 0;
  uint64_t hits_after_allowed = 0;
  long next_ret = 0;
  uint64_t next_flags = 0;
  long pid_before = 0;
  long pid_in_block = -1;
  long tid_before = 0;
  long tid_in_block = -1;
  uint64_t selector_addr = 0;
  uint64_t alt_base = 0;
  uint64_t alt_size = 0;
  uint64_t module_handled = 0;
  uint64_t module_recursion = 0;
  uint64_t module_unexpected = 0;
  bool teardown_ok = false;
  int32_t teardown_errno = 0;
  bool prepared_after_teardown = true;
};

void concurrent_worker(int index, WorkerCtx* ctx, ConcurrentResult* result,
                       std::atomic<int>* ready, std::atomic<int>* start,
                       std::atomic<int>* done) {
  result->magic = index == 0 ? kMagicA : kMagicB;
  ctx->magic = result->magic;

  const auto pre_info = cider::sud::thread_info();
  result->pre_prepared = pre_info.prepared;
  result->pre_selector_allow = (pre_info.selector == Selector::allow);

  SudError err{};
  const SudStatus ps =
      cider::sud::prepare_thread({&sud_test_handler, ctx}, err);
  if (ps != SudStatus::ok) {
    result->prepare_errno = err.host_errno;
    ready->fetch_add(1, std::memory_order_release);
    done->fetch_add(1, std::memory_order_release);
    return;
  }
  result->prepare_ok = true;

  const auto allowed = cider::sud::allowed_region();
  ctx->allowed_lo = reinterpret_cast<uintptr_t>(allowed.base);
  ctx->allowed_hi = ctx->allowed_lo + allowed.size;

  auto info = cider::sud::thread_info();
  ctx->alt_lo = reinterpret_cast<uintptr_t>(info.alt_stack_base);
  ctx->alt_hi = ctx->alt_lo + info.alt_stack_size;
  result->selector_addr = reinterpret_cast<uintptr_t>(info.selector_address);
  result->alt_base = ctx->alt_lo;
  result->alt_size = info.alt_stack_size;

  result->pid_before = cider::sud::allowed_getpid();
  result->tid_before =
      cider::sud::allowed_syscall(SYS_gettid, 0, 0, 0, 0, 0, 0);

  cider::sud::set_selector(Selector::block);

  ready->fetch_add(1, std::memory_order_release);
  while (start->load(std::memory_order_acquire) == 0) {
    std::atomic_signal_fence(std::memory_order_seq_cst);
  }

  for (int i = 0; i < kThreadCalls; ++i) {
    unsigned long flags = 0;
    const long ret =
        a2_guest_syscall(kDarwinWrite, ctx->magic,
                         static_cast<unsigned long>(i), kArg3, kArg4, &flags);
    if (ret != static_cast<long>(kReturnBase + static_cast<uint64_t>(i))) {
      ++result->mismatches;
      break;
    }
    if ((flags & 1UL) == 0) {
      ++result->flag_misses;
      break;
    }
  }

  result->selector_after_loop =
      static_cast<int>(cider::sud::current_selector());
  result->hits_after_loop = ctx->hits;

  result->next_ret = a2_guest_syscall(
      kDarwinWrite, ctx->magic, static_cast<unsigned long>(kThreadCalls),
      kArg3, kArg4, &result->next_flags);
  result->hits_after_next = ctx->hits;

  result->pid_in_block = cider::sud::allowed_getpid();
  result->tid_in_block =
      cider::sud::allowed_syscall(SYS_gettid, 0, 0, 0, 0, 0, 0);
  result->hits_after_allowed = ctx->hits;
  result->selector_final =
      static_cast<int>(cider::sud::current_selector());

  cider::sud::set_selector(Selector::allow);

  const auto end_info = cider::sud::thread_info();
  result->hits = ctx->hits;
  result->bad_frames = ctx->bad_frames;
  result->bad_altstack = ctx->bad_altstack;
  result->bad_rip = ctx->bad_rip;
  result->module_handled = end_info.handled_count;
  result->module_recursion = end_info.recursion_count;
  result->module_unexpected = end_info.unexpected_count;

  SudError terr{};
  const SudStatus ts = cider::sud::teardown_thread(terr);
  result->teardown_ok = (ts == SudStatus::ok);
  result->teardown_errno = terr.host_errno;
  result->prepared_after_teardown = cider::sud::thread_info().prepared;

  done->fetch_add(1, std::memory_order_release);
}

bool run_concurrent_threads() {
  std::printf("\n=== A2 test 2: two concurrent threads x 10,000 syscalls ===\n");

  WorkerCtx ctx0{};
  WorkerCtx ctx1{};
  ConcurrentResult res0{};
  ConcurrentResult res1{};

  std::atomic<int> ready{0};
  std::atomic<int> start{0};
  std::atomic<int> done{0};

  std::thread t0(concurrent_worker, 0, &ctx0, &res0, &ready, &start, &done);
  std::thread t1(concurrent_worker, 1, &ctx1, &res1, &ready, &start, &done);

  while (ready.load(std::memory_order_acquire) < 2) {
    std::atomic_signal_fence(std::memory_order_seq_cst);
  }
  start.store(1, std::memory_order_release);
  while (done.load(std::memory_order_acquire) < 2) {
    std::atomic_signal_fence(std::memory_order_seq_cst);
  }

  t0.join();
  t1.join();

  const ConcurrentResult* results[2] = {&res0, &res1};
  for (int i = 0; i < 2; ++i) {
    const ConcurrentResult& r = *results[i];
    std::printf(
        "  thread[%d]: prepare_ok=%d hits=%llu mismatches=%llu "
        "flag_misses=%llu bad_frames=%llu bad_alt=%llu bad_rip=%llu "
        "sel_after_loop=%d sel_final=%d next_ret=0x%llx next_cf=%d "
        "hits_loop=%llu hits_next=%llu hits_allowed=%llu pid_ok=%d tid_ok=%d "
        "module_handled=%llu recursion=%llu unexpected=%llu "
        "sel_addr=0x%llx alt_base=0x%llx alt_size=%llu "
        "teardown_ok=%d prepared_after=%d\n",
        i, static_cast<int>(r.prepare_ok),
        static_cast<unsigned long long>(r.hits),
        static_cast<unsigned long long>(r.mismatches),
        static_cast<unsigned long long>(r.flag_misses),
        static_cast<unsigned long long>(r.bad_frames),
        static_cast<unsigned long long>(r.bad_altstack),
        static_cast<unsigned long long>(r.bad_rip),
        r.selector_after_loop, r.selector_final,
        static_cast<unsigned long long>(r.next_ret),
        static_cast<int>(r.next_flags & 1UL),
        static_cast<unsigned long long>(r.hits_after_loop),
        static_cast<unsigned long long>(r.hits_after_next),
        static_cast<unsigned long long>(r.hits_after_allowed),
        static_cast<int>(r.pid_before == r.pid_in_block && r.pid_in_block > 0),
        static_cast<int>(r.tid_before == r.tid_in_block && r.tid_in_block > 0),
        static_cast<unsigned long long>(r.module_handled),
        static_cast<unsigned long long>(r.module_recursion),
        static_cast<unsigned long long>(r.module_unexpected),
        static_cast<unsigned long long>(r.selector_addr),
        static_cast<unsigned long long>(r.alt_base),
        static_cast<unsigned long long>(r.alt_size),
        static_cast<int>(r.teardown_ok),
        static_cast<int>(r.prepared_after_teardown));
  }

  for (int i = 0; i < 2; ++i) {
    const ConcurrentResult& r = *results[i];
    CHECK(r.prepare_ok);
    CHECK(!r.pre_prepared);
    CHECK(r.pre_selector_allow);
    CHECK(r.hits == static_cast<uint64_t>(kThreadCalls + 1));
    CHECK(r.mismatches == 0);
    CHECK(r.flag_misses == 0);
    CHECK(r.bad_frames == 0);
    CHECK(r.bad_altstack == 0);
    CHECK(r.bad_rip == 0);
    CHECK(r.selector_after_loop == static_cast<int>(Selector::block));
    CHECK(r.selector_final == static_cast<int>(Selector::block));
    CHECK(r.next_ret == static_cast<long>(kReturnBase + kThreadCalls));
    CHECK((r.next_flags & 1UL) != 0);
    CHECK(r.hits_after_loop == static_cast<uint64_t>(kThreadCalls));
    CHECK(r.hits_after_next == static_cast<uint64_t>(kThreadCalls + 1));
    CHECK(r.hits_after_allowed == r.hits_after_next);
    CHECK(r.pid_before > 0 && r.pid_in_block == r.pid_before);
    CHECK(r.tid_before > 0 && r.tid_in_block == r.tid_before);
    CHECK(r.module_handled == static_cast<uint64_t>(kThreadCalls + 1));
    CHECK(r.module_recursion == 0);
    CHECK(r.module_unexpected == 0);
    CHECK(r.selector_addr != 0);
    CHECK(r.alt_base != 0);
    CHECK(r.alt_size == cider::sud::kDefaultAltStackSize);
    CHECK(r.teardown_ok);
    CHECK(!r.prepared_after_teardown);
  }

  CHECK(res0.selector_addr != res1.selector_addr);
  CHECK(res0.alt_base != res1.alt_base);
  CHECK(res0.tid_before != res1.tid_before);
  CHECK(res0.hits + res1.hits ==
        static_cast<uint64_t>(2 * (kThreadCalls + 1)));
  return true;
}

bool run_fork_child_test(WorkerCtx& parent_ctx) {
  std::printf("\n=== A2 test 3: fork child re-registration ===\n");

  const long parent_tid =
      cider::sud::allowed_syscall(SYS_gettid, 0, 0, 0, 0, 0, 0);
  CHECK(parent_tid > 0);
  CHECK(cider::sud::thread_info().prepared);

  std::fflush(stdout);
  const pid_t child = fork();
  if (child < 0) {
    CHECK(child >= 0);
    return false;
  }

  if (child == 0) {
    WorkerCtx ctx{};
    ctx.magic = kMagicB;
    const auto allowed = cider::sud::allowed_region();
    ctx.allowed_lo = reinterpret_cast<uintptr_t>(allowed.base);
    ctx.allowed_hi = ctx.allowed_lo + allowed.size;

    SudError err{};
    if (cider::sud::prepare_thread({&sud_test_handler, &ctx}, err) !=
        SudStatus::ok) {
      _exit(10);
    }

    const auto info = cider::sud::thread_info();
    ctx.alt_lo = reinterpret_cast<uintptr_t>(info.alt_stack_base);
    ctx.alt_hi = ctx.alt_lo + info.alt_stack_size;

    const long pid_before = cider::sud::allowed_getpid();
    const long tid_before =
        cider::sud::allowed_syscall(SYS_gettid, 0, 0, 0, 0, 0, 0);

    cider::sud::set_selector(Selector::block);
    uint64_t mismatches = 0;
    uint64_t flag_misses = 0;
    for (int i = 0; i < kForkCalls; ++i) {
      unsigned long flags = 0;
      const long ret =
          a2_guest_syscall(kDarwinWrite, ctx.magic,
                           static_cast<unsigned long>(i), kArg3, kArg4, &flags);
      if (ret != static_cast<long>(kReturnBase + static_cast<uint64_t>(i))) {
        ++mismatches;
        break;
      }
      if ((flags & 1UL) == 0) {
        ++flag_misses;
        break;
      }
    }
    const int sel_after = static_cast<int>(cider::sud::current_selector());
    const long pid_in_block = cider::sud::allowed_getpid();
    const long tid_in_block =
        cider::sud::allowed_syscall(SYS_gettid, 0, 0, 0, 0, 0, 0);
    const uint64_t hits_after_allowed = ctx.hits;

    cider::sud::set_selector(Selector::allow);
    const auto end_info = cider::sud::thread_info();

    SudError terr{};
    const bool teardown_ok =
        cider::sud::teardown_thread(terr) == SudStatus::ok;
    const bool prepared_after = cider::sud::thread_info().prepared;

    const bool ok =
        ctx.hits == static_cast<uint64_t>(kForkCalls) && mismatches == 0 &&
        flag_misses == 0 && ctx.bad_frames == 0 && ctx.bad_altstack == 0 &&
        ctx.bad_rip == 0 && sel_after == static_cast<int>(Selector::block) &&
        pid_in_block == pid_before && pid_before > 0 &&
        tid_in_block == tid_before && tid_before > 0 &&
        tid_in_block != parent_tid && hits_after_allowed == ctx.hits &&
        end_info.handled_count == static_cast<uint64_t>(kForkCalls) &&
        end_info.recursion_count == 0 && end_info.unexpected_count == 0 &&
        teardown_ok && !prepared_after;
    _exit(ok ? 0 : 11);
  }

  int status = 0;
  const pid_t waited = waitpid(child, &status, 0);
  const bool exited_ok =
      waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  std::printf("  child pid=%ld exited_ok=%d status=%d\n",
              static_cast<long>(child), static_cast<int>(exited_ok), status);
  CHECK(exited_ok);

  // The parent's own registration must remain intact after the child ran.
  const uint64_t parent_hits_before = parent_ctx.hits;
  const uint64_t parent_handled_before =
      cider::sud::thread_info().handled_count;
  cider::sud::set_selector(Selector::block);
  unsigned long flags = 0;
  const long ret = a2_guest_syscall(kDarwinWrite, parent_ctx.magic, 424242UL,
                                    kArg3, kArg4, &flags);
  const int sel_after = static_cast<int>(cider::sud::current_selector());
  const long pid_in_block = cider::sud::allowed_getpid();
  const uint64_t parent_hits_after = parent_ctx.hits;
  cider::sud::set_selector(Selector::allow);
  const auto parent_info = cider::sud::thread_info();

  std::printf(
      "  parent after fork: ret=0x%llx cf=%d hits_delta=%llu sel_after=%d "
      "pid_ok=%d handled=%llu recursion=%llu unexpected=%llu\n",
      static_cast<unsigned long long>(ret), static_cast<int>(flags & 1UL),
      static_cast<unsigned long long>(parent_hits_after - parent_hits_before),
      sel_after, static_cast<int>(pid_in_block > 0),
      static_cast<unsigned long long>(parent_info.handled_count),
      static_cast<unsigned long long>(parent_info.recursion_count),
      static_cast<unsigned long long>(parent_info.unexpected_count));

  CHECK(ret == static_cast<long>(kReturnBase + 424242UL));
  CHECK((flags & 1UL) != 0);
  CHECK(sel_after == static_cast<int>(Selector::block));
  CHECK(pid_in_block > 0);
  CHECK(parent_hits_after == parent_hits_before + 1);
  CHECK(parent_info.handled_count == parent_handled_before + 1);
  CHECK(parent_info.recursion_count == 0);
  CHECK(parent_info.unexpected_count == 0);
  return true;
}

bool run_scoped_allow_and_teardown(WorkerCtx& ctx) {
  std::printf("\n=== A2 test 4: ScopedAllow and teardown ===\n");

  const uint64_t hits_before = ctx.hits;
  cider::sud::set_selector(Selector::block);
  {
    cider::sud::ScopedAllow guard;
    CHECK(cider::sud::current_selector() == Selector::allow);
    const long pid = ::syscall(SYS_getpid);
    CHECK(pid > 0);
  }
  CHECK(cider::sud::current_selector() == Selector::block);
  const uint64_t hits_after_guard = ctx.hits;
  cider::sud::set_selector(Selector::allow);
  CHECK(hits_after_guard == hits_before);

  SudError err{};
  const SudStatus ts = cider::sud::teardown_thread(err);
  CHECK(ts == SudStatus::ok);
  CHECK(cider::sud::current_selector() == Selector::allow);
  CHECK(!cider::sud::thread_info().prepared);
  const long pid = ::syscall(SYS_getpid);
  CHECK(pid > 0);

  std::printf("  ScopedAllow kept allow-syscall alive (hits_delta=%llu); "
              "teardown status=%d prepared=%d host_pid_ok=%d\n",
              static_cast<unsigned long long>(hits_after_guard - hits_before),
              static_cast<int>(ts),
              static_cast<int>(cider::sud::thread_info().prepared),
              static_cast<int>(pid > 0));
  return true;
}

struct UcontextCtx {
  uint64_t magic = 0;
  uint64_t hits = 0;
  uint64_t bad = 0;
};

// Opt-in callback operating on the real SIGSYS ucontext_t, like the production
// boot/thread_sud handlers.
void ucontext_fast_handler(ucontext_t* uc, void* user_data) {
  auto* ctx = static_cast<UcontextCtx*>(user_data);
  if (ctx == nullptr || uc == nullptr) {
    if (ctx != nullptr) {
      ++ctx->bad;
    }
    return;
  }
  greg_t* const g = uc->uc_mcontext.gregs;
  if (static_cast<uint64_t>(g[REG_RDI]) != ctx->magic ||
      static_cast<uint64_t>(g[REG_RAX]) != kDarwinWrite ||
      static_cast<uint64_t>(g[REG_RDX]) != kArg3 ||
      static_cast<uint64_t>(g[REG_R10]) != kArg4 ||
      static_cast<uint64_t>(g[REG_RSI]) > static_cast<uint64_t>(kThreadCalls + 8) ||
      g[REG_RIP] == 0 || g[REG_RSP] == 0) {
    ++ctx->bad;
  }
  g[REG_RAX] =
      static_cast<greg_t>(kReturnBase + static_cast<uint64_t>(g[REG_RSI]));
  g[REG_EFL] = static_cast<greg_t>(g[REG_EFL] | 1);
  ++ctx->hits;
}

bool run_ucontext_fast_path() {
  std::printf("\n=== A2 test 5: ucontext_handler fast path ===\n");
  UcontextCtx ctx{};
  ctx.magic = kMagicB;

  SudError err{};
  cider::sud::ThreadOptions options{};
  options.ucontext_handler = &ucontext_fast_handler;
  options.user_data = &ctx;
  CHECK(cider::sud::prepare_thread(options, err) == SudStatus::ok);
  CHECK(cider::sud::thread_info().prepared);

  cider::sud::set_selector(Selector::block);
  uint64_t mismatches = 0;
  uint64_t flag_misses = 0;
  for (int i = 0; i < kThreadCalls; ++i) {
    unsigned long flags = 0;
    const long ret =
        a2_guest_syscall(kDarwinWrite, ctx.magic, static_cast<unsigned long>(i),
                         kArg3, kArg4, &flags);
    if (ret != static_cast<long>(kReturnBase + static_cast<uint64_t>(i))) {
      ++mismatches;
      break;
    }
    if ((flags & 1UL) == 0) {
      ++flag_misses;
      break;
    }
  }
  const Selector selector_after_loop = cider::sud::current_selector();
  const auto info = cider::sud::thread_info();
  cider::sud::set_selector(Selector::allow);

  std::printf("  hits=%llu mismatches=%llu flag_misses=%llu bad=%llu "
              "sel=%d handled=%llu recursion=%llu unexpected=%llu\n",
              static_cast<unsigned long long>(ctx.hits),
              static_cast<unsigned long long>(mismatches),
              static_cast<unsigned long long>(flag_misses),
              static_cast<unsigned long long>(ctx.bad),
              static_cast<int>(selector_after_loop),
              static_cast<unsigned long long>(info.handled_count),
              static_cast<unsigned long long>(info.recursion_count),
              static_cast<unsigned long long>(info.unexpected_count));

  CHECK(mismatches == 0);
  CHECK(flag_misses == 0);
  CHECK(ctx.bad == 0);
  CHECK(ctx.hits == static_cast<uint64_t>(kThreadCalls));
  CHECK(selector_after_loop == Selector::block);
  CHECK(info.handled_count == static_cast<uint64_t>(kThreadCalls));
  CHECK(info.recursion_count == 0);
  CHECK(info.unexpected_count == 0);

  // Idempotent re-prepare keeps the registration and ucontext handler.
  CHECK(cider::sud::prepare_thread(options, err) == SudStatus::ok);
  CHECK(cider::sud::current_selector() == Selector::allow);
  CHECK(cider::sud::thread_info().handled_count ==
        static_cast<uint64_t>(kThreadCalls));

  const SudStatus ts = cider::sud::teardown_thread(err);
  CHECK(ts == SudStatus::ok);
  CHECK(!cider::sud::thread_info().prepared);
  return true;
}

}  // namespace

int main() {
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  std::printf("A2 SUD verification test (contract v%u)\n",
              static_cast<unsigned>(cider::sud::kSudContractVersion));

  WorkerCtx main_ctx{};
  const bool single_ok = run_single_thread(main_ctx);
  const bool concurrent_ok = run_concurrent_threads();
  const bool fork_ok = single_ok && run_fork_child_test(main_ctx);
  const bool final_ok = single_ok && run_scoped_allow_and_teardown(main_ctx);
  const bool ucontext_ok = final_ok && run_ucontext_fast_path();

  const bool all_ok = single_ok && concurrent_ok && fork_ok && final_ok &&
                      ucontext_ok && g_failures == 0;
  std::printf("\nA2 SUD RESULT: %s (failures=%d)\n",
              all_ok ? "PASS" : "FAIL", g_failures);
  return all_ok ? 0 : 1;
}
