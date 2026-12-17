// SPDX-License-Identifier: GPL-3.0-or-later
//
// K2 standalone verification: controlled guest word store/CAS fault
// containment, non-controlled SIGSEGV chaining, ThreadHost lifecycle,
// host thread factory, and x86_64 thread state/info queries.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "signals.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                        \
  do {                                                                     \
    ++g_checks;                                                            \
    if (!(cond)) {                                                         \
      ++g_failures;                                                        \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                      \
  } while (0)

volatile sig_atomic_t g_prev_segv_hits = 0;
sigjmp_buf g_prev_segv_jmp;

void prev_segv_handler(int) {
  g_prev_segv_hits = 1;
  siglongjmp(g_prev_segv_jmp, 1);
}

bool g_child_saw_null = false;

void* child_main(void*) {
  g_child_saw_null = (idroid::current_thread() == nullptr);
  return nullptr;
}

}  // namespace

int main() {
  // Save a host SIGSEGV handler first: install_signal_handlers must chain to it
  // for faults outside the controlled guest-word instruction range.
  {
    struct sigaction prev{};
    prev.sa_handler = prev_segv_handler;
    sigemptyset(&prev.sa_mask);
    prev.sa_flags = 0;
    CHECK(sigaction(SIGSEGV, &prev, nullptr) == 0);
  }

  idroid::install_signal_handlers();

  // --- store32 normal and controlled faults -------------------------------
  uint32_t word = 0;
  CHECK(idroid_guest_store32(&word, 0x11223344u) == 0);
  CHECK(word == 0x11223344u);

  CHECK(idroid_guest_store32(reinterpret_cast<void*>(0xdead0000ull), 0x55u) == -1);
  CHECK(idroid_guest_store32(nullptr, 0x55u) == -1);

  // Read-only page: fault must be contained and return -1.
  void* ro = mmap(nullptr, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(ro != MAP_FAILED);
  if (ro != MAP_FAILED) {
    CHECK(idroid_guest_store32(ro, 0xabcdef01u) == -1);
    CHECK(idroid_guest_cas32(static_cast<uint32_t*>(ro), &word, 0x77u) == -1);
    CHECK(word == 0x11223344u);
    munmap(ro, 4096);
  }

  // --- cas32 swap / mismatch / faults -------------------------------------
  uint32_t val = 0x11111111u;
  uint32_t expected = 0x11111111u;
  CHECK(idroid_guest_cas32(&val, &expected, 0x22222222u) == 1);
  CHECK(val == 0x22222222u);
  CHECK(expected == 0x11111111u);

  expected = 0x11111111u;
  CHECK(idroid_guest_cas32(&val, &expected, 0x33333333u) == 0);
  CHECK(val == 0x22222222u);
  CHECK(expected == 0x22222222u);

  uint32_t seen = 0x12345678u;
  CHECK(idroid_guest_cas32(reinterpret_cast<uint32_t*>(0xdead0000ull), &seen, 0x1u) == -1);
  CHECK(seen == 0x12345678u);

  // Invalid *expected pointer: fault while reading it must also return -1.
  CHECK(idroid_guest_cas32(&val, reinterpret_cast<uint32_t*>(0xdead0000ull), 0x1u) == -1);
  CHECK(val == 0x22222222u);

  // --- unrelated host SIGSEGV is not swallowed ----------------------------
  CHECK(g_prev_segv_hits == 0);
  if (sigsetjmp(g_prev_segv_jmp, 1) == 0) {
    volatile uint32_t* bad = reinterpret_cast<volatile uint32_t*>(0xdead0000ull);
    *bad = 1;
    CHECK(false);  // must not reach here
  } else {
    CHECK(g_prev_segv_hits == 1);
  }

  // --- probes are disabled on x86_64 --------------------------------------
  idroid::probes_enable(true);
  idroid::probe_add(0x1000, 1);
  idroid::probes_arm();
  idroid::probe_tick();
  idroid::probes_before_fork();
  idroid::probes_after_fork();
  CHECK(!idroid::probes_configured());
  CHECK(idroid::g_probe_after == 2000u);

  // --- ThreadHost lifecycle + host thread factory -------------------------
  CHECK(idroid::current_thread() == nullptr);
  idroid::ThreadHost* th = idroid::thread_prepare();
  CHECK(th != nullptr);
  CHECK(th->magic == idroid::ThreadHost::kMagic);
  CHECK(th->host_tid == static_cast<int32_t>(syscall(SYS_gettid)));
  CHECK(idroid::current_thread() == th);
  CHECK(idroid::thread_registered(th));

  pthread_t child{};
  CHECK(idroid::create_host_thread(&child, nullptr, child_main, nullptr) == 0);
  CHECK(pthread_join(child, nullptr) == 0);
  CHECK(g_child_saw_null);

  // --- thread state/info queries ------------------------------------------
  th->thread_port = 0x1234u;
  th->tsd = 0x70000000ull;
  idroid::set_dispatchqueue_offset(0x40ull);

  uint32_t info[32] = {};
  uint32_t count = 32;
  CHECK(idroid::thread_info_port(0x1234u, 3, info, &count) == 0);
  CHECK(count == 10u);
  CHECK(info[6] == 1u || info[6] == 2u || info[6] == 3u);  // run_state
  count = 32;
  CHECK(idroid::thread_info_port(0x1234u, 4, info, &count) == 0);
  uint64_t ident[3] = {};
  std::memcpy(ident, info, sizeof ident);
  CHECK(ident[0] == static_cast<uint64_t>(th->host_tid));
  CHECK(ident[1] == 0x70000000ull);
  CHECK(ident[2] == 0x70000040ull);
  count = 32;
  CHECK(idroid::thread_info_port(0x1234u, 5, info, &count) == 0);
  CHECK(count == 28u);
  count = 32;
  CHECK(idroid::thread_info_port(0x1234u, 99, info, &count) == 4);
  CHECK(idroid::thread_info_port(0x9999u, 3, info, &count) == 4);

  // Register read/write via a synthetic snapshot (self thread in_call).
  ucontext_t fake{};
  uint8_t fpstate[512] = {};
  fake.uc_mcontext.gregs[REG_RAX] = 0x1122;
  fake.uc_mcontext.gregs[REG_RBX] = 0x3344;
  fake.uc_mcontext.gregs[REG_RCX] = 0x5566;
  fake.uc_mcontext.gregs[REG_RDX] = 0x7788;
  fake.uc_mcontext.gregs[REG_RDI] = 0x99aa;
  fake.uc_mcontext.gregs[REG_RSI] = 0xbbcc;
  fake.uc_mcontext.gregs[REG_RBP] = 0xddee;
  fake.uc_mcontext.gregs[REG_RSP] = 0x70001000;
  fake.uc_mcontext.gregs[REG_R8] = 0x1010;
  fake.uc_mcontext.gregs[REG_R9] = 0x2020;
  fake.uc_mcontext.gregs[REG_R10] = 0x3030;
  fake.uc_mcontext.gregs[REG_R11] = 0x4040;
  fake.uc_mcontext.gregs[REG_R12] = 0x5050;
  fake.uc_mcontext.gregs[REG_R13] = 0x6060;
  fake.uc_mcontext.gregs[REG_R14] = 0x7070;
  fake.uc_mcontext.gregs[REG_R15] = 0x8080;
  fake.uc_mcontext.gregs[REG_RIP] = 0x400000;
  fake.uc_mcontext.gregs[REG_EFL] = 0x246;
  fake.uc_mcontext.fpregs = reinterpret_cast<fpregset_t>(fpstate);
  th->in_call = &fake;

  uint32_t state[132] = {};
  count = 132;
  CHECK(idroid::thread_get_state_port(0x1234u, 4, state, &count) == 0);
  CHECK(count == 42u);
  uint64_t regs[21] = {};
  std::memcpy(regs, state, sizeof regs);
  CHECK(regs[0] == 0x1122u);   // rax
  CHECK(regs[1] == 0x3344u);   // rbx
  CHECK(regs[6] == 0xddeeu);   // rbp
  CHECK(regs[7] == 0x70001000u);  // rsp
  CHECK(regs[16] == 0x400000u);   // rip
  CHECK((regs[17] & 0x202u) == 0x202u);
  count = 132;
  CHECK(idroid::thread_get_state_port(0x1234u, 5, state, &count) == 0);
  CHECK(count == 131u);
  count = 132;
  CHECK(idroid::thread_get_state_port(0x1234u, 6, state, &count) == 0);
  CHECK(count == 4u);
  count = 1;
  CHECK(idroid::thread_get_state_port(0x1234u, 4, state, &count) == 4);
  CHECK(idroid::thread_suspend_port(0x9999u) == 4);
  CHECK(idroid::thread_resume_port(0x9999u) == 4);
  th->in_call = nullptr;

  // --- retire -------------------------------------------------------------
  idroid::thread_retire();
  CHECK(idroid::current_thread() == nullptr);
  CHECK(!idroid::thread_registered(th));

  if (g_failures == 0) {
    std::printf("k2_signal_test: all %d checks passed\n", g_checks);
    return 0;
  }
  std::fprintf(stderr, "k2_signal_test: %d/%d checks failed\n", g_failures, g_checks);
  return 1;
}
