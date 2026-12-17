// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B4 (threads) verification tests.
//
// Coverage:
//   1. Darwin x86_64 ABI structure sizes/offsets (compile-time + runtime).
//   2. Linux ucontext_t <-> Darwin mcontext64 / DarwinSigFrame round-trips:
//      - all 16 GPRs, RFLAGS mask sanitization/preservation, RIP/RSP, CS/FS/GS
//      - real FXSAVE64 capture with XMM0-15 sentinels + 512-byte FXSAVE parity
//      - handler/trampoline rewrite, altstack placement, FXRSTOR64 reload of
//        translated state, and negative validation paths.
//   3. Two concurrent threads each running an independent ThreadLifecycle
//      (distinct SUD selector + altstack + %gs TSD), interleaved %gs writes
//      and intercepted syscalls, host %fs TLS isolation, ordered teardown.
//   4. fork() child lifecycle reset: pthread_atfork automatically re-registers
//      SUD for the child TID, allocates a fresh independent TSD with reset
//      initial slots, and keeps parent SUD/TSD/host TLS completely isolated.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <thread>
#include <ucontext.h>
#include <unistd.h>

#include "arch/x86_64/threads/darwin_state.h"
#include "arch/x86_64/threads/thread_lifecycle.h"

#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2
#endif

namespace state = cider::arch::x86_64::threads;
namespace tsd = cider::arch::x86_64::tsd;
namespace sud = cider::sud;

using state::LifecycleError;
using state::LifecycleStatus;
using state::ThreadLifecycle;
using state::ThreadLifecycleOptions;
using state::ThreadLifecycleSnapshot;

extern "C" {
long b4_guest_syscall(unsigned long nr, unsigned long a1, unsigned long a2,
                      unsigned long a3, unsigned long a4,
                      unsigned long* out_flags);
void b4_capture_xmm_sentinels(uint8_t* fxsave_out,
                              const uint8_t* xmm_sentinels);
void b4_load_fxsave_and_read_xmm(const uint8_t* fxsave_in, uint8_t* xmm_out);
}

// Extra compile-time assertions directly in the test translation unit.
static_assert(sizeof(state::x86_thread_state64_t) == 168);
static_assert(sizeof(state::x86_float_state64_t) == 524);
static_assert(sizeof(state::x86_exception_state64_t) == 16);
static_assert(sizeof(state::DarwinMContext64) == 712);
static_assert(sizeof(state::DarwinUContext64) == 56);
static_assert(sizeof(state::DarwinSigInfo) == 104);
static_assert(sizeof(state::DarwinSigFrame) == 896);
static_assert(offsetof(state::x86_thread_state64_t, rip) == 128);
static_assert(offsetof(state::x86_thread_state64_t, rflags) == 136);
static_assert(offsetof(state::x86_float_state64_t, fpu_xmm0) == 168);
static_assert(offsetof(state::x86_float_state64_t, fpu_xmm15) == 408);
static_assert(offsetof(state::DarwinMContext64, fs) == 184);
static_assert(offsetof(state::DarwinSigFrame, mc) == 176);
static_assert(sizeof(struct _libc_fpstate) == 512);

namespace {

int g_failures = 0;

void check_impl(bool ok, const char* expr, int line) {
  if (!ok) {
    ++g_failures;
    std::printf("  [FAIL] line %d: %s\n", line, expr);
  }
}

void check_eq_u64_impl(uint64_t actual, uint64_t expected, const char* what,
                       int line) {
  if (actual != expected) {
    ++g_failures;
    std::printf("  [FAIL] line %d: %s got=0x%016llx expected=0x%016llx\n",
                line, what, static_cast<unsigned long long>(actual),
                static_cast<unsigned long long>(expected));
  }
}

void check_eq_i64_impl(int64_t actual, int64_t expected, const char* what,
                       int line) {
  if (actual != expected) {
    ++g_failures;
    std::printf("  [FAIL] line %d: %s got=%lld expected=%lld\n", line, what,
                static_cast<long long>(actual),
                static_cast<long long>(expected));
  }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)
#define CHECK_EQ_U64(actual, expected, what) \
  check_eq_u64_impl(static_cast<uint64_t>(actual), static_cast<uint64_t>(expected), what, __LINE__)
#define CHECK_EQ_I64(actual, expected, what) \
  check_eq_i64_impl(static_cast<int64_t>(actual), static_cast<int64_t>(expected), what, __LINE__)

// Host TLS sentinels (%fs based on glibc x86_64) to prove %gs switching never
// disturbs host thread-local state.
thread_local uint64_t g_host_tls_magic = 0;
thread_local uint64_t g_host_tls_magic2 = 0;
thread_local char g_host_tls_str[64] = "host-tls-unset";

inline uint64_t as_u64(const void* pointer) noexcept {
  return static_cast<uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

inline uint16_t load_u16(const uint8_t* p) {
  uint16_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

inline uint32_t load_u32(const uint8_t* p) {
  uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

inline uint64_t gs_read_0() {
  uint64_t v = 0;
  __asm__ __volatile__("movq %%gs:0, %0" : "=r"(v)::"memory");
  return v;
}

inline uint64_t gs_read_8() {
  uint64_t v = 0;
  __asm__ __volatile__("movq %%gs:8, %0" : "=r"(v)::"memory");
  return v;
}

inline uint64_t gs_read_16() {
  uint64_t v = 0;
  __asm__ __volatile__("movq %%gs:16, %0" : "=r"(v)::"memory");
  return v;
}

inline void gs_write_8(uint64_t v) {
  __asm__ __volatile__("movq %0, %%gs:8" : : "r"(v) : "memory");
}

inline void gs_write_16(uint64_t v) {
  __asm__ __volatile__("movq %0, %%gs:16" : : "r"(v) : "memory");
}

// ---------------------------------------------------------------------------
// Test 1: ABI layout assertions.
// ---------------------------------------------------------------------------

void run_abi_tests() {
  std::printf("\n=== B4 test 1: Darwin x86_64 ABI sizes & offsets ===\n");

  CHECK_EQ_U64(sizeof(state::DarwinSigAltStack), 24, "sizeof DarwinSigAltStack");
  CHECK_EQ_U64(offsetof(state::DarwinSigAltStack, ss_sp), 0, "ss_sp");
  CHECK_EQ_U64(offsetof(state::DarwinSigAltStack, ss_size), 8, "ss_size");
  CHECK_EQ_U64(offsetof(state::DarwinSigAltStack, ss_flags), 16, "ss_flags");

  CHECK_EQ_U64(sizeof(state::DarwinSigInfo), 104, "sizeof DarwinSigInfo");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, signo), 0, "si_signo");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, err), 4, "si_errno");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, code), 8, "si_code");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, pid), 12, "si_pid");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, uid), 16, "si_uid");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, status), 20, "si_status");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, addr), 24, "si_addr");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, value), 32, "si_value");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, band), 40, "si_band");
  CHECK_EQ_U64(offsetof(state::DarwinSigInfo, pad), 48, "__pad");

  CHECK_EQ_U64(sizeof(state::x86_exception_state64_t), 16, "sizeof x86_exception_state64_t");
  CHECK_EQ_U64(offsetof(state::x86_exception_state64_t, trapno), 0, "trapno");
  CHECK_EQ_U64(offsetof(state::x86_exception_state64_t, cpu), 2, "cpu");
  CHECK_EQ_U64(offsetof(state::x86_exception_state64_t, err), 4, "err");
  CHECK_EQ_U64(offsetof(state::x86_exception_state64_t, faultvaddr), 8, "faultvaddr");

  CHECK_EQ_U64(sizeof(state::x86_thread_state64_t), 168, "sizeof x86_thread_state64_t");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, rax), 0, "ss.rax");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, rdi), 32, "ss.rdi");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, rsp), 56, "ss.rsp");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, r8), 64, "ss.r8");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, r15), 120, "ss.r15");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, rip), 128, "ss.rip");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, rflags), 136, "ss.rflags");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, cs), 144, "ss.cs");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, fs), 152, "ss.fs");
  CHECK_EQ_U64(offsetof(state::x86_thread_state64_t, gs), 160, "ss.gs");

  CHECK_EQ_U64(sizeof(state::x86_float_state64_t), 524, "sizeof x86_float_state64_t");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_reserved), 0, "fpu_reserved");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_fcw), 8, "fpu_fcw");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_fsw), 10, "fpu_fsw");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_ftw), 12, "fpu_ftw");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_fop), 14, "fpu_fop");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_mxcsr), 32, "fpu_mxcsr");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_mxcsrmask), 36, "fpu_mxcsrmask");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_stmm0), 40, "fpu_stmm0");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_stmm7), 152, "fpu_stmm7");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_xmm0), 168, "fpu_xmm0");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_xmm15), 408, "fpu_xmm15");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_rsrv4), 424, "fpu_rsrv4");
  CHECK_EQ_U64(offsetof(state::x86_float_state64_t, fpu_reserved1), 520, "fpu_reserved1");

  CHECK_EQ_U64(sizeof(state::DarwinMContext64), 712, "sizeof DarwinMContext64");
  CHECK_EQ_U64(offsetof(state::DarwinMContext64, es), 0, "mc.es");
  CHECK_EQ_U64(offsetof(state::DarwinMContext64, ss), 16, "mc.ss");
  CHECK_EQ_U64(offsetof(state::DarwinMContext64, fs), 184, "mc.fs");

  CHECK_EQ_U64(sizeof(state::DarwinUContext64), 56, "sizeof DarwinUContext64");
  CHECK_EQ_U64(offsetof(state::DarwinUContext64, uc_onstack), 0, "uc_onstack");
  CHECK_EQ_U64(offsetof(state::DarwinUContext64, uc_sigmask), 4, "uc_sigmask");
  CHECK_EQ_U64(offsetof(state::DarwinUContext64, uc_stack), 8, "uc_stack");
  CHECK_EQ_U64(offsetof(state::DarwinUContext64, uc_link), 32, "uc_link");
  CHECK_EQ_U64(offsetof(state::DarwinUContext64, uc_mcsize), 40, "uc_mcsize");
  CHECK_EQ_U64(offsetof(state::DarwinUContext64, uc_mcontext), 48, "uc_mcontext");

  CHECK_EQ_U64(sizeof(state::DarwinSigFrame), 896, "sizeof DarwinSigFrame");
  CHECK_EQ_U64(offsetof(state::DarwinSigFrame, si), 0, "sigframe.si");
  CHECK_EQ_U64(offsetof(state::DarwinSigFrame, uc), 112, "sigframe.uc");
  CHECK_EQ_U64(offsetof(state::DarwinSigFrame, mc), 176, "sigframe.mc");

  CHECK_EQ_U64(state::kDarwinUserRflagsMask, 0x00240FD7ull, "user rflags mask");
  CHECK_EQ_U64(state::kDarwinUserRflagsFixed, 0x00000202ull, "user rflags fixed");
  CHECK_EQ_U64(state::kDarwinUserRflagsArithmeticMask, 0x000008D7ull, "arith mask");

  std::printf(
      "  ABI: thread=%zu float=%zu exc=%zu mcontext=%zu ucontext=%zu siginfo=%zu frame=%zu\n",
      sizeof(state::x86_thread_state64_t), sizeof(state::x86_float_state64_t),
      sizeof(state::x86_exception_state64_t), sizeof(state::DarwinMContext64),
      sizeof(state::DarwinUContext64), sizeof(state::DarwinSigInfo),
      sizeof(state::DarwinSigFrame));
}

// ---------------------------------------------------------------------------
// Signal-frame test helpers.
// ---------------------------------------------------------------------------

struct ExpectedGprs {
  uint64_t rax = 0, rbx = 0, rcx = 0, rdx = 0;
  uint64_t rdi = 0, rsi = 0, rbp = 0, rsp = 0;
  uint64_t r8 = 0, r9 = 0, r10 = 0, r11 = 0;
  uint64_t r12 = 0, r13 = 0, r14 = 0, r15 = 0;
  uint64_t rip = 0;
};

ExpectedGprs make_gprs(uint64_t seed) {
  ExpectedGprs g{};
  uint64_t v = seed ^ 0xD1B54A32D192ED03ull;
  auto next = [&v]() {
    v = v * 6364136223846793005ull + 1442695040888963407ull;
    return v;
  };
  g.rax = next();
  g.rbx = next();
  g.rcx = next();
  g.rdx = next();
  g.rdi = next();
  g.rsi = next();
  g.rbp = next();
  g.rsp = (next() | 0x7FFF00000000ull) & ~0xFull;
  g.r8 = next();
  g.r9 = next();
  g.r10 = next();
  g.r11 = next();
  g.r12 = next();
  g.r13 = next();
  g.r14 = next();
  g.r15 = next();
  g.rip = next() | 0x1000ull;
  if (g.rip == 0) g.rip = 0x1000;
  return g;
}

void apply_gprs(ucontext_t& uc, const ExpectedGprs& e) {
  gregset_t& g = uc.uc_mcontext.gregs;
  g[REG_RAX] = static_cast<greg_t>(e.rax);
  g[REG_RBX] = static_cast<greg_t>(e.rbx);
  g[REG_RCX] = static_cast<greg_t>(e.rcx);
  g[REG_RDX] = static_cast<greg_t>(e.rdx);
  g[REG_RDI] = static_cast<greg_t>(e.rdi);
  g[REG_RSI] = static_cast<greg_t>(e.rsi);
  g[REG_RBP] = static_cast<greg_t>(e.rbp);
  g[REG_RSP] = static_cast<greg_t>(e.rsp);
  g[REG_R8] = static_cast<greg_t>(e.r8);
  g[REG_R9] = static_cast<greg_t>(e.r9);
  g[REG_R10] = static_cast<greg_t>(e.r10);
  g[REG_R11] = static_cast<greg_t>(e.r11);
  g[REG_R12] = static_cast<greg_t>(e.r12);
  g[REG_R13] = static_cast<greg_t>(e.r13);
  g[REG_R14] = static_cast<greg_t>(e.r14);
  g[REG_R15] = static_cast<greg_t>(e.r15);
  g[REG_RIP] = static_cast<greg_t>(e.rip);
}

void check_darwin_thread_state(const state::x86_thread_state64_t& ss,
                               const ExpectedGprs& e, uint64_t expected_rflags) {
  CHECK_EQ_U64(ss.rax, e.rax, "ss.rax");
  CHECK_EQ_U64(ss.rbx, e.rbx, "ss.rbx");
  CHECK_EQ_U64(ss.rcx, e.rcx, "ss.rcx");
  CHECK_EQ_U64(ss.rdx, e.rdx, "ss.rdx");
  CHECK_EQ_U64(ss.rdi, e.rdi, "ss.rdi");
  CHECK_EQ_U64(ss.rsi, e.rsi, "ss.rsi");
  CHECK_EQ_U64(ss.rbp, e.rbp, "ss.rbp");
  CHECK_EQ_U64(ss.rsp, e.rsp, "ss.rsp");
  CHECK_EQ_U64(ss.r8, e.r8, "ss.r8");
  CHECK_EQ_U64(ss.r9, e.r9, "ss.r9");
  CHECK_EQ_U64(ss.r10, e.r10, "ss.r10");
  CHECK_EQ_U64(ss.r11, e.r11, "ss.r11");
  CHECK_EQ_U64(ss.r12, e.r12, "ss.r12");
  CHECK_EQ_U64(ss.r13, e.r13, "ss.r13");
  CHECK_EQ_U64(ss.r14, e.r14, "ss.r14");
  CHECK_EQ_U64(ss.r15, e.r15, "ss.r15");
  CHECK_EQ_U64(ss.rip, e.rip, "ss.rip");
  CHECK_EQ_U64(ss.rflags, expected_rflags, "ss.rflags");
  CHECK_EQ_U64(ss.cs, state::kDarwinUserCs64, "ss.cs");
  CHECK_EQ_U64(ss.fs, 0, "ss.fs");
  CHECK_EQ_U64(ss.gs, 0, "ss.gs");
}

void check_linux_gprs(const ucontext_t& uc, const ExpectedGprs& e,
                      uint64_t expected_efl) {
  const gregset_t& g = uc.uc_mcontext.gregs;
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RAX]), e.rax, "REG_RAX");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RBX]), e.rbx, "REG_RBX");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RCX]), e.rcx, "REG_RCX");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RDX]), e.rdx, "REG_RDX");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RDI]), e.rdi, "REG_RDI");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RSI]), e.rsi, "REG_RSI");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RBP]), e.rbp, "REG_RBP");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RSP]), e.rsp, "REG_RSP");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R8]), e.r8, "REG_R8");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R9]), e.r9, "REG_R9");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R10]), e.r10, "REG_R10");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R11]), e.r11, "REG_R11");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R12]), e.r12, "REG_R12");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R13]), e.r13, "REG_R13");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R14]), e.r14, "REG_R14");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_R15]), e.r15, "REG_R15");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_RIP]), e.rip, "REG_RIP");
  CHECK_EQ_U64(static_cast<uint64_t>(g[REG_EFL]), expected_efl, "REG_EFL");
}

int check_xmm_registers(const state::x86_float_state64_t& fs,
                        const uint8_t expected_xmm[256]) {
  int matched = 0;
  for (uint32_t i = 0; i < 16; ++i) {
    const uint8_t* actual = state::darwin_xmm_register(fs, i);
    if (actual != nullptr &&
        std::memcmp(actual, expected_xmm + i * 16, 16) == 0) {
      ++matched;
    } else {
      ++g_failures;
      std::printf("  [FAIL] XMM%u mismatch\n", i);
    }
  }
  return matched;
}

struct TestUcontext {
  ucontext_t uc{};
  alignas(16) struct _libc_fpstate fp{};
  alignas(16) uint8_t fxsave_raw[512]{};
  uint8_t xmm_sentinels[256]{};
  ExpectedGprs gprs{};
  uint64_t raw_flags = 0;
};

void fill_xmm_sentinels(uint8_t out[256], uint64_t seed) {
  for (uint64_t i = 0; i < 16; ++i) {
    const uint64_t lo = seed ^ (0x1111111111111111ull * (i + 1));
    const uint64_t hi = seed ^ (0x2222222222222222ull * (i + 1)) ^ 0x5A5A0000A5A5ull;
    std::memcpy(out + i * 16, &lo, 8);
    std::memcpy(out + i * 16 + 8, &hi, 8);
  }
}

void init_test_ucontext(TestUcontext& t, uint64_t seed, uint64_t raw_flags,
                        uint64_t rsp_override = 0) {
  t = TestUcontext{};
  t.raw_flags = raw_flags;
  t.gprs = make_gprs(seed);
  if (rsp_override != 0) {
    t.gprs.rsp = rsp_override;
  }
  fill_xmm_sentinels(t.xmm_sentinels, seed);
  b4_capture_xmm_sentinels(t.fxsave_raw, t.xmm_sentinels);
  std::memcpy(&t.fp, t.fxsave_raw, sizeof(t.fp));
  t.uc.uc_mcontext.fpregs = &t.fp;
  apply_gprs(t.uc, t.gprs);
  gregset_t& g = t.uc.uc_mcontext.gregs;
  g[REG_EFL] = static_cast<greg_t>(raw_flags);
  g[REG_TRAPNO] = 14;
  g[REG_ERR] = 0x6;
  g[REG_CR2] = static_cast<greg_t>(0x7FFFDEADBEEF0000ull ^ seed);
  g[REG_CSGSFS] = static_cast<greg_t>(0x0000000000330000ull);
  g[REG_OLDMASK] = 0x12345678;
}

// ---------------------------------------------------------------------------
// Test 2: Signal frame translation / round-trip.
// ---------------------------------------------------------------------------

void run_signal_frame_tests() {
  std::printf("\n=== B4 test 2: signal frame translation & round-trip ===\n");

  constexpr uint64_t kArithmeticFlags = 0x8D7ull;  // CF|1|PF|AF|ZF|SF|OF
  constexpr uint64_t kUserFlagsAllowed = 0x00240FF7ull;
  constexpr uint64_t kForbiddenFlags = 0x00017000ull | 0x00080000ull |
                                       0x00100000ull | 0x00020000ull |
                                       0x00010000ull | 0x80000000ull;
  const uint64_t raw_flags = kUserFlagsAllowed | kForbiddenFlags;
  const uint64_t expected_flags = state::sanitize_darwin_user_rflags(raw_flags);
  CHECK_EQ_U64(expected_flags, (kUserFlagsAllowed & state::kDarwinUserRflagsMask) |
                                   state::kDarwinUserRflagsFixed,
               "sanitize masks forbidden rflags");
  CHECK_EQ_U64(expected_flags & kForbiddenFlags, 0, "forbidden rflags cleared");
  CHECK_EQ_U64(expected_flags & state::kDarwinUserRflagsFixed,
               state::kDarwinUserRflagsFixed, "fixed rflags set");
  CHECK_EQ_U64(expected_flags & kArithmeticFlags, kArithmeticFlags,
               "arithmetic rflags preserved");
  // Input lacking fixed bit1/IF must have them forced set.
  CHECK_EQ_U64(state::sanitize_darwin_user_rflags(kArithmeticFlags & ~0x3ull),
               (kArithmeticFlags & ~0x3ull) | state::kDarwinUserRflagsFixed,
               "fixed bit1/IF forced set");

  // ---- 2a: Pure Linux ucontext <-> Darwin mcontext64 round-trip ----
  TestUcontext t1;
  init_test_ucontext(t1, 0xB401112233445566ull, raw_flags);

  state::DarwinMContext64 mc{};
  state::SignalFrameError err{};
  bool ok = state::build_guest_signal_frame(
      static_cast<const ucontext_t&>(t1.uc), mc, &err);
  CHECK(ok);
  CHECK(err.code == state::SignalFrameErrorCode::ok);

  check_darwin_thread_state(mc.ss, t1.gprs, expected_flags);
  CHECK_EQ_U64(mc.es.trapno, 14, "es.trapno");
  CHECK_EQ_U64(mc.es.cpu, 0, "es.cpu");
  CHECK_EQ_U64(mc.es.err, 0x6, "es.err");
  CHECK_EQ_U64(mc.es.faultvaddr,
               static_cast<uint64_t>(t1.uc.uc_mcontext.gregs[REG_CR2]),
               "es.faultvaddr");

  // 512-byte FXSAVE image parity at offset 8 of x86_float_state64_t.
  const uint8_t* mc_fxsave =
      reinterpret_cast<const uint8_t*>(&mc.fs) +
      offsetof(state::x86_float_state64_t, fpu_fcw);
  CHECK(std::memcmp(mc_fxsave, t1.fxsave_raw, 512) == 0);
  CHECK_EQ_U64(mc.fs.fpu_fcw, load_u16(t1.fxsave_raw + 0), "fpu_fcw");
  CHECK_EQ_U64(mc.fs.fpu_fsw, load_u16(t1.fxsave_raw + 2), "fpu_fsw");
  CHECK_EQ_U64(mc.fs.fpu_ftw, t1.fxsave_raw[4], "fpu_ftw");
  CHECK_EQ_U64(mc.fs.fpu_fop, load_u16(t1.fxsave_raw + 6), "fpu_fop");
  CHECK_EQ_U64(mc.fs.fpu_mxcsr, load_u32(t1.fxsave_raw + 24), "fpu_mxcsr");
  CHECK_EQ_U64(mc.fs.fpu_mxcsrmask, load_u32(t1.fxsave_raw + 28), "fpu_mxcsrmask");
  CHECK_EQ_U64(mc.fs.fpu_reserved[0], 0, "fpu_reserved[0]");
  CHECK_EQ_U64(mc.fs.fpu_reserved[1], 0, "fpu_reserved[1]");
  CHECK_EQ_U64(mc.fs.fpu_reserved1, 0, "fpu_reserved1");
  const int xmm_mc = check_xmm_registers(mc.fs, t1.xmm_sentinels);
  CHECK_EQ_I64(xmm_mc, 16, "all 16 XMM sentinels translated");

  // Reverse translation into a junk-filled ucontext.
  TestUcontext out1;
  init_test_ucontext(out1, 0xDEAD000000000001ull, 0x200ull);
  const uint64_t host_csgsfs_sentinel = 0x0000000012330000ull;
  out1.uc.uc_mcontext.gregs[REG_CSGSFS] =
      static_cast<greg_t>(host_csgsfs_sentinel);

  err = {};
  ok = state::darwin_mcontext_to_linux_ucontext(mc, out1.uc, &err);
  CHECK(ok);
  CHECK(err.code == state::SignalFrameErrorCode::ok);
  check_linux_gprs(out1.uc, t1.gprs, expected_flags);
  CHECK_EQ_U64(static_cast<uint64_t>(out1.uc.uc_mcontext.gregs[REG_TRAPNO]),
               mc.es.trapno, "restored REG_TRAPNO");
  CHECK_EQ_U64(static_cast<uint64_t>(out1.uc.uc_mcontext.gregs[REG_ERR]),
               mc.es.err, "restored REG_ERR");
  CHECK_EQ_U64(static_cast<uint64_t>(out1.uc.uc_mcontext.gregs[REG_CR2]),
               mc.es.faultvaddr, "restored REG_CR2");
  CHECK_EQ_U64(static_cast<uint64_t>(out1.uc.uc_mcontext.gregs[REG_CSGSFS]),
               host_csgsfs_sentinel, "host CSGSFS preserved");
  CHECK(std::memcmp(&out1.fp, t1.fxsave_raw, 512) == 0);
  const int xmm_out = check_xmm_registers(mc.fs, t1.xmm_sentinels);
  CHECK_EQ_I64(xmm_out, 16, "all 16 XMM after reverse translation");

  // Feed the translated FXSAVE image back through real CPU FXRSTOR64.
  alignas(16) uint8_t live_xmm[256]{};
  b4_load_fxsave_and_read_xmm(
      reinterpret_cast<const uint8_t*>(&out1.fp), live_xmm);
  CHECK(std::memcmp(live_xmm, t1.xmm_sentinels, 256) == 0);

  // ---- 2b: Full DarwinSigFrame build + handler rewrite + modifications ----
  alignas(16) state::DarwinSigFrame frame{};
  state::DarwinSigInfo si{};
  si.signo = 10;  // Darwin SIGBUS
  si.err = 22;
  si.code = 0x1234;
  si.pid = 4321;
  si.uid = 501;
  si.status = 9;
  si.addr = 0x7FFFDEADC0DE1234ull;
  si.value = 0x1122334455667788ull;
  si.band = 77;
  for (uint32_t i = 0; i < 7; ++i) {
    si.pad[i] = 0x1000000000000000ull + i;
  }

  TestUcontext t2;
  init_test_ucontext(t2, 0xB402223344556677ull, raw_flags, 0x7FFF00010000ull);

  state::SignalFrameBuildOptions opts{};
  opts.handler_rip = 0x7FFFC0001234ull;
  opts.trampoline_rip = 0;
  opts.infostyle = state::kDarwinUcFlavor;
  opts.rewrite_host_context = true;
  opts.saved_sigmask = 0x12345678u;
  opts.altstack_sp = 0x7FFF00200000ull;
  opts.altstack_size = 64 * 1024;
  opts.altstack_flags = 0;
  opts.use_altstack = true;

  state::SignalFrameBuildResult build{};
  err = {};
  ok = state::build_guest_signal_frame(t2.uc, si, opts, &frame, build, &err);
  CHECK(ok);
  CHECK(err.code == state::SignalFrameErrorCode::ok);

  const uint64_t frame_addr = as_u64(&frame);
  CHECK_EQ_U64(build.frame_address, frame_addr, "build.frame_address");
  CHECK_EQ_U64(build.siginfo_address,
               frame_addr + offsetof(state::DarwinSigFrame, si),
               "build.siginfo_address");
  CHECK_EQ_U64(build.ucontext_address,
               frame_addr + offsetof(state::DarwinSigFrame, uc),
               "build.ucontext_address");
  CHECK_EQ_U64(build.mcontext_address,
               frame_addr + offsetof(state::DarwinSigFrame, mc),
               "build.mcontext_address");
  CHECK_EQ_U64(frame.uc.uc_mcontext, build.mcontext_address, "uc_mcontext");
  CHECK_EQ_U64(frame.uc.uc_mcsize, sizeof(state::DarwinMContext64), "uc_mcsize");
  CHECK_EQ_U64(frame.uc.uc_onstack, 1, "uc_onstack");
  CHECK_EQ_U64(frame.uc.uc_sigmask, opts.saved_sigmask, "uc_sigmask");
  CHECK_EQ_U64(frame.uc.uc_stack.ss_sp, opts.altstack_sp, "uc_stack.ss_sp");
  CHECK_EQ_U64(frame.uc.uc_stack.ss_size, opts.altstack_size, "uc_stack.ss_size");
  CHECK((frame.uc.uc_stack.ss_flags & state::kDarwinSsOnstack) != 0);
  CHECK_EQ_U64(frame.uc.uc_link, 0, "uc_link");
  CHECK(std::memcmp(&frame.si, &si, sizeof(si)) == 0);
  CHECK_EQ_I64(frame.si.signo, 10, "si.signo");
  CHECK_EQ_I64(frame.si.err, 22, "si.err");
  CHECK_EQ_I64(frame.si.code, 0x1234, "si.code");
  CHECK_EQ_I64(frame.si.pid, 4321, "si.pid");
  CHECK_EQ_U64(frame.si.uid, 501, "si.uid");
  CHECK_EQ_U64(frame.si.addr, si.addr, "si.addr");
  CHECK_EQ_U64(frame.si.value, si.value, "si.value");
  CHECK_EQ_I64(frame.si.band, 77, "si.band");
  CHECK_EQ_U64(frame.si.pad[6], si.pad[6], "si.pad[6]");

  // Frame mcontext captures original host state before host_uc is rewritten.
  check_darwin_thread_state(frame.mc.ss, t2.gprs, expected_flags);
  CHECK_EQ_U64(frame.mc.ss.rip, t2.gprs.rip, "frame original RIP");
  CHECK_EQ_U64(frame.mc.ss.rsp, t2.gprs.rsp, "frame original RSP");
  const int xmm_frame = check_xmm_registers(frame.mc.fs, t2.xmm_sentinels);
  CHECK_EQ_I64(xmm_frame, 16, "frame XMM0-15");

  // Host ucontext rewritten to enter the Darwin handler directly.
  CHECK_EQ_U64(build.handler_rip, opts.handler_rip, "handler_rip");
  CHECK_EQ_U64(build.handler_rsp, frame_addr - 8, "handler_rsp");
  CHECK_EQ_U64(build.handler_rsp & 0xFull, 8, "handler rsp%16==8");
  const gregset_t& hg = t2.uc.uc_mcontext.gregs;
  CHECK_EQ_U64(static_cast<uint64_t>(hg[REG_RIP]), opts.handler_rip, "host RIP");
  CHECK_EQ_U64(static_cast<uint64_t>(hg[REG_RSP]), build.handler_rsp, "host RSP");
  CHECK_EQ_U64(static_cast<uint64_t>(hg[REG_RDI]), si.signo, "host RDI=sig");
  CHECK_EQ_U64(static_cast<uint64_t>(hg[REG_RSI]), build.siginfo_address, "host RSI=si");
  CHECK_EQ_U64(static_cast<uint64_t>(hg[REG_RDX]), build.ucontext_address, "host RDX=uc");
  CHECK_EQ_U64(static_cast<uint64_t>(hg[REG_EFL]), expected_flags, "host EFL");

  // Simulate the guest handler mutating the saved mcontext.
  uint8_t expected_modified_xmm[256];
  std::memcpy(expected_modified_xmm, t2.xmm_sentinels, 256);
  frame.mc.ss.rax ^= 0xDEADBEEFCAFEBABEull;
  frame.mc.ss.r8 ^= 0x0102030405060708ull;
  frame.mc.ss.r15 += 0x4242;
  frame.mc.ss.rip = 0x7FFFE0004321ull;
  frame.mc.ss.rsp = 0x7FFF00008000ull;
  const uint64_t modified_raw_flags =
      kArithmeticFlags | 0x100ull | 0x400ull | 0x40000ull | 0x200000ull |
      0x3000ull | 0x4000ull | 0x10000ull | 0x20000ull;
  frame.mc.ss.rflags = modified_raw_flags;
  const uint64_t expected_modified_flags =
      state::sanitize_darwin_user_rflags(modified_raw_flags);

  uint8_t* xmm2 = state::darwin_xmm_register(frame.mc.fs, 2);
  uint8_t* xmm15 = state::darwin_xmm_register(frame.mc.fs, 15);
  CHECK(xmm2 != nullptr && xmm15 != nullptr);
  if (xmm2 != nullptr && xmm15 != nullptr) {
    for (int b = 0; b < 16; ++b) {
      xmm2[b] ^= 0xA5;
      xmm15[b] ^= 0x5A;
    }
    for (int b = 0; b < 16; ++b) {
      expected_modified_xmm[2 * 16 + b] ^= 0xA5;
      expected_modified_xmm[15 * 16 + b] ^= 0x5A;
    }
  }

  ExpectedGprs expected_restored = t2.gprs;
  expected_restored.rax = frame.mc.ss.rax;
  expected_restored.r8 = frame.mc.ss.r8;
  expected_restored.r15 = frame.mc.ss.r15;
  expected_restored.rip = frame.mc.ss.rip;
  expected_restored.rsp = frame.mc.ss.rsp;

  TestUcontext restore_ctx;
  init_test_ucontext(restore_ctx, 0xDEAD000000000002ull, 0x200ull);
  restore_ctx.uc.uc_mcontext.gregs[REG_CSGSFS] =
      static_cast<greg_t>(host_csgsfs_sentinel);

  state::SignalReturnResult ret_res{};
  err = {};
  ok = state::restore_guest_sigreturn(frame.uc, frame.mc, restore_ctx.uc,
                                      &ret_res, &err);
  CHECK(ok);
  CHECK(err.code == state::SignalFrameErrorCode::ok);
  check_linux_gprs(restore_ctx.uc, expected_restored, expected_modified_flags);
  CHECK_EQ_U64(static_cast<uint64_t>(restore_ctx.uc.uc_mcontext.gregs[REG_CSGSFS]),
               host_csgsfs_sentinel, "restore preserves host CSGSFS");
  CHECK_EQ_U64(static_cast<uint64_t>(restore_ctx.uc.uc_mcontext.gregs[REG_EFL]) &
                    kForbiddenFlags,
               0, "restored EFL clears forbidden bits");
  CHECK_EQ_U64(ret_res.rip, frame.mc.ss.rip, "ret_res.rip");
  CHECK_EQ_U64(ret_res.rsp, frame.mc.ss.rsp, "ret_res.rsp");
  CHECK_EQ_U64(ret_res.rflags, expected_modified_flags, "ret_res.rflags");
  CHECK_EQ_U64(ret_res.uc_sigmask, opts.saved_sigmask, "ret_res.uc_sigmask");
  CHECK_EQ_U64(ret_res.uc_onstack, 1, "ret_res.uc_onstack");

  const uint8_t* frame_fxsave =
      reinterpret_cast<const uint8_t*>(&frame.mc.fs) +
      offsetof(state::x86_float_state64_t, fpu_fcw);
  CHECK(std::memcmp(&restore_ctx.fp, frame_fxsave, 512) == 0);
  const int xmm_restored = check_xmm_registers(frame.mc.fs,
                                               expected_modified_xmm);
  CHECK_EQ_I64(xmm_restored, 16, "modified XMM0-15 restored");

  alignas(16) uint8_t live_xmm_modified[256]{};
  b4_load_fxsave_and_read_xmm(
      reinterpret_cast<const uint8_t*>(&restore_ctx.fp), live_xmm_modified);
  CHECK(std::memcmp(live_xmm_modified, expected_modified_xmm, 256) == 0);

  // Also exercise the DarwinSigFrame overload and mcontext-only overload.
  TestUcontext restore_ctx2;
  init_test_ucontext(restore_ctx2, 0xDEAD000000000003ull, 0x200ull);
  state::SignalReturnResult ret_res2{};
  ok = state::restore_guest_sigreturn(frame, restore_ctx2.uc, &ret_res2, &err);
  CHECK(ok);
  check_linux_gprs(restore_ctx2.uc, expected_restored, expected_modified_flags);
  CHECK_EQ_U64(ret_res2.rip, frame.mc.ss.rip, "frame overload rip");

  TestUcontext restore_ctx3;
  init_test_ucontext(restore_ctx3, 0xDEAD000000000004ull, 0x200ull);
  ok = state::restore_guest_sigreturn(frame.mc, restore_ctx3.uc, &err);
  CHECK(ok);
  check_linux_gprs(restore_ctx3.uc, expected_restored, expected_modified_flags);

  // ---- 2c: XNU sendsig trampoline calling convention ----
  TestUcontext t3;
  init_test_ucontext(t3, 0xB403334455667788ull, kArithmeticFlags | 0x3000ull);
  state::SignalFrameBuildOptions tramp_opts{};
  tramp_opts.handler_rip = 0x7FFFA0001000ull;
  tramp_opts.trampoline_rip = 0x7FFFA0009000ull;
  tramp_opts.sigreturn_token = 0xFEEDFACE12345678ull;
  tramp_opts.infostyle = state::kDarwinUcFlavor;
  tramp_opts.rewrite_host_context = true;
  tramp_opts.guest_frame_address = 0x7FFF00100000ull;
  state::SignalFrameBuildResult tramp_res{};
  err = {};
  ok = state::build_guest_signal_frame(t3.uc, si, tramp_opts, nullptr,
                                       tramp_res, &err);
  CHECK(ok);
  CHECK_EQ_U64(tramp_res.frame_address, 0x7FFF00100000ull, "tramp frame_address");
  CHECK_EQ_U64(tramp_res.handler_rip, tramp_opts.trampoline_rip, "tramp rip");
  CHECK_EQ_U64(tramp_res.handler_rsp, 0x7FFF00100000ull - 8, "tramp rsp");
  const gregset_t& tg = t3.uc.uc_mcontext.gregs;
  CHECK_EQ_U64(static_cast<uint64_t>(tg[REG_RIP]), tramp_opts.trampoline_rip,
               "tramp host RIP");
  CHECK_EQ_U64(static_cast<uint64_t>(tg[REG_RDI]), tramp_opts.handler_rip,
               "tramp RDI=handler");
  CHECK_EQ_U64(static_cast<uint64_t>(tg[REG_RSI]), tramp_opts.infostyle,
               "tramp RSI=infostyle");
  CHECK_EQ_U64(static_cast<uint64_t>(tg[REG_RDX]), static_cast<uint32_t>(si.signo),
               "tramp RDX=signo");
  CHECK_EQ_U64(static_cast<uint64_t>(tg[REG_RCX]), tramp_res.siginfo_address,
               "tramp RCX=siginfo");
  CHECK_EQ_U64(static_cast<uint64_t>(tg[REG_R8]), tramp_res.ucontext_address,
               "tramp R8=ucontext");
  CHECK_EQ_U64(static_cast<uint64_t>(tg[REG_R9]), tramp_opts.sigreturn_token,
               "tramp R9=token");

  // ---- 2d: Altstack-based frame placement without frame_memory ----
  TestUcontext t4;
  init_test_ucontext(t4, 0xB404445566778899ull, kArithmeticFlags,
                     0x7FFF00010000ull);
  state::SignalFrameBuildOptions alt_opts{};
  alt_opts.handler_rip = 0x7FFFB0001000ull;
  alt_opts.use_altstack = true;
  alt_opts.altstack_sp = 0x7FFF00200000ull;
  alt_opts.altstack_size = 64 * 1024;
  alt_opts.rewrite_host_context = false;
  state::SignalFrameBuildResult alt_res{};
  err = {};
  ok = state::build_guest_signal_frame(t4.uc, si, alt_opts, nullptr, alt_res, &err);
  CHECK(ok);
  CHECK(alt_res.frame_address >= alt_opts.altstack_sp);
  CHECK(alt_res.frame_address + sizeof(state::DarwinSigFrame) <=
        alt_opts.altstack_sp + alt_opts.altstack_size);
  CHECK_EQ_U64(alt_res.frame_address & 0xFull, 0, "altstack frame aligned");
  CHECK_EQ_U64(alt_res.frame.uc.uc_onstack, 1, "altstack uc_onstack");
  CHECK((alt_res.frame.uc.uc_stack.ss_flags & state::kDarwinSsOnstack) != 0);
  // host_uc must stay untouched when rewrite_host_context is false.
  CHECK_EQ_U64(static_cast<uint64_t>(t4.uc.uc_mcontext.gregs[REG_RIP]),
               t4.gprs.rip, "no rewrite keeps host RIP");

  // Normal guest stack placement (no altstack, no frame_memory): frame sits
  // below RSP minus the 128-byte Darwin red zone, 16-byte aligned.
  TestUcontext t4b;
  init_test_ucontext(t4b, 0xB4044455667788AAull, kArithmeticFlags,
                     0x7FFF00020000ull);
  state::SignalFrameBuildOptions stack_opts{};
  stack_opts.handler_rip = 0x7FFFB0002000ull;
  stack_opts.use_altstack = false;
  stack_opts.rewrite_host_context = false;
  state::SignalFrameBuildResult stack_res{};
  err = {};
  ok = state::build_guest_signal_frame(t4b.uc, si, stack_opts, nullptr,
                                       stack_res, &err);
  CHECK(ok);
  const uint64_t stack_top = 0x7FFF00020000ull - state::kDarwinRedZoneBytes;
  const uint64_t expected_stack_frame =
      (stack_top - sizeof(state::DarwinSigFrame)) & ~0xFULL;
  CHECK_EQ_U64(stack_res.frame_address, expected_stack_frame,
               "normal stack frame address");
  CHECK_EQ_U64(stack_res.frame_address & 0xFull, 0, "stack frame aligned");
  CHECK(stack_res.frame_address + sizeof(state::DarwinSigFrame) <= stack_top);
  CHECK_EQ_U64(stack_res.handler_rsp, stack_res.frame_address - 8,
               "stack handler rsp");
  CHECK_EQ_U64(stack_res.handler_rsp & 0xFull, 8, "stack handler rsp%16==8");
  CHECK_EQ_U64(stack_res.frame.uc.uc_onstack, 0, "stack uc_onstack");
  CHECK_EQ_I64(stack_res.frame.uc.uc_stack.ss_flags, state::kDarwinSsDisable,
               "no altstack => SS_DISABLE");

  // ---- 2e: Negative validation paths ----
  {
    TestUcontext good;
    init_test_ucontext(good, 0xB4055566778899AAull, kArithmeticFlags);
    ucontext_t no_fp{};
    err = {};
    CHECK(!state::linux_ucontext_to_darwin_mcontext(no_fp, mc, &err));
    CHECK(err.code == state::SignalFrameErrorCode::missing_fpstate);

    err = {};
    CHECK(!state::restore_guest_sigreturn(frame.uc, frame.mc, no_fp, nullptr, &err));
    CHECK(err.code == state::SignalFrameErrorCode::missing_fpstate);

    state::DarwinUContext64 bad_uc = frame.uc;
    bad_uc.uc_mcsize = 0;
    TestUcontext scratch;
    init_test_ucontext(scratch, 0xB4055566778899BBull, kArithmeticFlags);
    uint8_t before_fp[512];
    std::memcpy(before_fp, &scratch.fp, 512);
    err = {};
    CHECK(!state::restore_guest_sigreturn(bad_uc, frame.mc, scratch.uc, nullptr, &err));
    CHECK(err.code == state::SignalFrameErrorCode::invalid_ucontext64);
    CHECK(std::memcmp(before_fp, &scratch.fp, 512) == 0);

    state::DarwinMContext64 bad_mc = frame.mc;
    bad_mc.ss.rip = 0;
    err = {};
    CHECK(!state::restore_guest_sigreturn(frame.uc, bad_mc, scratch.uc, nullptr, &err));
    CHECK(err.code == state::SignalFrameErrorCode::invalid_rip_rsp);
    err = {};
    CHECK(!state::restore_guest_sigreturn(bad_mc, scratch.uc, &err));
    CHECK(err.code == state::SignalFrameErrorCode::invalid_rip_rsp);

    state::SignalFrameBuildOptions bad_opts{};
    bad_opts.rewrite_host_context = true;
    bad_opts.handler_rip = 0;
    state::SignalFrameBuildResult bad_res{};
    err = {};
    CHECK(!state::build_guest_signal_frame(scratch.uc, si, bad_opts, nullptr, bad_res, &err));
    CHECK(err.code == state::SignalFrameErrorCode::invalid_argument);

    TestUcontext tiny;
    init_test_ucontext(tiny, 0xB4055566778899CCull, kArithmeticFlags, 0x100ull);
    state::SignalFrameBuildOptions tiny_opts{};
    err = {};
    CHECK(!state::build_guest_signal_frame(tiny.uc, si, tiny_opts, nullptr, bad_res, &err));
    CHECK(err.code == state::SignalFrameErrorCode::stack_overflow);

    state::SignalFrameBuildOptions misaligned{};
    misaligned.guest_frame_address = 0x7FFF00100004ull;
    err = {};
    CHECK(!state::build_guest_signal_frame(tiny.uc, si, misaligned, nullptr, bad_res, &err));
    CHECK(err.code == state::SignalFrameErrorCode::alignment_error);
  }

  std::printf(
      "  signal frame: XMM sentinels=%d/16 live FXRSTOR64 ok=1 rflags_raw=0x%llx -> "
      "masked=0x%llx -> restored=0x%llx\n",
      xmm_restored, static_cast<unsigned long long>(raw_flags),
      static_cast<unsigned long long>(expected_flags),
      static_cast<unsigned long long>(expected_modified_flags));
}

// ---------------------------------------------------------------------------
// Test 3: Two concurrent threads with independent ThreadLifecycle.
// ---------------------------------------------------------------------------

struct SudWorkerCtx {
  uint64_t magic = 0;
  uint64_t alt_lo = 0;
  uint64_t alt_hi = 0;
  volatile uint64_t hits = 0;
  volatile uint64_t bad_magic = 0;
  volatile uint64_t bad_altstack = 0;
  volatile uint64_t bad_code = 0;
};

void b4_sud_handler(sud::SyscallFrame& frame, void* user_data) {
  auto* ctx = static_cast<SudWorkerCtx*>(user_data);
  if (ctx == nullptr) {
    return;
  }
  if (frame.siginfo_code != SYS_USER_DISPATCH) {
    ctx->bad_code = ctx->bad_code + 1;
  }
  if (frame.rax != 0x2000004ull || frame.rdi != ctx->magic) {
    ctx->bad_magic = ctx->bad_magic + 1;
  }
  const uintptr_t frame_addr = reinterpret_cast<uintptr_t>(&frame);
  if (frame_addr < ctx->alt_lo || frame_addr >= ctx->alt_hi) {
    ctx->bad_altstack = ctx->bad_altstack + 1;
  }
  frame.rax = ctx->magic ^ frame.rsi;
  frame.rflags |= 1ull;  // Darwin BSD carry flag
  ctx->hits = ctx->hits + 1;
}

struct ThreadTestResult {
  uint32_t id = 0;
  long tid = 0;
  LifecycleStatus prepare_status = LifecycleStatus::ok;
  bool prepare_ok = false;
  bool pre_prepared = true;
  uint64_t pre_gs_base = 0;
  uint64_t pre_fs_base = 0;
  bool errno_preserved = false;
  bool tsd_initial_ok = false;
  bool interleaved_ok = false;
  bool syscall_ret_ok = true;
  bool syscall_flags_ok = true;
  bool host_tls_ok = false;
  bool teardown_ok = false;
  bool post_gs_restored = false;
  bool post_not_prepared = false;
  bool post_host_tls_ok = false;
  uint64_t hits = 0;
  uint64_t bad_magic = 0;
  uint64_t bad_altstack = 0;
  uint64_t bad_code = 0;
  uint64_t tsd_base = 0;
  uint64_t selector_addr = 0;
  uint64_t alt_base = 0;
  uint64_t alt_size = 0;
  uint64_t saved_gs_base = 0;
  uint64_t final_slot8 = 0;
  uint64_t final_slot16 = 0;
  uint64_t generation = 0;
};

void run_lifecycle_worker(uint32_t id, uint64_t seed, uint64_t init8,
                          uint64_t init16, std::atomic<int>* ready,
                          std::atomic<int>* start, std::atomic<int>* done,
                          ThreadTestResult* res) {
  res->id = id;
  const uint64_t tls_magic = 0x7000000000000000ull ^ (seed * 0x9E3779B97F4A7C15ull);
  const uint64_t tls_magic2 = 0x1122334455667788ull ^ (seed * 3ull);
  char expected_tls_str[64] = {};
  std::snprintf(expected_tls_str, sizeof(expected_tls_str), "b4-thread-%u", id);
  g_host_tls_magic = tls_magic;
  g_host_tls_magic2 = tls_magic2;
  std::snprintf(g_host_tls_str, sizeof(g_host_tls_str), "%s", expected_tls_str);

  int err = 0;
  uint64_t pre_gs = 0;
  uint64_t pre_fs = 0;
  (void)tsd::read_gs_base(pre_gs, &err, tsd::GsBackend::auto_select);
  (void)tsd::read_fs_base(pre_fs, &err);
  res->pre_gs_base = pre_gs;
  res->pre_fs_base = pre_fs;
  res->pre_prepared = sud::thread_info().prepared;

  SudWorkerCtx ctx{};
  ctx.magic = 0xA4A4000000000000ull ^
              (static_cast<uint64_t>(id) << 40) ^
              (seed * 0x9E3779B97F4A7C15ull);

  ThreadLifecycle lc;
  ThreadLifecycleOptions opts{};
  opts.sud_handler = &b4_sud_handler;
  opts.sud_user_data = &ctx;
  opts.initial_tsd_slot8 = init8;
  opts.initial_tsd_slot16 = init16;
  opts.register_atfork = true;

  LifecycleError lerr{};
  errno = 4242;
  res->prepare_status = lc.prepare(opts, lerr);
  res->prepare_ok = (res->prepare_status == LifecycleStatus::ok);
  res->errno_preserved = (errno == 4242);
  if (!res->prepare_ok) {
    ready->fetch_add(1, std::memory_order_release);
    done->fetch_add(1, std::memory_order_release);
    return;
  }

  ThreadLifecycleSnapshot snap = lc.snapshot();
  res->tid = snap.tid;
  res->tsd_base = snap.tsd_base;
  res->selector_addr = as_u64(snap.sud_selector_address);
  res->alt_base = as_u64(snap.sud_alt_stack_base);
  res->alt_size = snap.sud_alt_stack_size;
  res->saved_gs_base = snap.saved_host_gs_base;
  res->generation = snap.generation;
  ctx.alt_lo = res->alt_base;
  ctx.alt_hi = res->alt_base + res->alt_size;

  res->tsd_initial_ok =
      snap.prepared && snap.tsd_bound && snap.sud_prepared &&
      snap.tsd_base != 0 && (snap.tsd_base % 4096) == 0 &&
      snap.current_gs_base == snap.tsd_base &&
      snap.current_fs_base == pre_fs && snap.sud_selector_address != nullptr &&
      snap.sud_alt_stack_base != nullptr && snap.sud_alt_stack_size >= 8192 &&
      snap.tsd_slot8 == init8 && snap.tsd_slot16 == init16 &&
      gs_read_0() == snap.tsd_base && gs_read_8() == init8 &&
      gs_read_16() == init16 && lc.tsd_block() != nullptr &&
      lc.tsd_block()->self == snap.tsd_base;

  ready->fetch_add(1, std::memory_order_release);
  while (start->load(std::memory_order_acquire) == 0) {
    std::atomic_signal_fence(std::memory_order_seq_cst);
  }

  bool interleaved_ok = true;
  constexpr int kRounds = 64;
  for (int r = 0; r < kRounds; ++r) {
    const uint64_t v8 = init8 ^ (static_cast<uint64_t>(id) << 48) ^
                        (static_cast<uint64_t>(r) * 0x100000001B3ull);
    const uint64_t v16 = init16 ^ (static_cast<uint64_t>(id) << 40) ^
                         (static_cast<uint64_t>(r + 1) * 0x9E3779B97F4A7C15ull);
    if ((r % 2) == 0) {
      if (lc.write_tsd_slots(v8, v16) != LifecycleStatus::ok) {
        interleaved_ok = false;
      }
    } else {
      gs_write_8(v8);
      gs_write_16(v16);
    }
    uint64_t read8 = 0;
    uint64_t read16 = 0;
    if (lc.read_tsd_slots(read8, read16) != LifecycleStatus::ok ||
        read8 != v8 || read16 != v16) {
      interleaved_ok = false;
    }
    if (gs_read_8() != v8 || gs_read_16() != v16 ||
        gs_read_0() != snap.tsd_base) {
      interleaved_ok = false;
    }
    if (lc.tsd_block() == nullptr || lc.tsd_block()->slot8 != v8 ||
        lc.tsd_block()->slot16 != v16) {
      interleaved_ok = false;
    }
    if ((r % 8) == 0) {
      sud::set_selector(sud::Selector::block);
      unsigned long flags = 0;
      const long ret = b4_guest_syscall(
          0x2000004ul, static_cast<unsigned long>(ctx.magic),
          static_cast<unsigned long>(r), 0x3333ul, 0x4444ul, &flags);
      if (ret != static_cast<long>(ctx.magic ^ static_cast<uint64_t>(r))) {
        res->syscall_ret_ok = false;
      }
      if ((flags & 1ul) == 0) {
        res->syscall_flags_ok = false;
      }
      if (sud::current_selector() != sud::Selector::block) {
        interleaved_ok = false;
      }
      sud::set_selector(sud::Selector::allow);
    }
  }
  res->interleaved_ok = interleaved_ok;

  const sud::ThreadInfo sud_info = sud::thread_info();
  res->hits = ctx.hits;
  res->bad_magic = ctx.bad_magic;
  res->bad_altstack = ctx.bad_altstack;
  res->bad_code = ctx.bad_code;
  if (sud_info.recursion_count != 0 || sud_info.unexpected_count != 0) {
    res->syscall_ret_ok = false;
  }
  res->host_tls_ok = (g_host_tls_magic == tls_magic &&
                      g_host_tls_magic2 == tls_magic2 &&
                      std::strcmp(g_host_tls_str, expected_tls_str) == 0);

  (void)lc.read_tsd_slots(res->final_slot8, res->final_slot16);

  errno = 31337;
  LifecycleError terr{};
  const LifecycleStatus ts = lc.teardown(terr);
  res->teardown_ok = (ts == LifecycleStatus::ok);
  if (errno != 31337) {
    res->errno_preserved = false;
  }
  const ThreadLifecycleSnapshot after = lc.snapshot();
  res->post_gs_restored =
      after.current_gs_base == pre_gs &&
      after.current_gs_base == res->saved_gs_base &&
      after.current_fs_base == pre_fs;
  res->post_not_prepared = !after.prepared && !after.tsd_bound &&
                           !after.sud_prepared &&
                           !sud::thread_info().prepared &&
                           lc.tsd_base() == 0;
  res->post_host_tls_ok = (g_host_tls_magic == tls_magic &&
                           g_host_tls_magic2 == tls_magic2 &&
                           std::strcmp(g_host_tls_str, expected_tls_str) == 0);
  if (::syscall(SYS_getpid) <= 0) {
    res->teardown_ok = false;
  }

  done->fetch_add(1, std::memory_order_release);
}

void run_concurrent_lifecycle_tests() {
  std::printf("\n=== B4 test 3: dual concurrent threads independent lifecycle ===\n");

  // Small negative checks on an unprepared lifecycle object.
  {
    ThreadLifecycle unprepared;
    CHECK(unprepared.teardown() == LifecycleStatus::not_prepared);
    CHECK(unprepared.reset_after_fork() == LifecycleStatus::ok);
    uint64_t s8 = 0, s16 = 0;
    CHECK(unprepared.write_tsd_slots(1, 2) == LifecycleStatus::not_prepared);
    CHECK(unprepared.read_tsd_slots(s8, s16) == LifecycleStatus::not_prepared);
  }

  ThreadTestResult res0{};
  ThreadTestResult res1{};
  std::atomic<int> ready{0};
  std::atomic<int> start{0};
  std::atomic<int> done{0};

  std::thread t0(run_lifecycle_worker, 0u, 0x1000000011111111ull,
                 0x1111222233334444ull, 0x5555666677778888ull, &ready,
                 &start, &done, &res0);
  std::thread t1(run_lifecycle_worker, 1u, 0x2000000022222222ull,
                 0xAAAABBBBCCCCDDDDull, 0xEEEEFFFF00001111ull, &ready,
                 &start, &done, &res1);

  while (ready.load(std::memory_order_acquire) < 2) {
    std::atomic_signal_fence(std::memory_order_seq_cst);
  }
  start.store(1, std::memory_order_release);
  while (done.load(std::memory_order_acquire) < 2) {
    std::atomic_signal_fence(std::memory_order_seq_cst);
  }
  t0.join();
  t1.join();

  const ThreadTestResult* results[2] = {&res0, &res1};
  for (int i = 0; i < 2; ++i) {
    const ThreadTestResult& r = *results[i];
    std::printf(
        "  thread[%d]: prep=%s tsd=0x%llx sel=0x%llx alt=0x%llx/%llu "
        "hits=%llu bad(m=%llu,a=%llu,c=%llu) final=(0x%llx,0x%llx) "
        "teardown=%d\n",
        static_cast<int>(r.id),
        state::lifecycle_status_name(r.prepare_status),
        static_cast<unsigned long long>(r.tsd_base),
        static_cast<unsigned long long>(r.selector_addr),
        static_cast<unsigned long long>(r.alt_base),
        static_cast<unsigned long long>(r.alt_size),
        static_cast<unsigned long long>(r.hits),
        static_cast<unsigned long long>(r.bad_magic),
        static_cast<unsigned long long>(r.bad_altstack),
        static_cast<unsigned long long>(r.bad_code),
        static_cast<unsigned long long>(r.final_slot8),
        static_cast<unsigned long long>(r.final_slot16),
        static_cast<int>(r.teardown_ok));

    CHECK(r.prepare_ok);
    CHECK(!r.pre_prepared);
    CHECK(r.errno_preserved);
    CHECK(r.tsd_initial_ok);
    CHECK(r.interleaved_ok);
    CHECK(r.syscall_ret_ok);
    CHECK(r.syscall_flags_ok);
    CHECK(r.host_tls_ok);
    CHECK(r.teardown_ok);
    CHECK(r.post_gs_restored);
    CHECK(r.post_not_prepared);
    CHECK(r.post_host_tls_ok);
    CHECK_EQ_U64(r.hits, 8, "intercepted syscall hits per thread");
    CHECK_EQ_U64(r.bad_magic, 0, "bad magic count");
    CHECK_EQ_U64(r.bad_altstack, 0, "bad altstack count");
    CHECK_EQ_U64(r.bad_code, 0, "bad siginfo code count");
    CHECK_EQ_U64(r.generation, 1, "initial generation");
    CHECK(r.tid > 0);
  }

  CHECK(res0.tsd_base != 0 && res1.tsd_base != 0);
  CHECK(res0.tsd_base != res1.tsd_base);
  CHECK(res0.selector_addr != 0 && res1.selector_addr != 0);
  CHECK(res0.selector_addr != res1.selector_addr);
  CHECK(res0.alt_base != 0 && res1.alt_base != 0);
  CHECK(res0.alt_base != res1.alt_base);
  CHECK(res0.alt_size == sud::kDefaultAltStackSize);
  CHECK(res1.alt_size == sud::kDefaultAltStackSize);
  CHECK(res0.tid != res1.tid);
}

// ---------------------------------------------------------------------------
// Test 4: fork() child lifecycle reset and isolation.
// ---------------------------------------------------------------------------

struct ForkChildReport {
  int32_t prepare_reset_ok = 0;
  int32_t fork_reset_count = 0;
  int32_t generation = 0;
  int32_t pid_matches = 0;
  int32_t tid_differs_from_parent = 0;
  int32_t tsd_base_differs = 0;
  int32_t tsd_initial_slots_reset = 0;
  int32_t gs_binding_ok = 0;
  int32_t sud_reregistered_ok = 0;
  int32_t child_sud_hits = 0;
  int32_t child_bad_magic = 0;
  int32_t child_bad_altstack = 0;
  int32_t child_syscall_ok = 0;
  int32_t child_tsd_write_ok = 0;
  int32_t child_host_tls_ok = 0;
  int32_t child_teardown_ok = 0;
  int32_t child_post_gs_restored = 0;
  int32_t child_post_tls_ok = 0;
  int32_t child_post_sud_clear = 0;
  int32_t failures = 0;
  uint64_t parent_tsd_base = 0;
  uint64_t child_tsd_base = 0;
  uint64_t child_slot8 = 0;
  uint64_t child_slot16 = 0;
  uint64_t parent_tid = 0;
  uint64_t child_tid = 0;
  uint64_t child_saved_gs_base = 0;
  uint64_t child_final_gs_base = 0;
};

void run_fork_lifecycle_tests() {
  std::printf("\n=== B4 test 4: fork() child lifecycle reset & isolation ===\n");

  constexpr uint64_t kInitSlot8 = 0x1111222233334444ull;
  constexpr uint64_t kInitSlot16 = 0x5555666677778888ull;
  constexpr uint64_t kParentMutated8 = 0xDEAD000000000008ull;
  constexpr uint64_t kParentMutated16 = 0xDEAD000000000016ull;
  constexpr uint64_t kChildWritten8 = 0xBEEF000000000008ull;
  constexpr uint64_t kChildWritten16 = 0xBEEF000000000016ull;
  constexpr uint64_t kParentMagic = 0xFF00000000000001ull;
  constexpr uint64_t kChildMagic = 0xFF00000000000002ull;
  constexpr uint64_t kChildTlsMagic = 0x0C414D0000000001ull;

  int err = 0;
  uint64_t parent_pre_gs = 0;
  uint64_t parent_pre_fs = 0;
  (void)tsd::read_gs_base(parent_pre_gs, &err, tsd::GsBackend::auto_select);
  (void)tsd::read_fs_base(parent_pre_fs, &err);

  g_host_tls_magic = 0x0FACE00000000001ull;
  g_host_tls_magic2 = 0x0FACE00000000002ull;
  std::snprintf(g_host_tls_str, sizeof(g_host_tls_str), "b4-fork-parent");

  SudWorkerCtx parent_ctx{};
  parent_ctx.magic = kParentMagic;

  ThreadLifecycle parent_lc;
  ThreadLifecycleOptions opts{};
  opts.sud_handler = &b4_sud_handler;
  opts.sud_user_data = &parent_ctx;
  opts.initial_tsd_slot8 = kInitSlot8;
  opts.initial_tsd_slot16 = kInitSlot16;
  opts.register_atfork = true;

  LifecycleError lerr{};
  CHECK(parent_lc.prepare(opts, lerr) == LifecycleStatus::ok);
  // Double prepare is rejected without disturbing active state.
  {
    LifecycleError dup_err{};
    CHECK(parent_lc.prepare(opts, dup_err) == LifecycleStatus::already_prepared);
    CHECK(dup_err.status == LifecycleStatus::already_prepared);
  }

  ThreadLifecycleSnapshot parent_snap = parent_lc.snapshot();
  parent_ctx.alt_lo = as_u64(parent_snap.sud_alt_stack_base);
  parent_ctx.alt_hi = parent_ctx.alt_lo + parent_snap.sud_alt_stack_size;
  CHECK(parent_snap.prepared);
  CHECK(parent_snap.tsd_bound);
  CHECK(parent_snap.sud_prepared);
  CHECK_EQ_U64(parent_snap.generation, 1, "parent generation");
  CHECK_EQ_U64(parent_snap.fork_reset_count, 0, "parent reset count");
  CHECK(parent_snap.tid > 0);
  CHECK_EQ_U64(parent_snap.current_gs_base, parent_snap.tsd_base, "parent gs==tsd");
  CHECK_EQ_U64(parent_snap.current_fs_base, parent_pre_fs, "parent fs baseline");

  const uint64_t parent_pid = static_cast<uint64_t>(parent_snap.pid);
  const uint64_t parent_tid = static_cast<uint64_t>(parent_snap.tid);
  const uint64_t parent_tsd_base = parent_snap.tsd_base;

  // Mutate parent slots; child must not inherit these mutations.
  CHECK(parent_lc.write_tsd_slots(kParentMutated8, kParentMutated16) ==
        LifecycleStatus::ok);
  CHECK_EQ_U64(gs_read_8(), kParentMutated8, "parent gs:8");
  CHECK_EQ_U64(gs_read_16(), kParentMutated16, "parent gs:16");

  // Parent SUD interception sanity check before fork.
  sud::set_selector(sud::Selector::block);
  unsigned long pflags = 0;
  const long pret = b4_guest_syscall(0x2000004ul, kParentMagic, 7, 0x3333, 0x4444,
                                     &pflags);
  CHECK_EQ_I64(pret, static_cast<long>(kParentMagic ^ 7ull), "parent pre-fork syscall ret");
  CHECK((pflags & 1ul) != 0);
  CHECK_EQ_U64(parent_ctx.hits, 1, "parent pre-fork hits");
  CHECK(sud::current_selector() == sud::Selector::block);
  sud::set_selector(sud::Selector::allow);

  // Idempotent manual reset in same process must be a no-op.
  CHECK(parent_lc.reset_after_fork() == LifecycleStatus::ok);
  CHECK_EQ_U64(parent_lc.fork_reset_count(), 0, "same-process reset no-op");

  int pipefd[2] = {-1, -1};
  CHECK(::pipe(pipefd) == 0);
  std::fflush(stdout);
  std::fflush(stderr);

  const pid_t child = ::fork();
  if (child < 0) {
    ++g_failures;
    std::printf("  [FAIL] fork failed errno=%d\n", errno);
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    return;
  }

  if (child == 0) {
    ::close(pipefd[0]);
    ForkChildReport report{};
    int child_failures = 0;
    auto ccheck = [&](bool ok_bool) {
      if (!ok_bool) {
        ++child_failures;
      }
      return ok_bool;
    };

    // Set child-local host TLS sentinel.
    g_host_tls_magic = kChildTlsMagic;
    g_host_tls_magic2 = kChildTlsMagic ^ 0x5555ull;
    std::snprintf(g_host_tls_str, sizeof(g_host_tls_str), "b4-fork-child");

    // pthread_atfork child handler should already have reset this lifecycle.
    ThreadLifecycleSnapshot cs = parent_lc.snapshot();
    report.fork_reset_count = static_cast<int32_t>(cs.fork_reset_count);
    report.generation = static_cast<int32_t>(cs.generation);
    report.parent_tsd_base = parent_tsd_base;
    report.child_tsd_base = cs.tsd_base;
    report.parent_tid = parent_tid;
    report.child_tid = static_cast<uint64_t>(cs.tid);
    report.child_saved_gs_base = cs.saved_host_gs_base;

    report.prepare_reset_ok = ccheck(cs.prepared && cs.tsd_bound && cs.sud_prepared);
    report.fork_reset_count = ccheck(cs.fork_reset_count >= 1) ? static_cast<int32_t>(cs.fork_reset_count) : -1;
    report.pid_matches = ccheck(cs.pid == ::getpid() &&
                                static_cast<uint64_t>(::getpid()) != parent_pid);
    report.tid_differs_from_parent =
        ccheck(cs.tid > 0 && static_cast<uint64_t>(cs.tid) != parent_tid);
    report.tsd_base_differs =
        ccheck(cs.tsd_base != 0 && cs.tsd_base != parent_tsd_base);
    report.tsd_initial_slots_reset =
        ccheck(cs.tsd_slot8 == kInitSlot8 && cs.tsd_slot16 == kInitSlot16 &&
               gs_read_0() == cs.tsd_base && gs_read_8() == kInitSlot8 &&
               gs_read_16() == kInitSlot16);
    report.gs_binding_ok =
        ccheck(cs.current_gs_base == cs.tsd_base &&
               cs.current_fs_base == parent_pre_fs &&
               parent_lc.tsd_block() != nullptr &&
               parent_lc.tsd_block()->self == cs.tsd_base);

    // Child writes its own slots through %gs; should not touch parent.
    const bool write_ok =
        parent_lc.write_tsd_slots(kChildWritten8, kChildWritten16) ==
            LifecycleStatus::ok &&
        gs_read_8() == kChildWritten8 && gs_read_16() == kChildWritten16 &&
        parent_lc.tsd_block() != nullptr &&
        parent_lc.tsd_block()->slot8 == kChildWritten8 &&
        parent_lc.tsd_block()->slot16 == kChildWritten16;
    report.child_tsd_write_ok = ccheck(write_ok);
    report.child_slot8 = gs_read_8();
    report.child_slot16 = gs_read_16();

    // Child SUD must be re-registered for the child TID and catch syscalls.
    parent_ctx.magic = kChildMagic;
    parent_ctx.hits = 0;
    parent_ctx.bad_magic = 0;
    parent_ctx.bad_altstack = 0;
    parent_ctx.bad_code = 0;
    parent_ctx.alt_lo = as_u64(cs.sud_alt_stack_base);
    parent_ctx.alt_hi = parent_ctx.alt_lo + cs.sud_alt_stack_size;

    sud::set_selector(sud::Selector::block);
    unsigned long cflags = 0;
    const long cret = b4_guest_syscall(
        0x2000004ul, static_cast<unsigned long>(kChildMagic), 11, 0x3333, 0x4444,
        &cflags);
    const bool syscall_ok =
        cret == static_cast<long>(kChildMagic ^ 11ull) &&
        (cflags & 1ul) != 0 &&
        sud::current_selector() == sud::Selector::block &&
        parent_ctx.hits == 1 && parent_ctx.bad_magic == 0 &&
        parent_ctx.bad_altstack == 0 && parent_ctx.bad_code == 0;
    sud::set_selector(sud::Selector::allow);
    const long allowed_pid = sud::allowed_getpid();
    const bool allowed_pid_ok =
        allowed_pid == static_cast<long>(::getpid());
    const sud::ThreadInfo child_sud_info = sud::thread_info();
    report.child_sud_hits = static_cast<int32_t>(parent_ctx.hits);
    report.child_bad_magic = static_cast<int32_t>(parent_ctx.bad_magic);
    report.child_bad_altstack = static_cast<int32_t>(parent_ctx.bad_altstack);
    report.sud_reregistered_ok = ccheck(syscall_ok && allowed_pid_ok &&
                                       child_sud_info.prepared &&
                                       child_sud_info.recursion_count == 0 &&
                                       child_sud_info.unexpected_count == 0 &&
                                       cs.sud_selector_address != nullptr &&
                                       cs.sud_alt_stack_base != nullptr &&
                                       cs.sud_alt_stack_size >= 8192);
    report.child_syscall_ok = ccheck(syscall_ok);

    report.child_host_tls_ok = ccheck(
        g_host_tls_magic == kChildTlsMagic &&
        g_host_tls_magic2 == (kChildTlsMagic ^ 0x5555ull) &&
        std::strcmp(g_host_tls_str, "b4-fork-child") == 0);

    // Ordered teardown in child.
    LifecycleError terr{};
    const LifecycleStatus ts = parent_lc.teardown(terr);
    const ThreadLifecycleSnapshot after = parent_lc.snapshot();
    const bool teardown_ok = ts == LifecycleStatus::ok &&
                             !after.prepared && !after.tsd_bound &&
                             !after.sud_prepared &&
                             !sud::thread_info().prepared &&
                             parent_lc.tsd_base() == 0;
    const bool gs_restored =
        after.current_gs_base == cs.saved_host_gs_base &&
        after.current_gs_base == parent_pre_gs &&
        after.current_fs_base == parent_pre_fs;
    const bool tls_ok = g_host_tls_magic == kChildTlsMagic &&
                        g_host_tls_magic2 == (kChildTlsMagic ^ 0x5555ull) &&
                        std::strcmp(g_host_tls_str, "b4-fork-child") == 0;
    const bool host_ok = ::syscall(SYS_getpid) == static_cast<long>(::getpid());
    report.child_teardown_ok = ccheck(teardown_ok);
    report.child_post_gs_restored = ccheck(gs_restored);
    report.child_post_tls_ok = ccheck(tls_ok && host_ok);
    report.child_post_sud_clear = ccheck(!sud::thread_info().prepared);
    report.child_final_gs_base = after.current_gs_base;
    report.failures = child_failures;

    size_t written = 0;
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&report);
    while (written < sizeof(report)) {
      const ssize_t n =
          ::write(pipefd[1], bytes + written, sizeof(report) - written);
      if (n <= 0) {
        break;
      }
      written += static_cast<size_t>(n);
    }
    ::close(pipefd[1]);
    ::_exit(child_failures == 0 ? 0 : 42);
  }

  // Parent side after fork.
  ::close(pipefd[1]);
  ForkChildReport child_report{};
  size_t got = 0;
  uint8_t* report_bytes = reinterpret_cast<uint8_t*>(&child_report);
  while (got < sizeof(child_report)) {
    const ssize_t n =
        ::read(pipefd[0], report_bytes + got, sizeof(child_report) - got);
    if (n <= 0) {
      break;
    }
    got += static_cast<size_t>(n);
  }
  ::close(pipefd[0]);

  int status = 0;
  const pid_t waited = ::waitpid(child, &status, 0);
  const bool child_exit_ok =
      waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  CHECK(child_exit_ok);
  CHECK_EQ_U64(got, sizeof(child_report), "child report size");
  CHECK_EQ_I64(child_report.failures, 0, "child self-check failures");

  std::printf(
      "  fork child: pid=%ld exit_ok=%d reset_count=%d gen=%d "
      "tsd=0x%llx (parent 0x%llx) slots=(0x%llx,0x%llx) hits=%d "
      "teardown=%d gs=0x%llx\n",
      static_cast<long>(child), static_cast<int>(child_exit_ok),
      static_cast<int>(child_report.fork_reset_count),
      static_cast<int>(child_report.generation),
      static_cast<unsigned long long>(child_report.child_tsd_base),
      static_cast<unsigned long long>(parent_tsd_base),
      static_cast<unsigned long long>(child_report.child_slot8),
      static_cast<unsigned long long>(child_report.child_slot16),
      static_cast<int>(child_report.child_sud_hits),
      static_cast<int>(child_report.child_teardown_ok),
      static_cast<unsigned long long>(child_report.child_final_gs_base));

  CHECK(child_report.prepare_reset_ok);
  CHECK(child_report.fork_reset_count >= 1);
  CHECK(child_report.generation >= 2);
  CHECK(child_report.pid_matches);
  CHECK(child_report.tid_differs_from_parent);
  CHECK(child_report.tsd_base_differs);
  CHECK(child_report.child_tsd_base != parent_tsd_base);
  CHECK(child_report.tsd_initial_slots_reset);
  CHECK(child_report.gs_binding_ok);
  CHECK(child_report.sud_reregistered_ok);
  CHECK(child_report.child_syscall_ok);
  CHECK_EQ_I64(child_report.child_sud_hits, 1, "child SUD hits");
  CHECK_EQ_I64(child_report.child_bad_magic, 0, "child bad magic");
  CHECK_EQ_I64(child_report.child_bad_altstack, 0, "child bad altstack");
  CHECK(child_report.child_tsd_write_ok);
  CHECK_EQ_U64(child_report.child_slot8, kChildWritten8, "child slot8");
  CHECK_EQ_U64(child_report.child_slot16, kChildWritten16, "child slot16");
  CHECK(child_report.child_host_tls_ok);
  CHECK(child_report.child_teardown_ok);
  CHECK(child_report.child_post_gs_restored);
  CHECK(child_report.child_post_tls_ok);
  CHECK(child_report.child_post_sud_clear);
  CHECK_EQ_U64(child_report.child_final_gs_base,
               child_report.child_saved_gs_base, "child final gs baseline");

  // Parent isolation: lifecycle, TSD slots, SUD, and host TLS are untouched.
  const ThreadLifecycleSnapshot parent_after = parent_lc.snapshot();
  CHECK(parent_after.prepared);
  CHECK(parent_after.tsd_bound);
  CHECK(parent_after.sud_prepared);
  CHECK_EQ_U64(parent_after.fork_reset_count, 0, "parent reset count unchanged");
  CHECK_EQ_U64(parent_after.generation, 1, "parent generation unchanged");
  CHECK_EQ_U64(parent_after.tid, parent_tid, "parent tid unchanged");
  CHECK_EQ_U64(parent_after.tsd_base, parent_tsd_base, "parent tsd unchanged");
  CHECK_EQ_U64(parent_after.current_gs_base, parent_tsd_base, "parent gs unchanged");
  CHECK_EQ_U64(gs_read_8(), kParentMutated8, "parent slot8 isolated");
  CHECK_EQ_U64(gs_read_16(), kParentMutated16, "parent slot16 isolated");
  CHECK(parent_ctx.hits == 1);

  sud::set_selector(sud::Selector::block);
  unsigned long pflags2 = 0;
  const long pret2 = b4_guest_syscall(0x2000004ul, kParentMagic, 22, 0x3333,
                                      0x4444, &pflags2);
  CHECK_EQ_I64(pret2, static_cast<long>(kParentMagic ^ 22ull), "parent post-fork syscall");
  CHECK((pflags2 & 1ul) != 0);
  CHECK_EQ_U64(parent_ctx.hits, 2, "parent post-fork hits");
  CHECK_EQ_U64(parent_ctx.bad_magic, 0, "parent bad magic");
  CHECK_EQ_U64(parent_ctx.bad_altstack, 0, "parent bad altstack");
  CHECK(sud::current_selector() == sud::Selector::block);
  sud::set_selector(sud::Selector::allow);

  CHECK(g_host_tls_magic == 0x0FACE00000000001ull);
  CHECK(g_host_tls_magic2 == 0x0FACE00000000002ull);
  CHECK(std::strcmp(g_host_tls_str, "b4-fork-parent") == 0);

  // Ordered parent teardown.
  LifecycleError pterr{};
  const LifecycleStatus pts = parent_lc.teardown(pterr);
  CHECK(pts == LifecycleStatus::ok);
  const ThreadLifecycleSnapshot parent_end = parent_lc.snapshot();
  CHECK(!parent_end.prepared);
  CHECK(!parent_end.tsd_bound);
  CHECK(!parent_end.sud_prepared);
  CHECK(!sud::thread_info().prepared);
  CHECK(parent_lc.tsd_base() == 0);
  CHECK_EQ_U64(parent_end.current_gs_base, parent_pre_gs, "parent gs restored");
  CHECK_EQ_U64(parent_end.current_gs_base, parent_end.saved_host_gs_base,
               "parent gs == saved baseline");
  CHECK_EQ_U64(parent_end.current_fs_base, parent_pre_fs, "parent fs unchanged");
  CHECK(g_host_tls_magic == 0x0FACE00000000001ull);
  CHECK(std::strcmp(g_host_tls_str, "b4-fork-parent") == 0);
  CHECK(::syscall(SYS_getpid) == static_cast<long>(parent_pid));
}

}  // namespace

int main() {
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  std::printf("=== Cider Phase 1B B4 (threads) verification ===\n");

  run_abi_tests();
  run_signal_frame_tests();
  run_concurrent_lifecycle_tests();
  run_fork_lifecycle_tests();

  const bool all_ok = (g_failures == 0);
  std::printf("\nB4 THREADS RESULT: %s (failures=%d)\n",
              all_ok ? "PASS" : "FAIL", g_failures);
  return all_ok ? 0 : 1;
}
