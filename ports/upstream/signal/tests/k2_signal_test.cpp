// SPDX-License-Identifier: GPL-3.0-or-later
//
// K2 standalone verification: controlled guest word store/CAS fault
// containment, non-controlled SIGSEGV chaining, ThreadHost lifecycle,
// host thread factory, and x86_64 thread state/info queries.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "signals.h"
#include "pthread_cancel.h"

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

#include "arch/x86_64/threads/darwin_state.h"
#include "host/linux/sud/selector.h"
#include "upstream/signal/signal_delivery.h"

// Host signal entry and SUD restorer (defined in signal.cpp / restorer.S).
extern "C" {
void idroid_signal_dispatch(int sig, siginfo_t* si, void* ctx);
void cider_sud_sigreturn_restorer();
}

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

// ---------------------------------------------------------------------------
// Guest signal delivery loop (idroid_signal_dispatch -> build_guest_signal_frame
// -> guest_sigreturn) and the unified x86_THREAD_STATE (flavor 7) query.
// ---------------------------------------------------------------------------

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

constexpr uint64_t kGuestBase = 0x600000000ull;  // 24 GiB: inside the guest range
constexpr uint64_t kGuestSize = 0x40000ull;
constexpr int kSaOnstack = 0x0001;  // Darwin SA_ONSTACK
constexpr int kSaRestart = 0x0002;  // Darwin SA_RESTART
uint64_t g_guest_base = 0;

namespace arch = cider::arch::x86_64::threads;

bool map_guest_region() {
  void* p = mmap(reinterpret_cast<void*>(static_cast<uintptr_t>(kGuestBase)), kGuestSize,
                 PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (p == MAP_FAILED) return false;
  g_guest_base = reinterpret_cast<uint64_t>(p);
  return true;
}

// Fill a Darwin guest sigaction struct into guest memory and register it.
void install_guest_action(int dsig, uint64_t handler, uint64_t tramp, int flags) {
  auto* sa = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g_guest_base + 0x1000));
  const uint32_t mask = 0;
  std::memcpy(sa + 0, &handler, 8);
  std::memcpy(sa + 8, &tramp, 8);
  std::memcpy(sa + 16, &mask, 4);
  std::memcpy(sa + 20, &flags, 4);
  CHECK(idroid::guest_sigaction(dsig, g_guest_base + 0x1000, 0) == 0);
}

void make_guest_ucontext(ucontext_t& uc, uint8_t* fp, uint64_t rsp) {
  std::memset(&uc, 0, sizeof uc);
  uc.uc_mcontext.gregs[REG_RAX] = 0x1111;
  uc.uc_mcontext.gregs[REG_RBX] = 0x2222;
  uc.uc_mcontext.gregs[REG_RBP] = 0x3333;
  uc.uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(rsp);
  uc.uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(g_guest_base + 0x8000);
  uc.uc_mcontext.gregs[REG_EFL] = 0x246;
  uc.uc_mcontext.fpregs = reinterpret_cast<fpregset_t>(fp);
}

void test_signal_delivery_loop() {
  using namespace idroid;
  if (!map_guest_region()) {
    CHECK(false);
    return;
  }
  ThreadHost* th = current_thread();
  CHECK(th != nullptr);
  if (!th) return;

  const uint64_t handler = g_guest_base + 0xA000;
  const uint64_t tramp = g_guest_base + 0xB000;
  constexpr uint32_t kUsr1Bit = 1u << (30 - 1);
  uint8_t fp[512] = {};

  // --- SIGUSR1 delivered through the production host entry --------------
  th->guest_sigmask = 0;
  th->on_altstack = 0;
  install_guest_action(30 /*SIGUSR1*/, handler, tramp, 0x0000);
  signal_delivery_reset_stats();

  ucontext_t uc;
  make_guest_ucontext(uc, fp, g_guest_base + 0x30000);
  const uint64_t orig_rip = static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RIP]);
  const uint64_t orig_rsp = static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RSP]);
  const uint64_t orig_rax = static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RAX]);

  siginfo_t si{};
  si.si_signo = SIGUSR1;
  si.si_code = SI_USER;
  si.si_pid = getpid();
  cider::sud::set_selector(cider::sud::Selector::block);
  idroid_signal_dispatch(SIGUSR1, &si, &uc);
  CHECK(cider::sud::current_selector() == cider::sud::Selector::block);
  cider::sud::set_selector(cider::sud::Selector::allow);

  SignalDeliveryStats st = signal_delivery_stats();
  CHECK(st.queued == 1);
  CHECK(st.selected == 1);
  CHECK(st.frame_built == 1);

  // uc rewritten to enter the trampoline (XNU sendsig ABI).
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RIP]) == tramp);
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RDI]) == handler);
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RDX]) == 30);
  const uint64_t frame_addr = static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RSP]) + 8;
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RCX]) == frame_addr);          // &si
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_R8]) == frame_addr + 112);    // &uc
  // Pending consumed; SIGUSR1 auto-blocked during the handler.
  CHECK(__atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) == 0u);
  CHECK((th->guest_sigmask & kUsr1Bit) != 0);

  // Frame contents: siginfo signo and the saved (interrupted) context.
  auto* fr = reinterpret_cast<arch::DarwinSigFrame*>(static_cast<uintptr_t>(frame_addr));
  CHECK(fr->si.signo == 30);
  CHECK(fr->mc.ss.rip == orig_rip);
  CHECK(fr->mc.ss.rsp == orig_rsp);
  CHECK(fr->mc.ss.rax == orig_rax);
  CHECK(fr->uc.uc_mcsize == sizeof(arch::DarwinMContext64));
  CHECK(fr->uc.uc_mcontext == frame_addr + 176);  // points at fr->mc

  // guest_sigreturn restores the interrupted context; frame.uc is the ucontext.
  ucontext_t restored;
  std::memset(&restored, 0, sizeof restored);
  restored.uc_mcontext.fpregs = reinterpret_cast<fpregset_t>(fp);
  int err = 0;
  CHECK(idroid::guest_sigreturn(th, &restored,
                                reinterpret_cast<uint64_t>(&fr->uc), 0, &err) == true);
  CHECK(err == 0);
  CHECK(static_cast<uint64_t>(restored.uc_mcontext.gregs[REG_RIP]) == orig_rip);
  CHECK(static_cast<uint64_t>(restored.uc_mcontext.gregs[REG_RSP]) == orig_rsp);
  CHECK(static_cast<uint64_t>(restored.uc_mcontext.gregs[REG_RAX]) == orig_rax);
  CHECK(signal_delivery_stats().restored == 1);

  // --- blocked signal is deferred until the mask clears -----------------
  th->guest_sigmask = kUsr1Bit;  // SIGUSR1 blocked
  __atomic_fetch_or(&th->pending_sigs, kUsr1Bit, __ATOMIC_RELEASE);
  ucontext_t ucb;
  make_guest_ucontext(ucb, fp, g_guest_base + 0x30000);
  CHECK(deliver_pending_guest_signal(th, &ucb, false) == false);
  CHECK((__atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) & kUsr1Bit) != 0);
  th->guest_sigmask = 0;  // unblock
  CHECK(deliver_pending_guest_signal(th, &ucb, true) == true);
  CHECK((__atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) & kUsr1Bit) == 0);
  CHECK((th->guest_sigmask & kUsr1Bit) != 0);  // re-blocked during handler

  // --- alternate signal stack -------------------------------------------
  th->guest_sigmask = 0;
  th->on_altstack = 0;
  const uint64_t alt_base = g_guest_base + 0x10000;
  const uint64_t alt_size = 0x9000;
  arch::DarwinSigAltStack nss{};
  nss.ss_sp = alt_base;
  nss.ss_size = alt_size;
  nss.ss_flags = 0;
  std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(g_guest_base + 0x1800)), &nss,
              sizeof nss);
  CHECK(idroid::guest_sigaltstack(th, g_guest_base + 0x1800, 0) == 0);
  install_guest_action(30, handler, tramp, kSaOnstack);
  __atomic_fetch_or(&th->pending_sigs, kUsr1Bit, __ATOMIC_RELEASE);
  ucontext_t uca;
  make_guest_ucontext(uca, fp, g_guest_base + 0x30000);
  CHECK(deliver_pending_guest_signal(th, &uca, true) == true);
  CHECK(th->on_altstack == 1);
  const uint64_t a_frame = static_cast<uint64_t>(uca.uc_mcontext.gregs[REG_RSP]) + 8;
  CHECK(a_frame >= alt_base && a_frame + sizeof(arch::DarwinSigFrame) <= alt_base + alt_size);

  // --- SA_RESTART rewinds to the interrupted syscall ---------------------
  th->guest_sigmask = 0;
  th->on_altstack = 0;
  install_guest_action(30, handler, tramp, kSaRestart);
  th->restart_pc = g_guest_base + 0xC000;
  th->restart_x16 = 0x2000004;  // raw syscall number restored to rax
  th->restart_pstate = 0x202;
  th->can_restart = 1;
  __atomic_fetch_or(&th->pending_sigs, kUsr1Bit, __ATOMIC_RELEASE);
  ucontext_t ucr;
  make_guest_ucontext(ucr, fp, g_guest_base + 0x30000);
  CHECK(deliver_pending_guest_signal(th, &ucr, true) == true);
  CHECK(th->can_restart == 0);
  CHECK(static_cast<uint64_t>(ucr.uc_mcontext.gregs[REG_RIP]) == tramp);
  auto* frr = reinterpret_cast<arch::DarwinSigFrame*>(
      static_cast<uintptr_t>(static_cast<uint64_t>(ucr.uc_mcontext.gregs[REG_RSP]) + 8));
  CHECK(frr->mc.ss.rip == th->restart_pc);
  CHECK(frr->mc.ss.rax == th->restart_x16);
  // Restore the default disposition for the flavor-7 section below.
  th->guest_sigmask = 0;
  th->on_altstack = 0;
}

void test_async_signal_host_vs_guest_and_sigreturn() {
  using namespace idroid;
  ThreadHost* th = current_thread();
  CHECK(th != nullptr);
  if (!th || g_guest_base == 0) return;

  const uint64_t handler = g_guest_base + 0xA400;
  const uint64_t tramp = g_guest_base + 0xB400;
  constexpr uint32_t kIntBit = 1u << (2 - 1);

  th->guest_sigmask = 0;
  th->on_altstack = 0;
  __atomic_store_n(&th->pending_sigs, 0u, __ATOMIC_RELEASE);
  install_guest_action(2 /*SIGINT*/, handler, tramp, 0x0000);

  // 1. 内核层必须使用 SA_RESTORER + cider_sud_sigreturn_restorer，避免客体态返回触发递归 SIGSYS。
  struct KernelSigaction {
    void (*handler)(int, siginfo_t*, void*);
    unsigned long flags;
    void (*restorer)();
    uint64_t mask;
  };
  KernelSigaction ksa{};
  CHECK(syscall(SYS_rt_sigaction, SIGINT, nullptr, &ksa, 8) == 0);
  CHECK((ksa.flags & 0x04000000UL /*SA_RESTORER*/) != 0);
  CHECK(ksa.restorer == &cider_sud_sigreturn_restorer);

  // 2. 宿主阻塞 syscall 期间（selector == allow）收到真实异步 SIGINT：
  //    绝不可误判为客体态并篡改宿主 ucontext；必须排队到 pending_sigs，等待延迟投递。
  signal_delivery_reset_stats();
  cider::sud::set_selector(cider::sud::Selector::allow);
  CHECK(syscall(SYS_tgkill, getpid(), th->host_tid, SIGINT) == 0);
  CHECK(signal_delivery_stats().queued == 1);
  CHECK(signal_delivery_stats().frame_built == 0);
  CHECK((__atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) & kIntBit) != 0);

  // 3. 构建 frame 失败（例如 fpregs == nullptr）时必须回补 pending_sigs，不可静默吞掉信号。
  ucontext_t broken_uc{};
  make_guest_ucontext(broken_uc, nullptr, g_guest_base + 0x30000);
  CHECK(idroid_deliver_pending_signals(th, &broken_uc) == 0);
  CHECK((__atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) & kIntBit) != 0);

  // 4. 在 syscall 返回点用完整 ucontext_t（含 RBX/RBP/R12-R15 与 XMM/FXSAVE）延迟投递，
  //    并经 guest_sigreturn 完整恢复全部 callee-saved 寄存器、XMM 与 uc_sigmask。
  alignas(16) uint8_t fp[512] = {};
  for (size_t i = 0; i < sizeof(fp); ++i) {
    fp[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);
  }
  ucontext_t guest_uc{};
  make_guest_ucontext(guest_uc, fp, g_guest_base + 0x30000);
  sigemptyset(&guest_uc.uc_sigmask);
  guest_uc.uc_mcontext.gregs[REG_RBX] = static_cast<greg_t>(0x1122334455667788ull);
  guest_uc.uc_mcontext.gregs[REG_RBP] = static_cast<greg_t>(0x2233445566778899ull);
  guest_uc.uc_mcontext.gregs[REG_R12] = static_cast<greg_t>(0x33445566778899aaull);
  guest_uc.uc_mcontext.gregs[REG_R13] = static_cast<greg_t>(0x445566778899aabbull);
  guest_uc.uc_mcontext.gregs[REG_R14] = static_cast<greg_t>(0x5566778899aabbccull);
  guest_uc.uc_mcontext.gregs[REG_R15] = static_cast<greg_t>(0x66778899aabbccdduLL);
  const uint64_t orig_rip = static_cast<uint64_t>(guest_uc.uc_mcontext.gregs[REG_RIP]);
  const uint64_t orig_rsp = static_cast<uint64_t>(guest_uc.uc_mcontext.gregs[REG_RSP]);

  CHECK(idroid_deliver_pending_signals(th, &guest_uc) == 1);
  CHECK(static_cast<uint64_t>(guest_uc.uc_mcontext.gregs[REG_RIP]) == tramp);
  CHECK(sigismember(&guest_uc.uc_sigmask, SIGINT) == 1);
  CHECK((__atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) & kIntBit) == 0);

  const uint64_t frame_addr = static_cast<uint64_t>(guest_uc.uc_mcontext.gregs[REG_RSP]) + 8;
  auto* fr = reinterpret_cast<arch::DarwinSigFrame*>(static_cast<uintptr_t>(frame_addr));
  CHECK(fr->si.signo == 2);
  CHECK(fr->mc.ss.rbx == 0x1122334455667788ull);
  CHECK(fr->mc.ss.rbp == 0x2233445566778899ull);
  CHECK(fr->mc.ss.r12 == 0x33445566778899aaull);
  CHECK(fr->mc.ss.r13 == 0x445566778899aabbull);
  CHECK(fr->mc.ss.r14 == 0x5566778899aabbccull);
  CHECK(fr->mc.ss.r15 == 0x66778899aabbccdduLL);

  // 模拟 handler 弄脏了 GPR 与 XMM，随后调用 guest_sigreturn 恢复。
  alignas(16) uint8_t restored_fp[512] = {};
  std::memset(restored_fp, 0xAA, sizeof(restored_fp));
  ucontext_t restored_uc{};
  std::memset(&restored_uc, 0, sizeof(restored_uc));
  sigemptyset(&restored_uc.uc_sigmask);
  sigaddset(&restored_uc.uc_sigmask, SIGINT);
  restored_uc.uc_mcontext.fpregs = reinterpret_cast<fpregset_t>(restored_fp);
  int err = 0;
  CHECK(guest_sigreturn(th, &restored_uc, reinterpret_cast<uint64_t>(&fr->uc), 30, &err));
  CHECK(err == 0);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_RIP]) == orig_rip);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_RSP]) == orig_rsp);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_RBX]) == 0x1122334455667788ull);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_RBP]) == 0x2233445566778899ull);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_R12]) == 0x33445566778899aaull);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_R13]) == 0x445566778899aabbull);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_R14]) == 0x5566778899aabbccull);
  CHECK(static_cast<uint64_t>(restored_uc.uc_mcontext.gregs[REG_R15]) == 0x66778899aabbccdduLL);
  CHECK(std::memcmp(restored_fp, fp, sizeof(fp)) == 0);
  CHECK(sigismember(&restored_uc.uc_sigmask, SIGINT) == 0);

  // 5. selector == block 但 RIP 落在 .cider_sud_allowed 窗口时，不可立即投递。
  const auto allowed = cider::sud::allowed_region();
  ucontext_t restorer_uc{};
  make_guest_ucontext(restorer_uc, fp, g_guest_base + 0x30000);
  restorer_uc.uc_mcontext.gregs[REG_RIP] =
      static_cast<greg_t>(reinterpret_cast<uintptr_t>(allowed.base));
  siginfo_t si{};
  si.si_signo = SIGINT;
  si.si_code = SI_USER;
  si.si_pid = getpid();
  signal_delivery_reset_stats();
  cider::sud::set_selector(cider::sud::Selector::block);
  idroid_signal_dispatch(SIGINT, &si, &restorer_uc);
  CHECK(cider::sud::current_selector() == cider::sud::Selector::block);
  cider::sud::set_selector(cider::sud::Selector::allow);
  CHECK(signal_delivery_stats().frame_built == 0);
  CHECK((__atomic_load_n(&th->pending_sigs, __ATOMIC_ACQUIRE) & kIntBit) != 0);

  // 清理 SIGINT 处理器回 SIG_DFL。
  __atomic_store_n(&th->pending_sigs, 0u, __ATOMIC_RELEASE);
  th->guest_sigmask = 0;
  guest_signals_reset_default(kIntBit);
}

void test_thread_state_flavor7() {
  using namespace idroid;
  ThreadHost* th = current_thread();
  CHECK(th != nullptr);
  if (!th) return;
  uint8_t fp[512] = {};
  ucontext_t fake;
  std::memset(&fake, 0, sizeof fake);
  fake.uc_mcontext.gregs[REG_RAX] = 0x1122;
  fake.uc_mcontext.gregs[REG_RBX] = 0x3344;
  fake.uc_mcontext.gregs[REG_RSP] = 0x70001000;
  fake.uc_mcontext.gregs[REG_RIP] = 0x400000;
  fake.uc_mcontext.gregs[REG_EFL] = 0x246;
  fake.uc_mcontext.fpregs = reinterpret_cast<fpregset_t>(fp);
  th->thread_port = 0x1234u;
  th->in_call = &fake;

  uint32_t unified[64] = {};
  uint32_t count = 64;
  CHECK(thread_get_state_port(0x1234u, 7, unified, &count) == 0);
  CHECK(count == 44u);
  CHECK(unified[0] == 4u);   // x86_THREAD_STATE64 flavor header
  CHECK(unified[1] == 42u);  // x86_THREAD_STATE64_COUNT

  uint32_t direct[64] = {};
  uint32_t dcount = 64;
  CHECK(thread_get_state_port(0x1234u, 4, direct, &dcount) == 0);
  CHECK(dcount == 42u);
  CHECK(std::memcmp(&unified[2], direct, 42 * sizeof(uint32_t)) == 0);

  // Short buffers are rejected for the unified form.
  count = 43;
  CHECK(thread_get_state_port(0x1234u, 7, unified, &count) == 4);
  count = 44;
  CHECK(thread_get_state_port(0x1234u, 7, unified, &count) == 0);
  th->in_call = nullptr;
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

  // The ulock value must be zero-extended and a fault must not publish a prefix.
  const uint8_t bytes[] = {0, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
  uint64_t loaded = 0;
  CHECK(idroid_guest_load_acq(bytes + 1, &loaded, 8) == 0 && loaded == 0x1032547698badcfeULL);
  CHECK(idroid_guest_load_acq(bytes + 1, &loaded, 4) == 0 && loaded == 0x98badcfeu);
  CHECK(idroid_guest_load_acq(bytes + 1, &loaded, 2) == 0 && loaded == 0xdcfeu);
  CHECK(idroid_guest_load_acq(bytes + 1, &loaded, 1) == 0 && loaded == 0xfeu);
  CHECK(idroid_guest_load_acq(nullptr, &loaded, 4) == -1 && loaded == 0xfeu);
  CHECK(idroid_guest_load_acq(bytes, &loaded, 3) == -1 && loaded == 0xfeu);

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
  {
    namespace cancel = idroid::pthread_cancel;
    cancel::CancelPointGuard guard(&th->cancel_flags);
    CHECK(cancel::raw_or_cancel(SYS_getpid) == getpid());
    CHECK(idroid::thread_markcancel_port(th->thread_port));
    CHECK(cancel::raw_or_cancel(SYS_getpid) == -1 && errno == EINTR);
    CHECK(idroid::guest_cancelable_poll(th, nullptr, 0, 50) == -1 && errno == EINTR);
    CHECK(cancel::canceled(&th->cancel_flags, cancel::kActionCheck));
    CHECK(!cancel::canceled(&th->cancel_flags, cancel::kActionCheck));
  }
  idroid::guest_signals_on_fork(th);
  CHECK(th->cancel_flags == idroid::pthread_cancel::kInitialFlags);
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

  // --- guest signal delivery loop + unified thread state (flavor 7) -------
  test_signal_delivery_loop();
  test_async_signal_host_vs_guest_and_sigreturn();
  test_thread_state_flavor7();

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
