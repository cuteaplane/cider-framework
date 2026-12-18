// SPDX-License-Identifier: GPL-3.0-or-later
//
// K8 regression for the two lsd SIGSEGV causes:
//   1. The upstream signal adapter must preserve the full kernel sigaction
//      (especially the SUD-safe sa_restorer) across the fsgsbase execution
//      probes in tsd::write_gs_base() and machine::machine_info().
//   2. A write fault into a vm_copy CoW snapshot must be handled by
//      idroid_signal_dispatch() through kernel/memobj.cpp's write-fault hook,
//      turning the destination page writable/private instead of delivering a
//      guest SIGSEGV.

#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <setjmp.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include "arch/x86_64/machine/commpage.h"
#include "arch/x86_64/tsd/guest_tsd.h"
#include "darwin.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "shm.h"
#include "vm.h"

#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000
#endif

extern "C" {
void idroid_signal_dispatch(int sig, siginfo_t* si, void* ctx);
void idroid_signal_entry(int sig, siginfo_t* si, void* ctx);
void cider_sud_sigreturn_restorer();
extern uint32_t g_pending_guest_sigs;
}

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool ok, const char* what) {
  ++g_checks;
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

// Raw kernel sigaction record (x86_64): handler, flags, restorer, mask.
struct KernelSigaction {
  uintptr_t handler;
  uintptr_t flags;
  uintptr_t restorer;
  uint64_t mask;
};
static_assert(sizeof(KernelSigaction) == 32, "kernel sigaction layout is 32 bytes");

bool raw_get_sigaction(int sig, KernelSigaction& out) {
  return ::syscall(SYS_rt_sigaction, sig, nullptr, &out, 8) == 0;
}

bool raw_set_sigaction(int sig, const KernelSigaction& in) {
  return ::syscall(SYS_rt_sigaction, sig, &in, nullptr, 8) == 0;
}

bool same_action(const KernelSigaction& a, const KernelSigaction& b) {
  return a.handler == b.handler && a.flags == b.flags && a.restorer == b.restorer &&
         a.mask == b.mask;
}

// ---------------------------------------------------------------------------
// 1. fsgsbase probes must not clobber sa_restorer.
// ---------------------------------------------------------------------------
void test_probe_preserves_restorer() {
  KernelSigaction old_ill{};
  KernelSigaction old_segv{};
  check(raw_get_sigaction(SIGILL, old_ill), "query original SIGILL action");
  check(raw_get_sigaction(SIGSEGV, old_segv), "query original SIGSEGV action");

  KernelSigaction custom{};
  custom.handler = reinterpret_cast<uintptr_t>(&idroid_signal_entry);
  custom.flags = static_cast<uintptr_t>(SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESTORER);
  custom.restorer = reinterpret_cast<uintptr_t>(&cider_sud_sigreturn_restorer);
  custom.mask = 0;
  check(raw_set_sigaction(SIGILL, custom), "install custom SIGILL action");
  check(raw_set_sigaction(SIGSEGV, custom), "install custom SIGSEGV action");

  uint64_t saved_gs = 0;
  int host_errno = 0;
  check(cider::arch::x86_64::tsd::read_gs_base(saved_gs, &host_errno),
        "read_gs_base before probe");
  // resolve_backend() lazily runs features.cpp::run_fsgsbase_execution_probe.
  check(cider::arch::x86_64::tsd::write_gs_base(saved_gs, &host_errno),
        "write_gs_base triggers fsgsbase probe");

  KernelSigaction after_ill{};
  KernelSigaction after_segv{};
  check(raw_get_sigaction(SIGILL, after_ill), "query SIGILL after write_gs_base");
  check(raw_get_sigaction(SIGSEGV, after_segv), "query SIGSEGV after write_gs_base");
  check(same_action(after_ill, custom),
        "write_gs_base probe preserves SIGILL handler/flags/restorer/mask");
  check(same_action(after_segv, custom),
        "write_gs_base probe preserves SIGSEGV handler/flags/restorer/mask");

  // machine_info() lazily runs commpage.cpp::probe_fsgsbase_instruction.
  (void)cider::arch::x86_64::machine::machine_info();
  KernelSigaction machine_ill{};
  KernelSigaction machine_segv{};
  check(raw_get_sigaction(SIGILL, machine_ill), "query SIGILL after machine_info");
  check(raw_get_sigaction(SIGSEGV, machine_segv), "query SIGSEGV after machine_info");
  check(same_action(machine_ill, custom),
        "machine_info probe preserves SIGILL handler/flags/restorer/mask");
  check(same_action(machine_segv, custom),
        "machine_info probe preserves SIGSEGV handler/flags/restorer/mask");

  raw_set_sigaction(SIGILL, old_ill);
  raw_set_sigaction(SIGSEGV, old_segv);
}

// ---------------------------------------------------------------------------
// 2. vm_copy CoW write fault handled by idroid_signal_dispatch.
// ---------------------------------------------------------------------------
sigjmp_buf g_fault_jmp;
volatile sig_atomic_t g_faulted = 0;

void catch_fault(int sig) {
  (void)sig;
  g_faulted = 1;
  siglongjmp(g_fault_jmp, 1);
}

bool store_faults(volatile uint32_t* p) {
  struct sigaction sa{};
  struct sigaction old{};
  sa.sa_handler = catch_fault;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGSEGV, &sa, &old);
  g_faulted = 0;
  bool faulted = false;
  if (sigsetjmp(g_fault_jmp, 1) == 0) {
    *p = 0xdeadbeefu;
  } else {
    faulted = (g_faulted != 0);
  }
  sigaction(SIGSEGV, &old, nullptr);
  return faulted;
}

void test_vm_copy_write_fault() {
  char dir_tmpl[] = "/tmp/cider-lsd-regression-XXXXXX";
  char* dir = mkdtemp(dir_tmpl);
  check(dir != nullptr, "mkdtemp for shm parent");
  if (dir == nullptr) return;
  idroid::path::set_shm_parent(dir);
  idroid::path::set_root(dir);
  idroid::darwin::g_macos_ssv = true;
  idroid::log_init();
  idroid::shm::init();
  idroid::memobj::init();
  idroid::vm::reset();

  constexpr uint64_t kSize = 128 * 1024;  // >= kCowMinSize (64 KiB), page aligned
  uint64_t src = 0;
  uint64_t dst = 0;
  check(idroid::vm::map_anon(&src, kSize, 0, 1, PROT_READ | PROT_WRITE) == 0,
        "vm::map_anon src");
  check(idroid::vm::map_anon(&dst, kSize, 0, 1, PROT_READ | PROT_WRITE) == 0,
        "vm::map_anon dst");
  check(src != 0 && dst != 0 && src != dst, "distinct guest src/dst mappings");
  if (src == 0 || dst == 0) return;

  for (uint64_t off = 0; off < kSize; off += 4) {
    *reinterpret_cast<volatile uint32_t*>(src + off) = 0x41414141u;
    *reinterpret_cast<volatile uint32_t*>(dst + off) = 0;
  }

  const int kr = idroid::memobj::vm_copy(src, kSize, dst);
  check(kr == 0, "vm_copy snapshot returns KERN_SUCCESS");
  if (kr != 0) return;
  check(*reinterpret_cast<volatile uint32_t*>(dst + 0xc) == 0x41414141u,
        "vm_copy destination initially reads snapshot bytes");

  // The destination is a write-protected CoW snapshot before any fault hook.
  check(store_faults(reinterpret_cast<volatile uint32_t*>(dst + 0xc)),
        "vm_copy destination is write-protected CoW before dispatch");
  check(*reinterpret_cast<volatile uint32_t*>(dst + 0xc) == 0x41414141u,
        "caught write did not modify snapshot");

  __atomic_store_n(&g_pending_guest_sigs, 0, __ATOMIC_RELEASE);
  siginfo_t si{};
  si.si_signo = SIGSEGV;
  si.si_code = SEGV_ACCERR;
  si.si_addr = reinterpret_cast<void*>(static_cast<uintptr_t>(dst + 0xc));
  ucontext_t uc{};
  uc.uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(0x7ff805887cbcULL);

  idroid_signal_dispatch(SIGSEGV, &si, &uc);
  check((__atomic_load_n(&g_pending_guest_sigs, __ATOMIC_ACQUIRE) & (1u << 10)) == 0,
        "idroid_signal_dispatch consumes CoW write fault instead of queuing SIGSEGV");

  // The mapping must now be writable; the store must not fault and must not
  // leak into the source (MAP_PRIVATE CoW page).
  check(!store_faults(reinterpret_cast<volatile uint32_t*>(dst + 0xc)),
        "write to vm_copy destination succeeds after signal dispatch");
  check(*reinterpret_cast<volatile uint32_t*>(dst + 0xc) == 0xdeadbeefu,
        "CoW destination store visible in private page");
  check(*reinterpret_cast<volatile uint32_t*>(src + 0xc) == 0x41414141u,
        "CoW destination store leaves source page unchanged");
  check(*reinterpret_cast<volatile uint32_t*>(dst + 0x10) == 0x41414141u,
        "CoW private page keeps the rest of the snapshot bytes");

  idroid::vm::release(src, kSize);
  idroid::vm::release(dst, kSize);
}

}  // namespace

int main() {
  test_probe_preserves_restorer();
  test_vm_copy_write_fault();
  if (g_failures != 0) {
    std::fprintf(stderr, "lsd_fault_regression_test: %d/%d checks failed\n",
                 g_failures, g_checks);
    return 1;
  }
  std::printf("lsd_fault_regression_test: all %d checks passed\n", g_checks);
  return 0;
}
