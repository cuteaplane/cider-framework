// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): unit tests for the x86_64 platform dispatch bridge and the
// missing idroid::trap symbols.
//
// The real upstream idroid::trap::bsd / idroid::trap::mach definitions are
// replaced by controlled stubs here so the bridge's decode/fetch/dispatch/
// encode behavior, indirect BSD argument shifting, machdep TSD update,
// sigreturn hand-off and EINTR whitelist restart bookkeeping can be verified
// deterministically without the full kernel object set.

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ucontext.h>

#include "arch/x86_64/threads/thread_lifecycle.h"
#include "darwin.h"
#include "gen/trap_names.inc"
#include "log.h"
#include "upstream/dispatch/proc_compat.h"
#include "pthread_cancel.h"
#include "signals.h"
#include "trap.h"
#include "upstream/dispatch/dispatch_bridge.h"
#include "upstream/dispatch/sud_profile.h"

namespace {

using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;
using cider::arch::x86_64::kRflagsCarry;
using cider::arch::x86_64::Registers;
using cider::arch::x86_64::TrapCodecStatus;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    ++g_checks;                                                              \
    if (!(cond)) {                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

constexpr uint64_t kTrapRip = 0x100000100ull;
constexpr uint64_t kTrapRsp = 0x70000000ull;
constexpr uint64_t kGuestBase = 0x70000000ull;

struct BsdCall {
  int count = 0;
  int num = -1;
  uint64_t a[9] = {};
  idroid::ThreadHost* th = nullptr;
  ucontext_t* uc = nullptr;
  idroid::trap::Sys ret{};
};

struct MachCall {
  int count = 0;
  int num = -1;
  uint64_t a[9] = {};
  idroid::ThreadHost* th = nullptr;
  ucontext_t* uc = nullptr;
  uint64_t ret = 0;
};

// Optional direct ucontext rewrite performed by the bsd() stub, mirroring
// upstream handlers (K6 workq_kernreturn) that modify Ctx.uc registers in
// place before returning a normal Sys result.
struct BsdUcRewrite {
  bool enabled = false;
  uint64_t rip = 0;
  uint64_t rsp = 0;
  uint64_t rdi = 0;
  uint64_t rsi = 0;
  uint64_t rdx = 0;
  uint64_t rcx = 0;
  uint64_t r8 = 0;
  uint64_t r9 = 0;
  uint64_t r10 = 0;
  uint64_t r11 = 0;
  uint64_t rflags = 0;
};

BsdCall g_bsd;
MachCall g_mach;
BsdUcRewrite g_bsd_rewrite;

struct GuestMemory {
  uint8_t bytes[256] = {};
  bool fail = false;
  uint64_t reads = 0;
  std::size_t bytes_read = 0;
};

GuestMemory g_mem;

struct TsdCall {
  int calls = 0;
  bool ok = true;
  uint64_t base = 0;
  idroid::ThreadHost* th = nullptr;
};

TsdCall g_tsd;

struct SigCall {
  int calls = 0;
  bool ok = true;
  int err = 0;
  uint64_t frame = 0;
  int flavor = 0;
  idroid::ThreadHost* th = nullptr;
  uint64_t restored_rip = 0;
  uint64_t restored_rax = 0;
};

SigCall g_sig;

struct WriteGs {
  int calls = 0;
  bool ok = true;
  uint64_t base = 0;
};

WriteGs g_write_gs;

bool g_guest_sigreturn_ok = false;
int g_guest_sigreturn_err = 0;
int g_guest_sigreturn_calls = 0;
idroid::ThreadHost* g_current_thread = nullptr;
int g_stay_count = 0;
int g_on_exit_status = -1;

Registers make_regs(uint32_t raw_call) {
  Registers regs{};
  regs.rax = raw_call;
  regs.rbx = 0x1111111111111111ull;
  regs.rcx = 0x2222222222222222ull;
  regs.rdx = 0x3333333333333333ull;
  regs.rsi = 0x4444444444444444ull;
  regs.rdi = 0x5555555555555555ull;
  regs.rbp = 0x6666666666666666ull;
  regs.rsp = kTrapRsp;
  regs.r8 = 0x8888888888888888ull;
  regs.r9 = 0x9999999999999999ull;
  regs.r10 = 0xaaaaaaaaaaaaaaaaull;
  regs.r11 = 0xbbbbbbbbbbbbbbbbull;
  regs.r12 = 0xccccccccccccccccull;
  regs.r13 = 0xddddddddddddddddull;
  regs.r14 = 0xeeeeeeeeeeeeeeeeull;
  regs.r15 = 0xf0f0f0f0f0f0f0f0ull;
  regs.rip = kTrapRip;
  regs.rflags = 0x246ull;  // CF clear
  return regs;
}

void reset_state() {
  g_bsd = BsdCall{};
  g_mach = MachCall{};
  g_bsd_rewrite = BsdUcRewrite{};
  g_mem = GuestMemory{};
  g_tsd = TsdCall{};
  g_sig = SigCall{};
  g_write_gs = WriteGs{};
  g_guest_sigreturn_ok = false;
  g_guest_sigreturn_err = 0;
  g_guest_sigreturn_calls = 0;
  g_current_thread = nullptr;
  g_stay_count = 0;
  g_on_exit_status = -1;
}

bool test_read_guest(void* /*context*/, uint64_t guest_address, void* host_dst,
                     std::size_t length) noexcept {
  ++g_mem.reads;
  g_mem.bytes_read += length;
  if (g_mem.fail || host_dst == nullptr || guest_address < kGuestBase) {
    return false;
  }
  const uint64_t offset = guest_address - kGuestBase;
  if (offset > sizeof(g_mem.bytes) || length > sizeof(g_mem.bytes) - offset) {
    return false;
  }
  std::memcpy(host_dst, g_mem.bytes + offset, length);
  return true;
}

bool test_set_tsd(void* /*context*/, idroid::ThreadHost* th, uint64_t base) noexcept {
  ++g_tsd.calls;
  g_tsd.th = th;
  g_tsd.base = base;
  if (g_tsd.ok && th != nullptr) {
    th->tsd = base;
  }
  return g_tsd.ok;
}

bool test_sigreturn(void* /*context*/, idroid::ThreadHost* th, ucontext_t* uc,
                    uint64_t frame_addr, int flavor, int* err_out) noexcept {
  ++g_sig.calls;
  g_sig.frame = frame_addr;
  g_sig.flavor = flavor;
  g_sig.th = th;
  if (err_out != nullptr) {
    *err_out = g_sig.err;
  }
  if (!g_sig.ok) {
    return false;
  }
  if (uc != nullptr) {
    if (g_sig.restored_rip != 0) {
      uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(g_sig.restored_rip);
    }
    if (g_sig.restored_rax != 0) {
      uc->uc_mcontext.gregs[REG_RAX] = static_cast<greg_t>(g_sig.restored_rax);
    }
  }
  return true;
}

cider::upstream::dispatch::DispatchHooks make_hooks() {
  cider::upstream::dispatch::DispatchHooks hooks{};
  hooks.context = &g_mem;
  hooks.read_guest = &test_read_guest;
  hooks.set_tsd = &test_set_tsd;
  hooks.sigreturn = &test_sigreturn;
  return hooks;
}

void put_stack_word(uint32_t offset, uint64_t value) {
  std::memcpy(g_mem.bytes + offset, &value, sizeof(value));
}

void test_names_and_frame_pointer() {
  reset_state();
  CHECK(std::strcmp(idroid::trap::bsd_name(idroid::gen::B_getpid), "getpid") == 0);
  CHECK(std::strcmp(idroid::trap::bsd_name(idroid::gen::B_write), "write") == 0);
  CHECK(std::strcmp(idroid::trap::bsd_name(idroid::gen::B_kevent_qos), "kevent_qos") == 0);
  CHECK(std::strcmp(idroid::trap::bsd_name(-1), "?") == 0);
  CHECK(std::strcmp(idroid::trap::bsd_name(99999), "?") == 0);
  CHECK(std::strcmp(idroid::trap::mach_name(idroid::gen::M_mach_msg_trap), "mach_msg_trap") == 0);
  CHECK(std::strcmp(idroid::trap::mach_name(idroid::gen::M_mach_msg2_trap), "mach_msg2_trap") == 0);
  CHECK(std::strcmp(idroid::trap::mach_name(idroid::gen::M_iokit_user_client_trap),
                    "iokit_user_client_trap") == 0);
  CHECK(std::strcmp(idroid::trap::mach_name(0), "?") == 0);
  CHECK(std::strcmp(idroid::trap::mach_name(-5), "?") == 0);

  ucontext_t uc{};
  uc.uc_mcontext.gregs[REG_RBP] = static_cast<greg_t>(0x1122334455667788ull);
  idroid::trap::Ctx ctx{&uc, nullptr};
  CHECK(ctx.frame_pointer() == 0x1122334455667788ull);

  // The missing upstream symbol must exist and be callable (not invoked here).
  auto* crashed = &idroid::trap::guest_crashed;
  CHECK(crashed != nullptr);
}

void test_bsd_direct_success_and_error() {
  reset_state();
  Registers regs = make_regs(0x02000014u);  // BSD getpid (20)
  g_bsd.ret = idroid::trap::Sys::ok(0x1111, 0x2222);
  idroid::ThreadHost th{};
  ucontext_t uc{};
  const auto out = cider::upstream::dispatch::dispatch_registers(regs, &th, &uc, make_hooks());
  CHECK(out.decode_status == TrapCodecStatus::ok);
  CHECK(out.encode_status == TrapCodecStatus::ok);
  CHECK(out.applied);
  CHECK(!out.restart_armed);
  CHECK(!out.frame_restored);
  CHECK(out.request.trap_class == TrapClass::bsd);
  CHECK(out.request.call_number == idroid::gen::B_getpid);
  CHECK(g_bsd.count == 1);
  CHECK(g_bsd.num == idroid::gen::B_getpid);
  CHECK(g_bsd.th == &th);
  CHECK(g_bsd.uc == &uc);
  CHECK(g_bsd.a[0] == 0x5555555555555555ull);
  CHECK(g_bsd.a[1] == 0x4444444444444444ull);
  CHECK(g_bsd.a[2] == 0x3333333333333333ull);
  CHECK(g_bsd.a[3] == 0xaaaaaaaaaaaaaaaaull);
  CHECK(g_bsd.a[4] == 0x8888888888888888ull);
  CHECK(g_bsd.a[5] == 0x9999999999999999ull);
  CHECK(regs.rax == 0x1111);
  CHECK(regs.rdx == 0x2222);
  CHECK((regs.rflags & kRflagsCarry) == 0);
  CHECK(regs.rip == kTrapRip);
  CHECK(regs.rsp == kTrapRsp);
  CHECK(regs.rdi == 0x5555555555555555ull);
  CHECK(regs.r15 == 0xf0f0f0f0f0f0f0f0ull);

  // Error path: positive Darwin errno in RAX, CF set, RDX preserved.
  reset_state();
  regs = make_regs(0x02000014u);
  regs.rflags = 0x203ull;  // CF set initially
  g_bsd.ret = idroid::trap::Sys::fail(idroid::darwin::EACCES_);
  const auto err_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, &uc, make_hooks());
  CHECK(err_out.applied);
  CHECK(err_out.result.carry == 1);
  CHECK(err_out.result.errno_value == idroid::darwin::EACCES_);
  CHECK(regs.rax == static_cast<uint64_t>(idroid::darwin::EACCES_));
  CHECK((regs.rflags & kRflagsCarry) != 0);
  CHECK(regs.rdx == 0x3333333333333333ull);
  CHECK(regs.rip == kTrapRip);
}

void test_bsd_stack_args_direct_and_indirect() {
  reset_state();
  put_stack_word(8, 0xaaaa0001ull);
  put_stack_word(16, 0xbbbb0002ull);
  Registers regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_kevent_qos));  // 8 args
  regs.rip = kTrapRip;
  regs.rsp = kGuestBase;
  g_bsd.ret = idroid::trap::Sys::ok(0);
  idroid::ThreadHost th{};
  const auto out = cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(out.applied);
  CHECK(g_bsd.count == 1);
  CHECK(g_bsd.num == idroid::gen::B_kevent_qos);
  CHECK(g_bsd.a[0] == 0x5555555555555555ull);
  CHECK(g_bsd.a[5] == 0x9999999999999999ull);
  CHECK(g_bsd.a[6] == 0xaaaa0001ull);
  CHECK(g_bsd.a[7] == 0xbbbb0002ull);
  CHECK(out.request.valid_arg_mask == 0xffu);
  CHECK(out.request.args[6] == 0xaaaa0001ull);
  CHECK(out.request.args[7] == 0xbbbb0002ull);
  CHECK(g_mem.reads == 1 && g_mem.bytes_read == 16);

  // Indirect BSD 0: RDI carries the syscall number, final args shift by one and
  // an 8-arg indirect call reads the third stack slot at [rsp + 24].
  reset_state();
  put_stack_word(8, 0xcccc0003ull);
  put_stack_word(16, 0xdddd0004ull);
  put_stack_word(24, 0xeeee0005ull);
  regs = make_regs(0x02000000u);  // BSD class, call 0
  regs.rsp = kGuestBase;
  regs.rdi = static_cast<uint64_t>(idroid::gen::B_connectx);  // 8 args
  regs.rsi = 0x1001;
  regs.rdx = 0x1002;
  regs.r10 = 0x1003;
  regs.r8 = 0x1004;
  regs.r9 = 0x1005;
  g_bsd.ret = idroid::trap::Sys::ok(0);
  const auto ind_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(ind_out.applied);
  CHECK(g_bsd.count == 1);
  CHECK(g_bsd.num == idroid::gen::B_connectx);
  CHECK(g_bsd.a[0] == 0x1001);
  CHECK(g_bsd.a[1] == 0x1002);
  CHECK(g_bsd.a[2] == 0x1003);
  CHECK(g_bsd.a[3] == 0x1004);
  CHECK(g_bsd.a[4] == 0x1005);
  CHECK(g_bsd.a[5] == 0xcccc0003ull);
  CHECK(g_bsd.a[6] == 0xdddd0004ull);
  CHECK(g_bsd.a[7] == 0xeeee0005ull);
  CHECK(g_mem.reads == 1 && g_mem.bytes_read == 24);

  // Indirect call with an unknown number still reaches bsd() with no
  // speculative stack read.
  reset_state();
  regs = make_regs(0x02000000u);
  regs.rdi = 9999;
  g_bsd.ret = idroid::trap::Sys::fail(idroid::darwin::ENOSYS_);
  const auto unknown_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(unknown_out.applied);
  CHECK(g_bsd.count == 1);
  CHECK(g_bsd.num == 9999);
  CHECK(g_mem.reads == 0);
  CHECK(regs.rax == static_cast<uint64_t>(idroid::darwin::ENOSYS_));

  // Stack read failure must reject instead of zero-filling a valid call.
  reset_state();
  g_mem.fail = true;
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_kevent_qos));
  regs.rsp = kGuestBase;
  g_bsd.ret = idroid::trap::Sys::ok(0);
  const auto fail_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(fail_out.applied);
  CHECK(g_bsd.count == 0);
  CHECK(fail_out.result.carry == 1);
  CHECK(fail_out.result.errno_value == idroid::darwin::EFAULT_);
  CHECK(regs.rax == static_cast<uint64_t>(idroid::darwin::EFAULT_));
  CHECK((regs.rflags & kRflagsCarry) != 0);
  CHECK(regs.rdx == 0x3333333333333333ull);
}

void test_bsd_sigreturn() {
  reset_state();
  ucontext_t uc{};
  idroid::ThreadHost th{};
  Registers regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_sigreturn));
  regs.rdi = 0x1234567890abcdefull;
  regs.rsi = 2;
  g_sig.ok = true;
  g_sig.restored_rip = 0x555555554000ull;
  g_sig.restored_rax = 0x77;
  const auto out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, &uc, make_hooks());
  CHECK(out.frame_restored);
  CHECK(!out.applied);
  CHECK(g_sig.calls == 1);
  CHECK(g_sig.frame == 0x1234567890abcdefull);
  CHECK(g_sig.flavor == 2);
  CHECK(g_bsd.count == 0);
  // The restored frame in uc was not overwritten by an encode pass.
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RIP]) == 0x555555554000ull);
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RAX]) == 0x77ull);

  // Failure with an errno: BSD error convention, RDX preserved.
  reset_state();
  g_sig.ok = false;
  g_sig.err = idroid::darwin::EINVAL_;
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_sigreturn));
  const auto fail_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, &uc, make_hooks());
  CHECK(fail_out.applied);
  CHECK(!fail_out.frame_restored);
  CHECK(g_bsd.count == 0);
  CHECK(regs.rax == static_cast<uint64_t>(idroid::darwin::EINVAL_));
  CHECK((regs.rflags & kRflagsCarry) != 0);
  CHECK(regs.rdx == 0x3333333333333333ull);
}

void test_eintr_restart_bookkeeping() {
  reset_state();
  Registers regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_read));
  regs.rflags = 0x246ull;
  const uint64_t orig_rax = regs.rax;
  idroid::ThreadHost th{};
  g_bsd.ret = idroid::trap::Sys::fail(idroid::darwin::EINTR_);
  const auto out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(out.applied);
  CHECK(out.restart_armed);
  CHECK(th.can_restart == 1);
  CHECK(th.restart_pc == kTrapRip - 2);
  CHECK(th.restart_x0 == orig_rax);
  CHECK(th.restart_x16 == (0x02000000u | static_cast<uint64_t>(idroid::gen::B_read)));
  CHECK(th.restart_pstate == 0x246ull);
  CHECK(regs.rax == static_cast<uint64_t>(idroid::darwin::EINTR_));
  CHECK((regs.rflags & kRflagsCarry) != 0);

  // Cancellation takes priority over a read and cannot be restarted by SA_RESTART.
  reset_state();
  th.can_restart = 0;
  th.cancel_flags = idroid::pthread_cancel::kInitialFlags | idroid::pthread_cancel::kCancel;
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_read));
  const auto canceled =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(canceled.applied && !canceled.restart_armed && !th.can_restart);
  CHECK(regs.rax == idroid::darwin::EINTR_ && (regs.rflags & kRflagsCarry));
  CHECK(g_bsd.count == 0);
  g_bsd.ret = idroid::trap::Sys::ok(9);
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_read_nocancel));
  cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(g_bsd.count == 1 && regs.rax == 9 && !(regs.rflags & kRflagsCarry));

  // Non-whitelisted syscall returning EINTR does not arm restart.
  reset_state();
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_getpid));
  idroid::ThreadHost th2{};
  th2.can_restart = 0;
  g_bsd.ret = idroid::trap::Sys::fail(idroid::darwin::EINTR_);
  const auto no_restart =
      cider::upstream::dispatch::dispatch_registers(regs, &th2, nullptr, make_hooks());
  CHECK(no_restart.applied);
  CHECK(!no_restart.restart_armed);
  CHECK(th2.can_restart == 0);

  // Whitelisted *_nocancel variant also arms restart.
  reset_state();
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_pread_nocancel));
  idroid::ThreadHost th3{};
  g_bsd.ret = idroid::trap::Sys::fail(idroid::darwin::EINTR_);
  const auto nc_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th3, nullptr, make_hooks());
  CHECK(nc_out.applied);
  CHECK(nc_out.restart_armed);
  CHECK(th3.can_restart == 1);
  CHECK(th3.restart_pc == kTrapRip - 2);

  // No ThreadHost: no restart state, still returns EINTR normally.
  reset_state();
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_flock));
  g_bsd.ret = idroid::trap::Sys::fail(idroid::darwin::EINTR_);
  const auto null_th =
      cider::upstream::dispatch::dispatch_registers(regs, nullptr, nullptr, make_hooks());
  CHECK(null_th.applied);
  CHECK(!null_th.restart_armed);
  CHECK(regs.rax == static_cast<uint64_t>(idroid::darwin::EINTR_));
}

void test_mach_dispatch() {
  reset_state();
  put_stack_word(8, 0x1212121212121212ull);
  Registers regs = make_regs(0x0100001fu);  // Mach mach_msg_trap (31), 7 args
  regs.rsp = kGuestBase;
  g_mach.ret = 0x1234;
  idroid::ThreadHost th{};
  ucontext_t uc{};
  const auto out = cider::upstream::dispatch::dispatch_registers(regs, &th, &uc, make_hooks());
  CHECK(out.applied);
  CHECK(out.request.trap_class == TrapClass::mach);
  CHECK(out.request.call_number == idroid::gen::M_mach_msg_trap);
  CHECK(g_mach.count == 1);
  CHECK(g_mach.num == idroid::gen::M_mach_msg_trap);
  CHECK(g_mach.th == &th);
  CHECK(g_mach.uc == &uc);
  CHECK(g_mach.a[0] == 0x5555555555555555ull);
  CHECK(g_mach.a[6] == 0x1212121212121212ull);
  CHECK(regs.rax == 0x1234);
  CHECK(regs.rdx == 0x3333333333333333ull);  // RDX preserved
  CHECK((regs.rflags & kRflagsCarry) == 0);
  CHECK(regs.rip == kTrapRip);

  // mach_msg2_trap has 8 args: both stack slots 6 and 7 are fetched.
  reset_state();
  put_stack_word(8, 0x0102030405060708ull);
  put_stack_word(16, 0x1112131415161718ull);
  regs = make_regs(0x0100002fu);  // Mach mach_msg2_trap (47)
  regs.rsp = kGuestBase;
  g_mach.ret = 0;
  const auto m2_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(m2_out.applied);
  CHECK(g_mach.count == 1);
  CHECK(g_mach.num == idroid::gen::M_mach_msg2_trap);
  CHECK(g_mach.a[6] == 0x0102030405060708ull);
  CHECK(g_mach.a[7] == 0x1112131415161718ull);
  CHECK(m2_out.request.valid_arg_mask == 0xffu);
  CHECK(g_mem.reads == 1 && g_mem.bytes_read == 16);

  // Only the first stack word is readable. Do not dispatch a partial request.
  reset_state();
  regs = make_regs(0x0100002fu);
  regs.rsp = kGuestBase + sizeof(g_mem.bytes) - 16;
  const auto short_read =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(short_read.applied && g_mach.count == 0 && regs.rax == 1);
  CHECK(g_mem.reads == 1 && g_mem.bytes_read == 16);
  CHECK(short_read.request.valid_arg_mask == 0x3f);

  // A predecoded final slot lets the same stack supply just one word.
  reset_state();
  put_stack_word(sizeof(g_mem.bytes) - 8, 123);
  auto request = short_read.request;
  request.valid_arg_mask |= 0x80;
  request.args[7] = 456;
  cider::upstream::dispatch::dispatch_request(request, nullptr, &th, nullptr, make_hooks());
  CHECK(g_mach.count == 1 && g_mach.a[6] == 123 && g_mach.a[7] == 456);
  CHECK(g_mem.reads == 1 && g_mem.bytes_read == 8);

  reset_state();
  regs = make_regs(0x0100002fu);
  regs.rsp = UINT64_MAX - 15;
  const auto wrapped =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(wrapped.applied && g_mach.count == 0 && regs.rax == 1);
  CHECK(g_mem.reads == 0);

  // Stack read failure on a Mach trap returns KERN_INVALID_ADDRESS without CF.
  reset_state();
  g_mem.fail = true;
  regs = make_regs(0x0100002fu);
  regs.rsp = kGuestBase;
  const auto fail_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(fail_out.applied);
  CHECK(g_mach.count == 0);
  CHECK(regs.rax == 1);  // KERN_INVALID_ADDRESS
  CHECK(regs.rdx == 0x3333333333333333ull);
  CHECK((regs.rflags & kRflagsCarry) == 0);

  // Unknown Mach trap number still reaches the real mach() handler.
  reset_state();
  regs = make_regs(0x01000065u);  // Mach 101 (beyond table)
  g_mach.ret = 46;                // KERN_NOT_SUPPORTED
  const auto unknown_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(unknown_out.applied);
  CHECK(g_mach.count == 1);
  CHECK(g_mach.num == 101);
  CHECK(regs.rax == 46);
  CHECK((regs.rflags & kRflagsCarry) == 0);
}

void test_machdep_tsd() {
  reset_state();
  Registers regs = make_regs(0x03000003u);  // machdep thread_fast_set_cthread_self
  regs.rdi = 0xdead0000ull;
  idroid::ThreadHost th{};
  th.tsd = 0x1234;
  const auto out = cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(out.applied);
  CHECK(out.request.trap_class == TrapClass::machdep);
  CHECK(out.request.call_number == 3);
  CHECK(g_tsd.calls == 1);
  CHECK(g_tsd.base == 0xdead0000ull);
  CHECK(g_tsd.th == &th);
  CHECK(th.tsd == 0xdead0000ull);
  CHECK(regs.rax == 0);
  CHECK(regs.rdx == 0x3333333333333333ull);
  CHECK((regs.rflags & kRflagsCarry) == 0);
  CHECK(regs.rip == kTrapRip);

  // Rejected TSD update: EINVAL, ThreadHost unchanged, CF clear.
  reset_state();
  g_tsd.ok = false;
  regs = make_regs(0x03000003u);
  regs.rdi = 0xdead0000ull;
  th.tsd = 0x5555;
  const auto reject_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(reject_out.applied);
  CHECK(g_tsd.calls == 1);
  CHECK(th.tsd == 0x5555);
  CHECK(regs.rax == 22);  // Darwin EINVAL
  CHECK(regs.rdx == 0x3333333333333333ull);
  CHECK((regs.rflags & kRflagsCarry) == 0);

  // Null set_tsd hook: ENOSYS.
  reset_state();
  regs = make_regs(0x03000003u);
  regs.rdi = 0xdead0000ull;
  auto hooks = make_hooks();
  hooks.set_tsd = nullptr;
  const auto nosys_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, hooks);
  CHECK(nosys_out.applied);
  CHECK(regs.rax == 78);  // Darwin ENOSYS
  CHECK((regs.rflags & kRflagsCarry) == 0);

  // Unknown machdep trap: KERN_NOT_SUPPORTED.
  reset_state();
  regs = make_regs(0x03000004u);
  const auto unknown_out =
      cider::upstream::dispatch::dispatch_registers(regs, &th, nullptr, make_hooks());
  CHECK(unknown_out.applied);
  CHECK(regs.rax == 46);
  CHECK((regs.rflags & kRflagsCarry) == 0);
}

void test_ucontext_and_dispatch_entry() {
  reset_state();
  idroid::ThreadHost th{};
  g_current_thread = &th;
  Registers regs = make_regs(0x02000014u);
  regs.rip = kTrapRip;
  regs.rsp = kGuestBase;
  ucontext_t uc{};
  CHECK(cider::upstream::dispatch::registers_to_ucontext(regs, uc));
  Registers roundtrip{};
  CHECK(cider::upstream::dispatch::registers_from_ucontext(uc, roundtrip));
  CHECK(roundtrip.rax == regs.rax);
  CHECK(roundtrip.rdx == regs.rdx);
  CHECK(roundtrip.rbp == regs.rbp);
  CHECK(roundtrip.rsp == regs.rsp);
  CHECK(roundtrip.rip == regs.rip);
  CHECK(roundtrip.rflags == regs.rflags);

  g_bsd.ret = idroid::trap::Sys::ok(0x99, 0x88);
  idroid::trap::dispatch(&uc);
  CHECK(g_stay_count == 2);
  CHECK(g_bsd.count == 1);
  CHECK(g_bsd.num == idroid::gen::B_getpid);
  CHECK(g_bsd.th == &th);
  CHECK(g_bsd.uc == &uc);
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RAX]) == 0x99ull);
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RDX]) == 0x88ull);
  CHECK((static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_EFL]) & kRflagsCarry) == 0);
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RIP]) == kTrapRip);

  // Default dispatch_ucontext uses default_hooks(): checked stack reads go
  // through the real copy_in seam and machdep TSD through A6 write_gs_base.
  reset_state();
  put_stack_word(8, 0xfeedfacecafebeefull);
  put_stack_word(16, 0x0badf00d12345678ull);
  regs = make_regs(0x02000000u | static_cast<uint32_t>(idroid::gen::B_kevent_qos));
  regs.rsp = kGuestBase;
  uc = ucontext_t{};
  CHECK(cider::upstream::dispatch::registers_to_ucontext(regs, uc));
  g_current_thread = &th;
  g_bsd.ret = idroid::trap::Sys::ok(0);
  CHECK(cider::upstream::dispatch::dispatch_ucontext(&uc));
  CHECK(g_bsd.count == 1);
  CHECK(g_bsd.a[6] == 0xfeedfacecafebeefull);
  CHECK(g_bsd.a[7] == 0x0badf00d12345678ull);

  reset_state();
  regs = make_regs(0x03000003u);
  regs.rdi = 0xabcdef00ull;
  uc = ucontext_t{};
  CHECK(cider::upstream::dispatch::registers_to_ucontext(regs, uc));
  g_current_thread = &th;
  th.tsd = 0;
  CHECK(cider::upstream::dispatch::dispatch_ucontext(&uc));
  CHECK(g_write_gs.calls == 1);
  CHECK(g_write_gs.base == 0xabcdef00ull);
  CHECK(th.tsd == 0xabcdef00ull);
  CHECK(static_cast<uint64_t>(uc.uc_mcontext.gregs[REG_RAX]) == 0);
}

void test_ucontext_preserves_bsd_rewrites() {
  // Upstream bsd() may rewrite the saved ucontext directly (K6's
  // workq_kernreturn restart writes RIP/RSP/RDI/RSI/RDX/RCX/R8/R9/R10/R11 and
  // RFLAGS through Ctx.uc). dispatch_ucontext() must overlay only the return
  // slots owned by A3 encode (RAX/RDX and CF) and preserve the rest.
  reset_state();
  idroid::ThreadHost th{};
  g_current_thread = &th;
  Registers regs = make_regs(0x02000014u);  // BSD getpid
  regs.rip = kTrapRip;
  regs.rsp = kGuestBase;
  regs.rflags = 0x246ull;
  ucontext_t uc{};
  CHECK(cider::upstream::dispatch::registers_to_ucontext(regs, uc));

  g_bsd.ret = idroid::trap::Sys::ok(0x1234, 0x5678);
  g_bsd_rewrite.enabled = true;
  g_bsd_rewrite.rip = 0x1111222233334444ull;
  g_bsd_rewrite.rsp = 0x5555666677778888ull;
  g_bsd_rewrite.rdi = 0x1010101010101010ull;
  g_bsd_rewrite.rsi = 0x2020202020202020ull;
  g_bsd_rewrite.rdx = 0x3030303030303030ull;
  g_bsd_rewrite.rcx = 0x4040404040404040ull;
  g_bsd_rewrite.r8 = 0x5050505050505050ull;
  g_bsd_rewrite.r9 = 0x6060606060606060ull;
  g_bsd_rewrite.r10 = 0x7070707070707070ull;
  g_bsd_rewrite.r11 = 0x8080808080808080ull;
  g_bsd_rewrite.rflags = 0x206ull;  // CF clear, reserved bit + IF

  CHECK(cider::upstream::dispatch::dispatch_ucontext(&uc));
  const greg_t* const g = uc.uc_mcontext.gregs;
  CHECK(static_cast<uint64_t>(g[REG_RAX]) == 0x1234ull);
  CHECK(static_cast<uint64_t>(g[REG_RDX]) == 0x5678ull);
  CHECK(static_cast<uint64_t>(g[REG_RIP]) == g_bsd_rewrite.rip);
  CHECK(static_cast<uint64_t>(g[REG_RSP]) == g_bsd_rewrite.rsp);
  CHECK(static_cast<uint64_t>(g[REG_RDI]) == g_bsd_rewrite.rdi);
  CHECK(static_cast<uint64_t>(g[REG_RSI]) == g_bsd_rewrite.rsi);
  CHECK(static_cast<uint64_t>(g[REG_RCX]) == g_bsd_rewrite.rcx);
  CHECK(static_cast<uint64_t>(g[REG_R8]) == g_bsd_rewrite.r8);
  CHECK(static_cast<uint64_t>(g[REG_R9]) == g_bsd_rewrite.r9);
  CHECK(static_cast<uint64_t>(g[REG_R10]) == g_bsd_rewrite.r10);
  CHECK(static_cast<uint64_t>(g[REG_R11]) == g_bsd_rewrite.r11);
  CHECK((static_cast<uint64_t>(g[REG_EFL]) & kRflagsCarry) == 0);
  CHECK((static_cast<uint64_t>(g[REG_EFL]) & ~kRflagsCarry) ==
        (g_bsd_rewrite.rflags & ~kRflagsCarry));

  // Error return: RAX becomes errno and CF is set, while bsd's rewritten
  // RIP/RSP/GPRs (including RDX, which BSD error return leaves untouched) stay.
  reset_state();
  g_current_thread = &th;
  uc = ucontext_t{};
  CHECK(cider::upstream::dispatch::registers_to_ucontext(regs, uc));
  g_bsd.ret = idroid::trap::Sys::fail(idroid::darwin::EACCES_);
  g_bsd_rewrite.enabled = true;
  g_bsd_rewrite.rip = 0x9999000011112222ull;
  g_bsd_rewrite.rsp = 0x3333444455556666ull;
  g_bsd_rewrite.rdx = 0x777788889999aaaaull;
  g_bsd_rewrite.rdi = 0xbbbbccccddddeeeeull;
  g_bsd_rewrite.rflags = 0x202ull;  // CF clear before encode sets it

  CHECK(cider::upstream::dispatch::dispatch_ucontext(&uc));
  const greg_t* const eg = uc.uc_mcontext.gregs;
  CHECK(static_cast<uint64_t>(eg[REG_RAX]) ==
        static_cast<uint64_t>(idroid::darwin::EACCES_));
  CHECK(static_cast<uint64_t>(eg[REG_RDX]) == g_bsd_rewrite.rdx);
  CHECK(static_cast<uint64_t>(eg[REG_RIP]) == g_bsd_rewrite.rip);
  CHECK(static_cast<uint64_t>(eg[REG_RSP]) == g_bsd_rewrite.rsp);
  CHECK(static_cast<uint64_t>(eg[REG_RDI]) == g_bsd_rewrite.rdi);
  CHECK((static_cast<uint64_t>(eg[REG_EFL]) & kRflagsCarry) != 0);
  CHECK((static_cast<uint64_t>(eg[REG_EFL]) & ~kRflagsCarry) ==
        (g_bsd_rewrite.rflags & ~kRflagsCarry));
}

void test_default_hooks_and_stubs() {
  reset_state();
  auto hooks = cider::upstream::dispatch::default_hooks();
  CHECK(hooks.read_guest != nullptr);
  CHECK(hooks.set_tsd != nullptr);
  CHECK(hooks.sigreturn != nullptr);

  put_stack_word(0, 0x1122334455667788ull);
  uint64_t value = 0;
  CHECK(hooks.read_guest(hooks.context, kGuestBase, &value, sizeof(value)));
  CHECK(value == 0x1122334455667788ull);
  CHECK(!hooks.read_guest(hooks.context, kGuestBase + 252, &value, sizeof(value)));

  idroid::ThreadHost th{};
  th.tsd = 0;
  CHECK(hooks.set_tsd(hooks.context, &th, 0x42424242ull));
  CHECK(g_write_gs.calls == 1);
  CHECK(g_write_gs.base == 0x42424242ull);
  CHECK(th.tsd == 0x42424242ull);

  g_write_gs.ok = false;
  th.tsd = 0x7777;
  CHECK(!hooks.set_tsd(hooks.context, &th, 0x99ull));
  CHECK(th.tsd == 0x7777);

  int err = 0;
  CHECK(!hooks.sigreturn(hooks.context, &th, nullptr, 0x1000, 0, &err));
  CHECK(err == idroid::darwin::EINVAL_);

  ucontext_t uc{};
  g_guest_sigreturn_ok = true;
  g_guest_sigreturn_err = 0;
  CHECK(hooks.sigreturn(hooks.context, &th, &uc, 0x2000, 1, &err));
  CHECK(g_guest_sigreturn_calls == 1);
  CHECK(err == 0);

  g_guest_sigreturn_ok = false;
  g_guest_sigreturn_err = idroid::darwin::EFAULT_;
  CHECK(!hooks.sigreturn(hooks.context, &th, &uc, 0x3000, 2, &err));
  CHECK(g_guest_sigreturn_calls == 2);
  CHECK(err == idroid::darwin::EFAULT_);
}

}  // namespace

// Controlled replacements for the upstream/adapters symbols referenced by the
// dispatch bridge. Production links the real kernel/bsd.cpp, kernel/mach.cpp,
// bsd_sysctl.cpp, K2 signals and K6/A6 TSD instead of these stubs.
namespace idroid::trap {

Sys bsd(Ctx& c, int n, const uint64_t* a) {
  ++g_bsd.count;
  g_bsd.num = n;
  g_bsd.th = c.th;
  g_bsd.uc = c.uc;
  for (int i = 0; i < 9; ++i) {
    g_bsd.a[i] = a[i];
  }
  if (g_bsd_rewrite.enabled && c.uc != nullptr) {
    greg_t* const g = c.uc->uc_mcontext.gregs;
    g[REG_RIP] = static_cast<greg_t>(g_bsd_rewrite.rip);
    g[REG_RSP] = static_cast<greg_t>(g_bsd_rewrite.rsp);
    g[REG_RDI] = static_cast<greg_t>(g_bsd_rewrite.rdi);
    g[REG_RSI] = static_cast<greg_t>(g_bsd_rewrite.rsi);
    g[REG_RDX] = static_cast<greg_t>(g_bsd_rewrite.rdx);
    g[REG_RCX] = static_cast<greg_t>(g_bsd_rewrite.rcx);
    g[REG_R8] = static_cast<greg_t>(g_bsd_rewrite.r8);
    g[REG_R9] = static_cast<greg_t>(g_bsd_rewrite.r9);
    g[REG_R10] = static_cast<greg_t>(g_bsd_rewrite.r10);
    g[REG_R11] = static_cast<greg_t>(g_bsd_rewrite.r11);
    g[REG_EFL] = static_cast<greg_t>(g_bsd_rewrite.rflags);
  }
  return g_bsd.ret;
}

uint64_t mach(Ctx& c, int n, const uint64_t* a) {
  ++g_mach.count;
  g_mach.num = n;
  g_mach.th = c.th;
  g_mach.uc = c.uc;
  for (int i = 0; i < 9; ++i) {
    g_mach.a[i] = a[i];
  }
  return g_mach.ret;
}

bool copy_in(void* dst, uint64_t src, size_t n) {
  return test_read_guest(&g_mem, src, dst, n);
}

}  // namespace idroid::trap

namespace idroid {

ThreadHost* current_thread() { return g_current_thread; }

bool guest_sigreturn(ThreadHost* /*th*/, ucontext_t* /*uc*/, uint64_t /*uctx_addr*/,
                     int /*infostyle*/, int* err_out) {
  ++g_guest_sigreturn_calls;
  if (err_out != nullptr) {
    *err_out = g_guest_sigreturn_err;
  }
  return g_guest_sigreturn_ok;
}

void logf(const char* /*fmt*/, ...) {}

namespace proc {

void stay_if_ending() { ++g_stay_count; }

void on_exit(int status) { g_on_exit_status = status; }

int linux_signal_to_darwin(int sig) { return sig; }

}  // namespace proc

}  // namespace idroid

namespace cider::arch::x86_64::tsd {

bool write_gs_base(uint64_t base, int* host_errno, GsBackend /*requested*/) noexcept {
  ++g_write_gs.calls;
  g_write_gs.base = base;
  if (host_errno != nullptr) {
    *host_errno = 0;
  }
  return g_write_gs.ok;
}

}  // namespace cider::arch::x86_64::tsd

static void test_sud_profile() {
  namespace profile = cider::upstream::sud_profile;
  using namespace idroid::gen;
  constexpr auto mach = cider::api::kSyscallClassMach << 24;
  constexpr auto bsd = cider::api::kSyscallClassBsd << 24;
  CHECK(profile::counters == nullptr);
  profile::Counters data{};
  profile::counters = &data;
  CHECK(profile::select("/usr/bin/FinderHelper", mach | M_mach_msg2_trap, 0) == nullptr);
  CHECK(profile::select("WindowServer", mach | M_mach_msg2_trap, 0) ==
        &data.process[0][profile::Msg2]);
  CHECK(profile::select("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                        bsd, B_kevent_qos) == &data.process[1][profile::Kevent]);
  CHECK(profile::bucket(mach | M_thread_switch, 0) == profile::Switch);
  CHECK(profile::bucket(mach | M_semaphore_wait_signal_trap, 0) == profile::Semaphore);
  CHECK(profile::bucket(bsd | B_ulock_wait2, 0) == profile::UlockWait);
  CHECK(profile::bucket(bsd | B_ulock_wake, 0) == profile::UlockWake);
  CHECK(profile::bucket(bsd | B_read, B_kevent) == profile::OtherBsd);
  CHECK(profile::bucket(0, 0) == profile::Other);
  profile::counters = nullptr;
}

int main() {
  test_sud_profile();
  test_names_and_frame_pointer();
  test_bsd_direct_success_and_error();
  test_bsd_stack_args_direct_and_indirect();
  test_bsd_sigreturn();
  test_eintr_restart_bookkeeping();
  test_mach_dispatch();
  test_machdep_tsd();
  test_ucontext_and_dispatch_entry();
  test_ucontext_preserves_bsd_rewrites();
  test_default_hooks_and_stubs();

  std::printf("k1_dispatch_test: checks=%d failures=%d\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
