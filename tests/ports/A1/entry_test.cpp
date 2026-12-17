// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A · A1 (entry) unit tests.
// Validates layout metrics/offset consistency, pure-computation guest entry,
// guest stack alignment and red-zone preservation, request validation, and
// host sentinel GPR/XMM/MXCSR/x87/RFLAGS/red-zone preservation.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>

#include "arch/x86_64/entry/state.h"

namespace entry = cider::arch::x86_64::entry;
namespace api = cider::api;

extern "C" {
void cider_test_guest_compute();
void cider_test_guest_process_start();
void cider_test_guest_thread_entry();
extern uint64_t cider_test_guest_rsp;
extern uint64_t cider_test_guest_process_rsp;
extern uint64_t cider_test_guest_process_argc;
extern uint64_t cider_test_guest_process_argv0;
extern uint64_t cider_test_guest_thread_rsp;
extern uint64_t cider_test_guest_thread_rsp_mod16;
extern uint64_t cider_test_guest_movaps_ok;
extern uint64_t cider_test_guest_movaps_out[2];
void run_with_host_sentinels(entry::EntryCallState* state, void* report);
}

namespace {

int g_failures = 0;

void check(bool cond, const char* what) {
  if (!cond) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

void check_eq_u64(uint64_t actual, uint64_t expected, const char* what) {
  if (actual != expected) {
    std::fprintf(stderr, "FAIL: %s: got 0x%016llx expected 0x%016llx\n", what,
                 static_cast<unsigned long long>(actual),
                 static_cast<unsigned long long>(expected));
    ++g_failures;
  }
}

struct HostSentinelReport {
  uint64_t rbx;
  uint64_t rbp;
  uint64_t r12;
  uint64_t r13;
  uint64_t r14;
  uint64_t r15;
  uint64_t rflags;
  alignas(16) uint8_t xmm[16][16];
  uint32_t mxcsr;
  uint16_t fcw;
  uint16_t pad0;
  uint64_t redzone[16];
};

static_assert(offsetof(HostSentinelReport, rbx) == 0);
static_assert(offsetof(HostSentinelReport, rbp) == 8);
static_assert(offsetof(HostSentinelReport, r12) == 16);
static_assert(offsetof(HostSentinelReport, r13) == 24);
static_assert(offsetof(HostSentinelReport, r14) == 32);
static_assert(offsetof(HostSentinelReport, r15) == 40);
static_assert(offsetof(HostSentinelReport, rflags) == 48);
static_assert(offsetof(HostSentinelReport, xmm) == 64);
static_assert(offsetof(HostSentinelReport, mxcsr) == 320);
static_assert(offsetof(HostSentinelReport, fcw) == 324);
static_assert(offsetof(HostSentinelReport, redzone) == 328);

struct StackMapping {
  uint8_t* base = nullptr;
  size_t size = 0;
  bool ok = false;

  bool allocate(size_t bytes) {
    void* p = mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
      return false;
    }
    base = static_cast<uint8_t*>(p);
    size = bytes;
    ok = true;
    return true;
  }
  ~StackMapping() {
    if (ok) {
      munmap(base, size);
    }
  }
  uint64_t top_aligned(uint64_t top_margin = 64) const {
    return reinterpret_cast<uint64_t>(base + size) - top_margin;
  }
};

struct ExpectedCalc {
  uint64_t v0 = 0;
  uint64_t v1 = 0;
  uint8_t carry = 0;
};

ExpectedCalc compute_expected(const std::array<uint64_t, 8>& a, bool entry_cf) {
  ExpectedCalc e;
  e.v0 = 3 * a[0] + 5 * a[1] + 7 * a[2] + 11 * a[3] + 13 * a[4] + 17 * a[5] +
         19 * a[6] + 23 * a[7];
  e.v1 = ((2 * a[0] + a[7]) ^ (a[5] + a[6])) + (entry_cf ? 0x1000ull : 0ull) +
         (a[6] + a[7]);
  e.carry = static_cast<uint8_t>(a[7] & 1ull);
  return e;
}

bool region_is_pattern(const uint8_t* p, size_t len, uint8_t pattern) {
  for (size_t i = 0; i < len; ++i) {
    if (p[i] != pattern) {
      std::fprintf(stderr, "FAIL: pattern mismatch at byte %zu: got 0x%02x expected 0x%02x\n",
                   i, p[i], pattern);
      return false;
    }
  }
  return true;
}

void test_layout() {
  const entry::EntryLayoutMetrics m = entry::entry_layout_metrics();
  check(m.layout_version == 1, "layout version");
  check(m.frame_size == 592, "HostEntryFrame size");
  check(m.frame_align == 16, "HostEntryFrame align");
  check(m.fxsave_offset == 0, "fxsave offset");
  check(m.host_rsp_offset == 512, "host_rsp offset");
  check(m.host_rflags_offset == 520, "host_rflags offset");
  check(m.host_rbx_offset == 528, "host_rbx offset");
  check(m.host_rbp_offset == 536, "host_rbp offset");
  check(m.host_r12_offset == 544, "host_r12 offset");
  check(m.host_r13_offset == 552, "host_r13 offset");
  check(m.host_r14_offset == 560, "host_r14 offset");
  check(m.host_r15_offset == 568, "host_r15 offset");
  check(m.state_ptr_offset == 576, "frame state_ptr offset");
  check(m.state_size == 144, "EntryCallState size");
  check(m.state_args_offset == 24, "state args offset");
  check(m.state_guest_rax_offset == 88, "state guest_rax offset");
  check(m.state_guest_rdx_offset == 96, "state guest_rdx offset");
  check(m.state_guest_rflags_offset == 104, "state guest_rflags offset");
  check(m.state_guest_rsp_offset == 112, "state guest_rsp offset");
  check(m.state_host_frame_offset == 120, "state host_frame offset");
  check(m.state_entry_mode_offset == 128, "state entry_mode offset");
}

void test_guest_compute_and_stack() {
  StackMapping stack;
  check(stack.allocate(64 * 1024), "mmap guest stack");
  if (!stack.ok) {
    return;
  }
  const uint64_t stack_pointer = stack.top_aligned(64);
  check((stack_pointer & 0xFull) == 0, "stack_pointer 16-byte aligned");

  // Round 1: x86_64 slice, entry CF=1 (plus TF/DF garbage that must be masked),
  // even h -> guest return carry 0.
  std::memset(stack.base, 0xA5, stack.size);
  cider_test_guest_rsp = 0;
  api::EnterRequest req{};
  req.contract_version = api::kExecContractVersion;
  req.arch_slice = api::ArchSlice::x86_64;
  req.flags = api::kEnterFlagNone;
  req.entry_rip = reinterpret_cast<uint64_t>(&cider_test_guest_compute);
  req.stack_pointer = stack_pointer;
  req.status_flags = 0x1ull | 0x2ull | 0x100ull | 0x400ull;  // CF, bit1, TF, DF
  req.args = {11, 22, 33, 44, 55, 66, 77, 88};

  entry::GuestExit out1{};
  api::ExecError err{};
  api::ExecStatus st1 = entry::enter_guest(req, out1, err);
  check(st1 == api::ExecStatus::ok, "enter_guest round1 ok");
  check(err.status == api::ExecStatus::ok, "round1 error.status ok");
  check(err.contract_version == api::kExecContractVersion, "round1 error version");
  const ExpectedCalc exp1 = compute_expected(req.args, true);
  check_eq_u64(out1.v0, exp1.v0, "round1 v0");
  check_eq_u64(out1.v1, exp1.v1, "round1 v1");
  check(out1.carry == exp1.carry && exp1.carry == 0, "round1 carry");
  check((out1.status_flags & 1u) == 0, "round1 guest return CF=0");
  check((out1.status_flags & 0x100u) == 0, "round1 guest TF cleared");
  check((out1.status_flags & 0x400u) == 0, "round1 guest DF cleared");
  check_eq_u64(out1.guest_rsp, stack_pointer - 16, "round1 guest rsp after ret");
  const uint64_t expected_entry_rsp = stack_pointer - 24;
  check_eq_u64(cider_test_guest_rsp, expected_entry_rsp, "guest entry rsp");
  check((cider_test_guest_rsp & 0xFull) == 8, "guest entry rsp % 16 == 8");

  // Red zone [entry_rsp-128, entry_rsp) and a further 128 bytes below it must
  // retain the original 0xA5 pattern (enter/exit never touches guest red zone
  // or places host state on guest stack).
  const uint8_t* redzone_start =
      reinterpret_cast<const uint8_t*>(expected_entry_rsp - 128);
  check(region_is_pattern(redzone_start, 128, 0xA5), "guest red zone preserved");
  check(region_is_pattern(redzone_start - 128, 128, 0xA5),
        "guest stack below red zone preserved");
  check_eq_u64(*reinterpret_cast<const uint64_t*>(expected_entry_rsp + 8),
               req.args[6], "arg6 stack slot");

  // Round 2: x86_64h slice, entry CF=0, odd h -> guest return carry 1,
  // PreserveCarry flag accepted.
  std::memset(stack.base, 0x5A, stack.size);
  cider_test_guest_rsp = 0;
  req.arch_slice = api::ArchSlice::x86_64h;
  req.flags = api::kEnterFlagPreserveCarry;
  req.status_flags = 0x2ull;  // bit1 only, CF=0
  req.args = {5, 6, 7, 8, 9, 10, 11, 13};

  entry::GuestExit out2{};
  api::ExecError err2{};
  api::ExecStatus st2 = entry::enter_guest(req, out2, err2);
  check(st2 == api::ExecStatus::ok, "enter_guest round2 ok");
  const ExpectedCalc exp2 = compute_expected(req.args, false);
  check_eq_u64(out2.v0, exp2.v0, "round2 v0");
  check_eq_u64(out2.v1, exp2.v1, "round2 v1");
  check(out2.carry == exp2.carry && exp2.carry == 1, "round2 carry");
  check((out2.status_flags & 1u) == 1, "round2 guest return CF=1");
  check_eq_u64(out2.guest_rsp, stack_pointer - 16, "round2 guest rsp");
  check_eq_u64(cider_test_guest_rsp, expected_entry_rsp, "round2 guest entry rsp");
  check(region_is_pattern(reinterpret_cast<const uint8_t*>(expected_entry_rsp - 128),
                          128, 0x5A),
        "round2 guest red zone preserved");
  check(region_is_pattern(reinterpret_cast<const uint8_t*>(expected_entry_rsp - 256),
                          128, 0x5A),
        "round2 guest stack below red zone preserved");
  check_eq_u64(*reinterpret_cast<const uint64_t*>(expected_entry_rsp + 8),
               req.args[6], "round2 arg6 stack slot");
}

void test_process_start_mode() {
  StackMapping stack;
  check(stack.allocate(64 * 1024), "mmap process_start stack");
  if (!stack.ok) {
    return;
  }
  std::memset(stack.base, 0xA5, stack.size);
  const uint64_t initial_rsp = stack.top_aligned(0x200);
  check((initial_rsp & 0xFull) == 0, "process_start initial_rsp 16-byte aligned");

  const char* const argv0 = "cider_process_start_argv0";
  const char* const argv1 = "arg1";
  const char* const argv2 = "arg2";
  uint64_t* table = reinterpret_cast<uint64_t*>(initial_rsp);
  table[0] = 3;  // argc
  table[1] = reinterpret_cast<uint64_t>(argv0);
  table[2] = reinterpret_cast<uint64_t>(argv1);
  table[3] = reinterpret_cast<uint64_t>(argv2);
  table[4] = 0;  // argv NULL
  table[5] = 0;  // envp NULL
  table[6] = 0;  // apple NULL

  cider_test_guest_process_rsp = 0;
  cider_test_guest_process_argc = 0;
  cider_test_guest_process_argv0 = 0;

  api::EnterRequest req{};
  req.contract_version = api::kExecContractVersion;
  req.arch_slice = api::ArchSlice::x86_64;
  req.flags = api::kEnterFlagNone;
  req.entry_rip = reinterpret_cast<uint64_t>(&cider_test_guest_process_start);
  req.stack_pointer = initial_rsp;
  req.status_flags = 0x2ull;
  req.args = {1, 2, 3, 4, 5, 6, 7, 8};

  entry::GuestExit out{};
  api::ExecError err{};
  const api::ExecStatus st = entry::enter_guest(
      req, out, err, entry::EntryMode::process_start);
  check(st == api::ExecStatus::ok, "process_start enter_guest ok");
  check(err.status == api::ExecStatus::ok, "process_start error.status ok");
  check_eq_u64(cider_test_guest_process_rsp, initial_rsp,
               "process_start guest entry rsp == initial_rsp");
  check_eq_u64(cider_test_guest_process_argc, 3,
               "process_start guest read [rsp] argc");
  check_eq_u64(cider_test_guest_process_argv0,
               reinterpret_cast<uint64_t>(argv0),
               "process_start guest read [rsp+8] argv0 pointer");
  check_eq_u64(*reinterpret_cast<uint64_t*>(initial_rsp), 3,
               "process_start [initial_rsp] argc preserved");
  check_eq_u64(*reinterpret_cast<uint64_t*>(initial_rsp + 8),
               reinterpret_cast<uint64_t>(argv0),
               "process_start [initial_rsp+8] argv0 preserved");
  check_eq_u64(out.v0, 0x1122334455667788ull, "process_start guest rax captured");
  check_eq_u64(out.v1, 0x99AABBCCDDEEFF00ull, "process_start guest rdx captured");
  check_eq_u64(out.guest_rsp, initial_rsp - 136, "process_start exit rsp captured");
  check(region_is_pattern(
            reinterpret_cast<const uint8_t*>(initial_rsp - 128), 128, 0xA5),
        "process_start guest red zone preserved");

  // Invalid mode values are rejected before touching the guest.
  const api::ExecStatus bad_mode = entry::enter_guest(
      req, out, err, static_cast<entry::EntryMode>(99));
  check(bad_mode == api::ExecStatus::invalid_argument,
        "process_start invalid entry mode rejected");
}

// Darwin thread-entry ABI: EntryMode::thread_entry must enter the guest stub with
// rsp % 16 == 0 (unlike call_frame's rsp % 16 == 8), so a 16-byte `movaps` spill
// onto the entry stack succeeds instead of faulting #GP.
void test_thread_entry_mode() {
  StackMapping stack;
  check(stack.allocate(64 * 1024), "mmap thread_entry stack");
  if (!stack.ok) {
    return;
  }
  std::memset(stack.base, 0xA5, stack.size);
  const uint64_t stack_pointer = stack.top_aligned(64);
  check((stack_pointer & 0xFull) == 0, "thread_entry stack_pointer 16-byte aligned");

  cider_test_guest_thread_rsp = 0;
  cider_test_guest_thread_rsp_mod16 = 0xdead;
  cider_test_guest_movaps_ok = 0;
  cider_test_guest_movaps_out[0] = 0;
  cider_test_guest_movaps_out[1] = 0;

  api::EnterRequest req{};
  req.contract_version = api::kExecContractVersion;
  req.arch_slice = api::ArchSlice::x86_64;
  req.flags = api::kEnterFlagNone;
  req.entry_rip = reinterpret_cast<uint64_t>(&cider_test_guest_thread_entry);
  req.stack_pointer = stack_pointer;
  req.status_flags = 0x2ull;
  req.args = {1, 2, 3, 4, 5, 6, 7, 8};

  entry::GuestExit out{};
  api::ExecError err{};
  const api::ExecStatus st =
      entry::enter_guest(req, out, err, entry::EntryMode::thread_entry);
  check(st == api::ExecStatus::ok, "thread_entry enter_guest ok");
  check(err.status == api::ExecStatus::ok, "thread_entry error.status ok");

  // The stub is entered at stack_pointer - 32 (a multiple of 16 => rsp % 16 == 0)
  // with the A1 return stub installed at [entry_rsp].
  check_eq_u64(cider_test_guest_thread_rsp, stack_pointer - 32,
               "thread_entry guest entry rsp == stack_pointer - 32");
  check((cider_test_guest_thread_rsp & 0xFull) == 0,
        "thread_entry guest entry rsp % 16 == 0");
  check_eq_u64(cider_test_guest_thread_rsp_mod16, 0,
               "thread_entry first instruction sees rsp % 16 == 0");
  check_eq_u64(cider_test_guest_movaps_ok, 1,
               "thread_entry aligned movaps spill did not fault");
  check_eq_u64(cider_test_guest_movaps_out[0], 0x0123456789abcdefull,
               "thread_entry movaps round-trip low");
  check_eq_u64(cider_test_guest_movaps_out[1], 0xfedcba9876543210ull,
               "thread_entry movaps round-trip high");
}

void test_validation() {
  StackMapping stack;
  check(stack.allocate(64 * 1024), "mmap validation stack");
  if (!stack.ok) {
    return;
  }
  const uint64_t stack_pointer = stack.top_aligned(64);

  api::EnterRequest valid{};
  valid.contract_version = api::kExecContractVersion;
  valid.arch_slice = api::ArchSlice::x86_64;
  valid.entry_rip = reinterpret_cast<uint64_t>(&cider_test_guest_compute);
  valid.stack_pointer = stack_pointer;

  cider_test_guest_rsp = 0xDEADBEEFCAFEF00Dull;

  auto expect_fail = [&](const api::EnterRequest& r, api::ExecStatus expected,
                         const char* what) {
    entry::GuestExit out{};
    out.v0 = 0x1234;
    api::ExecError err{};
    err.detail = 0x5678;
    const api::ExecStatus got = entry::enter_guest(r, out, err);
    check(got == expected, what);
    check(err.status == expected, what);
    check(err.contract_version == api::kExecContractVersion, what);
    check(out.v0 == 0 && out.v1 == 0, what);
  };

  {
    api::EnterRequest r = valid;
    r.contract_version = api::kExecContractVersion + 1;
    expect_fail(r, api::ExecStatus::invalid_argument, "bad contract version");
  }
  {
    api::EnterRequest r = valid;
    r.arch_slice = api::ArchSlice::arm64;
    expect_fail(r, api::ExecStatus::unsupported_slice, "arm64 slice rejected");
  }
  {
    api::EnterRequest r = valid;
    r.arch_slice = api::ArchSlice::unknown;
    expect_fail(r, api::ExecStatus::unsupported_slice, "unknown slice rejected");
  }
  {
    api::EnterRequest r = valid;
    r.entry_rip = 0;
    expect_fail(r, api::ExecStatus::invalid_argument, "null entry_rip rejected");
  }
  {
    api::EnterRequest r = valid;
    r.stack_pointer = 0;
    expect_fail(r, api::ExecStatus::invalid_argument, "null stack_pointer rejected");
  }
  {
    api::EnterRequest r = valid;
    r.stack_pointer = stack_pointer - 4;
    expect_fail(r, api::ExecStatus::invalid_argument, "misaligned stack_pointer rejected");
  }
  {
    api::EnterRequest r = valid;
    r.stack_pointer = 64;
    expect_fail(r, api::ExecStatus::invalid_argument, "too-low stack_pointer rejected");
  }
  {
    api::EnterRequest r = valid;
    r.flags = 0x80000000u;
    expect_fail(r, api::ExecStatus::invalid_argument, "unknown enter flag rejected");
  }
  check_eq_u64(cider_test_guest_rsp, 0xDEADBEEFCAFEF00Dull,
               "guest not entered on validation failure");
}

void test_host_sentinels() {
  StackMapping stack;
  check(stack.allocate(64 * 1024), "mmap sentinel stack");
  if (!stack.ok) {
    return;
  }
  std::memset(stack.base, 0xC3, stack.size);
  const uint64_t stack_pointer = stack.top_aligned(64);

  entry::EntryCallState state{};
  state.entry_rip = reinterpret_cast<uint64_t>(&cider_test_guest_compute);
  state.stack_pointer = stack_pointer;
  state.status_flags = 0;  // entry CF=0
  state.args = {3, 4, 5, 6, 7, 8, 9, 10};

  HostSentinelReport report{};
  std::memset(&report, 0, sizeof(report));

  entry::cider_entry_active_state = &state;
  run_with_host_sentinels(&state, &report);
  entry::cider_entry_active_state = nullptr;

  const ExpectedCalc exp = compute_expected(state.args, false);
  check_eq_u64(state.guest_rax, exp.v0, "sentinel run guest rax");
  check_eq_u64(state.guest_rdx, exp.v1, "sentinel run guest rdx");
  check_eq_u64(state.guest_rsp, stack_pointer - 16, "sentinel run guest rsp");

  check_eq_u64(report.rbx, 0x1111111122222222ull, "host rbx sentinel");
  check_eq_u64(report.rbp, 0x3333333344444444ull, "host rbp sentinel");
  check_eq_u64(report.r12, 0x5555555566666666ull, "host r12 sentinel");
  check_eq_u64(report.r13, 0x7777777788888888ull, "host r13 sentinel");
  check_eq_u64(report.r14, 0x99999999AAAAAAAAull, "host r14 sentinel");
  check_eq_u64(report.r15, 0xBBBBBBBBCCCCCCCCull, "host r15 sentinel");

  check((report.rflags & 0x8D7ull) == 0x47ull, "host arithmetic flags preserved");
  check((report.rflags & 0x400ull) == 0, "host DF clear");

  for (int i = 0; i < 16; ++i) {
    uint64_t lo = 0;
    uint64_t hi = 0;
    std::memcpy(&lo, report.xmm[i], 8);
    std::memcpy(&hi, report.xmm[i] + 8, 8);
    check_eq_u64(lo, 0xDEADBEEF00000000ull + static_cast<uint64_t>(i),
                 "host xmm low qword");
    check_eq_u64(hi, 0xCAFEBABE00000000ull + static_cast<uint64_t>(i),
                 "host xmm high qword");
  }

  if (report.mxcsr != 0x7F80u) {
    std::fprintf(stderr, "FAIL: host MXCSR: got 0x%08x expected 0x00007F80\n",
                 report.mxcsr);
    ++g_failures;
  }
  if (report.fcw != 0x027Fu) {
    std::fprintf(stderr, "FAIL: host x87 FCW: got 0x%04x expected 0x027F\n",
                 report.fcw);
    ++g_failures;
  }
  for (int i = 0; i < 16; ++i) {
    check_eq_u64(report.redzone[i], 0x5245445A4F4E4531ull,
                 "host red zone canary");
  }

  // Guest red zone must be untouched by the sentinel path as well.
  const uint64_t entry_rsp = stack_pointer - 24;
  check(region_is_pattern(
            reinterpret_cast<const uint8_t*>(entry_rsp - 128), 128, 0xC3),
        "sentinel path guest red zone preserved");
}

}  // namespace

int main() {
  test_layout();
  test_guest_compute_and_stack();
  test_process_start_mode();
  test_thread_entry_mode();
  test_validation();
  test_host_sentinels();

  if (g_failures != 0) {
    std::fprintf(stderr, "A1 entry test FAILED (%d failures)\n", g_failures);
    return 1;
  }
  std::printf("A1 entry test PASSED: layout, call_frame compute/stack, process_start ABI, thread_entry ABI, validation, host sentinels\n");
  return 0;
}
