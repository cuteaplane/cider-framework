// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A A3(trap) synthetic register unit tests.
// Covers BSD/Mach/machdep class decoding, 6 register arguments plus checked
// stack arguments 7/8, unknown class rejection, return-value encoding
// (RAX/RDX/CF), Mach return without CF, Restart RIP-2 and Restore/Exit actions.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>

#include "api/trap.h"
#include "arch/x86_64/trap/regs.h"

namespace {

using cider::api::kTrapMaxArgs;
using cider::api::TrapAction;
using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;
using cider::arch::x86_64::GuestStackReader;
using cider::arch::x86_64::kRflagsCarry;
using cider::arch::x86_64::Registers;
using cider::arch::x86_64::TrapCodecStatus;

int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

constexpr uint64_t kTrapRip = 0x100000100ull;
constexpr uint64_t kTrapRsp = 0x7fff0000ff00ull;

Registers make_regs(uint32_t raw_call_number) {
  Registers regs{};
  // Put junk in the upper 32 bits to verify only the low 32 bits are decoded.
  regs.rax = 0xdeadbeef00000000ull | raw_call_number;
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
  regs.rflags = 0x203ull;  // CF=1, bit1=1, all other flags clear
  return regs;
}

struct GuestMemory {
  uint64_t base = 0;
  uint64_t size = 0;
  const uint8_t* data = nullptr;
  uint64_t failed_reads = 0;
};

bool read_guest(void* context, uint64_t guest_address, void* host_dst,
                std::size_t length) {
  auto* memory = static_cast<GuestMemory*>(context);
  if (memory == nullptr || host_dst == nullptr || memory->data == nullptr) {
    return false;
  }
  if (guest_address < memory->base) {
    ++memory->failed_reads;
    return false;
  }
  const uint64_t offset = guest_address - memory->base;
  if (offset > memory->size || length > memory->size - offset) {
    ++memory->failed_reads;
    return false;
  }
  std::memcpy(host_dst, memory->data + offset, length);
  return true;
}

GuestStackReader make_reader(GuestMemory& memory) {
  GuestStackReader reader{};
  reader.context = &memory;
  reader.read = &read_guest;
  return reader;
}

void test_decode_bsd_register_args() {
  Registers regs = make_regs(0x02000004u);  // BSD write, call 4
  TrapRequest request{};
  request.contract_version = 99;  // must be overwritten/reset
  uint64_t restart_rip = 0;
  const TrapCodecStatus status = cider::arch::x86_64::decode(regs, request, &restart_rip);
  CHECK(status == TrapCodecStatus::ok);
  CHECK(request.contract_version == cider::api::kTrapContractVersion);
  CHECK(request.trap_class == TrapClass::bsd);
  CHECK(request.raw_call_number == 0x02000004u);
  CHECK(request.call_number == 4u);
  CHECK(request.valid_arg_mask == 0x3fu);
  CHECK(request.args[0] == regs.rdi);
  CHECK(request.args[1] == regs.rsi);
  CHECK(request.args[2] == regs.rdx);
  CHECK(request.args[3] == regs.r10);
  CHECK(request.args[4] == regs.r8);
  CHECK(request.args[5] == regs.r9);
  CHECK(!request.has_arg(6) && !request.has_arg(7));
  CHECK(request.resume_rip == kTrapRip);
  CHECK(request.resume_rsp == kTrapRsp);
  CHECK(restart_rip == kTrapRip - 2u);
  CHECK(request.resume_rip - restart_rip == 2u);
}

void test_decode_classes_and_number_mask() {
  Registers mach_regs = make_regs(0x0100000cu);  // Mach trap 12
  TrapRequest mach_request{};
  uint64_t restart_rip = 0;
  CHECK(cider::arch::x86_64::decode(mach_regs, mach_request, &restart_rip) ==
        TrapCodecStatus::ok);
  CHECK(mach_request.trap_class == TrapClass::mach);
  CHECK(mach_request.call_number == 12u);
  CHECK(mach_request.raw_call_number == 0x0100000cu);

  Registers machdep_regs = make_regs(0x03ffffffu);  // machdep 0xffffff
  TrapRequest machdep_request{};
  CHECK(cider::arch::x86_64::decode(machdep_regs, machdep_request) ==
        TrapCodecStatus::ok);
  CHECK(machdep_request.trap_class == TrapClass::machdep);
  CHECK(machdep_request.raw_call_number == 0x03ffffffu);
  CHECK(machdep_request.call_number == 0xffffffu);

  // Only low 32 bits of RAX are considered; upper 32 bits are ignored.
  Registers high_regs = make_regs(0x02000004u);
  high_regs.rax = 0xffffffff02000004ull;
  TrapRequest high_request{};
  CHECK(cider::arch::x86_64::decode(high_regs, high_request) == TrapCodecStatus::ok);
  CHECK(high_request.raw_call_number == 0x02000004u);
  CHECK(high_request.call_number == 4u);
}

void test_decode_unknown_class_and_bad_rip() {
  const uint32_t unknown_codes[] = {0x00000004u, 0x04000004u, 0x7f000004u, 0xff000004u};
  for (uint32_t raw : unknown_codes) {
    Registers regs = make_regs(raw);
    TrapRequest request{};
    request.call_number = 0x1234;
    request.valid_arg_mask = 0xffu;
    uint64_t restart_rip = 0x5555;
    const TrapCodecStatus status =
        cider::arch::x86_64::decode(regs, request, &restart_rip);
    CHECK(status == TrapCodecStatus::unknown_trap_class);
    CHECK(request.contract_version == cider::api::kTrapContractVersion);
    CHECK(request.trap_class == TrapClass::bsd);
    CHECK(request.raw_call_number == 0u);
    CHECK(request.call_number == 0u);
    CHECK(request.valid_arg_mask == 0u);
    CHECK(request.resume_rip == 0u);
    CHECK(request.resume_rsp == 0u);
    CHECK(restart_rip == 0u);
  }

  Registers bad_rip = make_regs(0x02000004u);
  bad_rip.rip = 1;
  TrapRequest request{};
  request.call_number = 123;
  uint64_t restart_rip = 0x7777;
  CHECK(cider::arch::x86_64::decode(bad_rip, request, &restart_rip) ==
        TrapCodecStatus::invalid_instruction_pointer);
  CHECK(request.call_number == 0u);
  CHECK(restart_rip == 0u);
}

void test_decode_stack_args() {
  alignas(8) uint8_t stack[32] = {};
  const uint64_t arg7 = 0x7777777777777777ull;
  const uint64_t arg8 = 0x8888888888888888ull;
  std::memcpy(stack + cider::arch::x86_64::kStackArgBaseOffset, &arg7, sizeof(arg7));
  std::memcpy(stack + cider::arch::x86_64::kStackArgBaseOffset + 8, &arg8, sizeof(arg8));
  const uint64_t stack_base = reinterpret_cast<uint64_t>(stack);

  GuestMemory memory{};
  memory.base = stack_base;
  memory.size = 24;  // [rsp, rsp+24): covers arg7 and arg8 only
  memory.data = stack;
  const GuestStackReader reader = make_reader(memory);

  Registers regs = make_regs(0x02000004u);
  regs.rsp = stack_base;
  TrapRequest request{};
  uint64_t restart_rip = 0;
  CHECK(cider::arch::x86_64::decode(regs, &reader, request, &restart_rip) ==
        TrapCodecStatus::ok);
  CHECK(request.valid_arg_mask == 0xffu);
  CHECK(request.has_arg(0) && request.has_arg(5) && request.has_arg(6) &&
        request.has_arg(7));
  CHECK(!request.has_arg(8));
  CHECK(request.args[6] == arg7);
  CHECK(request.args[7] == arg8);
  CHECK(request.resume_rsp == stack_base);
  CHECK(restart_rip == kTrapRip - 2u);
  CHECK(memory.failed_reads == 0);

  // A guest stack pointer outside the checked mapping must be rejected and
  // must never be dereferenced directly.
  Registers out_of_bounds = make_regs(0x02000004u);
  out_of_bounds.rsp = stack_base + 0x1000;
  TrapRequest rejected{};
  rejected.call_number = 4;
  uint64_t rejected_restart = 0x9999;
  CHECK(cider::arch::x86_64::decode(out_of_bounds, &reader, rejected,
                                    &rejected_restart) ==
        TrapCodecStatus::stack_arg_read_failed);
  CHECK(rejected.contract_version == cider::api::kTrapContractVersion);
  CHECK(rejected.call_number == 0u);
  CHECK(rejected.valid_arg_mask == 0u);
  CHECK(rejected.args[6] == 0u && rejected.args[7] == 0u);
  CHECK(rejected_restart == 0u);
  CHECK(memory.failed_reads == 1);

  // Overflowing rsp must fail safely without wrapping the address.
  Registers wrap = make_regs(0x02000004u);
  wrap.rsp = std::numeric_limits<uint64_t>::max() - 4;
  TrapRequest wrapped{};
  CHECK(cider::arch::x86_64::decode(wrap, &reader, wrapped) ==
        TrapCodecStatus::stack_arg_read_failed);
  CHECK(memory.failed_reads == 1);

  // A reader that rejects every access is honored as well.
  GuestMemory denying{};
  denying.base = 0;
  denying.size = 0;
  const GuestStackReader deny_reader = make_reader(denying);
  Registers deny_regs = make_regs(0x02000004u);
  TrapRequest denied{};
  CHECK(cider::arch::x86_64::decode(deny_regs, &deny_reader, denied) ==
        TrapCodecStatus::stack_arg_read_failed);

  // A non-null GuestStackReader with a null callback is a misconfiguration:
  // it must be rejected rather than silently falling back to six arguments.
  const GuestStackReader missing_callback{};
  Registers missing_cb_regs = make_regs(0x02000004u);
  TrapRequest missing_cb_out{};
  missing_cb_out.call_number = 4;
  missing_cb_out.valid_arg_mask = 0xffu;
  uint64_t missing_cb_restart = 0x1234;
  CHECK(cider::arch::x86_64::decode(missing_cb_regs, &missing_callback,
                                    missing_cb_out, &missing_cb_restart) ==
        TrapCodecStatus::stack_arg_read_failed);
  CHECK(missing_cb_out.contract_version == cider::api::kTrapContractVersion);
  CHECK(missing_cb_out.call_number == 0u);
  CHECK(missing_cb_out.valid_arg_mask == 0u);
  CHECK(missing_cb_out.args[6] == 0u && missing_cb_out.args[7] == 0u);
  CHECK(missing_cb_restart == 0u);
}

void test_encode_bsd_success_and_failure() {
  Registers regs = make_regs(0x02000004u);
  TrapRequest request{};
  uint64_t restart_rip = 0;
  CHECK(cider::arch::x86_64::decode(regs, request, &restart_rip) ==
        TrapCodecStatus::ok);

  // BSD success: RAX=v0, RDX=v1, CF cleared, other flags and registers kept.
  Registers updated = regs;
  const TrapResult ok_result = TrapResult::ok(0x123456789abcdef0ull, 0x0fedcba987654321ull);
  CHECK(cider::arch::x86_64::encode(request, ok_result, updated) ==
        TrapCodecStatus::ok);
  CHECK(updated.rax == 0x123456789abcdef0ull);
  CHECK(updated.rdx == 0x0fedcba987654321ull);
  CHECK((updated.rflags & kRflagsCarry) == 0u);
  CHECK((updated.rflags & ~kRflagsCarry) == (regs.rflags & ~kRflagsCarry));
  CHECK(updated.rip == request.resume_rip);
  CHECK(updated.rsp == request.resume_rsp);
  CHECK(updated.rdi == regs.rdi && updated.rsi == regs.rsi &&
        updated.r10 == regs.r10 && updated.r8 == regs.r8 && updated.r9 == regs.r9);

  // Successful return can override continuation RIP/RSP.
  Registers resumed = regs;
  TrapResult redirected = TrapResult::ok(7, 8);
  redirected.resume_rip = 0x200000080ull;
  redirected.resume_rsp = 0x7fff0000e000ull;
  CHECK(cider::arch::x86_64::encode(request, redirected, resumed) ==
        TrapCodecStatus::ok);
  CHECK(resumed.rip == 0x200000080ull);
  CHECK(resumed.rsp == 0x7fff0000e000ull);
  CHECK(resumed.rax == 7u && resumed.rdx == 8u);

  // BSD failure: RAX=errno, CF set, RDX untouched, RIP continues.
  Registers failed = regs;
  failed.rflags = 0x202ull;  // CF initially clear, bit1 set
  const uint64_t original_rdx = failed.rdx;
  const TrapResult fail_result = TrapResult::fail(22);  // EINVAL
  CHECK(cider::arch::x86_64::encode(request, fail_result, failed) ==
        TrapCodecStatus::ok);
  CHECK(failed.rax == 22u);
  CHECK((failed.rflags & kRflagsCarry) != 0u);
  CHECK((failed.rflags & ~kRflagsCarry) == 0x202ull);
  CHECK(failed.rdx == original_rdx);
  CHECK(failed.rip == request.resume_rip);
  CHECK(failed.rsp == request.resume_rsp);

  Registers failed2 = regs;
  failed2.rflags = 0x202ull;
  const TrapResult fail_enoent = TrapResult::fail(2, 0x1111);
  CHECK(cider::arch::x86_64::encode(request, fail_enoent, failed2) ==
        TrapCodecStatus::ok);
  CHECK(failed2.rax == 2u);  // errno, not v0
  CHECK((failed2.rflags & kRflagsCarry) != 0u);
}

void test_encode_mach_and_machdep() {
  // Mach return: RAX=kr, RDX=v1, CF is never set (cleared even if incoming CF
  // was set).
  Registers mach_regs = make_regs(0x0100000cu);
  TrapRequest mach_request{};
  CHECK(cider::arch::x86_64::decode(mach_regs, mach_request) == TrapCodecStatus::ok);
  CHECK(mach_request.trap_class == TrapClass::mach);

  Registers mach_out = mach_regs;
  mach_out.rflags = 0x203ull;  // incoming CF=1
  TrapResult mach_result = TrapResult::ok(0x10000005ull, 0x55ull);  // KERN_FAILURE
  mach_result.carry = 1;       // must be ignored for Mach class
  mach_result.errno_value = 99;
  CHECK(cider::arch::x86_64::encode(mach_request, mach_result, mach_out) ==
        TrapCodecStatus::ok);
  CHECK(mach_out.rax == 0x10000005ull);
  CHECK(mach_out.rdx == 0x55ull);
  CHECK((mach_out.rflags & kRflagsCarry) == 0u);
  CHECK((mach_out.rflags & ~kRflagsCarry) == 0x202ull);
  CHECK(mach_out.rip == mach_request.resume_rip);

  // Machdep uses the same primary/secondary register convention.
  Registers machdep_regs = make_regs(0x03000007u);
  TrapRequest machdep_request{};
  CHECK(cider::arch::x86_64::decode(machdep_regs, machdep_request) ==
        TrapCodecStatus::ok);
  Registers machdep_out = machdep_regs;
  machdep_out.rflags = 0x203ull;
  CHECK(cider::arch::x86_64::encode(machdep_request, TrapResult::ok(0x42, 0x43),
                                    machdep_out) == TrapCodecStatus::ok);
  CHECK(machdep_out.rax == 0x42u);
  CHECK(machdep_out.rdx == 0x43u);
  CHECK((machdep_out.rflags & kRflagsCarry) == 0u);
}

void test_encode_actions() {
  Registers regs = make_regs(0x02000004u);
  TrapRequest request{};
  uint64_t restart_rip = 0;
  CHECK(cider::arch::x86_64::decode(regs, request, &restart_rip) ==
        TrapCodecStatus::ok);
  CHECK(restart_rip == kTrapRip - 2u);

  // Restart: rewind to RIP-2 and preserve syscall inputs (RAX number, RDX
  // argument, RFLAGS) so the guest can re-execute the `syscall` instruction.
  Registers restart_out = regs;
  const TrapResult restart_result = TrapResult::restart(restart_rip);
  CHECK(cider::arch::x86_64::encode(request, restart_result, restart_out) ==
        TrapCodecStatus::ok);
  CHECK(restart_out.rip == kTrapRip - 2u);
  CHECK(restart_out.rip == restart_rip);
  CHECK(restart_out.rax == regs.rax);
  CHECK(restart_out.rdx == regs.rdx);
  CHECK(restart_out.rflags == regs.rflags);
  CHECK(restart_out.rdi == regs.rdi && restart_out.rsi == regs.rsi &&
        restart_out.r10 == regs.r10 && restart_out.r8 == regs.r8 &&
        restart_out.r9 == regs.r9);
  CHECK(restart_out.rsp == request.resume_rsp);

  Registers restart_rsp_out = regs;
  TrapResult restart_with_rsp = TrapResult::restart(restart_rip, 0x7fff0000e100ull);
  CHECK(cider::arch::x86_64::encode(request, restart_with_rsp, restart_rsp_out) ==
        TrapCodecStatus::ok);
  CHECK(restart_rsp_out.rip == restart_rip);
  CHECK(restart_rsp_out.rsp == 0x7fff0000e100ull);

  // Zero resume_rip keeps request.resume_rip per the TrapResult contract.
  Registers restart_zero_out = regs;
  CHECK(cider::arch::x86_64::encode(request, TrapResult::restart(0),
                                    restart_zero_out) == TrapCodecStatus::ok);
  CHECK(restart_zero_out.rip == request.resume_rip);

  // Restore: control flow only; guest GPR/flag restore is backend-owned.
  Registers restore_out = regs;
  const TrapResult restore_result = TrapResult::restore(0x300000000ull, 0x7fff0000d000ull);
  CHECK(cider::arch::x86_64::encode(request, restore_result, restore_out) ==
        TrapCodecStatus::ok);
  CHECK(restore_out.rip == 0x300000000ull);
  CHECK(restore_out.rsp == 0x7fff0000d000ull);
  CHECK(restore_out.rax == regs.rax);
  CHECK(restore_out.rdx == regs.rdx);
  CHECK(restore_out.rflags == regs.rflags);

  Registers restore_fallback = regs;
  CHECK(cider::arch::x86_64::encode(request, TrapResult::restore(0, 0),
                                    restore_fallback) == TrapCodecStatus::ok);
  CHECK(restore_fallback.rip == request.resume_rip);
  CHECK(restore_fallback.rsp == request.resume_rsp);

  // Exit: guest is gone; snapshot must not be mutated.
  Registers exit_out = regs;
  const TrapResult exit_result = TrapResult::exit_process(42);
  CHECK(exit_result.exit_code == 42);
  CHECK(cider::arch::x86_64::encode(request, exit_result, exit_out) ==
        TrapCodecStatus::ok);
  CHECK(std::memcmp(&exit_out, &regs, sizeof(Registers)) == 0);
}

void test_encode_rejections() {
  Registers regs = make_regs(0x02000004u);
  TrapRequest request{};
  CHECK(cider::arch::x86_64::decode(regs, request) == TrapCodecStatus::ok);

  // Unknown action is rejected without mutating registers.
  Registers unknown_action = regs;
  TrapResult bad_action{};
  bad_action.action = static_cast<TrapAction>(77);
  bad_action.v0 = 0xabcdef;
  CHECK(cider::arch::x86_64::encode(request, bad_action, unknown_action) ==
        TrapCodecStatus::unsupported_action);
  CHECK(std::memcmp(&unknown_action, &regs, sizeof(Registers)) == 0);

  // Contract version mismatches are rejected without mutating registers.
  Registers bad_request_regs = regs;
  TrapResult ok_result = TrapResult::ok(1, 2);
  TrapRequest bad_request = request;
  bad_request.contract_version = 2;
  CHECK(cider::arch::x86_64::encode(bad_request, ok_result, bad_request_regs) ==
        TrapCodecStatus::invalid_contract_version);
  CHECK(std::memcmp(&bad_request_regs, &regs, sizeof(Registers)) == 0);

  Registers bad_result_regs = regs;
  TrapResult bad_result = TrapResult::ok(1, 2);
  bad_result.contract_version = 0;
  CHECK(cider::arch::x86_64::encode(request, bad_result, bad_result_regs) ==
        TrapCodecStatus::invalid_contract_version);
  CHECK(std::memcmp(&bad_result_regs, &regs, sizeof(Registers)) == 0);

  // Unknown trap class is rejected without mutating registers.
  Registers bad_class_regs = regs;
  TrapRequest bad_class = request;
  bad_class.trap_class = static_cast<TrapClass>(9);
  CHECK(cider::arch::x86_64::encode(bad_class, ok_result, bad_class_regs) ==
        TrapCodecStatus::invalid_argument);
  CHECK(std::memcmp(&bad_class_regs, &regs, sizeof(Registers)) == 0);
}

void test_stack_arg_overflow_decode_contract_constants() {
  static_assert(kTrapMaxArgs == 8);
  static_assert(cider::arch::x86_64::kStackArgCount == 2);
  static_assert(cider::arch::x86_64::kStackArgBaseOffset == 8);
  static_assert(cider::arch::x86_64::kSyscallInstructionSize == 2);
  uint64_t restart = 0;
  CHECK(cider::arch::x86_64::syscall_restart_rip(kTrapRip, restart) && restart == kTrapRip - 2u);
  CHECK(!cider::arch::x86_64::syscall_restart_rip(0, restart));
  CHECK(!cider::arch::x86_64::syscall_restart_rip(1, restart));
}

}  // namespace

int main() {
  test_decode_bsd_register_args();
  test_decode_classes_and_number_mask();
  test_decode_unknown_class_and_bad_rip();
  test_decode_stack_args();
  test_encode_bsd_success_and_failure();
  test_encode_mach_and_machdep();
  test_encode_actions();
  test_encode_rejections();
  test_stack_arg_overflow_decode_contract_constants();

  if (g_failures != 0) {
    std::fprintf(stderr, "a3_trap_test: %d check(s) failed\n", g_failures);
    return 1;
  }
  std::printf("a3_trap_test: all checks passed\n");
  return 0;
}
