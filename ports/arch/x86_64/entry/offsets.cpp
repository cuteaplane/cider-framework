// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A · A1 (entry): state layout verification, assembler
// offset generation and hosting API implementation.

#include "state.h"

#include <cstddef>
#include <cstdio>
#include <cstdint>

namespace cider::arch::x86_64::entry {

// Compile-time verification of every offset consumed by enter.S.  The numeric
// .equ symbols in the generated entry_offsets.inc are emitted directly from
// offsetof()/sizeof() below, so the assembler and C++ can never drift apart.
static_assert(kHostRedZoneBytes == 128);
static_assert(kGuestFrameReserve == 24);
static_assert(kGuestReturnSlotOffset == 0);
static_assert(kGuestArg6SlotOffset == 8);
static_assert(kGuestArg7SlotOffset == 16);
static_assert(kThreadEntryFrameReserve == 32);
static_assert(kThreadEntryFrameReserve % 16 == 0,
              "thread-entry reserve must keep rsp % 16 == 0");
static_assert(kThreadEntryFrameReserve + kHostRedZoneBytes <= 4096,
              "thread-entry guest frame + red zone must fit comfortably in a page");
static_assert(kGuestFrameReserve + kHostRedZoneBytes <= 4096,
              "guest entry frame + red zone must fit comfortably in a page");

static_assert(alignof(HostEntryFrame) == 16);
static_assert(sizeof(HostEntryFrame) % 16 == 0);
static_assert(offsetof(HostEntryFrame, fxsave) % 16 == 0);
static_assert(offsetof(HostEntryFrame, fxsave) == 0);
static_assert(offsetof(HostEntryFrame, host_rsp) == 512);
static_assert(offsetof(HostEntryFrame, host_rflags) == 520);
static_assert(offsetof(HostEntryFrame, host_rbx) == 528);
static_assert(offsetof(HostEntryFrame, host_rbp) == 536);
static_assert(offsetof(HostEntryFrame, host_r12) == 544);
static_assert(offsetof(HostEntryFrame, host_r13) == 552);
static_assert(offsetof(HostEntryFrame, host_r14) == 560);
static_assert(offsetof(HostEntryFrame, host_r15) == 568);
static_assert(offsetof(HostEntryFrame, state_ptr) == 576);
static_assert(sizeof(HostEntryFrame) == 592);

static_assert(alignof(EntryCallState) == 16);
static_assert(sizeof(EntryCallState) == 144);
static_assert(offsetof(EntryCallState, entry_rip) == 0);
static_assert(offsetof(EntryCallState, stack_pointer) == 8);
static_assert(offsetof(EntryCallState, status_flags) == 16);
static_assert(offsetof(EntryCallState, args) == 24);
static_assert(offsetof(EntryCallState, guest_rax) == 88);
static_assert(offsetof(EntryCallState, guest_rdx) == 96);
static_assert(offsetof(EntryCallState, guest_rflags) == 104);
static_assert(offsetof(EntryCallState, guest_rsp) == 112);
static_assert(offsetof(EntryCallState, host_frame) == 120);
static_assert(offsetof(EntryCallState, entry_mode) == 128);

static_assert(kGuestStatusFlagsMask == (0x800u | 0x80u | 0x40u | 0x10u | 0x4u | 0x1u | 0x2u));

}  // namespace cider::arch::x86_64::entry

// Host-TLS slot used by enter.S' guest return stub.
#ifndef CIDER_ENTRY_OFFSETS_GENERATOR
extern "C" {
thread_local cider::arch::x86_64::entry::EntryCallState* cider_entry_active_state =
    nullptr;
}
#endif

#ifndef CIDER_ENTRY_OFFSETS_GENERATOR
namespace cider::arch::x86_64::entry {

EntryLayoutMetrics entry_layout_metrics() noexcept {
  EntryLayoutMetrics m{};
  m.frame_size = static_cast<uint32_t>(sizeof(HostEntryFrame));
  m.frame_align = static_cast<uint32_t>(alignof(HostEntryFrame));
  m.fxsave_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, fxsave));
  m.host_rsp_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_rsp));
  m.host_rflags_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_rflags));
  m.host_rbx_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_rbx));
  m.host_rbp_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_rbp));
  m.host_r12_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_r12));
  m.host_r13_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_r13));
  m.host_r14_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_r14));
  m.host_r15_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, host_r15));
  m.state_ptr_offset = static_cast<uint32_t>(offsetof(HostEntryFrame, state_ptr));
  m.state_size = static_cast<uint32_t>(sizeof(EntryCallState));
  m.state_args_offset = static_cast<uint32_t>(offsetof(EntryCallState, args));
  m.state_guest_rax_offset = static_cast<uint32_t>(offsetof(EntryCallState, guest_rax));
  m.state_guest_rdx_offset = static_cast<uint32_t>(offsetof(EntryCallState, guest_rdx));
  m.state_guest_rflags_offset = static_cast<uint32_t>(offsetof(EntryCallState, guest_rflags));
  m.state_guest_rsp_offset = static_cast<uint32_t>(offsetof(EntryCallState, guest_rsp));
  m.state_host_frame_offset = static_cast<uint32_t>(offsetof(EntryCallState, host_frame));
  m.state_entry_mode_offset = static_cast<uint32_t>(offsetof(EntryCallState, entry_mode));
  return m;
}

uint64_t guest_return_stub_address() noexcept {
  return reinterpret_cast<uint64_t>(&cider_x86_64_guest_return_stub);
}

api::ExecStatus enter_guest(const api::EnterRequest& request,
                            GuestExit& out,
                            api::ExecError& error,
                            EntryMode mode) noexcept {
  out = GuestExit{};
  error = api::ExecError{};

  const auto fail = [&](api::ExecStatus status, uint64_t detail) noexcept {
    error.status = status;
    error.detail = detail;
    return status;
  };

  if (mode != EntryMode::call_frame && mode != EntryMode::process_start &&
      mode != EntryMode::thread_entry) {
    return fail(api::ExecStatus::invalid_argument, 7);
  }
  if (request.contract_version != api::kExecContractVersion) {
    return fail(api::ExecStatus::invalid_argument, 1);
  }
  if (request.arch_slice != api::ArchSlice::x86_64 &&
      request.arch_slice != api::ArchSlice::x86_64h) {
    return fail(api::ExecStatus::unsupported_slice, 2);
  }
  constexpr uint32_t kKnownEnterFlags = api::kEnterFlagPreserveCarry;
  if ((request.flags & ~kKnownEnterFlags) != 0) {
    return fail(api::ExecStatus::invalid_argument, 3);
  }
  if (request.entry_rip == 0) {
    return fail(api::ExecStatus::invalid_argument, 4);
  }
  if (request.stack_pointer == 0 || (request.stack_pointer & 0xFull) != 0) {
    return fail(api::ExecStatus::invalid_argument, 5);
  }
  // Leave room for the 24-byte guest entry frame below stack_pointer plus the
  // 128-byte guest red zone; reject obviously unusable low addresses.
  if (request.stack_pointer < kGuestFrameReserve + kHostRedZoneBytes + 64) {
    return fail(api::ExecStatus::invalid_argument, 6);
  }

  EntryCallState state{};
  state.entry_rip = request.entry_rip;
  state.stack_pointer = request.stack_pointer;
  state.status_flags = request.status_flags;
  state.args = request.args;
  state.entry_mode = static_cast<uint64_t>(mode);

  EntryCallState* const previous = cider_entry_active_state;
  cider_entry_active_state = &state;
  cider_x86_64_enter_asm(&state);
  cider_entry_active_state = previous;

  out.v0 = state.guest_rax;
  out.v1 = state.guest_rdx;
  out.status_flags = state.guest_rflags;
  out.guest_rsp = state.guest_rsp;
  out.carry = static_cast<uint8_t>(state.guest_rflags & 1u);
  return api::ExecStatus::ok;
}

}  // namespace cider::arch::x86_64::entry
#endif  // CIDER_ENTRY_OFFSETS_GENERATOR

namespace cider::arch::x86_64::entry {
#ifdef CIDER_ENTRY_OFFSETS_GENERATOR
namespace {

void emit_symbol(std::FILE* out, const char* name, int64_t value) {
  std::fprintf(out, ".equ %s, %lld\n", name, static_cast<long long>(value));
}

}  // namespace
#endif
}  // namespace cider::arch::x86_64::entry

#ifdef CIDER_ENTRY_OFFSETS_GENERATOR
int main(int argc, char** argv) {
  using namespace cider::arch::x86_64::entry;
  std::FILE* out = stdout;
  if (argc > 1) {
    out = std::fopen(argv[1], "w");
    if (out == nullptr) {
      std::fprintf(stderr, "cider_entry_offsets_gen: cannot open %s\n", argv[1]);
      return 1;
    }
  }
  std::fprintf(out, "// Generated from state.h by offsets.cpp; do not edit.\n");
  emit_symbol(out, "ENTRY_HOST_REDZONE", kHostRedZoneBytes);
  emit_symbol(out, "ENTRY_HOST_REDZONE_OFFSET",
              static_cast<uint64_t>(-static_cast<int64_t>(kHostRedZoneBytes)));
  emit_symbol(out, "ENTRY_FRAME_ALLOC",
              static_cast<uint64_t>(sizeof(HostEntryFrame) + 8));
  emit_symbol(out, "ENTRY_FRAME_ALLOC_OFFSET",
              static_cast<uint64_t>(-static_cast<int64_t>(sizeof(HostEntryFrame) + 8)));
  emit_symbol(out, "ENTRY_FRAME_TO_HOST_RSP",
              static_cast<uint64_t>(sizeof(HostEntryFrame) + 8 + kHostRedZoneBytes));
  emit_symbol(out, "ENTRY_FRAME_SIZE", sizeof(HostEntryFrame));
  emit_symbol(out, "ENTRY_FRAME_OFF_FXSAVE", offsetof(HostEntryFrame, fxsave));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_RSP", offsetof(HostEntryFrame, host_rsp));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_RFLAGS", offsetof(HostEntryFrame, host_rflags));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_RBX", offsetof(HostEntryFrame, host_rbx));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_RBP", offsetof(HostEntryFrame, host_rbp));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_R12", offsetof(HostEntryFrame, host_r12));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_R13", offsetof(HostEntryFrame, host_r13));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_R14", offsetof(HostEntryFrame, host_r14));
  emit_symbol(out, "ENTRY_FRAME_OFF_HOST_R15", offsetof(HostEntryFrame, host_r15));
  emit_symbol(out, "ENTRY_FRAME_OFF_STATE_PTR", offsetof(HostEntryFrame, state_ptr));

  emit_symbol(out, "ENTRY_STATE_SIZE", sizeof(EntryCallState));
  emit_symbol(out, "ENTRY_STATE_OFF_ENTRY_RIP", offsetof(EntryCallState, entry_rip));
  emit_symbol(out, "ENTRY_STATE_OFF_STACK_POINTER", offsetof(EntryCallState, stack_pointer));
  emit_symbol(out, "ENTRY_STATE_OFF_STATUS_FLAGS", offsetof(EntryCallState, status_flags));
  emit_symbol(out, "ENTRY_STATE_OFF_ARGS", offsetof(EntryCallState, args));
  for (int i = 0; i < 8; ++i) {
    char name[48];
    std::snprintf(name, sizeof(name), "ENTRY_STATE_OFF_ARG%d", i);
    emit_symbol(out, name, offsetof(EntryCallState, args) + sizeof(uint64_t) * static_cast<size_t>(i));
  }
  emit_symbol(out, "ENTRY_STATE_OFF_GUEST_RAX", offsetof(EntryCallState, guest_rax));
  emit_symbol(out, "ENTRY_STATE_OFF_GUEST_RDX", offsetof(EntryCallState, guest_rdx));
  emit_symbol(out, "ENTRY_STATE_OFF_GUEST_RFLAGS", offsetof(EntryCallState, guest_rflags));
  emit_symbol(out, "ENTRY_STATE_OFF_GUEST_RSP", offsetof(EntryCallState, guest_rsp));
  emit_symbol(out, "ENTRY_STATE_OFF_HOST_FRAME", offsetof(EntryCallState, host_frame));
  emit_symbol(out, "ENTRY_STATE_OFF_ENTRY_MODE", offsetof(EntryCallState, entry_mode));
  emit_symbol(out, "ENTRY_MODE_CALL_FRAME", static_cast<uint64_t>(EntryMode::call_frame));
  emit_symbol(out, "ENTRY_MODE_PROCESS_START", static_cast<uint64_t>(EntryMode::process_start));
  emit_symbol(out, "ENTRY_MODE_THREAD_ENTRY", static_cast<uint64_t>(EntryMode::thread_entry));

  emit_symbol(out, "ENTRY_GUEST_FRAME_RESERVE", kGuestFrameReserve);
  emit_symbol(out, "ENTRY_THREAD_ENTRY_FRAME_RESERVE", kThreadEntryFrameReserve);
  emit_symbol(out, "ENTRY_GUEST_RET_SLOT_OFFSET", kGuestReturnSlotOffset);
  emit_symbol(out, "ENTRY_GUEST_ARG6_SLOT_OFFSET", kGuestArg6SlotOffset);
  emit_symbol(out, "ENTRY_GUEST_ARG7_SLOT_OFFSET", kGuestArg7SlotOffset);
  emit_symbol(out, "ENTRY_GUEST_STATUS_FLAGS_MASK", kGuestStatusFlagsMask);

  if (argc > 1) {
    std::fclose(out);
  }
  return 0;
}
#endif
