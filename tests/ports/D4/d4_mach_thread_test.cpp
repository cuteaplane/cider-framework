// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4(mach+thread-startup) unit tests.
//
// Covers Mach VM trap semantics (kern_return_t without CF, 4 KiB alignment,
// guest address write-back, protection changes, rollback on bad pointers),
// Mach port lifecycle (allocate/construct/deallocate/mod_refs/insert_right/
// destruct/destroy), Mach direct message traps and MIG boundaries
// (31/32/47, 7th/8th args, invalid ports, too-small receive buffers, complex
// descriptors, MIG 4800/4801/4802/4811 and host/task info), and D4's thread
// BSD traps (thread_selfid, workq stubs, bsdthread_ctl, ulock wait/wake/wait2
// value mismatch, futex wake, timeout, ULF_NO_ERRNO and error mapping).

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "api/trap.h"
#include "api/vm.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/mach_startup/mach_ports.h"
#include "bridge/darwin/mach_startup/mach_startup.h"
#include "bridge/darwin/mach_startup/mach_types.h"
#include "bridge/darwin/thread_startup/thread_startup.h"
#include "host/linux/vm/layout.h"

namespace {

using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::api::RegionState;
using cider::api::Reservation;
using cider::api::ReserveRequest;
using cider::api::SparseRegion;
using cider::api::TrapAction;
using cider::api::TrapClass;
using cider::api::TrapRequest;
using cider::api::TrapResult;
using cider::api::VmError;
using cider::api::VmStatus;
using cider::bridge::darwin::BridgeDispatchResult;
using cider::bridge::darwin::BridgeDispatchStatus;
using cider::bridge::darwin::GuestMemoryView;
using cider::bridge::darwin::darwin_syscall;
using cider::bridge::darwin::make_guest_memory_view;
using cider::host::linuxvm::GuestMemory;
using namespace cider::bridge::darwin::mach_startup;
using namespace cider::bridge::darwin::thread_startup;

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

#define CHECK_EQ_U64(actual, expected)                                       \
  do {                                                                       \
    ++g_checks;                                                              \
    const uint64_t _a = static_cast<uint64_t>(actual);                       \
    const uint64_t _e = static_cast<uint64_t>(expected);                     \
    if (_a != _e) {                                                          \
      std::fprintf(stderr,                                                   \
                   "FAIL %s:%d: %s == %s (got=%llu/0x%llx want=%llu/0x%llx)\n",\
                   __FILE__, __LINE__, #actual, #expected,                   \
                   static_cast<unsigned long long>(_a),                      \
                   static_cast<unsigned long long>(_a),                      \
                   static_cast<unsigned long long>(_e),                      \
                   static_cast<unsigned long long>(_e));                     \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

#define CHECK_EQ_I64(actual, expected)                                       \
  do {                                                                       \
    ++g_checks;                                                              \
    const int64_t _a = static_cast<int64_t>(actual);                         \
    const int64_t _e = static_cast<int64_t>(expected);                       \
    if (_a != _e) {                                                          \
      std::fprintf(stderr,                                                   \
                   "FAIL %s:%d: %s == %s (got=%lld want=%lld)\n", __FILE__,  \
                   __LINE__, #actual, #expected, static_cast<long long>(_a), \
                   static_cast<long long>(_e));                              \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

constexpr uint64_t kPage = 4096;

void put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

void put64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

uint32_t rd32(const uint8_t* p) {
  uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

int32_t rd_i32(const uint8_t* p) {
  int32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

uint64_t rd64(const uint8_t* p) {
  uint64_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

struct Fixture {
  static constexpr uint64_t kScratchBase = 0x100000000ull;  // 4 GiB
  static constexpr uint64_t kScratchSize = 4ull * 1024 * 1024;
  static constexpr uint32_t kTaskPort = 0x103;
  static constexpr uint32_t kHostPort = 0x203;
  static constexpr uint32_t kThreadPort = 0x303;
  static constexpr uint32_t kReplyPort = 0x403;

  GuestMemory memory;
  GuestMemoryView memory_view{};
  uint64_t bump = 0;
  uint64_t next_hint = 0x200000000ull;  // 8 GiB
  std::unique_ptr<MachStartup> mach;
  std::unique_ptr<ThreadStartup> thread;

  bool init() {
    ReserveRequest request{};
    request.flags = cider::api::kReserveFlagFixedNoreplace |
                    cider::api::kReserveFlagAnonymous |
                    cider::api::kReserveFlagZeroFill;
    request.protection = MemoryProtection::read | MemoryProtection::write;
    request.alignment = static_cast<uint32_t>(kPage);
    request.range = GuestRange{kScratchBase, kScratchBase + kScratchSize};
    Reservation reservation{};
    VmError error{};
    if (memory.reserve_exact(request, reservation, error) != VmStatus::ok) {
      std::fprintf(stderr, "FAIL: scratch reserve failed status=%d\n",
                   static_cast<int>(error.status));
      return false;
    }
    memory_view = make_guest_memory_view(memory);

    MachStartupConfig config{};
    config.task_self_port = kTaskPort;
    config.host_self_port = kHostPort;
    config.thread_self_port = kThreadPort;
    config.reply_port = kReplyPort;
    config.guest_address_space_end = uint64_t{1} << 47;
    config.mmap_min_address = 0x10000;
    config.mmap_hint = next_hint;
    config.ncpu = 8;
    config.memsize = 16ull << 30;
    config.pid = 4242;
    mach = std::make_unique<MachStartup>(memory_view, config);

    ThreadStartupConfig tconfig{};
    tconfig.memory = memory_view;
    tconfig.ncpu = 4;
    thread = std::make_unique<ThreadStartup>(tconfig);
    return true;
  }

  uint64_t alloc_scratch(size_t size, size_t alignment = 16) {
    const uint64_t mask = alignment - 1;
    bump = (bump + mask) & ~mask;
    const uint64_t addr = kScratchBase + bump;
    bump += size;
    CHECK(bump <= kScratchSize);
    return addr;
  }

  bool write_guest(uint64_t addr, const void* data, size_t len) {
    VmError error{};
    return memory.copy_out(addr, data, len, error) == VmStatus::ok;
  }

  bool read_guest(uint64_t addr, void* out, size_t len) {
    VmError error{};
    return memory.copy_in(out, addr, len, error) == VmStatus::ok;
  }

  bool write_u32(uint64_t addr, uint32_t v) { return write_guest(addr, &v, 4); }
  bool write_u64(uint64_t addr, uint64_t v) { return write_guest(addr, &v, 8); }

  bool read_u32(uint64_t addr, uint32_t& v) { return read_guest(addr, &v, 4); }
  bool read_u64(uint64_t addr, uint64_t& v) { return read_guest(addr, &v, 8); }

  BridgeDispatchResult mach_trap(uint32_t call,
                                 std::initializer_list<uint64_t> args) {
    TrapRequest request{};
    request.contract_version = cider::api::kTrapContractVersion;
    request.trap_class = TrapClass::mach;
    request.call_number = call;
    request.raw_call_number = darwin_syscall(cider::api::kSyscallClassMach, call);
    uint8_t mask = 0;
    uint32_t i = 0;
    for (uint64_t arg : args) {
      if (i < TrapRequest::kMaxArgs) {
        request.args[i] = arg;
        mask |= static_cast<uint8_t>(1u << i);
      }
      ++i;
    }
    request.valid_arg_mask = mask;
    return mach->dispatch(request);
  }

  BridgeDispatchResult bsd_trap(uint32_t call,
                                std::initializer_list<uint64_t> args) {
    TrapRequest request{};
    request.contract_version = cider::api::kTrapContractVersion;
    request.trap_class = TrapClass::bsd;
    request.call_number = call;
    request.raw_call_number = darwin_syscall(cider::api::kSyscallClassBsd, call);
    uint8_t mask = 0;
    uint32_t i = 0;
    for (uint64_t arg : args) {
      if (i < TrapRequest::kMaxArgs) {
        request.args[i] = arg;
        mask |= static_cast<uint8_t>(1u << i);
      }
      ++i;
    }
    request.valid_arg_mask = mask;
    return thread->dispatch(request);
  }

  BridgeDispatchResult bsd_trap_masked(uint32_t call, uint8_t mask,
                                       const uint64_t* args) {
    TrapRequest request{};
    request.contract_version = cider::api::kTrapContractVersion;
    request.trap_class = TrapClass::bsd;
    request.call_number = call;
    request.raw_call_number = darwin_syscall(cider::api::kSyscallClassBsd, call);
    request.valid_arg_mask = mask;
    for (uint32_t i = 0; i < TrapRequest::kMaxArgs; ++i) {
      request.args[i] = args[i];
    }
    return thread->dispatch(request);
  }
};

// Allocates a fresh 1024-byte zeroed scratch block for a message buffer.
uint64_t scratch_msg_buffer(Fixture& f) {
  const uint64_t addr = f.alloc_scratch(1024, 16);
  std::vector<uint8_t> zero(1024, 0);
  f.write_guest(addr, zero.data(), zero.size());
  return addr;
}

struct GuestMsg {
  uint64_t addr = 0;
  uint32_t size = 0;
};

// Builds a simple MIG request: 24-byte header, 8-byte NDR, inline args.
GuestMsg build_mig_msg(Fixture& f, uint32_t id, uint32_t remote, uint32_t local,
                       const std::vector<uint8_t>& inline_args) {
  const uint64_t addr = scratch_msg_buffer(f);
  const uint32_t size = static_cast<uint32_t>(24 + 8 + inline_args.size());
  std::vector<uint8_t> buf(size, 0);
  put32(buf, 0, kMachMsgTypeCopySend);  // bits
  put32(buf, 4, size);
  put32(buf, 8, remote);
  put32(buf, 12, local);
  put32(buf, 16, 0);
  put32(buf, 20, id);
  buf[28] = 1;  // MIG NDR {0,0,0,0,1,0,0,0}
  if (!inline_args.empty()) {
    std::memcpy(buf.data() + 32, inline_args.data(), inline_args.size());
  }
  CHECK(f.write_guest(addr, buf.data(), buf.size()));
  return GuestMsg{addr, size};
}

void write_guest_msg_bytes(Fixture& f, uint64_t addr,
                           const std::vector<uint8_t>& bytes) {
  CHECK(f.write_guest(addr, bytes.data(), bytes.size()));
}

void read_reply(Fixture& f, uint64_t addr, uint32_t& out_id, uint32_t& out_size,
                int32_t& out_ret, std::vector<uint8_t>& out_payload) {
  std::vector<uint8_t> buf(1024, 0);
  CHECK(f.read_guest(addr, buf.data(), buf.size()));
  out_size = rd32(buf.data() + 4);
  out_id = rd32(buf.data() + 20);
  out_ret = (out_size >= 36) ? rd_i32(buf.data() + 32) : 0;
  out_payload.clear();
  if (out_size > 36) {
    out_payload.assign(buf.begin() + 36, buf.begin() + out_size);
  }
}

struct MigResult {
  uint64_t mach_return = 0;
  uint32_t reply_id = 0;
  uint32_t reply_size = 0;
  int32_t ret = 0;
  std::vector<uint8_t> payload;
};

MigResult send_mig_trap31(Fixture& f, uint32_t id, uint32_t remote,
                          const std::vector<uint8_t>& inline_args,
                          uint32_t rcv_size = 1024,
                          uint64_t extra_options = 0,
                          uint64_t notify_arg = 0) {
  const GuestMsg msg = build_mig_msg(f, id, remote, Fixture::kReplyPort,
                                     inline_args);
  const auto result = f.mach_trap(
      31, {msg.addr, kMachSendMsg | kMachRcvMsg | extra_options, msg.size,
           rcv_size, Fixture::kReplyPort, 0, notify_arg});
  MigResult out{};
  out.mach_return = result.trap.v0;
  if (out.mach_return == 0 && rcv_size >= 44) {
    read_reply(f, msg.addr, out.reply_id, out.reply_size, out.ret, out.payload);
  }
  return out;
}

uint64_t alloc_port(Fixture& f, uint32_t right) {
  const uint64_t ptr = f.alloc_scratch(8, 8);
  f.write_u32(ptr, 0);
  const auto r =
      f.mach_trap(kTrapMachPortAllocate, {Fixture::kTaskPort, right, ptr});
  if (r.trap.v0 != kKernSuccess) return 0;
  uint32_t name = 0;
  if (!f.read_u32(ptr, name)) return 0;
  return name;
}

// ---------------------------------------------------------------------------
// Mach VM tests
// ---------------------------------------------------------------------------

void test_mach_vm_allocate_writeback_and_alignment(Fixture& f) {
  const uint64_t addr_ptr = f.alloc_scratch(8, 8);
  f.write_u64(addr_ptr, 0);
  // Misaligned size rounds up to 4 KiB pages; ANYWHERE flag.
  const auto res = f.mach_trap(
      kTrapMachVmAllocate,
      {Fixture::kTaskPort, addr_ptr, 3 * kPage + 123, kVmFlagsAnywhere});
  CHECK_EQ_U64(res.trap.carry, 0);
  CHECK_EQ_U64(res.trap.v0, kKernSuccess);
  CHECK_EQ_U64(res.trap.errno_value, 0);
  uint64_t out_addr = 0;
  CHECK(f.read_u64(addr_ptr, out_addr));
  CHECK(out_addr != 0);
  CHECK_EQ_U64(out_addr & (kPage - 1), 0);
  CHECK_EQ_U64(out_addr, res.detail);

  SparseRegion region{};
  CHECK(f.memory.find_region(out_addr, region));
  CHECK(region.state == RegionState::mapped);
  CHECK_EQ_U64(region.range.start, out_addr);
  CHECK_EQ_U64(region.range.end, out_addr + 4 * kPage);
  CHECK(cider::api::has_protection(region.protection, MemoryProtection::read));
  CHECK(cider::api::has_protection(region.protection, MemoryProtection::write));
  CHECK(!cider::api::has_protection(region.protection,
                                    MemoryProtection::execute));

  // Data round-trip through A4 memory.
  std::vector<uint8_t> pattern(200);
  for (size_t i = 0; i < pattern.size(); ++i) {
    pattern[i] = static_cast<uint8_t>(i * 7 + 3);
  }
  VmError error{};
  CHECK(f.memory.copy_out(out_addr + 55, pattern.data(), pattern.size(),
                          error) == VmStatus::ok);
  std::vector<uint8_t> readback(pattern.size(), 0);
  CHECK(f.memory.copy_in(readback.data(), out_addr + 55, readback.size(),
                         error) == VmStatus::ok);
  CHECK(readback == pattern);

  // Deallocate and verify idempotence (second call succeeds, no mapping).
  const auto dealloc = f.mach_trap(
      kTrapMachVmDeallocate, {Fixture::kTaskPort, out_addr, 4 * kPage});
  CHECK_EQ_U64(dealloc.trap.v0, kKernSuccess);
  CHECK_EQ_U64(dealloc.trap.carry, 0);
  CHECK(!f.memory.find_region(out_addr, region));
  const auto dealloc2 = f.mach_trap(
      kTrapMachVmDeallocate, {Fixture::kTaskPort, out_addr, 4 * kPage});
  CHECK_EQ_U64(dealloc2.trap.v0, kKernSuccess);
  CHECK_EQ_U64(dealloc2.trap.carry, 0);

  // Fixed placement write-back and conflict.
  const uint64_t fixed = out_addr + 0x100000;  // 1 MiB past prior allocation
  f.write_u64(addr_ptr, fixed);
  const auto fixed_res = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, addr_ptr, 2 * kPage, 0});
  CHECK_EQ_U64(fixed_res.trap.v0, kKernSuccess);
  CHECK_EQ_U64(fixed_res.trap.carry, 0);
  uint64_t got_fixed = 0;
  CHECK(f.read_u64(addr_ptr, got_fixed));
  CHECK_EQ_U64(got_fixed, fixed);
  CHECK(f.memory.find_region(fixed, region));
  CHECK_EQ_U64(region.range.end, fixed + 2 * kPage);
  const auto conflict = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, addr_ptr, kPage, 0});
  CHECK_EQ_U64(conflict.trap.v0, kKernNoSpace);
  CHECK_EQ_U64(conflict.trap.carry, 0);
  (void)f.mach_trap(kTrapMachVmDeallocate,
                    {Fixture::kTaskPort, fixed, 2 * kPage});

  // Misaligned fixed address is rejected with KERN_INVALID_ADDRESS and the
  // out pointer is not modified.
  f.write_u64(addr_ptr, fixed + 123);
  const auto misaligned = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, addr_ptr, kPage, 0});
  CHECK_EQ_U64(misaligned.trap.v0, kKernInvalidAddress);
  CHECK_EQ_U64(misaligned.trap.carry, 0);
  uint64_t unchanged = 0;
  CHECK(f.read_u64(addr_ptr, unchanged));
  CHECK_EQ_U64(unchanged, fixed + 123);

  // Zero size is invalid; zero address fixed allocation is invalid.
  const auto zero_size = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, addr_ptr, 0, 0});
  CHECK_EQ_U64(zero_size.trap.v0, kKernInvalidArgument);
  CHECK_EQ_U64(zero_size.trap.carry, 0);
  f.write_u64(addr_ptr, 0);
  const auto zero_addr = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, addr_ptr, kPage, 0});
  CHECK_EQ_U64(zero_addr.trap.v0, kKernInvalidAddress);
  CHECK_EQ_U64(zero_addr.trap.carry, 0);

  // Invalid in/out pointer (null or unmapped) -> KERN_INVALID_ADDRESS.
  const auto null_ptr = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, 0, kPage, kVmFlagsAnywhere});
  CHECK_EQ_U64(null_ptr.trap.v0, kKernInvalidAddress);
  CHECK_EQ_U64(null_ptr.trap.carry, 0);
  const uint64_t bad_ptr = Fixture::kScratchBase + Fixture::kScratchSize;
  const auto bad_out = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, bad_ptr, kPage, kVmFlagsAnywhere});
  CHECK_EQ_U64(bad_out.trap.v0, kKernInvalidAddress);
  CHECK_EQ_U64(bad_out.trap.carry, 0);

  // Non-self task port is rejected without allocating.
  const uint64_t other_port = alloc_port(f, kMachPortRightReceive);
  CHECK(other_port != 0);
  f.write_u64(addr_ptr, 0);
  const auto bad_task = f.mach_trap(
      kTrapMachVmAllocate,
      {other_port, addr_ptr, kPage, kVmFlagsAnywhere});
  CHECK_EQ_U64(bad_task.trap.v0, kKernInvalidTask);
  CHECK_EQ_U64(bad_task.trap.carry, 0);
  CHECK_EQ_U64(bad_task.trap.errno_value, 0);
  const auto bad_task_dealloc =
      f.mach_trap(kTrapMachVmDeallocate, {other_port, fixed, kPage});
  CHECK_EQ_U64(bad_task_dealloc.trap.v0, kKernInvalidTask);
  CHECK_EQ_U64(bad_task_dealloc.trap.carry, 0);

  // Read-only output pointer: preflight rejects and no mapping is created.
  const uint64_t ro_page = f.alloc_scratch(kPage, kPage);
  VmError ro_error{};
  CHECK(f.memory.protect(GuestRange{ro_page, ro_page + kPage},
                         MemoryProtection::read, ro_error) == VmStatus::ok);
  const auto ro_out = f.mach_trap(
      kTrapMachVmAllocate,
      {Fixture::kTaskPort, ro_page, kPage, kVmFlagsAnywhere});
  CHECK_EQ_U64(ro_out.trap.v0, kKernInvalidAddress);
  CHECK_EQ_U64(ro_out.trap.carry, 0);
  CHECK(f.memory.protect(GuestRange{ro_page, ro_page + kPage},
                         MemoryProtection::read | MemoryProtection::write,
                         ro_error) == VmStatus::ok);

  // Out-of-space range beyond guest address space -> KERN_NO_SPACE.
  const uint64_t near_end = (uint64_t{1} << 47) - kPage;
  f.write_u64(addr_ptr, near_end);
  const auto no_space = f.mach_trap(
      kTrapMachVmAllocate, {Fixture::kTaskPort, addr_ptr, 2 * kPage, 0});
  CHECK_EQ_U64(no_space.trap.v0, kKernNoSpace);
  CHECK_EQ_U64(no_space.trap.carry, 0);
}

void test_mach_vm_protect(Fixture& f) {
  const uint64_t addr_ptr = f.alloc_scratch(8, 8);
  f.write_u64(addr_ptr, 0);
  const auto alloc = f.mach_trap(
      kTrapMachVmAllocate,
      {Fixture::kTaskPort, addr_ptr, 2 * kPage, kVmFlagsAnywhere});
  CHECK_EQ_U64(alloc.trap.v0, kKernSuccess);
  uint64_t base = 0;
  CHECK(f.read_u64(addr_ptr, base));
  CHECK(base != 0);

  std::vector<uint8_t> data(kPage, 0x5A);
  VmError error{};
  CHECK(f.memory.copy_out(base, data.data(), data.size(), error) == VmStatus::ok);

  // RW -> R: write fails, read still succeeds.
  const auto to_read = f.mach_trap(
      kTrapMachVmProtect,
      {Fixture::kTaskPort, base, 2 * kPage, 0, kVmProtRead});
  CHECK_EQ_U64(to_read.trap.v0, kKernSuccess);
  CHECK_EQ_U64(to_read.trap.carry, 0);
  SparseRegion region{};
  CHECK(f.memory.find_region(base, region));
  CHECK(region.protection == MemoryProtection::read);
  CHECK(f.memory.copy_out(base, data.data(), 16, error) ==
        VmStatus::permission_denied);
  std::vector<uint8_t> readback(kPage, 0);
  CHECK(f.memory.copy_in(readback.data(), base, readback.size(), error) ==
        VmStatus::ok);
  CHECK(readback == data);

  // R -> NONE: both reads and writes fail.
  const auto to_none = f.mach_trap(
      kTrapMachVmProtect,
      {Fixture::kTaskPort, base, 2 * kPage, 0, kVmProtNone});
  CHECK_EQ_U64(to_none.trap.v0, kKernSuccess);
  CHECK(f.memory.copy_in(readback.data(), base, 16, error) ==
        VmStatus::permission_denied);
  CHECK(f.memory.copy_out(base, data.data(), 16, error) ==
        VmStatus::permission_denied);

  // NONE -> RWX.
  const auto to_rwx = f.mach_trap(
      kTrapMachVmProtect,
      {Fixture::kTaskPort, base, 2 * kPage, 0, kVmProtAll});
  CHECK_EQ_U64(to_rwx.trap.v0, kKernSuccess);
  CHECK(f.memory.find_region(base, region));
  CHECK(region.protection == (MemoryProtection::read |
                              MemoryProtection::write |
                              MemoryProtection::execute));
  CHECK(f.memory.copy_out(base, data.data(), data.size(), error) == VmStatus::ok);
  CHECK(f.memory.copy_in(readback.data(), base, readback.size(), error) ==
        VmStatus::ok);
  CHECK(readback == data);

  // Subrange protect splits the sparse region.
  const auto sub = f.mach_trap(
      kTrapMachVmProtect,
      {Fixture::kTaskPort, base + kPage, kPage, 0, kVmProtRead});
  CHECK_EQ_U64(sub.trap.v0, kKernSuccess);
  CHECK(f.memory.find_region(base, region));
  CHECK(region.protection == (MemoryProtection::read |
                              MemoryProtection::write |
                              MemoryProtection::execute));
  CHECK(f.memory.find_region(base + kPage, region));
  CHECK(region.protection == MemoryProtection::read);
  CHECK(f.memory.copy_out(base + kPage, data.data(), 16, error) ==
        VmStatus::permission_denied);
  CHECK(f.memory.copy_out(base, data.data(), 16, error) == VmStatus::ok);

  // set_maximum-only succeeds without changing current protection.
  const auto set_max = f.mach_trap(
      kTrapMachVmProtect,
      {Fixture::kTaskPort, base, kPage, 1, kVmProtRead});
  CHECK_EQ_U64(set_max.trap.v0, kKernSuccess);
  CHECK(f.memory.find_region(base, region));
  CHECK(region.protection == (MemoryProtection::read |
                              MemoryProtection::write |
                              MemoryProtection::execute));

  // Invalid protection bits and unmapped range.
  const auto bad_prot = f.mach_trap(
      kTrapMachVmProtect,
      {Fixture::kTaskPort, base, kPage, 0, 0x10});
  CHECK_EQ_U64(bad_prot.trap.v0, kKernInvalidArgument);
  CHECK_EQ_U64(bad_prot.trap.carry, 0);
  const auto unmapped = f.mach_trap(
      kTrapMachVmProtect,
      {Fixture::kTaskPort, 0x10000000ull, kPage, 0, kVmProtRead});
  CHECK_EQ_U64(unmapped.trap.v0, kKernInvalidAddress);
  CHECK_EQ_U64(unmapped.trap.carry, 0);

  const auto dealloc = f.mach_trap(
      kTrapMachVmDeallocate, {Fixture::kTaskPort, base, 2 * kPage});
  CHECK_EQ_U64(dealloc.trap.v0, kKernSuccess);
}

void test_mach_vm_map_trap(Fixture& f) {
  const uint64_t addr_ptr = f.alloc_scratch(8, 8);
  const uint64_t fixed = 0x210000000ull;  // well above test hints
  // Make sure the chosen fixed location is unused in this process.
  SparseRegion probe{};
  CHECK(!f.memory.find_region(fixed, probe));
  f.write_u64(addr_ptr, fixed);
  const auto map_rx = f.mach_trap(
      kTrapMachVmMap,
      {Fixture::kTaskPort, addr_ptr, 2 * kPage, 0, 0, kVmProtRead | kVmProtExecute});
  CHECK_EQ_U64(map_rx.trap.v0, kKernSuccess);
  CHECK_EQ_U64(map_rx.trap.carry, 0);
  uint64_t got = 0;
  CHECK(f.read_u64(addr_ptr, got));
  CHECK_EQ_U64(got, fixed);
  SparseRegion region{};
  CHECK(f.memory.find_region(fixed, region));
  CHECK(region.protection == (MemoryProtection::read | MemoryProtection::execute));
  // RX mapping is not writable.
  VmError error{};
  uint8_t byte = 0x11;
  CHECK(f.memory.copy_out(fixed, &byte, 1, error) == VmStatus::permission_denied);
  std::vector<uint8_t> zero(2 * kPage, 0);
  std::vector<uint8_t> readback(2 * kPage, 0);
  CHECK(f.memory.copy_in(readback.data(), fixed, readback.size(), error) ==
        VmStatus::ok);
  CHECK(readback == zero);
  (void)f.mach_trap(kTrapMachVmDeallocate,
                    {Fixture::kTaskPort, fixed, 2 * kPage});

  // VM_FLAGS_OVERWRITE (0x4000) replaces an existing fixed mapping; the same
  // call without the flag reports KERN_NO_SPACE and preserves the old mapping.
  {
    const uint64_t ov_addr = fixed + 0x100000;
    CHECK(!f.memory.find_region(ov_addr, probe));
    f.write_u64(addr_ptr, ov_addr);
    const auto init_map = f.mach_trap(
        kTrapMachVmMap,
        {Fixture::kTaskPort, addr_ptr, 2 * kPage, 0, 0,
         kVmProtRead | kVmProtWrite});
    CHECK_EQ_U64(init_map.trap.v0, kKernSuccess);
    std::vector<uint8_t> pattern(64, 0xA5);
    CHECK(f.write_guest(ov_addr, pattern.data(), pattern.size()));
    const auto conflict = f.mach_trap(
        kTrapMachVmMap,
        {Fixture::kTaskPort, addr_ptr, 2 * kPage, 0, 0, kVmProtRead});
    CHECK_EQ_U64(conflict.trap.v0, kKernNoSpace);
    CHECK_EQ_U64(conflict.trap.carry, 0);
    CHECK(f.memory.find_region(ov_addr, region));
    CHECK(region.protection ==
          (MemoryProtection::read | MemoryProtection::write));
    std::vector<uint8_t> before(64, 0);
    CHECK(f.read_guest(ov_addr, before.data(), before.size()));
    CHECK(before == pattern);

    const auto overwrite = f.mach_trap(
        kTrapMachVmMap,
        {Fixture::kTaskPort, addr_ptr, 2 * kPage, 0, kVmFlagsOverwrite,
         kVmProtRead});
    CHECK_EQ_U64(overwrite.trap.v0, kKernSuccess);
    CHECK_EQ_U64(overwrite.trap.carry, 0);
    CHECK(f.memory.find_region(ov_addr, region));
    CHECK(region.protection == MemoryProtection::read);
    std::vector<uint8_t> zeroed(2 * kPage, 0xEE);
    CHECK(f.read_guest(ov_addr, zeroed.data(), zeroed.size()));
    CHECK(zeroed == std::vector<uint8_t>(2 * kPage, 0));
    uint8_t byte = 0x11;
    CHECK(f.memory.copy_out(ov_addr, &byte, 1, error) ==
          VmStatus::permission_denied);
    (void)f.mach_trap(kTrapMachVmDeallocate,
                      {Fixture::kTaskPort, ov_addr, 2 * kPage});
  }

  // ANYWHERE with 16 KiB mask alignment must return an aligned address.
  f.write_u64(addr_ptr, 0);
  const auto map_any = f.mach_trap(
      kTrapMachVmMap,
      {Fixture::kTaskPort, addr_ptr, 3 * kPage, 0x3FFF, kVmFlagsAnywhere,
       kVmProtRead | kVmProtWrite});
  CHECK_EQ_U64(map_any.trap.v0, kKernSuccess);
  CHECK_EQ_U64(map_any.trap.carry, 0);
  CHECK(f.read_u64(addr_ptr, got));
  CHECK_EQ_U64(got & 0x3FFF, 0);
  CHECK(f.memory.find_region(got, region));
  CHECK_EQ_U64(region.range.end, got + 3 * kPage);
  (void)f.mach_trap(kTrapMachVmDeallocate,
                    {Fixture::kTaskPort, got, 3 * kPage});

  // Invalid protection bits are rejected before mapping.
  f.write_u64(addr_ptr, fixed);
  const auto bad_prot = f.mach_trap(
      kTrapMachVmMap,
      {Fixture::kTaskPort, addr_ptr, kPage, 0, 0, 0x8});
  CHECK_EQ_U64(bad_prot.trap.v0, kKernInvalidArgument);
  CHECK_EQ_U64(bad_prot.trap.carry, 0);
  CHECK(!f.memory.find_region(fixed, region));

  // Size overflowing the guest end is rejected.
  const uint64_t near_end_ptr = f.alloc_scratch(8, 8);
  f.write_u64(near_end_ptr, (uint64_t{1} << 47) - kPage);
  const auto out_of_space = f.mach_trap(
      kTrapMachVmMap,
      {Fixture::kTaskPort, near_end_ptr, 2 * kPage, 0, 0,
       kVmProtRead | kVmProtWrite});
  CHECK_EQ_U64(out_of_space.trap.v0, kKernNoSpace);
  CHECK_EQ_U64(out_of_space.trap.carry, 0);
}

// ---------------------------------------------------------------------------
// Mach port lifecycle tests
// ---------------------------------------------------------------------------

void test_port_lifecycle(Fixture& f) {
  const size_t initial_ports = f.mach->ports().size();

  // Allocate receive port and inspect its record.
  const uint64_t name_ptr = f.alloc_scratch(8, 8);
  f.write_u32(name_ptr, 0);
  const auto alloc = f.mach_trap(
      kTrapMachPortAllocate,
      {Fixture::kTaskPort, kMachPortRightReceive, name_ptr});
  CHECK_EQ_U64(alloc.trap.v0, kKernSuccess);
  CHECK_EQ_U64(alloc.trap.carry, 0);
  uint32_t port = 0;
  CHECK(f.read_u32(name_ptr, port));
  CHECK(port != 0);
  PortRecord rec{};
  CHECK(f.mach->ports().find(port, rec));
  CHECK(rec.receive);
  CHECK_EQ_U64(rec.send_rights, 0);
  CHECK_EQ_U64(rec.send_once, 0);
  CHECK(rec.kind == PortKind::normal);

  // Invalid right values and invalid out pointers.
  const size_t before_bad_alloc = f.mach->ports().size();
  for (uint32_t bad_right : {0u, 2u, 5u, 9u}) {
    const auto r = f.mach_trap(
        kTrapMachPortAllocate, {Fixture::kTaskPort, bad_right, name_ptr});
    CHECK_EQ_U64(r.trap.v0, kKernInvalidArgument);
    CHECK_EQ_U64(r.trap.carry, 0);
  }
  CHECK_EQ_U64(f.mach->ports().size(), before_bad_alloc);
  const auto bad_name_ptr = f.mach_trap(
      kTrapMachPortAllocate,
      {Fixture::kTaskPort, kMachPortRightReceive, 0});
  CHECK_EQ_U64(bad_name_ptr.trap.v0, kKernInvalidAddress);
  CHECK_EQ_U64(bad_name_ptr.trap.carry, 0);
  CHECK_EQ_U64(f.mach->ports().size(), before_bad_alloc);

  // Invalid target task on every port trap.
  const auto bad_target =
      f.mach_trap(kTrapMachPortDeallocate, {0x999, port});
  CHECK_EQ_U64(bad_target.trap.v0, kKernInvalidTask);
  CHECK_EQ_U64(bad_target.trap.carry, 0);

  // MAKE_SEND and COPY_SEND on the same name.
  const auto make_send = f.mach_trap(
      kTrapMachPortInsertRight,
      {Fixture::kTaskPort, port, port, kMachMsgTypeMakeSend});
  CHECK_EQ_U64(make_send.trap.v0, kKernSuccess);
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_rights, 1);
  const auto copy_send = f.mach_trap(
      kTrapMachPortInsertRight,
      {Fixture::kTaskPort, port, port, kMachMsgTypeCopySend});
  CHECK_EQ_U64(copy_send.trap.v0, kKernSuccess);
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_rights, 2);
  const auto bad_insert = f.mach_trap(
      kTrapMachPortInsertRight,
      {Fixture::kTaskPort, port, port, kMachMsgTypeMakeSendOnce});
  CHECK_EQ_U64(bad_insert.trap.v0, kKernSuccess);
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_once, 1);

  // Missing/wrong right validation for insert_right.
  const uint32_t ro_port = static_cast<uint32_t>(alloc_port(f, kMachPortRightReceive));
  CHECK(ro_port != 0);
  const auto copy_missing_send = f.mach_trap(
      kTrapMachPortInsertRight,
      {Fixture::kTaskPort, ro_port, ro_port, kMachMsgTypeCopySend});
  CHECK_EQ_U64(copy_missing_send.trap.v0, kKernInvalidRight);
  const auto name_mismatch = f.mach_trap(
      kTrapMachPortInsertRight,
      {Fixture::kTaskPort, ro_port, port, kMachMsgTypeMakeSend});
  CHECK_EQ_U64(name_mismatch.trap.v0, kKernInvalidArgument);
  const auto missing_poly = f.mach_trap(
      kTrapMachPortInsertRight,
      {Fixture::kTaskPort, ro_port, 0x7777, kMachMsgTypeMakeSend});
  CHECK_EQ_U64(missing_poly.trap.v0, kKernInvalidName);
  const auto bad_disp = f.mach_trap(
      kTrapMachPortInsertRight,
      {Fixture::kTaskPort, ro_port, ro_port, 0x77});
  CHECK_EQ_U64(bad_disp.trap.v0, kKernInvalidArgument);

  // mod_refs: +3, -2, underflow, invalid right, dead/null behavior.
  const auto mod_up = f.mach_trap(
      kTrapMachPortModRefs,
      {Fixture::kTaskPort, port, kMachPortRightSend,
       static_cast<uint64_t>(static_cast<int64_t>(3))});
  CHECK_EQ_U64(mod_up.trap.v0, kKernSuccess);
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_rights, 5);
  const auto mod_down = f.mach_trap(
      kTrapMachPortModRefs,
      {Fixture::kTaskPort, port, kMachPortRightSend,
       static_cast<uint64_t>(static_cast<int64_t>(-2))});
  CHECK_EQ_U64(mod_down.trap.v0, kKernSuccess);
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_rights, 3);
  const auto mod_underflow = f.mach_trap(
      kTrapMachPortModRefs,
      {Fixture::kTaskPort, port, kMachPortRightSend,
       static_cast<uint64_t>(static_cast<int64_t>(-99))});
  CHECK_EQ_U64(mod_underflow.trap.v0, kKernInvalidValue);
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_rights, 3);
  const auto mod_bad_right = f.mach_trap(
      kTrapMachPortModRefs, {Fixture::kTaskPort, port, 5, 1});
  CHECK_EQ_U64(mod_bad_right.trap.v0, kKernInvalidValue);
  const auto mod_missing = f.mach_trap(
      kTrapMachPortModRefs, {Fixture::kTaskPort, 0x7777, 0, 1});
  CHECK_EQ_U64(mod_missing.trap.v0, kKernInvalidName);
  const auto mod_null = f.mach_trap(
      kTrapMachPortModRefs, {Fixture::kTaskPort, 0, kMachPortRightSend, 1});
  CHECK_EQ_U64(mod_null.trap.v0, kKernSuccess);

  // get_refs through public table.
  uint32_t refs = 0;
  CHECK_EQ_U64(f.mach->ports().get_refs(port, kMachPortRightSend, refs),
               kKernSuccess);
  CHECK_EQ_U64(refs, 3);
  CHECK_EQ_U64(f.mach->ports().get_refs(port, kMachPortRightReceive, refs),
               kKernSuccess);
  CHECK_EQ_U64(refs, 1);

  // deallocate drops send rights one at a time, then reports invalid right
  // when only receive remains.
  for (int i = 0; i < 3; ++i) {
    const auto d = f.mach_trap(kTrapMachPortDeallocate,
                               {Fixture::kTaskPort, port});
    CHECK_EQ_U64(d.trap.v0, kKernSuccess);
  }
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_rights, 0);
  // The MAKE_SEND_ONCE uref inserted earlier is consumed next.
  const auto sonce_dealloc =
      f.mach_trap(kTrapMachPortDeallocate, {Fixture::kTaskPort, port});
  CHECK_EQ_U64(sonce_dealloc.trap.v0, kKernSuccess);
  CHECK(f.mach->ports().find(port, rec));
  CHECK_EQ_U64(rec.send_once, 0);
  const auto only_recv_dealloc =
      f.mach_trap(kTrapMachPortDeallocate, {Fixture::kTaskPort, port});
  CHECK_EQ_U64(only_recv_dealloc.trap.v0, kKernInvalidRight);
  CHECK_EQ_U64(only_recv_dealloc.trap.carry, 0);
  const auto missing_dealloc =
      f.mach_trap(kTrapMachPortDeallocate, {Fixture::kTaskPort, 0x7777});
  CHECK_EQ_U64(missing_dealloc.trap.v0, kKernInvalidName);
  const auto missing_destruct =
      f.mach_trap(kTrapMachPortDestruct, {Fixture::kTaskPort, 0x7777, 0, 0});
  CHECK_EQ_U64(missing_destruct.trap.v0, kKernInvalidName);

  // destruct removes the receive right and frees the final name.
  const auto destruct = f.mach_trap(
      kTrapMachPortDestruct, {Fixture::kTaskPort, port, 0, 0});
  CHECK_EQ_U64(destruct.trap.v0, kKernSuccess);
  CHECK(!f.mach->ports().contains(port));
  CHECK_EQ_U64(f.mach->ports().get_refs(port, 0, refs), kKernInvalidName);

  // receive right mod_refs -1 destroys the name when no other rights remain.
  const auto mod_recv = f.mach_trap(
      kTrapMachPortModRefs,
      {Fixture::kTaskPort, ro_port, kMachPortRightReceive,
       static_cast<uint64_t>(static_cast<int64_t>(-1))});
  CHECK_EQ_U64(mod_recv.trap.v0, kKernSuccess);
  CHECK(!f.mach->ports().contains(ro_port));

  // construct with MPO_INSERT_SEND_RIGHT and context.
  const uint64_t opt_ptr = f.alloc_scratch(8, 8);
  f.write_u32(opt_ptr, kMpoInsertSendRight);
  f.write_u32(name_ptr, 0);
  const auto construct = f.mach_trap(
      kTrapMachPortConstruct,
      {Fixture::kTaskPort, opt_ptr, 0xABCDEF1234567890ull, name_ptr});
  CHECK_EQ_U64(construct.trap.v0, kKernSuccess);
  CHECK_EQ_U64(construct.trap.carry, 0);
  uint32_t cport = 0;
  CHECK(f.read_u32(name_ptr, cport));
  CHECK(cport != 0);
  CHECK(f.mach->ports().find(cport, rec));
  CHECK(rec.receive);
  CHECK_EQ_U64(rec.send_rights, 1);
  CHECK_EQ_U64(rec.context, 0xABCDEF1234567890ull);
  const auto construct_bad_opt = f.mach_trap(
      kTrapMachPortConstruct,
      {Fixture::kTaskPort, Fixture::kScratchBase + Fixture::kScratchSize + 16,
       0, name_ptr});
  CHECK_EQ_U64(construct_bad_opt.trap.v0, kKernInvalidAddress);
  const auto construct_bad_out = f.mach_trap(
      kTrapMachPortConstruct, {Fixture::kTaskPort, 0, 0, 0});
  CHECK_EQ_U64(construct_bad_out.trap.v0, kKernInvalidAddress);
  // Strict trap 24 construct validation: invalid options* whose numeric value
  // equals a live port name (and a null/read-only out*), or a read-only out*
  // with valid options, must return KERN_INVALID_ADDRESS and leave existing
  // port records completely untouched (no heuristic destruct/destroy).
  {
    const size_t ports_before = f.mach->ports().size();
    PortRecord before_record{};
    CHECK(f.mach->ports().find(cport, before_record));
    const uint64_t ro_name_page = f.alloc_scratch(kPage, kPage);
    VmError ro_error{};
    CHECK(f.memory.protect(GuestRange{ro_name_page, ro_name_page + kPage},
                           MemoryProtection::read, ro_error) == VmStatus::ok);

    const auto bad_opts_null_out = f.mach_trap(
        kTrapMachPortConstruct, {Fixture::kTaskPort, cport, 0, 0});
    CHECK_EQ_U64(bad_opts_null_out.trap.v0, kKernInvalidAddress);
    CHECK_EQ_U64(bad_opts_null_out.trap.carry, 0);
    const auto bad_opts_ro_out = f.mach_trap(
        kTrapMachPortConstruct, {Fixture::kTaskPort, cport, 0, ro_name_page});
    CHECK_EQ_U64(bad_opts_ro_out.trap.v0, kKernInvalidAddress);
    CHECK_EQ_U64(bad_opts_ro_out.trap.carry, 0);
    const auto bad_ro_out = f.mach_trap(
        kTrapMachPortConstruct,
        {Fixture::kTaskPort, opt_ptr, 0x9999, ro_name_page});
    CHECK_EQ_U64(bad_ro_out.trap.v0, kKernInvalidAddress);
    CHECK_EQ_U64(bad_ro_out.trap.carry, 0);
    const auto short_args = f.mach_trap(
        kTrapMachPortConstruct, {Fixture::kTaskPort, cport});
    CHECK_EQ_U64(short_args.trap.v0, kKernInvalidArgument);

    PortRecord after_record{};
    CHECK(f.mach->ports().find(cport, after_record));
    CHECK_EQ_U64(after_record.receive, before_record.receive);
    CHECK_EQ_U64(after_record.send_rights, before_record.send_rights);
    CHECK_EQ_U64(after_record.send_once, before_record.send_once);
    CHECK_EQ_U64(after_record.context, before_record.context);
    CHECK_EQ_U64(f.mach->ports().size(), ports_before);
    CHECK(f.memory.protect(GuestRange{ro_name_page, ro_name_page + kPage},
                           MemoryProtection::read | MemoryProtection::write,
                           ro_error) == VmStatus::ok);
  }
  // destruct with negative srdelta drops the send right then receive.
  const auto destruct_delta = f.mach_trap(
      kTrapMachPortDestruct,
      {Fixture::kTaskPort, cport,
       static_cast<uint64_t>(static_cast<int64_t>(-1)), 0});
  CHECK_EQ_U64(destruct_delta.trap.v0, kKernSuccess);
  CHECK(!f.mach->ports().contains(cport));

  // PORT_SET and DEAD_NAME allocations.
  const uint32_t pset = static_cast<uint32_t>(alloc_port(f, kMachPortRightPortSet));
  const uint32_t dead = static_cast<uint32_t>(alloc_port(f, kMachPortRightDeadName));
  CHECK(pset != 0 && dead != 0);
  CHECK(f.mach->ports().find(pset, rec));
  CHECK(rec.port_set);
  CHECK(f.mach->ports().find(dead, rec));
  CHECK_EQ_U64(rec.dead_names, 1);
  const auto dead_drop =
      f.mach_trap(kTrapMachPortDeallocate, {Fixture::kTaskPort, dead});
  CHECK_EQ_U64(dead_drop.trap.v0, kKernSuccess);
  CHECK(!f.mach->ports().contains(dead));
  const auto pset_drop = f.mach_trap(
      kTrapMachPortModRefs,
      {Fixture::kTaskPort, pset, kMachPortRightPortSet,
       static_cast<uint64_t>(static_cast<int64_t>(-1))});
  CHECK_EQ_U64(pset_drop.trap.v0, kKernSuccess);
  CHECK(!f.mach->ports().contains(pset));
  CHECK(f.mach->ports().size() >= initial_ports);
}

// ---------------------------------------------------------------------------
// Mach message / MIG tests
// ---------------------------------------------------------------------------

void test_mach_msg_mig_vm_and_info(Fixture& f) {
  // MIG 4800 mach_vm_allocate on task_self.
  {
    std::vector<uint8_t> args(20, 0);
    put64(args, 0, 0);              // address hint
    put64(args, 8, 2 * kPage + 7);  // non-page size
    put32(args, 16, kVmFlagsAnywhere);
    const MigResult r = send_mig_trap31(f, kMigMachVmAllocate,
                                        Fixture::kTaskPort, args);
    CHECK_EQ_U64(r.mach_return, kMachMsgSuccess);
    CHECK_EQ_U64(r.reply_id, kMigMachVmAllocate + 100);
    CHECK_EQ_I64(r.ret, kKernSuccess);
    CHECK_EQ_U64(r.payload.size(), 8);
    const uint64_t addr = rd64(r.payload.data());
    CHECK(addr != 0);
    CHECK_EQ_U64(addr & (kPage - 1), 0);
    SparseRegion region{};
    CHECK(f.memory.find_region(addr, region));
    CHECK_EQ_U64(region.range.end, addr + 3 * kPage);
    CHECK(region.protection ==
          (MemoryProtection::read | MemoryProtection::write));

    // MIG 4802 mach_vm_protect -> read-only.
    std::vector<uint8_t> prot_args(24, 0);
    put64(prot_args, 0, addr);
    put64(prot_args, 8, 3 * kPage);
    put32(prot_args, 16, 0);        // set_maximum = false
    put32(prot_args, 20, kVmProtRead);
    const MigResult p = send_mig_trap31(f, kMigMachVmProtect,
                                        Fixture::kTaskPort, prot_args);
    CHECK_EQ_U64(p.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(p.ret, kKernSuccess);
    CHECK(f.memory.find_region(addr, region));
    CHECK(region.protection == MemoryProtection::read);

    // MIG 4801 mach_vm_deallocate.
    std::vector<uint8_t> del_args(16, 0);
    put64(del_args, 0, addr);
    put64(del_args, 8, 3 * kPage);
    const MigResult d = send_mig_trap31(f, kMigMachVmDeallocate,
                                        Fixture::kTaskPort, del_args);
    CHECK_EQ_U64(d.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(d.ret, kKernSuccess);
    CHECK(!f.memory.find_region(addr, region));
  }

  // MIG 4811 mach_vm_map anonymous anywhere with 16 KiB alignment.
  {
    std::vector<uint8_t> args(52, 0);
    put64(args, 0, 0);
    put64(args, 8, 2 * kPage);
    put64(args, 16, 0x3FFF);
    put32(args, 24, kVmFlagsAnywhere);
    put64(args, 28, 0);             // offset
    put32(args, 36, 0);             // copy = false
    put32(args, 40, kVmProtRead | kVmProtWrite);
    put32(args, 44, kVmProtAll);
    put32(args, 48, 0);             // inheritance
    const MigResult r = send_mig_trap31(f, kMigMachVmMap,
                                        Fixture::kTaskPort, args);
    CHECK_EQ_U64(r.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(r.ret, kKernSuccess);
    CHECK_EQ_U64(r.payload.size(), 8);
    const uint64_t addr = rd64(r.payload.data());
    CHECK_EQ_U64(addr & 0x3FFF, 0);
    SparseRegion region{};
    CHECK(f.memory.find_region(addr, region));
    CHECK_EQ_U64(region.range.end, addr + 2 * kPage);
    (void)f.mach_trap(kTrapMachVmDeallocate,
                      {Fixture::kTaskPort, addr, 2 * kPage});
  }

  // MIG 4811 with a memory-entry port descriptor is rejected (anonymous-only
  // model): header(24) + count(4) + port descriptor(12) + NDR(8) + args(52).
  {
    const uint64_t addr = scratch_msg_buffer(f);
    std::vector<uint8_t> buf(24 + 4 + 12 + 8 + 52, 0);
    put32(buf, 0, kMachMsgTypeCopySend | kMachMsgBitsComplex);
    put32(buf, 4, static_cast<uint32_t>(buf.size()));
    put32(buf, 8, Fixture::kTaskPort);
    put32(buf, 12, Fixture::kReplyPort);
    put32(buf, 20, kMigMachVmMap);
    put32(buf, 24, 1);  // descriptor count
    // Port descriptor at offset 28: name, pad, bits(type=0, disposition=19).
    put32(buf, 28, Fixture::kReplyPort);
    buf[28 + 10] = kMachMsgTypeCopySend;
    buf[28 + 11] = 0;  // MACH_MSG_PORT_DESCRIPTOR
    // NDR at offset 40.
    buf[40 + 4] = 1;
    const uint32_t base = 48;
    put64(buf, base + 0, 0);
    put64(buf, base + 8, kPage);
    put64(buf, base + 16, 0);
    put32(buf, base + 24, kVmFlagsAnywhere);
    put64(buf, base + 28, 0);
    put32(buf, base + 36, 0);
    put32(buf, base + 40, kVmProtRead | kVmProtWrite);
    put32(buf, base + 44, kVmProtAll);
    put32(buf, base + 48, 0);
    write_guest_msg_bytes(f, addr, buf);
    const auto r = f.mach_trap(
        31, {addr, kMachSendMsg | kMachRcvMsg,
             static_cast<uint64_t>(buf.size()), 512, Fixture::kReplyPort, 0, 0});
    CHECK_EQ_U64(r.trap.v0, kMachMsgSuccess);
    uint32_t id = 0, size = 0;
    int32_t ret = 0;
    std::vector<uint8_t> payload;
    read_reply(f, addr, id, size, ret, payload);
    CHECK_EQ_U64(id, kMigMachVmMap + 100);
    CHECK_EQ_I64(ret, kKernInvalidArgument);
  }

  // MIG 3405 task_info_from_user: TASK_DYLD_INFO (flavor 17).
  {
    std::vector<uint8_t> args(8, 0);
    put32(args, 0, 17);
    put32(args, 4, 8);
    const MigResult r = send_mig_trap31(f, kMigTaskInfoFromUser,
                                        Fixture::kTaskPort, args);
    CHECK_EQ_U64(r.mach_return, kMachMsgSuccess);
    CHECK_EQ_U64(r.reply_id, kMigTaskInfoFromUser + 100);
    CHECK_EQ_I64(r.ret, kKernSuccess);
    CHECK(r.payload.size() >= 4 + 5 * 4);
    CHECK_EQ_U64(rd32(r.payload.data()), 5);
    CHECK_EQ_U64(rd64(r.payload.data() + 4), 0);      // all_image_info_addr
    CHECK_EQ_U64(rd64(r.payload.data() + 12), 0);     // all_image_info_size
    CHECK_EQ_I64(rd_i32(r.payload.data() + 20), 1);   // format64

    // TASK_TRACE_MEMORY_INFO (24) -> KERN_NOT_SUPPORTED.
    put32(args, 0, 24);
    const MigResult n = send_mig_trap31(f, kMigTaskInfoFromUser,
                                        Fixture::kTaskPort, args);
    CHECK_EQ_U64(n.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(n.ret, kKernNotSupported);
    CHECK(n.payload.empty());

    // Truncated request data -> KERN_INVALID_ARGUMENT.
    const MigResult bad = send_mig_trap31(f, kMigTaskInfoFromUser,
                                          Fixture::kTaskPort,
                                          std::vector<uint8_t>(4, 0));
    CHECK_EQ_U64(bad.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(bad.ret, kKernInvalidArgument);

    // Wrong destination object -> KERN_INVALID_ARGUMENT.
    const MigResult wrong = send_mig_trap31(f, kMigTaskInfoFromUser,
                                            Fixture::kHostPort, args);
    CHECK_EQ_U64(wrong.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(wrong.ret, kKernInvalidArgument);
  }

  // MIG 200 host_info and 202 host_page_size.
  {
    std::vector<uint8_t> args(8, 0);
    put32(args, 0, 1);   // HOST_BASIC_INFO
    put32(args, 4, 16);
    const MigResult r = send_mig_trap31(f, kMigHostInfo, Fixture::kHostPort,
                                        args);
    CHECK_EQ_U64(r.mach_return, kMachMsgSuccess);
    CHECK_EQ_U64(r.reply_id, kMigHostInfo + 100);
    CHECK_EQ_I64(r.ret, kKernSuccess);
    CHECK(r.payload.size() >= 4 + 12 * 4);
    CHECK_EQ_U64(rd32(r.payload.data()), 12);
    CHECK_EQ_I64(rd_i32(r.payload.data() + 4 + 0), 8);          // ncpu
    CHECK_EQ_I64(rd_i32(r.payload.data() + 4 + 12), 0x0100000C);  // cpu_type
    CHECK_EQ_U64(rd64(r.payload.data() + 4 + 40), 16ull << 30);  // memsize
    // host_info on task_self is rejected.
    const MigResult wrong = send_mig_trap31(f, kMigHostInfo,
                                            Fixture::kTaskPort, args);
    CHECK_EQ_U64(wrong.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(wrong.ret, kKernInvalidArgument);

    const MigResult page = send_mig_trap31(f, kMigHostPageSize,
                                           Fixture::kHostPort, {});
    CHECK_EQ_U64(page.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(page.ret, kKernSuccess);
    CHECK_EQ_U64(rd64(page.payload.data()), kPage);
  }

  // MIG port operations: 3204 allocate, 3207 get_refs, 3208 mod_refs,
  // 3214 insert_right, 3205 destroy.
  {
    std::vector<uint8_t> args(4, 0);
    put32(args, 0, kMachPortRightReceive);
    const MigResult a = send_mig_trap31(f, kMigMachPortAllocate,
                                        Fixture::kTaskPort, args);
    CHECK_EQ_U64(a.mach_return, kMachMsgSuccess);
    CHECK_EQ_I64(a.ret, kKernSuccess);
    CHECK_EQ_U64(a.payload.size(), 4);
    const uint32_t pname = rd32(a.payload.data());
    CHECK(pname != 0);

    std::vector<uint8_t> ins(12, 0);
    put32(ins, 0, pname);
    put32(ins, 4, pname);
    put32(ins, 8, kMachMsgTypeMakeSend);
    const MigResult ir = send_mig_trap31(f, kMigMachPortInsertRight,
                                         Fixture::kTaskPort, ins);
    CHECK_EQ_I64(ir.ret, kKernSuccess);

    std::vector<uint8_t> refs_args(8, 0);
    put32(refs_args, 0, pname);
    put32(refs_args, 4, kMachPortRightSend);
    const MigResult gr = send_mig_trap31(f, kMigMachPortGetRefs,
                                         Fixture::kTaskPort, refs_args);
    CHECK_EQ_I64(gr.ret, kKernSuccess);
    CHECK_EQ_U64(rd32(gr.payload.data()), 1);

    std::vector<uint8_t> mod(12, 0);
    put32(mod, 0, pname);
    put32(mod, 4, kMachPortRightSend);
    put32(mod, 8, 2);
    const MigResult mr = send_mig_trap31(f, kMigMachPortModRefs,
                                         Fixture::kTaskPort, mod);
    CHECK_EQ_I64(mr.ret, kKernSuccess);
    PortRecord rec{};
    CHECK(f.mach->ports().find(pname, rec));
    CHECK_EQ_U64(rec.send_rights, 3);

    std::vector<uint8_t> del(4, 0);
    put32(del, 0, pname);
    const MigResult dr = send_mig_trap31(f, kMigMachPortDestroy,
                                         Fixture::kTaskPort, del);
    CHECK_EQ_I64(dr.ret, kKernSuccess);
    CHECK(!f.mach->ports().contains(pname));
  }

  // Unknown MIG routine returns MIG_BAD_ID in the reply.
  {
    const MigResult r = send_mig_trap31(f, 99999, Fixture::kTaskPort, {});
    CHECK_EQ_U64(r.mach_return, kMachMsgSuccess);
    CHECK_EQ_U64(r.reply_id, 99999 + 100);
    CHECK_EQ_I64(r.ret, kMigBadId);
  }
}

void test_mach_msg_boundaries_and_args(Fixture& f) {
  // Invalid destination port.
  {
    const GuestMsg msg = build_mig_msg(f, kMigHostPageSize, 0x7777,
                                       Fixture::kReplyPort, {});
    const auto r = f.mach_trap(
        31, {msg.addr, kMachSendMsg | kMachRcvMsg, msg.size, 256,
             Fixture::kReplyPort, 0, 0});
    CHECK_EQ_U64(r.trap.v0, kMachSendInvalidDest);
    CHECK_EQ_U64(r.trap.carry, 0);
  }

  // Invalid receive port name after a valid send destination.
  {
    const GuestMsg msg = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                       Fixture::kReplyPort, {});
    const auto r = f.mach_trap(
        31, {msg.addr, kMachSendMsg | kMachRcvMsg, msg.size, 256, 0x7777, 0, 0});
    CHECK_EQ_U64(r.trap.v0, kMachRcvInvalidName);
    CHECK_EQ_U64(r.trap.carry, 0);
  }

  // Too-small receive buffer for MIG reply (reply msg size 44 + 8 trailer).
  {
    const GuestMsg msg = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                       Fixture::kReplyPort, {});
    const auto small = f.mach_trap(
        31, {msg.addr, kMachSendMsg | kMachRcvMsg, msg.size, 40,
             Fixture::kReplyPort, 0, 0});
    CHECK_EQ_U64(small.trap.v0, kMachRcvTooLarge);
    CHECK_EQ_U64(small.trap.carry, 0);
    // With MACH_RCV_LARGE the required size is reported in header.msgh_size.
    const GuestMsg msg2 = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                        Fixture::kReplyPort, {});
    const auto large = f.mach_trap(
        31, {msg2.addr, kMachSendMsg | kMachRcvMsg | kMachRcvLarge, msg2.size,
             16, Fixture::kReplyPort, 0, 0});
    CHECK_EQ_U64(large.trap.v0, kMachRcvTooLarge);
    uint32_t need = 0;
    CHECK(f.read_u32(msg2.addr + 4, need));
    CHECK_EQ_U64(need, 44 + 8);
  }

  // 7th argument notify is validated only when MACH_SEND_NOTIFY is set.
  {
    const GuestMsg msg = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                       Fixture::kReplyPort, {});
    const auto bad_notify = f.mach_trap(
        31, {msg.addr, kMachSendMsg | kMachRcvMsg | kMachSendNotify, msg.size,
             256, Fixture::kReplyPort, 0, 0x7777});
    CHECK_EQ_U64(bad_notify.trap.v0, kMachSendInvalidNotify);
    CHECK_EQ_U64(bad_notify.trap.carry, 0);
    // Nonzero notify is ignored when MACH_SEND_NOTIFY is absent.
    const GuestMsg msg2 = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                        Fixture::kReplyPort, {});
    const auto ignore_notify = f.mach_trap(
        31, {msg2.addr, kMachSendMsg | kMachRcvMsg, msg2.size, 256,
             Fixture::kReplyPort, 0, 0x7777});
    CHECK_EQ_U64(ignore_notify.trap.v0, kMachMsgSuccess);
    // Valid notify port succeeds.
    const GuestMsg msg3 = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                        Fixture::kReplyPort, {});
    const auto ok_notify = f.mach_trap(
        31, {msg3.addr, kMachSendMsg | kMachRcvMsg | kMachSendNotify, msg3.size,
             256, Fixture::kReplyPort, 0, Fixture::kReplyPort});
    CHECK_EQ_U64(ok_notify.trap.v0, kMachMsgSuccess);
  }

  // Mach trap 32 (mach_msg_overwrite): 8th rcv_msg argument redirects reply.
  {
    const GuestMsg msg = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                       Fixture::kReplyPort, {});
    std::vector<uint8_t> send_copy(1024, 0);
    CHECK(f.read_guest(msg.addr, send_copy.data(), send_copy.size()));
    const uint64_t rcv_buf = scratch_msg_buffer(f);
    const auto r = f.mach_trap(
        32, {msg.addr, kMachSendMsg | kMachRcvMsg, msg.size, 256,
             Fixture::kReplyPort, 0, 0, rcv_buf});
    CHECK_EQ_U64(r.trap.v0, kMachMsgSuccess);
    CHECK_EQ_U64(r.trap.carry, 0);
    uint32_t id = 0, size = 0;
    int32_t ret = 0;
    std::vector<uint8_t> payload;
    read_reply(f, rcv_buf, id, size, ret, payload);
    CHECK_EQ_U64(id, kMigHostPageSize + 100);
    CHECK_EQ_I64(ret, kKernSuccess);
    CHECK_EQ_U64(rd64(payload.data()), kPage);
    // Send buffer must be untouched.
    std::vector<uint8_t> after(1024, 0);
    CHECK(f.read_guest(msg.addr, after.data(), after.size()));
    CHECK(after == send_copy);

    // 8th arg zero writes the reply into msg (same as trap 31).
    const GuestMsg msg2 = build_mig_msg(f, kMigHostPageSize, Fixture::kHostPort,
                                        Fixture::kReplyPort, {});
    const auto r2 = f.mach_trap(
        32, {msg2.addr, kMachSendMsg | kMachRcvMsg, msg2.size, 256,
             Fixture::kReplyPort, 0, 0, 0});
    CHECK_EQ_U64(r2.trap.v0, kMachMsgSuccess);
    read_reply(f, msg2.addr, id, size, ret, payload);
    CHECK_EQ_U64(id, kMigHostPageSize + 100);
    CHECK_EQ_I64(ret, kKernSuccess);
  }

  // Mach trap 47 (mach_msg2) scalar form with packed header registers.
  {
    const uint64_t buf = scratch_msg_buffer(f);
    // Body after header is NDR-only for host_page_size.
    std::vector<uint8_t> ndr(8, 0);
    ndr[4] = 1;
    CHECK(f.write_guest(buf + 24, ndr.data(), ndr.size()));
    const uint32_t send_size = 32;
    const uint64_t bits = kMachMsgTypeCopySend;
    const uint64_t options = kMachSendMsg | kMachRcvMsg;
    const uint64_t mb_ss = (static_cast<uint64_t>(send_size) << 32) | bits;
    const uint64_t mr_lp =
        (static_cast<uint64_t>(Fixture::kReplyPort) << 32) | Fixture::kHostPort;
    const uint64_t mv_id = (static_cast<uint64_t>(kMigHostPageSize) << 32) | 0;
    const uint64_t dc_rn = (static_cast<uint64_t>(Fixture::kReplyPort) << 32) | 0;
    const uint64_t rs_pr = 256;  // rcv_size low 32, priority high 32
    const auto m2 = f.mach_trap(47, {buf, options, mb_ss, mr_lp, mv_id, dc_rn,
                                     rs_pr, 0});
    CHECK_EQ_U64(m2.trap.v0, kMachMsgSuccess);
    CHECK_EQ_U64(m2.trap.carry, 0);
    uint32_t id = 0, size = 0;
    int32_t ret = 0;
    std::vector<uint8_t> payload;
    read_reply(f, buf, id, size, ret, payload);
    CHECK_EQ_U64(id, kMigHostPageSize + 100);
    CHECK_EQ_I64(ret, kKernSuccess);
    CHECK_EQ_U64(rd64(payload.data()), kPage);

    // Complex trap 47 with desc_count=1 (port descriptor) is accepted.
    {
      const uint64_t cbuf = scratch_msg_buffer(f);
      std::vector<uint8_t> complex(24 + 4 + 12 + 8, 0);
      // Body from offset 24: descriptor count=1, port descriptor 12 bytes,
      // then the 8-byte NDR.
      put32(complex, 24, 1);
      put32(complex, 28, Fixture::kReplyPort);  // descriptor name
      complex[28 + 10] = kMachMsgTypeCopySend;  // disposition
      complex[28 + 11] = 0;                     // MACH_MSG_PORT_DESCRIPTOR
      complex[40 + 4] = 1;                      // NDR marker
      CHECK(f.write_guest(cbuf + 24, complex.data() + 24, complex.size() - 24));
      const uint32_t csize = static_cast<uint32_t>(complex.size());
      const uint64_t cbits =
          kMachMsgTypeCopySend | kMachMsgBitsComplex;
      const uint64_t cmb_ss = (static_cast<uint64_t>(csize) << 32) | cbits;
      const uint64_t cmr_lp =
          (static_cast<uint64_t>(Fixture::kReplyPort) << 32) | Fixture::kHostPort;
      const uint64_t cmv_id =
          (static_cast<uint64_t>(kMigHostPageSize) << 32) | 0;
      const uint64_t cdc_rn =
          (static_cast<uint64_t>(Fixture::kReplyPort) << 32) | 1;
      const auto cm2 = f.mach_trap(
          47, {cbuf, options, cmb_ss, cmr_lp, cmv_id, cdc_rn, rs_pr, 0});
      CHECK_EQ_U64(cm2.trap.v0, kMachMsgSuccess);
      uint32_t cid = 0, csz = 0;
      int32_t cret = 0;
      std::vector<uint8_t> cpayload;
      read_reply(f, cbuf, cid, csz, cret, cpayload);
      CHECK_EQ_U64(cid, kMigHostPageSize + 100);
      CHECK_EQ_I64(cret, kKernSuccess);
      CHECK_EQ_U64(rd64(cpayload.data()), kPage);
    }

    // Vector option is rejected as unsupported options (carry stays 0).
    const auto vec = f.mach_trap(
        47, {buf, options | kMach64MsgVector, mb_ss, mr_lp, mv_id, dc_rn, rs_pr, 0});
    CHECK_EQ_U64(vec.trap.v0, kMachSendInvalidOptions);
    CHECK_EQ_U64(vec.trap.carry, 0);
    // Missing 8th argument.
    const auto short_args = f.mach_trap(
        47, {buf, options, mb_ss, mr_lp, mv_id, dc_rn, rs_pr});
    CHECK_EQ_U64(short_args.trap.v0, kMachSendInvalidData);
    CHECK_EQ_U64(short_args.trap.carry, 0);
    // Non-zero desc_count on a simple message -> MACH_SEND_TOO_LARGE.
    const uint64_t bad_dc = (static_cast<uint64_t>(Fixture::kReplyPort) << 32) | 1;
    const auto desc_mismatch = f.mach_trap(
        47, {buf, options, mb_ss, mr_lp, mv_id, bad_dc, rs_pr, 0});
    CHECK_EQ_U64(desc_mismatch.trap.v0, kMachSendTooLarge);
    CHECK_EQ_U64(desc_mismatch.trap.carry, 0);
  }

  // Malformed message sizes and headers.
  {
    const uint64_t addr = scratch_msg_buffer(f);
    std::vector<uint8_t> hdr(24, 0);
    put32(hdr, 4, 24);
    f.write_guest(addr, hdr.data(), hdr.size());
    const auto too_small = f.mach_trap(
        31, {addr, kMachSendMsg, 20, 0, 0, 0, 0});
    CHECK_EQ_U64(too_small.trap.v0, kMachSendMsgTooSmall);
    CHECK_EQ_U64(too_small.trap.carry, 0);
    const auto unaligned_size = f.mach_trap(
        31, {addr, kMachSendMsg, 25, 0, 0, 0, 0});
    CHECK_EQ_U64(unaligned_size.trap.v0, kMachSendMsgTooSmall);

    // Header claims larger size than send_size.
    put32(hdr, 4, 64);
    put32(hdr, 8, Fixture::kHostPort);
    f.write_guest(addr, hdr.data(), hdr.size());
    const auto bad_size = f.mach_trap(
        31, {addr, kMachSendMsg, 32, 0, 0, 0, 0});
    CHECK_EQ_U64(bad_size.trap.v0, kMachSendInvalidData);
    CHECK_EQ_U64(bad_size.trap.carry, 0);

    // Complex descriptor count exceeds body.
    std::vector<uint8_t> malformed(40, 0);
    put32(malformed, 0, kMachMsgTypeCopySend | kMachMsgBitsComplex);
    put32(malformed, 4, 40);
    put32(malformed, 8, Fixture::kTaskPort);
    put32(malformed, 20, kMigHostPageSize);
    put32(malformed, 24, 3);  // 3 descriptors but only 12 bytes follow
    malformed[28 + 11] = 0;
    f.write_guest(addr, malformed.data(), malformed.size());
    const auto bad_desc = f.mach_trap(
        31, {addr, kMachSendMsg, 40, 0, 0, 0, 0});
    CHECK_EQ_U64(bad_desc.trap.v0, kMachSendInvalidData);

    // Complex descriptor references an unknown port -> MACH_SEND_INVALID_RIGHT.
    std::vector<uint8_t> bad_port(40, 0);
    put32(bad_port, 0, kMachMsgTypeCopySend | kMachMsgBitsComplex);
    put32(bad_port, 4, 40);
    put32(bad_port, 8, Fixture::kTaskPort);
    put32(bad_port, 20, kMigHostPageSize);
    put32(bad_port, 24, 1);
    put32(bad_port, 28, 0xBEEF);  // descriptor name
    bad_port[28 + 10] = kMachMsgTypeCopySend;  // disposition
    bad_port[28 + 11] = 0;                     // port descriptor type
    f.write_guest(addr, bad_port.data(), bad_port.size());
    const auto invalid_right = f.mach_trap(
        31, {addr, kMachSendMsg, 40, 0, 0, 0, 0});
    CHECK_EQ_U64(invalid_right.trap.v0, kMachSendInvalidRight);
    CHECK_EQ_U64(invalid_right.trap.carry, 0);
  }

  // Normal port message queue: send, too-small receive (discard + LARGE keep),
  // successful receive, empty queue timeout.
  {
    const uint32_t port = static_cast<uint32_t>(alloc_port(f, kMachPortRightReceive));
    CHECK(port != 0);
    const auto ins = f.mach_trap(
        kTrapMachPortInsertRight,
        {Fixture::kTaskPort, port, port, kMachMsgTypeMakeSend});
    CHECK_EQ_U64(ins.trap.v0, kKernSuccess);
    const uint64_t send_buf = scratch_msg_buffer(f);
    const uint64_t recv_buf = scratch_msg_buffer(f);
    const uint64_t extra_buf = scratch_msg_buffer(f);
    std::vector<uint8_t> body(64, 0);
    for (size_t i = 0; i < body.size(); ++i) body[i] = static_cast<uint8_t>(i);
    const uint32_t msg_size = static_cast<uint32_t>(24 + body.size());
    std::vector<uint8_t> msg(msg_size, 0);
    put32(msg, 0, kMachMsgTypeCopySend);
    put32(msg, 4, msg_size);
    put32(msg, 8, port);
    put32(msg, 12, 0);
    put32(msg, 20, 1234);
    std::memcpy(msg.data() + 24, body.data(), body.size());
    f.write_guest(send_buf, msg.data(), msg.size());

    const auto send = f.mach_trap(
        31, {send_buf, kMachSendMsg, msg_size, 0, 0, 0, 0});
    CHECK_EQ_U64(send.trap.v0, kMachMsgSuccess);
    // Too small without MACH_RCV_LARGE -> TooLarge and message dropped.
    const auto too_small = f.mach_trap(
        31, {recv_buf, kMachRcvMsg, 0, 32, port, 0, 0});
    CHECK_EQ_U64(too_small.trap.v0, kMachRcvTooLarge);
    const auto dropped = f.mach_trap(
        31, {recv_buf, kMachRcvMsg, 0, 256, port, 0, 0});
    CHECK_EQ_U64(dropped.trap.v0, kMachRcvTimedOut);

    // Send again, receive with MACH_RCV_LARGE keeps the message, then read it.
    f.write_guest(extra_buf, msg.data(), msg.size());
    CHECK_EQ_U64(
        f.mach_trap(31, {extra_buf, kMachSendMsg, msg_size, 0, 0, 0, 0})
            .trap.v0,
        kMachMsgSuccess);
    const auto keep = f.mach_trap(
        31, {recv_buf, kMachRcvMsg | kMachRcvLarge, 0, 32, port, 0, 0});
    CHECK_EQ_U64(keep.trap.v0, kMachRcvTooLarge);
    uint32_t need = 0;
    CHECK(f.read_u32(recv_buf + 4, need));
    CHECK_EQ_U64(need, msg_size + 8);
    const auto recv = f.mach_trap(
        32, {0, kMachRcvMsg, 0, 256, port, 0, 0, recv_buf});
    CHECK_EQ_U64(recv.trap.v0, kMachMsgSuccess);
    CHECK_EQ_U64(recv.trap.carry, 0);
    std::vector<uint8_t> got(256, 0);
    CHECK(f.read_guest(recv_buf, got.data(), got.size()));
    CHECK_EQ_U64(rd32(got.data() + 4), msg_size);
    CHECK_EQ_U64(rd32(got.data() + 20), 1234);
    CHECK(std::memcmp(got.data() + 24, body.data(), body.size()) == 0);
    CHECK_EQ_U64(rd32(got.data() + msg_size + 4), 8);  // trailer size
    // Queue empty now.
    const auto empty = f.mach_trap(
        31, {recv_buf, kMachRcvMsg, 0, 256, port, 0, 0});
    CHECK_EQ_U64(empty.trap.v0, kMachRcvTimedOut);
  }
}

// ---------------------------------------------------------------------------
// Thread startup tests
// ---------------------------------------------------------------------------

void test_thread_identity_workq_ctl(Fixture& f) {
  CHECK(ThreadStartup::is_handled_call(kBsdThreadSelfId));
  CHECK(ThreadStartup::is_handled_call(kBsdWorkqOpen));
  CHECK(ThreadStartup::is_handled_call(kBsdWorkqKernreturn));
  CHECK(ThreadStartup::is_handled_call(kBsdBsdthreadCtl));
  CHECK(ThreadStartup::is_handled_call(kBsdUlockWait));
  CHECK(ThreadStartup::is_handled_call(kBsdUlockWake));
  CHECK(ThreadStartup::is_handled_call(kBsdUlockWait2));
  CHECK(!ThreadStartup::is_handled_call(366));
  CHECK(!ThreadStartup::is_handled_call(274));

  // thread_selfid returns the Linux tid.
  const auto selfid = f.bsd_trap(kBsdThreadSelfId, {});
  CHECK_EQ_U64(selfid.trap.carry, 0);
  CHECK_EQ_U64(selfid.trap.errno_value, 0);
  const uint64_t linux_tid = static_cast<uint64_t>(::syscall(SYS_gettid));
  CHECK_EQ_U64(selfid.trap.v0, linux_tid);

  // Custom gettid callback wins.
  {
    ThreadStartupConfig config{};
    config.memory = f.memory_view;
    config.gettid_fn = [](void*) -> int32_t { return 12345; };
    ThreadStartup custom(config);
    TrapRequest req{};
    req.contract_version = cider::api::kTrapContractVersion;
    req.trap_class = TrapClass::bsd;
    req.call_number = kBsdThreadSelfId;
    req.raw_call_number =
        darwin_syscall(cider::api::kSyscallClassBsd, kBsdThreadSelfId);
    const auto r = custom.dispatch(req);
    CHECK_EQ_U64(r.trap.carry, 0);
    CHECK_EQ_U64(r.trap.v0, 12345);
  }

  // workq_open stub succeeds.
  const auto wq_open = f.bsd_trap(kBsdWorkqOpen, {});
  CHECK_EQ_U64(wq_open.trap.carry, 0);
  CHECK_EQ_U64(wq_open.trap.v0, 0);

  // workq_kernreturn known ops succeed; unknown op maps to ENOTSUP(45).
  for (uint32_t op : {0x004u, 0x010u, 0x020u, 0x030u, 0x040u, 0x080u, 0x100u,
                      0x200u, 0x400u}) {
    const auto r = f.bsd_trap(kBsdWorkqKernreturn,
                              {op, 0, 2, 0});
    CHECK_EQ_U64(r.trap.carry, 0);
    CHECK_EQ_U64(r.trap.v0, 0);
  }
  const auto wq_bad = f.bsd_trap(kBsdWorkqKernreturn, {0x999, 0, 0, 0});
  CHECK_EQ_U64(wq_bad.trap.carry, 1);
  CHECK_EQ_I64(wq_bad.trap.errno_value, cider::bridge::darwin::kDarwinENOTSUP);
  const auto wq_short = f.bsd_trap(kBsdWorkqKernreturn, {0x010});
  CHECK(wq_short.status == BridgeDispatchStatus::invalid_request);
  CHECK_EQ_U64(wq_short.trap.carry, 1);

  // bsdthread_ctl QoS max parallelism.
  const auto qos_ok = f.bsd_trap(kBsdBsdthreadCtl, {0x800, 3, 1, 0});
  CHECK_EQ_U64(qos_ok.trap.carry, 0);
  CHECK_EQ_U64(qos_ok.trap.v0, 4);  // config ncpu
  const auto qos_bad_unused =
      f.bsd_trap(kBsdBsdthreadCtl, {0x800, 3, 1, 1});
  CHECK_EQ_U64(qos_bad_unused.trap.carry, 1);
  CHECK_EQ_I64(qos_bad_unused.trap.errno_value,
               cider::bridge::darwin::kDarwinEINVAL);
  const auto qos_bad_qos = f.bsd_trap(kBsdBsdthreadCtl, {0x800, 0, 1, 0});
  CHECK_EQ_U64(qos_bad_qos.trap.carry, 1);
  CHECK_EQ_I64(qos_bad_qos.trap.errno_value,
               cider::bridge::darwin::kDarwinEINVAL);
  const auto qos_bad_flags = f.bsd_trap(kBsdBsdthreadCtl, {0x800, 3, 0x8, 0});
  CHECK_EQ_U64(qos_bad_flags.trap.carry, 1);
  const auto qos_cluster = f.bsd_trap(kBsdBsdthreadCtl, {0x800, 3, 0x4, 0});
  CHECK_EQ_U64(qos_cluster.trap.carry, 1);
  CHECK_EQ_I64(qos_cluster.trap.errno_value,
               cider::bridge::darwin::kDarwinENOTSUP);
  const auto qos_rt_bad = f.bsd_trap(kBsdBsdthreadCtl, {0x800, 3, 0x2, 0});
  CHECK_EQ_U64(qos_rt_bad.trap.carry, 1);
  const auto qos_rt_ok = f.bsd_trap(kBsdBsdthreadCtl, {0x800, 0, 0x3, 0});
  CHECK_EQ_U64(qos_rt_ok.trap.carry, 0);
  CHECK_EQ_U64(qos_rt_ok.trap.v0, 4);
  const auto ctl_other = f.bsd_trap(kBsdBsdthreadCtl, {0x100, 1, 2, 3});
  CHECK_EQ_U64(ctl_other.trap.carry, 0);
  CHECK_EQ_U64(ctl_other.trap.v0, 0);
  const auto ctl_short = f.bsd_trap(kBsdBsdthreadCtl, {0x800});
  CHECK(ctl_short.status == BridgeDispatchStatus::invalid_request);
}

void test_ulock_errors_and_timeouts(Fixture& f) {
  const uint64_t word = f.alloc_scratch(16, 8);
  const uint64_t word2 = f.alloc_scratch(16, 8);
  CHECK(f.write_u32(word, 7));
  CHECK(f.write_u64(word2, 0x1122334455667788ull));

  // 32-bit value mismatch returns success immediately (Linux EAGAIN mapped to 0).
  {
    const auto start = std::chrono::steady_clock::now();
    const auto r = f.bsd_trap(kBsdUlockWait, {kUlCompareAndWait, word, 99, 100000});
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - start)
                             .count();
    CHECK_EQ_U64(r.trap.carry, 0);
    CHECK_EQ_U64(r.trap.v0, 0);
    CHECK(elapsed < 50);  // mismatch never blocks for 100 ms
  }

  // 64-bit value mismatch pre-check returns success for types 5 and 6.
  for (uint32_t type : {kUlCompareAndWait64, kUlCompareAndWait64Shared}) {
    const auto r = f.bsd_trap(kBsdUlockWait2,
                              {type, word2, 0x1122334455667789ull,
                               100000000ull, 0});
    CHECK_EQ_U64(r.trap.carry, 0);
    CHECK_EQ_U64(r.trap.v0, 0);
  }

  // Invalid opcode / flags / address alignment / unmapped address.
  {
    const auto bad_type =
        f.bsd_trap(kBsdUlockWait, {0, word, 7, 1000});
    CHECK_EQ_U64(bad_type.trap.carry, 1);
    CHECK_EQ_I64(bad_type.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto bad_flag = f.bsd_trap(
        kBsdUlockWait, {kUlCompareAndWait | kUlfWakeAll, word, 7, 1000});
    CHECK_EQ_U64(bad_flag.trap.carry, 1);
    CHECK_EQ_I64(bad_flag.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto null_addr = f.bsd_trap(kBsdUlockWait, {kUlCompareAndWait, 0, 7, 1000});
    CHECK_EQ_U64(null_addr.trap.carry, 1);
    CHECK_EQ_I64(null_addr.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto misaligned =
        f.bsd_trap(kBsdUlockWait, {kUlCompareAndWait, word + 1, 7, 1000});
    CHECK_EQ_U64(misaligned.trap.carry, 1);
    CHECK_EQ_I64(misaligned.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto unmapped = f.bsd_trap(
        kBsdUlockWait,
        {kUlCompareAndWait, Fixture::kScratchBase + Fixture::kScratchSize + 64,
         7, 1000});
    CHECK_EQ_U64(unmapped.trap.carry, 1);
    CHECK_EQ_I64(unmapped.trap.errno_value,
                 cider::bridge::darwin::kDarwinEFAULT);
    // Missing argument -> invalid_request + EINVAL.
    const uint64_t short_args[8] = {kUlCompareAndWait, word, 7};
    const auto short_r = f.bsd_trap_masked(kBsdUlockWait, 0x07, short_args);
    CHECK(short_r.status == BridgeDispatchStatus::invalid_request);
    CHECK_EQ_U64(short_r.trap.carry, 1);
    CHECK_EQ_I64(short_r.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
  }

  // Timeout mapping: ulock_wait timeouts are microseconds.
  {
    CHECK(f.write_u32(word, 7));
    const auto start = std::chrono::steady_clock::now();
    const auto r = f.bsd_trap(kBsdUlockWait, {kUlCompareAndWait, word, 7, 20000});
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - start)
                             .count();
    CHECK_EQ_U64(r.trap.carry, 1);
    CHECK_EQ_I64(r.trap.errno_value,
                 cider::bridge::darwin::kDarwinETIMEDOUT);
    CHECK_EQ_U64(r.trap.v0, 0);
    CHECK(elapsed >= 10);
    CHECK(elapsed < 2000);
  }

  // ULF_NO_ERRNO returns -ETIMEDOUT with CF=0.
  {
    CHECK(f.write_u32(word, 7));
    const auto r = f.bsd_trap(kBsdUlockWait,
                              {kUlCompareAndWait | kUlfNoErrno, word, 7, 10000});
    CHECK_EQ_U64(r.trap.carry, 0);
    CHECK_EQ_U64(r.trap.errno_value, 0);
    CHECK_EQ_I64(static_cast<int64_t>(r.trap.v0),
                 -cider::bridge::darwin::kDarwinETIMEDOUT);
  }

  // ulock_wait2 timeout value is nanoseconds; value2 is accepted/ignored.
  {
    CHECK(f.write_u32(word, 7));
    const auto r = f.bsd_trap(
        kBsdUlockWait2, {kUlCompareAndWait, word, 7, 15000000ull, 0xABCD});
    CHECK_EQ_U64(r.trap.carry, 1);
    CHECK_EQ_I64(r.trap.errno_value,
                 cider::bridge::darwin::kDarwinETIMEDOUT);
    const auto r2 = f.bsd_trap(
        kBsdUlockWait2,
        {kUlCompareAndWait | kUlfNoErrno, word, 7, 10000000ull, 0});
    CHECK_EQ_U64(r2.trap.carry, 0);
    CHECK_EQ_I64(static_cast<int64_t>(r2.trap.v0),
                 -cider::bridge::darwin::kDarwinETIMEDOUT);
  }

  // Wake error paths and no-waiter ENOENT.
  {
    CHECK(f.write_u32(word, 7));
    const auto bad_type = f.bsd_trap(kBsdUlockWake, {0, word, 0});
    CHECK_EQ_U64(bad_type.trap.carry, 1);
    CHECK_EQ_I64(bad_type.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto bad_flag = f.bsd_trap(
        kBsdUlockWake, {kUlCompareAndWait | kUlfWaitAdaptiveSpin, word, 0});
    CHECK_EQ_U64(bad_flag.trap.carry, 1);
    CHECK_EQ_I64(bad_flag.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto conflict_flags = f.bsd_trap(
        kBsdUlockWake, {kUlCompareAndWait | kUlfWakeAll | kUlfWakeThread, word, 0});
    CHECK_EQ_U64(conflict_flags.trap.carry, 1);
    CHECK_EQ_I64(conflict_flags.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto non_owner = f.bsd_trap(
        kBsdUlockWake, {kUlCompareAndWait | kUlfWakeAllowNonOwner, word, 0});
    CHECK_EQ_U64(non_owner.trap.carry, 1);
    CHECK_EQ_I64(non_owner.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto zero_addr = f.bsd_trap(kBsdUlockWake, {kUlCompareAndWait, 0, 0});
    CHECK_EQ_U64(zero_addr.trap.carry, 1);
    CHECK_EQ_I64(zero_addr.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto misaligned = f.bsd_trap(kBsdUlockWake, {kUlCompareAndWait, word + 1, 0});
    CHECK_EQ_U64(misaligned.trap.carry, 1);
    CHECK_EQ_I64(misaligned.trap.errno_value,
                 cider::bridge::darwin::kDarwinEINVAL);
    const auto unmapped = f.bsd_trap(
        kBsdUlockWake,
        {kUlCompareAndWait,
         Fixture::kScratchBase + Fixture::kScratchSize + 128, 0});
    CHECK_EQ_U64(unmapped.trap.carry, 1);
    CHECK_EQ_I64(unmapped.trap.errno_value,
                 cider::bridge::darwin::kDarwinEFAULT);
    const auto no_waiters = f.bsd_trap(kBsdUlockWake, {kUlCompareAndWait, word, 0});
    CHECK_EQ_U64(no_waiters.trap.carry, 1);
    CHECK_EQ_I64(no_waiters.trap.errno_value,
                 cider::bridge::darwin::kDarwinENOENT);
    const auto no_waiters_noerrno = f.bsd_trap(
        kBsdUlockWake, {kUlCompareAndWait | kUlfNoErrno, word, 0});
    CHECK_EQ_U64(no_waiters_noerrno.trap.carry, 0);
    CHECK_EQ_I64(static_cast<int64_t>(no_waiters_noerrno.trap.v0),
                 -cider::bridge::darwin::kDarwinENOENT);
  }
}

void test_ulock_concurrency(Fixture& f) {
  const uint64_t word = f.alloc_scratch(16, 8);
  CHECK(f.write_u32(word, 42));

  // Single waiter woken by ulock_wake.
  {
    struct WaitResult {
      BridgeDispatchResult result{};
    };
    WaitResult wait_result{};
    std::atomic<bool> started{false};
    std::atomic<bool> done{false};
    std::thread waiter([&]() {
      started.store(true);
      wait_result.result =
          f.bsd_trap(kBsdUlockWait, {kUlCompareAndWait, word, 42, 500000});
      done.store(true);
    });
    while (!started.load()) std::this_thread::yield();
    BridgeDispatchResult wake{};
    bool woken = false;
    for (int attempt = 0; attempt < 200; ++attempt) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      wake = f.bsd_trap(kBsdUlockWake, {kUlCompareAndWait, word, 0});
      if (wake.trap.carry == 0) {
        woken = true;
        break;
      }
      if (done.load()) break;
    }
    waiter.join();
    CHECK(woken);
    CHECK_EQ_U64(wake.trap.carry, 0);
    CHECK_EQ_U64(wake.trap.v0, 0);
    CHECK_EQ_U64(wait_result.result.trap.carry, 0);
    CHECK_EQ_U64(wait_result.result.trap.v0, 0);
  }

  // Wake-all wakes both waiters.
  {
    CHECK(f.write_u32(word, 43));
    BridgeDispatchResult results[2]{};
    std::atomic<int> started{0};
    std::atomic<int> done{0};
    auto worker = [&](int idx) {
      started.fetch_add(1);
      results[idx] =
          f.bsd_trap(kBsdUlockWait, {kUlCompareAndWait, word, 43, 700000});
      done.fetch_add(1);
    };
    std::thread t0(worker, 0);
    std::thread t1(worker, 1);
    while (started.load() < 2) std::this_thread::yield();
    BridgeDispatchResult wake{};
    bool woken = false;
    for (int attempt = 0; attempt < 300; ++attempt) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      wake = f.bsd_trap(
          kBsdUlockWake, {kUlCompareAndWait | kUlfWakeAll, word, 0});
      if (wake.trap.carry == 0) {
        woken = true;
        break;
      }
      if (done.load() == 2) break;
    }
    t0.join();
    t1.join();
    CHECK(woken);
    CHECK_EQ_U64(wake.trap.carry, 0);
    CHECK_EQ_U64(results[0].trap.carry, 0);
    CHECK_EQ_U64(results[0].trap.v0, 0);
    CHECK_EQ_U64(results[1].trap.carry, 0);
    CHECK_EQ_U64(results[1].trap.v0, 0);
  }

  // Unfair lock (type 2): mismatch returns 0 waiters, wake works, waiter
  // returns remaining waiters count.
  {
    CHECK(f.write_u32(word, 5));
    const auto mismatch =
        f.bsd_trap(kBsdUlockWait, {kUlUnfairLock, word, 6, 100000});
    CHECK_EQ_U64(mismatch.trap.carry, 0);
    CHECK_EQ_U64(mismatch.trap.v0, 0);

    BridgeDispatchResult wait_result{};
    std::atomic<bool> started{false};
    std::thread waiter([&]() {
      started.store(true);
      wait_result =
          f.bsd_trap(kBsdUlockWait, {kUlUnfairLock, word, 5, 500000});
    });
    while (!started.load()) std::this_thread::yield();
    BridgeDispatchResult wake{};
    bool woken = false;
    for (int attempt = 0; attempt < 200; ++attempt) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      wake = f.bsd_trap(kBsdUlockWake, {kUlUnfairLock, word, 0});
      if (wake.trap.carry == 0) {
        woken = true;
        break;
      }
    }
    waiter.join();
    CHECK(woken);
    CHECK_EQ_U64(wake.trap.carry, 0);
    CHECK_EQ_U64(wait_result.trap.carry, 0);
    CHECK_EQ_U64(wait_result.trap.v0, 0);
  }

  // Shared type 3 uses shared futex wait/wake path.
  {
    CHECK(f.write_u32(word, 9));
    const auto mismatch = f.bsd_trap(
        kBsdUlockWait, {kUlCompareAndWaitShared, word, 8, 100000});
    CHECK_EQ_U64(mismatch.trap.carry, 0);
    CHECK_EQ_U64(mismatch.trap.v0, 0);
    BridgeDispatchResult wait_result{};
    std::atomic<bool> started{false};
    std::thread waiter([&]() {
      started.store(true);
      wait_result = f.bsd_trap(
          kBsdUlockWait, {kUlCompareAndWaitShared, word, 9, 500000});
    });
    while (!started.load()) std::this_thread::yield();
    BridgeDispatchResult wake{};
    bool woken = false;
    for (int attempt = 0; attempt < 200; ++attempt) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      wake = f.bsd_trap(
          kBsdUlockWake, {kUlCompareAndWaitShared, word, 0});
      if (wake.trap.carry == 0) {
        woken = true;
        break;
      }
    }
    waiter.join();
    CHECK(woken);
    CHECK_EQ_U64(wake.trap.carry, 0);
    CHECK_EQ_U64(wait_result.trap.carry, 0);
    CHECK_EQ_U64(wait_result.trap.v0, 0);
  }
}

int run_all() {
  Fixture f;
  if (!f.init()) {
    return 1;
  }
  CHECK(MachStartup::is_handled_call(kTrapMachVmAllocate));
  CHECK(MachStartup::is_handled_call(kTrapMachVmDeallocate));
  CHECK(MachStartup::is_handled_call(kTrapMachVmProtect));
  CHECK(MachStartup::is_handled_call(kTrapMachVmMap));
  CHECK(MachStartup::is_handled_call(kTrapMachPortAllocate));
  CHECK(MachStartup::is_handled_call(kTrapMachPortDeallocate));
  CHECK(MachStartup::is_handled_call(kTrapMachPortModRefs));
  CHECK(MachStartup::is_handled_call(kTrapMachPortInsertRight));
  CHECK(MachStartup::is_handled_call(kTrapMachPortConstruct));
  CHECK(MachStartup::is_handled_call(kTrapMachPortDestruct));
  CHECK(MachStartup::is_handled_call(kTrapMachMsg));
  CHECK(MachStartup::is_handled_call(kTrapMachMsgOverwrite));
  CHECK(MachStartup::is_handled_call(kTrapMachMsg2));
  CHECK(!MachStartup::is_handled_call(27));  // B5 thread_self_trap
  CHECK(!MachStartup::is_handled_call(89));  // B5 timebase

  test_mach_vm_allocate_writeback_and_alignment(f);
  test_mach_vm_protect(f);
  test_mach_vm_map_trap(f);
  test_port_lifecycle(f);
  test_mach_msg_mig_vm_and_info(f);
  test_mach_msg_boundaries_and_args(f);
  test_thread_identity_workq_ctl(f);
  test_ulock_errors_and_timeouts(f);
  test_ulock_concurrency(f);

  std::printf("d4_mach_thread_test: checks=%d failures=%d\n", g_checks,
              g_failures);
  return g_failures == 0 ? 0 : 1;
}

}  // namespace

int main() { return run_all(); }
