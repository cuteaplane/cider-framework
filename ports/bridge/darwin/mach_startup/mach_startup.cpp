// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: Mach VM/port/message trap dispatch.

#include "bridge/darwin/mach_startup/mach_startup.h"

#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <limits>

namespace cider::bridge::darwin::mach_startup {

namespace {

using api::RegionState;
using api::SparseRegion;
using api::TrapClass;
using api::TrapRequest;
using api::TrapResult;
using api::VmError;
using api::VmStatus;

constexpr uint64_t kPage = api::kGuestPageSize;

uint32_t get_u32(const uint8_t* p) noexcept {
  uint32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

int32_t get_i32(const uint8_t* p) noexcept {
  int32_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

uint64_t get_u64(const uint8_t* p) noexcept {
  uint64_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

void put_u32(std::vector<uint8_t>& b, size_t offset, uint32_t v) noexcept {
  std::memcpy(b.data() + offset, &v, sizeof(v));
}

void put_i32(std::vector<uint8_t>& b, size_t offset, int32_t v) noexcept {
  std::memcpy(b.data() + offset, &v, sizeof(v));
}

bool has_args(const TrapRequest& request, uint32_t count) noexcept {
  for (uint32_t i = 0; i < count; ++i) {
    if (!request.has_arg(i)) {
      return false;
    }
  }
  return true;
}

bool view_range_writable(const GuestMemoryView& memory, uint64_t addr,
                         size_t length) noexcept {
  if (addr == 0 || length == 0 || !memory.valid()) {
    return false;
  }
  if (addr > std::numeric_limits<uint64_t>::max() - length) {
    return false;
  }
  const uint64_t end = addr + length;
  uint64_t cursor = addr;
  while (cursor < end) {
    SparseRegion region{};
    if (!memory.find_region(cursor, region)) {
      return false;
    }
    if (region.state != RegionState::mapped ||
        !api::has_protection(region.protection, api::MemoryProtection::write)) {
      return false;
    }
    if (region.range.end <= cursor) {
      return false;
    }
    cursor = region.range.end < end ? region.range.end : end;
  }
  return true;
}

uint32_t arg_u32(const TrapRequest& request, uint32_t index) noexcept {
  return static_cast<uint32_t>(request.args[index]);
}

int32_t arg_i32(const TrapRequest& request, uint32_t index) noexcept {
  return static_cast<int32_t>(static_cast<uint32_t>(request.args[index]));
}

uint32_t msg_trailer_size(uint64_t options) noexcept {
  static constexpr uint32_t kSizes[8] = {8, 12, 20, 52, 60, 68, 68, 68};
  return kSizes[static_cast<unsigned>((options >> 24) & 7u)];
}

uint32_t host_memsize_u32(uint64_t memsize) noexcept {
  return memsize > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(memsize);
}

uint32_t host_info_words(int32_t flavor, int32_t* out, uint32_t cap,
                         uint32_t ncpu, uint64_t memsize) noexcept {
  switch (flavor) {
    case 1: {  // HOST_BASIC_INFO
      int32_t v[12] = {static_cast<int32_t>(ncpu),
                       static_cast<int32_t>(ncpu),
                       static_cast<int32_t>(host_memsize_u32(memsize)),
                       0x0100000C,
                       2,
                       0,
                       static_cast<int32_t>(ncpu),
                       static_cast<int32_t>(ncpu),
                       static_cast<int32_t>(ncpu),
                       static_cast<int32_t>(ncpu),
                       0,
                       0};
      std::memcpy(&v[10], &memsize, sizeof(memsize));
      const uint32_t n = cap < 12 ? cap : 12;
      if (n > 0) {
        std::memcpy(out, v, n * sizeof(int32_t));
      }
      return n;
    }
    case 3: {  // HOST_SCHED_INFO
      int32_t v[2] = {1, 1};
      const uint32_t n = cap < 2 ? cap : 2;
      if (n > 0) {
        std::memcpy(out, v, n * sizeof(int32_t));
      }
      return n;
    }
    case 5: {  // HOST_PRIORITY_INFO
      int32_t v[8] = {31, 47, 31, 0, 4, 63, 80, 127};
      const uint32_t n = cap < 8 ? cap : 8;
      if (n > 0) {
        std::memcpy(out, v, n * sizeof(int32_t));
      }
      return n;
    }
    case 11: {  // HOST_CAN_HAS_DEBUGGER
      if (cap < 1) {
        return 0;
      }
      out[0] = 0;
      return 1;
    }
    case 12: {  // HOST_PREFERRED_USER_ARCH
      int32_t v[2] = {0x0100000C, 2};
      const uint32_t n = cap < 2 ? cap : 2;
      if (n > 0) {
        std::memcpy(out, v, n * sizeof(int32_t));
      }
      return n;
    }
    default: {
      const uint32_t n = cap > 64 ? 64 : cap;
      if (n > 0) {
        std::memset(out, 0, n * sizeof(int32_t));
      }
      return n;
    }
  }
}

uint32_t task_info_words(int32_t flavor, int32_t* out, uint32_t cap,
                         int32_t pid) noexcept {
  if (cap > 128) {
    cap = 128;
  }
  if (cap > 0) {
    std::memset(out, 0, cap * sizeof(int32_t));
  }
  auto put64 = [&](size_t word_offset, uint64_t value) {
    if (word_offset + 2 <= cap) {
      std::memcpy(out + word_offset, &value, sizeof(value));
    }
  };
  auto put32 = [&](size_t word_offset, uint32_t value) {
    if (word_offset < cap) {
      out[word_offset] = static_cast<int32_t>(value);
    }
  };
  switch (flavor) {
    case 1: {  // TASK_ABSOLUTETIME_INFO (8 words)
      return cap < 8 ? cap : 8;
    }
    case 2:  // TASK_EVENTS_INFO
      return cap < 8 ? cap : 8;
    case 3: {  // TASK_THREAD_TIMES_INFO
      rusage ru{};
      if (pid <= 0 || pid == static_cast<int32_t>(::getpid())) {
        ::getrusage(RUSAGE_SELF, &ru);
      }
      if (cap >= 1) out[0] = static_cast<int32_t>(ru.ru_utime.tv_sec);
      if (cap >= 2) out[1] = static_cast<int32_t>(ru.ru_utime.tv_usec);
      if (cap >= 3) out[2] = static_cast<int32_t>(ru.ru_stime.tv_sec);
      if (cap >= 4) out[3] = static_cast<int32_t>(ru.ru_stime.tv_usec);
      return cap < 4 ? cap : 4;
    }
    case 4: {  // TASK_BASIC_INFO_32
      put32(0, 0);
      put32(1, 0);
      put32(2, 0);
      put32(7, 1);
      return cap < 8 ? cap : 8;
    }
    case 5:
    case 18: {  // TASK_BASIC_INFO_64 / TASK_BASIC_INFO_64_2, 10 words pack(4)
      put32(0, 0);
      put64(1, 0);
      put64(3, 0);
      put32(9, 1);
      return cap < 10 ? cap : 10;
    }
    case 7:  // TASK_KERNELMEMORY_INFO
      return cap < 8 ? 0 : 8;
    case 13: {  // TASK_SECURITY_TOKEN
      if (cap < 2) {
        return 0;
      }
      out[0] = static_cast<int32_t>(::geteuid());
      out[1] = static_cast<int32_t>(::getegid());
      return 2;
    }
    case 14:  // TASK_SCHED_INFO (obsolete)
      return 0;
    case 15: {  // TASK_AUDIT_TOKEN
      if (cap < 8) {
        return 0;
      }
      out[0] = -1;
      out[1] = static_cast<int32_t>(::geteuid());
      out[2] = static_cast<int32_t>(::getegid());
      out[3] = static_cast<int32_t>(::getuid());
      out[4] = static_cast<int32_t>(::getgid());
      out[5] = pid != 0 ? pid : static_cast<int32_t>(::getpid());
      out[6] = 1;
      out[7] = 1;
      return 8;
    }
    case 16:  // TASK_AFFINITY_TAG_INFO
      return cap < 4 ? 0 : 4;
    case 17: {  // TASK_DYLD_INFO
      if (cap < 4) {
        return 0;
      }
      put64(0, 0);
      put64(2, 0);
      if (cap == 4) {
        return 4;
      }
      put32(4, 1);  // TASK_DYLD_ALL_IMAGE_INFO_64
      return 5;
    }
    case 19:  // TASK_EXTMOD_INFO
      return cap < 16 ? 0 : 16;
    case 20:  // MACH_TASK_BASIC_INFO
      put64(0, 0);
      put64(2, 0);
      put64(4, 0);
      put32(10, 1);
      return cap < 12 ? cap : 12;
    case 21:
    case 26:
      return cap < 12 ? cap : 12;
    case 22:
    case 23: {  // TASK_VM_INFO[_PURGEABLE]
      // pack(4): virtual_size@0, region_count@8, page_size@12, ...
      put64(0, 0);
      put32(2, 256);
      put32(3, static_cast<uint32_t>(kPage));
      return cap < 93 ? cap : 93;
    }
    case 25:  // TASK_WAIT_STATE_INFO
      return cap < 8 ? 0 : 8;
    case 28:  // TASK_FLAGS_INFO
      if (cap < 1) {
        return 0;
      }
      out[0] = 0x3;  // TF_LP64 | TF_64B_DATA
      return 1;
    default:
      return cap > 128 ? 128 : cap;
  }
}

}  // namespace

MachStartup::MachStartup(GuestMemoryView memory,
                         MachStartupConfig config) noexcept
    : ports_(0x100), memory_(memory), config_(config) {
  const long online = ::sysconf(_SC_NPROCESSORS_ONLN);
  ncpu_ = config_.ncpu != 0 ? config_.ncpu
                            : (online > 0 ? static_cast<uint32_t>(online) : 1u);
  const long pages = ::sysconf(_SC_PHYS_PAGES);
  const long page_size = ::sysconf(_SC_PAGESIZE);
  memsize_ = config_.memsize != 0
                 ? config_.memsize
                 : (pages > 0 && page_size > 0
                        ? static_cast<uint64_t>(pages) *
                              static_cast<uint64_t>(page_size)
                        : (uint64_t{8} << 30));
  pid_ = config_.pid != 0 ? config_.pid : static_cast<int32_t>(::getpid());
  next_vm_hint_ = config_.mmap_hint != 0 ? config_.mmap_hint : 0x200000000ull;
  if (config_.task_self_port != 0) {
    ports_.install_special(config_.task_self_port, PortKind::task_self);
  }
  if (config_.host_self_port != 0) {
    ports_.install_special(config_.host_self_port, PortKind::host_self);
  }
  if (config_.host_priv_port != 0) {
    ports_.install_special(config_.host_priv_port, PortKind::host_priv);
  }
  if (config_.thread_self_port != 0) {
    ports_.install_special(config_.thread_self_port, PortKind::thread_self);
  }
  if (config_.reply_port != 0) {
    ports_.install_special(config_.reply_port, PortKind::reply);
  }
}

void MachStartup::set_task_self_port(uint32_t name) noexcept {
  if (name != 0) {
    ports_.install_special(name, PortKind::task_self);
    config_.task_self_port = name;
  }
}

void MachStartup::set_host_self_port(uint32_t name) noexcept {
  if (name != 0) {
    ports_.install_special(name, PortKind::host_self);
    config_.host_self_port = name;
  }
}

void MachStartup::set_thread_self_port(uint32_t name) noexcept {
  if (name != 0) {
    ports_.install_special(name, PortKind::thread_self);
    config_.thread_self_port = name;
  }
}

void MachStartup::set_reply_port(uint32_t name) noexcept {
  if (name != 0) {
    ports_.install_special(name, PortKind::reply);
    config_.reply_port = name;
  }
}

bool MachStartup::is_handled_call(uint32_t call_number) noexcept {
  switch (call_number) {
    case kTrapMachVmAllocate:
    case kTrapMachVmPurgableControl:
    case kTrapMachVmDeallocate:
    case kTrapMachVmProtect:
    case kTrapMachVmMap:
    case kTrapMachPortAllocate:
    case kTrapMachPortDeallocate:
    case kTrapMachPortModRefs:
    case kTrapMachPortInsertRight:
    case kTrapMachPortConstruct:
    case kTrapMachPortDestruct:
    case kTrapMachMsg:
    case kTrapMachMsgOverwrite:
    case kTrapMachMsg2:
      return true;
    default:
      return false;
  }
}

BridgeDispatchResult MachStartup::mach_ok(uint64_t value,
                                          uint64_t detail) const noexcept {
  return BridgeDispatchResult{TrapResult::ok(value), BridgeDispatchStatus::ok,
                              detail};
}

BridgeDispatchResult MachStartup::dispatch(
    const TrapRequest& request) noexcept {
  if (request.contract_version != api::kTrapContractVersion ||
      request.trap_class != TrapClass::mach) {
    return {TrapResult::ok(kKernInvalidArgument),
            BridgeDispatchStatus::invalid_request, request.call_number};
  }
  switch (request.call_number) {
    case kTrapMachVmAllocate:
      return trap_vm_allocate(request);
    case kTrapMachVmPurgableControl:
      return trap_vm_purgable(request);
    case kTrapMachVmDeallocate:
      return trap_vm_deallocate(request);
    case kTrapMachVmProtect:
      return trap_vm_protect(request);
    case kTrapMachVmMap:
      return trap_vm_map(request);
    case kTrapMachPortAllocate:
      return trap_port_allocate(request);
    case kTrapMachPortDeallocate:
      return trap_port_deallocate(request);
    case kTrapMachPortModRefs:
      return trap_port_mod_refs(request);
    case kTrapMachPortInsertRight:
      return trap_port_insert_right(request);
    case kTrapMachPortConstruct:
      return trap_port_construct(request);
    case kTrapMachPortDestruct:
      return trap_port_destruct(request);
    case kTrapMachMsg:
      return trap_mach_msg(request);
    case kTrapMachMsgOverwrite:
      return trap_mach_msg_overwrite(request);
    case kTrapMachMsg2:
      return trap_mach_msg2(request);
    default:
      return mach_ok(kKernNotSupported, request.call_number);
  }
}

BridgeDispatchResult MachStartup::trap_vm_allocate(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 4)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  const uint64_t addr_ptr = request.args[1];
  uint64_t in_addr = 0;
  uint64_t kr = read_address_ptr(addr_ptr, in_addr);
  if (kr != kKernSuccess) {
    return mach_ok(kr);
  }
  // Verify the in/out pointer is writable before allocating so a bad pointer
  // never leaks a mapping.
  kr = write_address_ptr(addr_ptr, in_addr);
  if (kr != kKernSuccess) {
    return mach_ok(kr);
  }
  uint64_t out_addr = 0;
  kr = vm_allocate(in_addr, request.args[2], /*mask=*/0, request.args[3],
                   kVmProtRead | kVmProtWrite, out_addr);
  if (kr == kKernSuccess) {
    const uint64_t wr = write_address_ptr(addr_ptr, out_addr);
    if (wr != kKernSuccess) {
      (void)vm_deallocate(out_addr, request.args[2]);
      return mach_ok(wr);
    }
  }
  return mach_ok(kr, kr == kKernSuccess ? out_addr : 0);
}

BridgeDispatchResult MachStartup::trap_vm_deallocate(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 3)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  return mach_ok(vm_deallocate(request.args[1], request.args[2]));
}

BridgeDispatchResult MachStartup::trap_vm_protect(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 5)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  return mach_ok(vm_protect(request.args[1], request.args[2],
                            arg_u32(request, 3) != 0, request.args[4]));
}

BridgeDispatchResult MachStartup::trap_vm_map(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 6)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  const uint64_t addr_ptr = request.args[1];
  uint64_t in_addr = 0;
  uint64_t kr = read_address_ptr(addr_ptr, in_addr);
  if (kr != kKernSuccess) {
    return mach_ok(kr);
  }
  kr = write_address_ptr(addr_ptr, in_addr);
  if (kr != kKernSuccess) {
    return mach_ok(kr);
  }
  uint64_t out_addr = 0;
  kr = vm_map(in_addr, request.args[2], request.args[3], request.args[4],
              /*offset=*/0, /*copy=*/false, request.args[5], kVmProtAll,
              /*inheritance=*/0, out_addr);
  if (kr == kKernSuccess) {
    const uint64_t wr = write_address_ptr(addr_ptr, out_addr);
    if (wr != kKernSuccess) {
      (void)vm_deallocate(out_addr, request.args[2]);
      return mach_ok(wr);
    }
  }
  return mach_ok(kr, kr == kKernSuccess ? out_addr : 0);
}

BridgeDispatchResult MachStartup::trap_vm_purgable(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 4)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  const uint64_t state_ptr = request.args[3];
  if (state_ptr != 0) {
    const int32_t state = 0;
    VmError error{};
    if (!memory_.valid() ||
        memory_.copy_out(state_ptr, &state, sizeof(state), error) !=
            VmStatus::ok) {
      return mach_ok(kKernInvalidAddress);
    }
  }
  return mach_ok(kKernSuccess);
}

BridgeDispatchResult MachStartup::trap_port_allocate(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 3)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  const uint32_t right = arg_u32(request, 1);
  const bool valid_right = right == kMachPortRightReceive ||
                           right == kMachPortRightPortSet ||
                           right == kMachPortRightDeadName;
  if (!valid_right) {
    return mach_ok(kKernInvalidArgument, right);
  }
  const uint64_t name_ptr = request.args[2];
  if (!view_range_writable(memory_, name_ptr, sizeof(uint32_t))) {
    return mach_ok(kKernInvalidAddress);
  }
  const uint32_t name = ports_.allocate(right);
  if (name == 0) {
    return mach_ok(kKernNoSpace, right);
  }
  VmError error{};
  if (memory_.copy_out(name_ptr, &name, sizeof(name), error) != VmStatus::ok) {
    (void)ports_.destroy(name);
    return mach_ok(kKernInvalidAddress);
  }
  return mach_ok(kKernSuccess, name);
}

BridgeDispatchResult MachStartup::trap_port_deallocate(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 2)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  return mach_ok(ports_.deallocate(arg_u32(request, 1)));
}

BridgeDispatchResult MachStartup::trap_port_mod_refs(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 4)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  return mach_ok(ports_.mod_refs(arg_u32(request, 1), arg_u32(request, 2),
                                 arg_i32(request, 3)));
}

BridgeDispatchResult MachStartup::trap_port_insert_right(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 4)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  return mach_ok(ports_.insert_right(arg_u32(request, 1), arg_u32(request, 2),
                                     arg_u32(request, 3)));
}

BridgeDispatchResult MachStartup::trap_port_construct(
    const TrapRequest& request) noexcept {
  // Strict XNU x86_64 trap 24 = _kernelrpc_mach_port_construct_trap.
  // trap 25 = destruct, MIG 3205 = mach_port_destroy. Validate options* is
  // readable (when non-null) and name* is writable before touching the port
  // table so any error leaves all existing port records untouched.
  if (!has_args(request, 4)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  uint32_t option_flags = 0;
  const uint64_t options_ptr = request.args[1];
  if (options_ptr != 0) {
    VmError error{};
    if (!memory_.valid() ||
        memory_.copy_in(&option_flags, options_ptr, sizeof(option_flags),
                        error) != VmStatus::ok) {
      return mach_ok(kKernInvalidAddress);
    }
  }
  const uint64_t name_ptr = request.args[3];
  if (!view_range_writable(memory_, name_ptr, sizeof(uint32_t))) {
    return mach_ok(kKernInvalidAddress);
  }
  uint32_t name = 0;
  const uint64_t kr = ports_.construct(option_flags, request.args[2], name);
  if (kr != kKernSuccess) {
    return mach_ok(kr);
  }
  VmError error{};
  if (memory_.copy_out(name_ptr, &name, sizeof(name), error) != VmStatus::ok) {
    (void)ports_.destroy(name);
    return mach_ok(kKernInvalidAddress);
  }
  return mach_ok(kKernSuccess, name);
}

BridgeDispatchResult MachStartup::trap_port_destruct(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 4)) {
    return mach_ok(kKernInvalidArgument);
  }
  if (!ports_.is_self_task(arg_u32(request, 0))) {
    return mach_ok(kKernInvalidTask, arg_u32(request, 0));
  }
  return mach_ok(ports_.destruct(arg_u32(request, 1), arg_i32(request, 2),
                                 request.args[3]));
}

BridgeDispatchResult MachStartup::trap_mach_msg(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 6)) {
    return mach_ok(kMachSendInvalidData);
  }
  MsgCall call{};
  call.msg_ptr = request.args[0];
  call.rcv_ptr = request.args[0];
  call.options = static_cast<uint32_t>(request.args[1]);
  call.send_size = static_cast<uint32_t>(request.args[2]);
  call.rcv_size = static_cast<uint32_t>(request.args[3]);
  call.rcv_name = static_cast<uint32_t>(request.args[4]);
  call.timeout_ms = static_cast<uint32_t>(request.args[5]);
  call.notify = request.has_arg(6) ? static_cast<uint32_t>(request.args[6]) : 0;
  return mach_ok(handle_msg_call(call));
}

BridgeDispatchResult MachStartup::trap_mach_msg_overwrite(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 6)) {
    return mach_ok(kMachSendInvalidData);
  }
  MsgCall call{};
  call.msg_ptr = request.args[0];
  const uint64_t rcv_msg =
      request.has_arg(7) ? request.args[7] : uint64_t{0};
  call.rcv_ptr = rcv_msg != 0 ? rcv_msg : request.args[0];
  call.options = static_cast<uint32_t>(request.args[1]);
  call.send_size = static_cast<uint32_t>(request.args[2]);
  call.rcv_size = static_cast<uint32_t>(request.args[3]);
  call.rcv_name = static_cast<uint32_t>(request.args[4]);
  call.timeout_ms = static_cast<uint32_t>(request.args[5]);
  call.notify = request.has_arg(6) ? static_cast<uint32_t>(request.args[6]) : 0;
  return mach_ok(handle_msg_call(call));
}

BridgeDispatchResult MachStartup::trap_mach_msg2(
    const TrapRequest& request) noexcept {
  if (!has_args(request, 8)) {
    return mach_ok(kMachSendInvalidData);
  }
  const uint64_t data = request.args[0];
  const uint64_t options = request.args[1];
  if ((options & kMach64MsgVector) != 0) {
    return mach_ok(kMachSendInvalidOptions, kTrapMachMsg2);
  }
  const uint64_t mb_ss = request.args[2];
  const uint64_t mr_lp = request.args[3];
  const uint64_t mv_id = request.args[4];
  const uint64_t dc_rn = request.args[5];
  const uint64_t rs_pr = request.args[6];

  MsgCall call{};
  call.msg_ptr = data;
  call.rcv_ptr = data;
  call.options = options;
  call.send_size = static_cast<uint32_t>(mb_ss >> 32);
  call.rcv_size = static_cast<uint32_t>(rs_pr);
  call.rcv_name = static_cast<uint32_t>(dc_rn >> 32);
  call.timeout_ms = static_cast<uint32_t>(request.args[7]);
  call.notify = 0;
  call.desc_count = static_cast<uint32_t>(dc_rn);
  call.explicit_header = true;
  call.header.bits = static_cast<uint32_t>(mb_ss);
  call.header.size = call.send_size;
  call.header.remote = static_cast<uint32_t>(mr_lp);
  call.header.local = static_cast<uint32_t>(mr_lp >> 32);
  call.header.voucher = static_cast<uint32_t>(mv_id);
  call.header.id = static_cast<int32_t>(static_cast<uint32_t>(mv_id >> 32));
  return mach_ok(handle_msg_call(call));
}

uint64_t MachStartup::build_mig_reply(const MachMsgHeader& req, int32_t ret,
                                      const void* payload, uint32_t payload_len,
                                      uint64_t options,
                                      std::vector<uint8_t>& out,
                                      uint32_t& out_msg_size) noexcept {
  const uint32_t trailer_size = msg_trailer_size(options);
  const uint32_t msg_size = 24u + 8u + 4u + payload_len;
  out.assign(static_cast<size_t>(msg_size) + trailer_size, 0);
  put_u32(out, 0, kMachMsgTypeMoveSendOnce << 8);
  put_u32(out, 4, msg_size);
  put_u32(out, 8, 0);
  put_u32(out, 12, req.local);
  put_u32(out, 16, 0);
  put_i32(out, 20, req.id + 100);
  // MIG NDR record: {0,0,0,0, 1,0,0,0}.
  out[28] = 1;
  put_i32(out, 32, ret);
  if (payload_len != 0 && payload != nullptr) {
    std::memcpy(out.data() + 36, payload, payload_len);
  }
  if (trailer_size >= 4) {
    put_u32(out, msg_size, 0);
  }
  if (trailer_size >= 8) {
    put_u32(out, msg_size + 4, trailer_size);
  }
  out_msg_size = msg_size;
  return kMachMsgSuccess;
}

uint64_t MachStartup::handle_kernel_mig(PortKind kind,
                                        const ParsedMessage& msg,
                                        uint64_t rcv_options,
                                        std::vector<uint8_t>& reply_out,
                                        uint32_t& reply_msg_size) noexcept {
  const uint8_t* const d = msg.data;
  const uint32_t n = msg.data_size;
  auto u32 = [&](uint32_t off) -> uint32_t {
    return (d != nullptr && static_cast<uint64_t>(off) + 4 <= n)
               ? get_u32(d + off)
               : 0;
  };
  auto i32 = [&](uint32_t off) -> int32_t {
    return (d != nullptr && static_cast<uint64_t>(off) + 4 <= n)
               ? get_i32(d + off)
               : 0;
  };
  auto u64 = [&](uint32_t off) -> uint64_t {
    return (d != nullptr && static_cast<uint64_t>(off) + 8 <= n)
               ? get_u64(d + off)
               : 0;
  };
  auto reply = [&](int32_t ret, const void* payload, uint32_t len) -> uint64_t {
    return build_mig_reply(msg.hdr, ret, payload, len, rcv_options, reply_out,
                           reply_msg_size);
  };

  const bool is_task = kind == PortKind::task_self;
  const bool is_host = kind == PortKind::host_self || kind == PortKind::host_priv;

  switch (msg.hdr.id) {
    case kMigMachVmAllocate: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 20) return reply(kKernInvalidArgument, nullptr, 0);
      uint64_t out_addr = 0;
      const uint64_t kr =
          vm_allocate(u64(0), u64(8), 0, u32(16),
                      kVmProtRead | kVmProtWrite, out_addr);
      if (kr != kKernSuccess) return reply(static_cast<int32_t>(kr), nullptr, 0);
      return reply(static_cast<int32_t>(kKernSuccess), &out_addr, 8);
    }
    case kMigMachVmDeallocate: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 16) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(vm_deallocate(u64(0), u64(8))), nullptr, 0);
    }
    case kMigMachVmProtect: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 24) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(vm_protect(u64(0), u64(8), i32(16) != 0,
                                                   u32(20))),
                   nullptr, 0);
    }
    case kMigMachVmMap: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 44) return reply(kKernInvalidArgument, nullptr, 0);
      if (msg.port_count > 0 && msg.port_names[0] != 0) {
        // Memory-entry backed mappings are not modelled in mach_startup.
        return reply(kKernInvalidArgument, nullptr, 0);
      }
      const uint64_t addr = u64(0);
      const uint64_t size = u64(8);
      const uint64_t mask = u64(16);
      const uint32_t flags = u32(24);
      const uint64_t offset = u64(28);
      const bool copy = i32(36) != 0;
      const uint32_t cur = u32(40);
      const uint32_t maxp = n >= 48 ? u32(44) : kVmProtAll;
      const uint32_t inheritance = n >= 52 ? u32(48) : 0;
      uint64_t out_addr = 0;
      const uint64_t kr = vm_map(addr, size, mask, flags, offset, copy, cur,
                                 maxp, inheritance, out_addr);
      if (kr != kKernSuccess) return reply(static_cast<int32_t>(kr), nullptr, 0);
      return reply(static_cast<int32_t>(kKernSuccess), &out_addr, 8);
    }
    case kMigHostInfo: {
      if (!is_host) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 8) return reply(kKernInvalidArgument, nullptr, 0);
      const int32_t flavor = i32(0);
      uint32_t count = u32(4);
      if (count > 128) count = 128;
      int32_t words[128] = {};
      const uint32_t got =
          host_info_words(flavor, words, count, ncpu_, memsize_);
      std::vector<uint8_t> payload(4 + static_cast<size_t>(got) * 4, 0);
      std::memcpy(payload.data(), &got, 4);
      if (got != 0) {
        std::memcpy(payload.data() + 4, words, static_cast<size_t>(got) * 4);
      }
      return reply(static_cast<int32_t>(kKernSuccess), payload.data(),
                   static_cast<uint32_t>(payload.size()));
    }
    case kMigHostPageSize: {
      if (!is_host) return reply(kKernInvalidArgument, nullptr, 0);
      const uint64_t page = kPage;
      return reply(static_cast<int32_t>(kKernSuccess), &page, 8);
    }
    case kMigTaskInfoFromUser: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 8) return reply(kKernInvalidArgument, nullptr, 0);
      const int32_t flavor = i32(0);
      uint32_t count = u32(4);
      if (count > 128) count = 128;
      if (flavor == 24) {  // TASK_TRACE_MEMORY_INFO
        return reply(static_cast<int32_t>(kKernNotSupported), nullptr, 0);
      }
      int32_t words[128] = {};
      const uint32_t got = task_info_words(flavor, words, count, pid_);
      if (got == 0) {
        return reply(kKernInvalidArgument, nullptr, 0);
      }
      std::vector<uint8_t> payload(4 + static_cast<size_t>(got) * 4, 0);
      std::memcpy(payload.data(), &got, 4);
      std::memcpy(payload.data() + 4, words, static_cast<size_t>(got) * 4);
      return reply(static_cast<int32_t>(kKernSuccess), payload.data(),
                   static_cast<uint32_t>(payload.size()));
    }
    case kMigMachPortAllocate: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 4) return reply(kKernInvalidArgument, nullptr, 0);
      const uint32_t right = u32(0);
      uint32_t name = ports_.allocate(right);
      if (name == 0) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(kKernSuccess), &name, 4);
    }
    case kMigMachPortDestroy: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 4) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(ports_.destroy(u32(0))), nullptr, 0);
    }
    case kMigMachPortDeallocate: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 4) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(ports_.deallocate(u32(0))), nullptr, 0);
    }
    case kMigMachPortGetRefs: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 8) return reply(kKernInvalidArgument, nullptr, 0);
      uint32_t refs = 0;
      const uint64_t kr = ports_.get_refs(u32(0), u32(4), refs);
      if (kr != kKernSuccess) return reply(static_cast<int32_t>(kr), nullptr, 0);
      return reply(static_cast<int32_t>(kKernSuccess), &refs, 4);
    }
    case kMigMachPortModRefs: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 12) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(ports_.mod_refs(u32(0), u32(4), i32(8))),
                   nullptr, 0);
    }
    case kMigMachPortInsertRight: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 12) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(ports_.insert_right(u32(0), u32(4),
                                                            u32(8))),
                   nullptr, 0);
    }
    case kMigMachPortDestruct: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 16) return reply(kKernInvalidArgument, nullptr, 0);
      return reply(static_cast<int32_t>(ports_.destruct(u32(0), i32(4), u64(8))),
                   nullptr, 0);
    }
    case kMigMachPortConstruct: {
      if (!is_task) return reply(kKernInvalidArgument, nullptr, 0);
      if (n < 16) return reply(kKernInvalidArgument, nullptr, 0);
      uint32_t name = 0;
      const uint64_t kr = ports_.construct(u32(0), u64(8), name);
      if (kr != kKernSuccess) return reply(static_cast<int32_t>(kr), nullptr, 0);
      return reply(static_cast<int32_t>(kKernSuccess), &name, 4);
    }
    default:
      return reply(kMigBadId, nullptr, 0);
  }
}

uint64_t MachStartup::handle_msg_call(const MsgCall& call) noexcept {
  const bool do_send = (call.options & kMachSendMsg) != 0;
  const bool do_rcv = (call.options & kMachRcvMsg) != 0;
  if (!do_send && !do_rcv) {
    return kMachMsgSuccess;
  }
  if (!memory_.valid()) {
    return do_send ? kMachSendInvalidData : kMachRcvInvalidData;
  }

  std::vector<uint8_t> send_bytes;
  MachMsgHeader hdr{};
  ParsedMessage parsed{};
  bool kernel_dest = false;
  PortKind dest_kind = PortKind::normal;
  std::vector<uint8_t> reply_bytes;
  uint32_t reply_msg_size = 0;

  if (do_send) {
    if (call.msg_ptr == 0) {
      return kMachSendInvalidData;
    }
    if (call.send_size < 24 || (call.send_size & 3u) != 0) {
      return kMachSendMsgTooSmall;
    }
    if (call.send_size > (1u << 20)) {
      return kMachSendTooLarge;
    }
    VmError error{};
    if (call.explicit_header) {
      hdr = call.header;
      if (hdr.size != call.send_size) {
        if (hdr.size < 24 || hdr.size > call.send_size) {
          return kMachSendInvalidHeader;
        }
      }
      send_bytes.assign(call.send_size, 0);
      put_u32(send_bytes, 0, hdr.bits);
      put_u32(send_bytes, 4, hdr.size);
      put_u32(send_bytes, 8, hdr.remote);
      put_u32(send_bytes, 12, hdr.local);
      put_u32(send_bytes, 16, hdr.voucher);
      put_i32(send_bytes, 20, hdr.id);
      if (call.send_size > 24) {
        if (call.msg_ptr > std::numeric_limits<uint64_t>::max() - 24) {
          return kMachSendInvalidData;
        }
        const size_t body_len = static_cast<size_t>(call.send_size - 24);
        if (memory_.copy_in(send_bytes.data() + 24, call.msg_ptr + 24, body_len,
                            error) != VmStatus::ok) {
          return kMachSendInvalidData;
        }
      }
      hdr.size = call.send_size;
    } else {
      if (memory_.copy_in(&hdr, call.msg_ptr, sizeof(hdr), error) !=
          VmStatus::ok) {
        return kMachSendInvalidData;
      }
      if (hdr.size < 24 || hdr.size > call.send_size ||
          (hdr.size & 3u) != 0) {
        return kMachSendInvalidData;
      }
      send_bytes.resize(hdr.size);
      if (memory_.copy_in(send_bytes.data(), call.msg_ptr, hdr.size, error) !=
          VmStatus::ok) {
        return kMachSendInvalidData;
      }
    }

    // mach_msg2 passes the descriptor count separately from the packed
    // header; enforce XNU's bounds before parsing the body.
    if (call.explicit_header) {
      if ((hdr.bits & kMachMsgBitsComplex) == 0) {
        if (call.desc_count != 0) {
          return kMachSendTooLarge;
        }
      } else {
        if (hdr.size < 28 ||
            call.desc_count > (hdr.size - 28) / 12 ||
            call.desc_count > 64) {
          return kMachSendMsgTooSmall;
        }
      }
    }

    // Parse the body (descriptor bounds, port descriptor names, NDR skip).
    const size_t end = hdr.size;
    size_t p = 24;
    parsed.hdr = hdr;
    if ((hdr.bits & kMachMsgBitsComplex) != 0) {
      if (end - p < 4) {
        return kMachSendInvalidData;
      }
      const uint32_t count = call.explicit_header
                                 ? call.desc_count
                                 : get_u32(send_bytes.data() + p);
      p += 4;
      if (count > 64) {
        return kMachSendInvalidData;
      }
      for (uint32_t i = 0; i < count; ++i) {
        if (end - p < 12) {
          return kMachSendInvalidData;
        }
        const uint8_t type = send_bytes[p + 11];
        if (type == 0) {  // MACH_MSG_PORT_DESCRIPTOR (12 bytes)
          const uint32_t name = get_u32(send_bytes.data() + p);
          if (name != 0 && !ports_.contains(name)) {
            return kMachSendInvalidRight;
          }
          if (parsed.port_count >= parsed.port_names.size()) {
            return kMachSendInvalidData;
          }
          parsed.port_names[parsed.port_count++] = name;
          p += 12;
        } else if (type == 1 || type == 2 || type == 3) {
          if (end - p < 16) {
            return kMachSendInvalidData;
          }
          p += 16;
        } else if (type == 4) {  // guarded port descriptor
          if (end - p < 16) {
            return kMachSendInvalidData;
          }
          const uint32_t name = get_u32(send_bytes.data() + p + 12);
          if (name != 0 && !ports_.contains(name)) {
            return kMachSendInvalidRight;
          }
          if (parsed.port_count < parsed.port_names.size()) {
            parsed.port_names[parsed.port_count++] = name;
          }
          p += 16;
        } else {
          return kMachSendInvalidData;
        }
      }
    }
    if (end - p >= 8) {
      p += 8;  // MIG NDR record before inline data
      parsed.data = send_bytes.data() + p;
      parsed.data_size = static_cast<uint32_t>(end - p);
    } else {
      parsed.data = nullptr;
      parsed.data_size = 0;
    }

    if (hdr.local != 0) {
      if (!ports_.contains(hdr.local)) {
        return kMachSendInvalidRight;
      }
      const uint32_t local_disp = (hdr.bits >> 8) & 0x1Fu;
      if (local_disp != 0 &&
          (local_disp < kMachMsgTypeMoveReceive ||
           local_disp > kMachMsgTypeCopyReceive)) {
        return kMachSendInvalidRight;
      }
    }
    if ((call.options & kMachSendNotify) != 0) {
      if (call.notify == 0 || call.notify == kMachPortDead ||
          !ports_.contains(call.notify)) {
        return kMachSendInvalidNotify;
      }
    }
    if (hdr.remote == 0 || hdr.remote == kMachPortDead) {
      return kMachSendInvalidDest;
    }
    PortRecord dest{};
    if (!ports_.find(hdr.remote, dest)) {
      return kMachSendInvalidDest;
    }
    if (dest.kind == PortKind::normal && dest.send_rights == 0 &&
        dest.send_once == 0) {
      return kMachSendInvalidDest;
    }
    dest_kind = dest.kind;
    if (dest_kind == PortKind::task_self ||
        dest_kind == PortKind::host_self ||
        dest_kind == PortKind::host_priv ||
        dest_kind == PortKind::thread_self) {
      kernel_dest = true;
      const uint64_t mig_layer =
          handle_kernel_mig(dest_kind, parsed, call.options, reply_bytes,
                            reply_msg_size);
      if (mig_layer != kMachMsgSuccess) {
        return mig_layer;
      }
    } else {
      std::lock_guard<std::mutex> lock(queue_mutex_);
      auto& queue = queues_[hdr.remote];
      if (queue.size() >= 64) {
        return kMachSendNoBuffer;
      }
      queue.push_back(send_bytes);
    }
  }

  if (!do_rcv) {
    return kMachMsgSuccess;
  }

  if (call.rcv_name == 0 || call.rcv_name == kMachPortDead) {
    return kMachRcvInvalidName;
  }
  PortRecord rcv_rec{};
  if (!ports_.find(call.rcv_name, rcv_rec)) {
    return kMachRcvInvalidName;
  }
  if (rcv_rec.kind == PortKind::normal && !rcv_rec.receive &&
      !rcv_rec.port_set) {
    return kMachRcvInvalidName;
  }
  const uint64_t rcv_ptr = call.rcv_ptr != 0 ? call.rcv_ptr : call.msg_ptr;
  if (rcv_ptr == 0) {
    return kMachRcvInvalidData;
  }
  const uint32_t trailer_size = msg_trailer_size(call.options);
  VmError error{};

  if (kernel_dest) {
    const uint64_t need =
        static_cast<uint64_t>(reply_msg_size) + trailer_size;
    if (call.rcv_size < need) {
      if ((call.options & kMachRcvLarge) != 0 && call.rcv_size >= 8) {
        std::vector<uint8_t> header(8, 0);
        put_u32(header, 4, static_cast<uint32_t>(need));
        VmError small_error{};
        (void)memory_.copy_out(rcv_ptr, header.data(), header.size(),
                               small_error);
      }
      return kMachRcvTooLarge;
    }
    if (memory_.copy_out(rcv_ptr, reply_bytes.data(), reply_bytes.size(),
                         error) != VmStatus::ok) {
      return kMachRcvInvalidData;
    }
    return kMachMsgSuccess;
  }

  // Non-kernel receive: pop from the destination port's FIFO.
  std::vector<uint8_t> popped;
  {
    std::lock_guard<std::mutex> lock(queue_mutex_);
    auto it = queues_.find(call.rcv_name);
    if (it != queues_.end() && !it->second.empty()) {
      popped = std::move(it->second.front());
      it->second.pop_front();
    }
  }
  if (popped.empty()) {
    return kMachRcvTimedOut;
  }
  const uint64_t need = static_cast<uint64_t>(popped.size()) + trailer_size;
  if (call.rcv_size < need) {
    if ((call.options & kMachRcvLarge) != 0) {
      std::lock_guard<std::mutex> lock(queue_mutex_);
      queues_[call.rcv_name].push_front(std::move(popped));
      if (call.rcv_size >= 8) {
        std::vector<uint8_t> header(8, 0);
        put_u32(header, 4, static_cast<uint32_t>(need));
        VmError small_error{};
        (void)memory_.copy_out(rcv_ptr, header.data(), header.size(),
                               small_error);
      }
    }
    return kMachRcvTooLarge;
  }
  std::vector<uint8_t> full = std::move(popped);
  const size_t old_size = full.size();
  full.resize(old_size + trailer_size, 0);
  if (trailer_size >= 8) {
    put_u32(full, old_size + 4, trailer_size);
  }
  if (memory_.copy_out(rcv_ptr, full.data(), full.size(), error) !=
      VmStatus::ok) {
    return kMachRcvInvalidData;
  }
  return kMachMsgSuccess;
}

}  // namespace cider::bridge::darwin::mach_startup
