// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A minimal Darwin x86_64 BSD adapter implementation.

#include "bridge/minimal/minimal_bridge.h"

#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace cider::bridge::minimal {

namespace {

using api::GuestRange;
using api::MemoryProtection;
using api::RegionState;
using api::Reservation;
using api::ReserveRequest;
using api::SparseRegion;
using api::TrapClass;
using api::TrapRequest;
using api::TrapResult;
using api::VmError;
using api::VmStatus;

bool darwin_prot_to_protection(uint64_t prot, MemoryProtection& out) noexcept {
  if ((prot & ~(kDarwinProtRead | kDarwinProtWrite | kDarwinProtExec)) != 0) {
    return false;
  }
  out = MemoryProtection::none;
  if ((prot & kDarwinProtRead) != 0) {
    out = out | MemoryProtection::read;
  }
  if ((prot & kDarwinProtWrite) != 0) {
    out = out | MemoryProtection::write;
  }
  if ((prot & kDarwinProtExec) != 0) {
    out = out | MemoryProtection::execute;
  }
  return true;
}

int32_t darwin_errno_from_host(int host_errno) noexcept {
  switch (host_errno) {
    case 0:
      return 0;
    case EPERM:
      return 1;
    case ENOENT:
      return 2;
    case EIO:
      return 5;
    case EBADF:
      return kDarwinEBADF;
    case ENOMEM:
      return kDarwinENOMEM;
    case EACCES:
      return 13;
    case EFAULT:
      return kDarwinEFAULT;
    case EINVAL:
      return kDarwinEINVAL;
    case ENOSPC:
      return 28;
    case EPIPE:
      return 32;
    case ENOSYS:
      return kDarwinENOSYS;
    default:
      return (host_errno > 0 && host_errno < 256) ? host_errno : 5;
  }
}

int32_t darwin_errno_from_vm(VmStatus status) noexcept {
  switch (status) {
    case VmStatus::invalid_argument:
    case VmStatus::misaligned:
      return kDarwinEINVAL;
    case VmStatus::permission_denied:
      return 13;  // EACCES
    case VmStatus::out_of_memory:
    case VmStatus::overflow:
    case VmStatus::address_conflict:
    case VmStatus::overlap:
      return kDarwinENOMEM;
    default:
      return 5;  // EIO
  }
}

uint64_t align_up_page(uint64_t value) noexcept {
  return (value + api::kGuestPageSize - 1) & ~(api::kGuestPageSize - 1);
}

}  // namespace

MinimalBridge::MinimalBridge(host::linuxvm::GuestMemory& memory) noexcept
    : memory_(memory) {}

bool MinimalBridge::range_readable(uint64_t address, uint64_t length) const noexcept {
  if (length == 0) {
    return true;
  }
  if (address > std::numeric_limits<uint64_t>::max() - length) {
    return false;
  }
  const uint64_t end = address + length;
  uint64_t cursor = address;
  while (cursor < end) {
    SparseRegion region{};
    if (!memory_.find_region(cursor, region)) {
      return false;
    }
    if (region.state != RegionState::mapped ||
        !api::has_protection(region.protection, MemoryProtection::read)) {
      return false;
    }
    if (region.range.end <= cursor) {
      return false;
    }
    cursor = (region.range.end < end) ? region.range.end : end;
  }
  return true;
}

BridgeResult MinimalBridge::dispatch(const TrapRequest& request) noexcept {
  if (request.contract_version != api::kTrapContractVersion) {
    return {TrapResult::fail(kDarwinEINVAL), BridgeStatus::invalid_request, 0};
  }
  if (request.trap_class != TrapClass::bsd) {
    // Minimal adapter implements BSD write/exit/mmap only. Mach and machdep
    // traps are explicitly rejected; no fake BSD CF error is fabricated.
    return {TrapResult{},
            BridgeStatus::unsupported_trap_class,
            static_cast<uint64_t>(request.trap_class)};
  }
  return dispatch_bsd(request);
}

BridgeResult MinimalBridge::dispatch_bsd(const TrapRequest& request) noexcept {
  switch (request.call_number) {
    case 4:  // SYS_write
      return handle_write(request);
    case 1:  // SYS_exit
      return handle_exit(request);
    case 197:  // SYS_mmap (0xc5)
      return handle_mmap(request);
    default:
      return {TrapResult::fail(kDarwinENOSYS), BridgeStatus::ok,
              static_cast<uint64_t>(request.call_number)};
  }
}

// Darwin BSD write(fd, buf, nbyte): only stdout(1) and stderr(2) are valid.
// Reads guest bytes exclusively through A4 checked copy_in and reports
// EBADF/EFAULT with CF=1 on invalid fd or out-of-bounds guest buffer.
BridgeResult MinimalBridge::handle_write(const TrapRequest& request) noexcept {
  if (!request.has_arg(0) || !request.has_arg(1) || !request.has_arg(2)) {
    return {TrapResult::fail(kDarwinEINVAL), BridgeStatus::invalid_request, 0};
  }
  const uint64_t fd = request.args[0];
  if (fd != 1 && fd != 2) {
    return {TrapResult::fail(kDarwinEBADF), BridgeStatus::ok, fd};
  }
  const uint64_t guest_address = request.args[1];
  const uint64_t length = request.args[2];
  if (!range_readable(guest_address, length)) {
    return {TrapResult::fail(kDarwinEFAULT), BridgeStatus::ok, 0};
  }

  const int host_fd = (fd == 1) ? STDOUT_FILENO : STDERR_FILENO;
  uint8_t buffer[4096];
  uint64_t total = 0;
  while (total < length) {
    const uint64_t remaining = length - total;
    const std::size_t chunk = static_cast<std::size_t>(
        remaining < sizeof(buffer) ? remaining : sizeof(buffer));
    VmError vm_error{};
    const VmStatus copy_status =
        memory_.copy_in(buffer, guest_address + total, chunk, vm_error);
    if (copy_status != VmStatus::ok) {
      return {TrapResult::fail(kDarwinEFAULT), BridgeStatus::vm_error,
              static_cast<uint64_t>(copy_status)};
    }
    std::size_t offset = 0;
    while (offset < chunk) {
      const ssize_t written = ::write(host_fd, buffer + offset, chunk - offset);
      if (written < 0) {
        if (errno == EINTR) {
          continue;
        }
        const int host_errno = errno;
        return {TrapResult::fail(darwin_errno_from_host(host_errno)),
                BridgeStatus::ok, static_cast<uint64_t>(host_errno)};
      }
      if (written == 0) {
        return {TrapResult::ok(total + offset), BridgeStatus::ok, 0};
      }
      offset += static_cast<std::size_t>(written);
    }
    total += chunk;
  }
  return {TrapResult::ok(total), BridgeStatus::ok, 0};
}

BridgeResult MinimalBridge::handle_exit(const TrapRequest& request) noexcept {
  const uint32_t code = request.has_arg(0)
                            ? static_cast<uint32_t>(request.args[0] & 0xFFFFFFFFu)
                            : 0u;
  return {TrapResult::exit_process(static_cast<int32_t>(code)), BridgeStatus::ok, 0};
}

// Minimal Darwin BSD mmap(addr, len, prot, flags, fd, offset):
// supports anonymous private mappings (e.g. A7 six_regs: MAP_PRIVATE|MAP_ANON,
// PROT_READ|PROT_WRITE, len=4096, addr=0). Placement uses A4 exact sparse
// reservations with MAP_FIXED_NOREPLACE; no host mapping is ever overwritten.
BridgeResult MinimalBridge::handle_mmap(const TrapRequest& request) noexcept {
  if (!request.has_arg(0) || !request.has_arg(1) || !request.has_arg(2) ||
      !request.has_arg(3)) {
    return {TrapResult::fail(kDarwinEINVAL), BridgeStatus::invalid_request, 0};
  }
  const uint64_t requested_addr = request.args[0];
  const uint64_t raw_length = request.args[1];
  const uint64_t darwin_prot = request.args[2];
  const uint64_t darwin_flags = request.args[3];

  if (raw_length == 0) {
    return {TrapResult::fail(kDarwinEINVAL), BridgeStatus::ok, 0};
  }
  MemoryProtection protection = MemoryProtection::none;
  if (!darwin_prot_to_protection(darwin_prot, protection)) {
    return {TrapResult::fail(kDarwinEINVAL), BridgeStatus::ok, darwin_prot};
  }
  if ((darwin_flags & kDarwinMapAnon) == 0 ||
      (darwin_flags & kDarwinMapPrivate) == 0) {
    return {TrapResult::fail(kDarwinENOSYS), BridgeStatus::ok, darwin_flags};
  }
  if (raw_length > std::numeric_limits<uint64_t>::max() -
                       (api::kGuestPageSize - 1)) {
    return {TrapResult::fail(kDarwinENOMEM), BridgeStatus::ok, raw_length};
  }
  const uint64_t map_length = align_up_page(raw_length);

  auto make_request = [&](uint64_t start) {
    ReserveRequest reserve{};
    reserve.contract_version = api::kVmContractVersion;
    reserve.flags = api::kReserveFlagFixedNoreplace |
                    api::kReserveFlagAnonymous | api::kReserveFlagZeroFill;
    reserve.protection = protection;
    reserve.alignment = static_cast<uint32_t>(api::kGuestPageSize);
    reserve.range = GuestRange{start, start + map_length};
    return reserve;
  };

  auto try_reserve = [&](uint64_t start, VmStatus& status) {
    Reservation reservation{};
    VmError vm_error{};
    const ReserveRequest reserve = make_request(start);
    status = memory_.reserve_exact(reserve, reservation, vm_error);
    return status == VmStatus::ok;
  };

  if (requested_addr != 0) {
    if ((requested_addr & (api::kGuestPageSize - 1)) != 0 ||
        requested_addr >= host::linuxvm::kGuestAddressSpaceEnd ||
        map_length > host::linuxvm::kGuestAddressSpaceEnd - requested_addr) {
      return {TrapResult::fail(kDarwinEINVAL), BridgeStatus::ok, requested_addr};
    }
    VmStatus status = VmStatus::host_error;
    if (!try_reserve(requested_addr, status)) {
      return {TrapResult::fail(darwin_errno_from_vm(status)), BridgeStatus::ok,
              static_cast<uint64_t>(status)};
    }
    return {TrapResult::ok(requested_addr), BridgeStatus::ok, 0};
  }

  uint64_t candidate = align_up_page(mmap_hint_);
  for (uint32_t attempt = 0; attempt < 4096; ++attempt) {
    if (candidate >= host::linuxvm::kGuestAddressSpaceEnd ||
        map_length > host::linuxvm::kGuestAddressSpaceEnd - candidate) {
      break;
    }
    VmStatus status = VmStatus::host_error;
    if (try_reserve(candidate, status)) {
      mmap_hint_ = candidate + map_length;
      return {TrapResult::ok(candidate), BridgeStatus::ok, 0};
    }
    if (status == VmStatus::address_conflict || status == VmStatus::overlap) {
      if (candidate > std::numeric_limits<uint64_t>::max() - map_length) {
        break;
      }
      candidate += map_length;
      continue;
    }
    return {TrapResult::fail(darwin_errno_from_vm(status)), BridgeStatus::ok,
            static_cast<uint64_t>(status)};
  }
  return {TrapResult::fail(kDarwinENOMEM), BridgeStatus::ok, 0};
}

}  // namespace cider::bridge::minimal
