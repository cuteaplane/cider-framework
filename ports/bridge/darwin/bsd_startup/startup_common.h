// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup/shell): shared dispatch result and
// guest-memory helpers. Every guest buffer access goes through GuestMemoryView
// and returns Darwin EFAULT / ENAMETOOLONG instead of dereferencing host
// pointers.

#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>

#include "api/trap.h"
#include "api/vm.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/guest_memory_view.h"

namespace cider::bridge::darwin::startup {

struct StartupDispatchResult {
  api::TrapResult trap{};
  bool handled = false;
};

inline StartupDispatchResult ignored_request() noexcept {
  return StartupDispatchResult{};
}

inline StartupDispatchResult handled_ok(uint64_t v0 = 0,
                                        uint64_t v1 = 0) noexcept {
  return StartupDispatchResult{api::TrapResult::ok(v0, v1), true};
}

inline StartupDispatchResult handled_fail(int32_t darwin_errno) noexcept {
  return StartupDispatchResult{api::TrapResult::fail(darwin_errno), true};
}

inline uint64_t arg_or_zero(const api::TrapRequest& request,
                            uint32_t index) noexcept {
  return request.has_arg(index) ? request.args[index] : 0;
}

inline int32_t arg_i32(uint64_t value) noexcept {
  return static_cast<int32_t>(static_cast<uint32_t>(value));
}

inline bool require_args(const api::TrapRequest& request,
                         uint32_t count) noexcept {
  for (uint32_t i = 0; i < count; ++i) {
    if (!request.has_arg(i)) {
      return false;
    }
  }
  return true;
}

inline bool guest_range_accessible(const GuestMemoryView& memory,
                                   uint64_t address, size_t length,
                                   api::MemoryProtection required) noexcept {
  if (length == 0) {
    return true;
  }
  if (address == 0) {
    return false;
  }
  if (address > std::numeric_limits<uint64_t>::max() - length) {
    return false;
  }
  const uint64_t end = address + length;
  uint64_t cursor = address;
  while (cursor < end) {
    api::SparseRegion region{};
    if (!memory.find_region(cursor, region)) {
      return false;
    }
    if (region.state != api::RegionState::mapped ||
        !api::has_protection(region.protection, required)) {
      return false;
    }
    if (region.range.end <= cursor) {
      return false;
    }
    cursor = region.range.end < end ? region.range.end : end;
  }
  return true;
}

inline bool guest_range_readable(const GuestMemoryView& memory,
                                 uint64_t address, size_t length) noexcept {
  return guest_range_accessible(memory, address, length,
                                api::MemoryProtection::read);
}

inline bool guest_range_writable(const GuestMemoryView& memory,
                                 uint64_t address, size_t length) noexcept {
  return guest_range_accessible(memory, address, length,
                                api::MemoryProtection::write);
}

// Read a NUL-terminated guest string into out[cap]. Returns 0, EFAULT for an
// unreadable guest address, or ENAMETOOLONG when no NUL appears before cap.
inline int32_t read_guest_cstring(const GuestMemoryView& memory,
                                  uint64_t guest_address, char* out,
                                  size_t cap) noexcept {
  if (out == nullptr || cap == 0) {
    return kDarwinENAMETOOLONG;
  }
  if (guest_address == 0) {
    return kDarwinEFAULT;
  }
  out[0] = '\0';
  size_t got = 0;
  while (got < cap) {
    const uint64_t address = guest_address + got;
    if (address < guest_address) {
      return kDarwinEFAULT;
    }
    const size_t page_remaining =
        static_cast<size_t>(api::kGuestPageSize -
                            (address & (api::kGuestPageSize - 1)));
    size_t chunk = cap - got;
    if (chunk > page_remaining) {
      chunk = page_remaining;
    }
    api::VmError error{};
    if (memory.copy_in(out + got, address, chunk, error) != api::VmStatus::ok) {
      return kDarwinEFAULT;
    }
    if (std::memchr(out + got, '\0', chunk) != nullptr) {
      return 0;
    }
    got += chunk;
  }
  out[cap - 1] = '\0';
  return kDarwinENAMETOOLONG;
}

// Host errno (set by a POSIX/Linux callback) -> Darwin errno.
inline int32_t darwin_errno_from_host_errno(int host_errno) noexcept {
  if (host_errno == 0) {
    host_errno = EIO;
  }
  return darwin_errno_from_linux(host_errno);
}

// Small helpers to marshal bytes through GuestMemoryView.
inline bool copy_out_bytes(const GuestMemoryView& memory, uint64_t guest_address,
                           const void* src, size_t length) noexcept {
  if (length == 0) {
    return true;
  }
  if (src == nullptr || guest_address == 0) {
    return false;
  }
  return memory.copy_out_ok(guest_address, src, length);
}

inline bool copy_in_bytes(const GuestMemoryView& memory, void* dst,
                          uint64_t guest_address, size_t length) noexcept {
  if (length == 0) {
    return true;
  }
  if (dst == nullptr || guest_address == 0) {
    return false;
  }
  return memory.copy_in_ok(dst, guest_address, length);
}

}  // namespace cider::bridge::darwin::startup
