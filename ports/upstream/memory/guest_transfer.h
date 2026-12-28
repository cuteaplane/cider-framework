// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <sys/uio.h>
#include <unistd.h>

#include "../../api/guest_memory_provider.h"
#include "vm.h"

namespace cider::upstream::memory {

// A translated VA is never a host pointer. Native x86 has no ARM signal-stack
// copy recovery, so let Linux report inaccessible or partially mapped ranges.
inline bool copy_in(void* dst, uint64_t src, size_t n) {
  if (auto* guest = api::current_guest_access()) {
    api::VmError error{};
    return guest->copy_in(dst, src, n, error) == api::VmStatus::ok;
  }
  if (!idroid::vm::range_in_guest(src, n)) return false;
  iovec local{dst, n}, remote{reinterpret_cast<void*>(src), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

inline bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (auto* guest = api::current_guest_access()) {
    api::VmError error{};
    return guest->copy_out(dst, src, n, error) == api::VmStatus::ok;
  }
  if (!idroid::vm::range_in_guest(dst, n)) return false;
  iovec local{const_cast<void*>(src), n}, remote{reinterpret_cast<void*>(dst), n};
  return process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

}  // namespace cider::upstream::memory
