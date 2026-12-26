// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../../api/guest_memory_provider.h"
#include "trap.h"
#include "vm.h"

namespace cider::upstream::device_memory {

// Synchronous IOKit buffer access only. A scoped translated provider is the
// sole authority for guest VA, perms and lifetime during dispatch. Native
// Cider's existing VM ledger/copyin/copyout stay the fallback when absent.
// Never retain a scoped provider or its addresses in a worker/device object.
inline bool translated() noexcept { return api::current_guest_access() != nullptr; }

inline bool accessible(uint64_t address, size_t length, api::MemoryProtection protection) {
  if (auto* guest = api::current_guest_access()) {
    api::VmError error{};
    return guest->accessible(address, length, protection, error) == api::VmStatus::ok;
  }
  return idroid::vm::range_in_guest(address, length);
}

inline bool copy_in(void* dst, uint64_t address, size_t length) {
  if (auto* guest = api::current_guest_access()) {
    api::VmError error{};
    return guest->copy_in(dst, address, length, error) == api::VmStatus::ok;
  }
  return !length || idroid::trap::copy_in(dst, address, length);
}

inline bool copy_out(uint64_t address, const void* src, size_t length) {
  if (auto* guest = api::current_guest_access()) {
    api::VmError error{};
    return guest->copy_out(address, src, length, error) == api::VmStatus::ok;
  }
  return !length || idroid::trap::copy_out(address, src, length);
}

}  // namespace cider::upstream::device_memory
