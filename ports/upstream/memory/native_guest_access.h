// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory.h"
#include "host/linux/vm/layout.h"

namespace cider::upstream::memory {

// Borrow an explicitly supplied, caller-authorized native sparse VM. The
// existing copy_in/out validate ledger coverage, mapping state and protection
// while holding the VM mutex through the copy. Retain exact VmStatus/error
// details and native address/zero-length semantics; no guest pointer casts,
// second ledger, region-snapshot authority or raw-span export.
//
// This adapter is suitable for GuestMemory instances whose mappings/backing
// are managed by that instance (e.g. an isolated VM or a stopped construction
// stage). The caller still ensures its lifetime. It is not a replacement for
// native trap::copy_in/out: the live ikernel also has CoW and shared mapping
// transitions, including host protection/remap outside the ledger mutex.
// Integrating that path needs a coordinated ownership and lifetime contract;
// this function does not take the global K3 VM or make those transitions safe.
inline api::GuestCopyOperations native_guest_copy_operations(host::linuxvm::GuestMemory& memory) {
  return api::bind_guest_copy_operations(memory);
}

}  // namespace cider::upstream::memory
