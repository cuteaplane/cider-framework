// SPDX-License-Identifier: GPL-3.0-or-later
//
// Test/diagnostic access to the K3 adapter's authoritative sparse ledger.
#pragma once

#include "host/linux/vm/layout.h"

namespace idroid::vm::detail {

cider::host::linuxvm::GuestMemory& guest_memory();

}  // namespace idroid::vm::detail
