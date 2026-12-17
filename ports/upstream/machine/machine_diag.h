// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel integration: diagnostics for the x86_64
// commpage adapter.  Not part of the upstream kernel interface.

#pragma once

#include <cstdint>

namespace idroid::commpage {

// Number of steps published by quiescent_tick() in this process.
uint64_t quiescent_counter() noexcept;

}  // namespace idroid::commpage
