// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "darwin.h"

#include <cerrno>
#include <cstdint>

namespace cider::upstream::bsd_abi {

// Convert an already completed Linux syscall result to the common Darwin
// two-register/error convention. Call immediately after the host syscall
// (no intervening operations that could change errno). The canonical Darwin
// errno mapping remains in kernel/darwin.cpp. The caller owns authorization,
// blocking semantics, descriptor resolution, buffers and all I/O effects.
// This helper knows no descriptor, path, guest address or host resource.
template<class Result>
Result host_result_as(int64_t value) {
  return value < 0 ? Result{.err = idroid::darwin::err(errno)}
                   : Result{.v0 = static_cast<uint64_t>(value)};
}

}  // namespace cider::upstream::bsd_abi
