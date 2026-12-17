// SPDX-License-Identifier: GPL-3.0-or-later
//
// K2 standalone test stub for the upstream ipc::kobject_key symbol supplied by
// the mounted kernel/ipc.cpp object in the production build.

#include <cstdint>

#include "mig.h"

namespace idroid::ipc {

uint64_t kobject_key(uint32_t name, mig::Kobj kind) {
  if (name == 0) return 0;
  return (static_cast<uint64_t>(name) << 8) | static_cast<uint64_t>(kind);
}

}  // namespace idroid::ipc
