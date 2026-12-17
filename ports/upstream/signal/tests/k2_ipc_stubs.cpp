// SPDX-License-Identifier: GPL-3.0-or-later
//
// K2 standalone test stubs for upstream-kernel symbols supplied by the mounted
// kernel objects in the production build:
//   - ipc::kobject_key (kernel/ipc.cpp)
//   - darwin::err       (kernel/darwin.cpp), used by the signal delivery loop
//     when it fills the Darwin siginfo err field.

#include <cstdint>

#include "darwin.h"
#include "mig.h"

namespace idroid::ipc {

uint64_t kobject_key(uint32_t name, mig::Kobj kind) {
  if (name == 0) return 0;
  return (static_cast<uint64_t>(name) << 8) | static_cast<uint64_t>(kind);
}

}  // namespace idroid::ipc

namespace idroid::darwin {

int err(int linux_errno) {
  switch (linux_errno) {
    case 11: return EAGAIN_;   // Linux EAGAIN -> Darwin 35
    case 95: return ENOTSUP_;  // Linux EOPNOTSUPP -> Darwin 45
    default: return linux_errno;
  }
}

}  // namespace idroid::darwin
