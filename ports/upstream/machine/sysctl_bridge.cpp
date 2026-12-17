// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel integration: sysctl delegation to B3.

#include "upstream/machine/sysctl_bridge.h"

#include <cstring>
#include <string_view>

#include "arch/x86_64/machine/sysctl.h"

namespace idroid::machine {

SysctlResult sysctlbyname(const char* name, std::size_t name_len) noexcept {
  SysctlResult out{};
  if (name == nullptr || name_len == 0) {
    return out;
  }
  cider::arch::x86_64::machine::SysctlValue value{};
  if (!cider::arch::x86_64::machine::sysctlbyname(
          std::string_view(name, name_len), value)) {
    return out;
  }
  switch (value.type) {
    case cider::arch::x86_64::machine::SysctlType::int32:
      out.kind = SysctlKind::kI32;
      out.number = value.i32;
      break;
    case cider::arch::x86_64::machine::SysctlType::int64:
      out.kind = SysctlKind::kI64;
      out.number = value.i64;
      break;
    case cider::arch::x86_64::machine::SysctlType::string:
      out.kind = SysctlKind::kString;
      out.string = value.str;
      out.size = value.size;
      break;
    default:
      break;
  }
  return out;
}

SysctlResult sysctlbyname(const char* name) noexcept {
  if (name == nullptr) {
    return {};
  }
  return sysctlbyname(name, std::strlen(name));
}

}  // namespace idroid::machine
