// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel integration: sysctl delegation to B3.
//
// kernel/bsd_sysctl.cpp keeps the upstream generic MIB table, length probing
// and copy_in/copy_out behaviour, while the x86_64 architecture-dependent
// names (hw.machine, hw.cputype, hw.pagesize, hw.optional.*, ...) come from the
// B3 machine snapshot.  This bridge exposes B3's values without leaking C++
// string_view or B3 types into the upstream source file.

#pragma once

#include <cstddef>
#include <cstdint>

namespace idroid::machine {

enum class SysctlKind : uint8_t {
  kNone = 0,
  kI32 = 1,
  kI64 = 2,
  kString = 3,
};

struct SysctlResult {
  SysctlKind kind = SysctlKind::kNone;
  int64_t number = 0;
  const char* string = nullptr;
  std::size_t size = 0;  // for strings: length including the trailing NUL
};

// Looks up a NUL-terminated or explicitly sized sysctl name in B3.
SysctlResult sysctlbyname(const char* name, std::size_t name_len) noexcept;
SysctlResult sysctlbyname(const char* name) noexcept;

}  // namespace idroid::machine
