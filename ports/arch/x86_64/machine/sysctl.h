// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: Commpage-sourced sysctl / sysctlbyname replies.
//
// Every value is derived from the same immutable MachineInfo snapshot used to
// populate the x86_64 Commpage, so capability bits, CPU counts, page size,
// memory size and timebase parameters stay consistent across both channels.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace cider::arch::x86_64::machine {

inline constexpr char kDefaultOsType[] = "Darwin";
inline constexpr char kDefaultOsRelease[] = "25.0.0";
inline constexpr char kDefaultOsVersion[] = "25A354";
inline constexpr char kDefaultOsProductVersion[] = "26.0";
inline constexpr char kDefaultMachine[] = "x86_64";
inline constexpr char kDefaultModel[] = "Cider x86_64";

// Guest platform identity configured once by the boot layer from the prepared
// Intel PlatformInfo/identity. Empty model clears it. The defaults above are
// preserved when no profile is configured (no-profile legacy behavior), and
// sysctl lookups read these in-memory strings without any file IO.
void set_platform_identity(std::string_view model, std::string_view product_name,
                           std::string_view target_type) noexcept;
inline constexpr char kDefaultKernelVersion[] =
    "Darwin Kernel Version 25.0.0: Cider Framework x86_64; root:xnu-cider/RELEASE_X86_64";

// Classic XNU sysctl MIB constants (bsd/sys/sysctl.h).
inline constexpr int kCtlKern = 1;
inline constexpr int kCtlHw = 6;

inline constexpr int kKernOstype = 1;
inline constexpr int kKernOsrelease = 2;
inline constexpr int kKernOsrevision = 3;
inline constexpr int kKernVersion = 4;
inline constexpr int kKernHostname = 10;
inline constexpr int kKernOsversion = 65;

inline constexpr int kHwMachine = 1;
inline constexpr int kHwModel = 2;
inline constexpr int kHwNcpu = 3;
inline constexpr int kHwByteorder = 4;
inline constexpr int kHwPhysmem = 5;
inline constexpr int kHwUsermem = 6;
inline constexpr int kHwPagesize = 7;
inline constexpr int kHwMachineArch = 12;
inline constexpr int kHwCacheline = 16;
inline constexpr int kHwMemsize = 24;
inline constexpr int kHwAvailcpu = 25;
inline constexpr int kHwTarget = 26;
inline constexpr int kHwProduct = 27;

enum class SysctlType : uint8_t {
  none = 0,
  int32 = 1,
  int64 = 2,
  string = 3,
};

// Value returned by a sysctl lookup. For strings, `str` is NUL-terminated and
// `size` includes the trailing NUL (matching Darwin sysctl oldlenp semantics).
struct SysctlValue {
  SysctlType type = SysctlType::none;
  int32_t i32 = 0;
  int64_t i64 = 0;
  const char* str = nullptr;
  std::size_t size = 0;

  bool valid() const noexcept { return type != SysctlType::none; }
  int64_t as_i64() const noexcept;
  uint64_t as_u64() const noexcept;
  int32_t as_i32() const noexcept;
  const char* as_string() const noexcept;
  const void* data() const noexcept;
};

bool sysctlbyname(std::string_view name, SysctlValue& value) noexcept;
SysctlValue sysctlbyname(std::string_view name) noexcept;

// Classic two-element MIB interface (CTL_KERN/KERN_*, CTL_HW/HW_*).
bool sysctl(const int* mib, unsigned mib_len, SysctlValue& value) noexcept;
SysctlValue sysctl(const int* mib, unsigned mib_len) noexcept;

}  // namespace cider::arch::x86_64::machine
