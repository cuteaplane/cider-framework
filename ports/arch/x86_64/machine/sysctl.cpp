// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: Commpage-sourced sysctl / sysctlbyname replies.

#include "arch/x86_64/machine/sysctl.h"

#include <cstring>
#include <string_view>

#include "api/cpu.h"
#include "arch/x86_64/machine/commpage.h"

namespace cider::arch::x86_64::machine {
namespace {

constexpr int32_t kInt32Max = 0x7FFFFFFF;
constexpr int32_t kByteOrderLittle = 1234;  // XNU BYTE_ORDER value

SysctlValue make_string(const char* value) noexcept {
  SysctlValue out{};
  out.type = SysctlType::string;
  out.str = value != nullptr ? value : "";
  out.size = std::strlen(out.str) + 1;
  return out;
}

SysctlValue make_i32(int32_t value) noexcept {
  SysctlValue out{};
  out.type = SysctlType::int32;
  out.i32 = value;
  out.size = sizeof(out.i32);
  return out;
}

SysctlValue make_i64(int64_t value) noexcept {
  SysctlValue out{};
  out.type = SysctlType::int64;
  out.i64 = value;
  out.size = sizeof(out.i64);
  return out;
}

SysctlValue make_flag(bool flag) noexcept {
  return make_i32(flag ? 1 : 0);
}

int32_t saturate_i32(uint64_t value) noexcept {
  return value > static_cast<uint64_t>(kInt32Max)
             ? kInt32Max
             : static_cast<int32_t>(value);
}

}  // namespace

int64_t SysctlValue::as_i64() const noexcept {
  switch (type) {
    case SysctlType::int32:
      return static_cast<int64_t>(i32);
    case SysctlType::int64:
      return i64;
    default:
      return 0;
  }
}

uint64_t SysctlValue::as_u64() const noexcept {
  switch (type) {
    case SysctlType::int32:
      return static_cast<uint64_t>(static_cast<uint32_t>(i32));
    case SysctlType::int64:
      return static_cast<uint64_t>(i64);
    default:
      return 0;
  }
}

int32_t SysctlValue::as_i32() const noexcept {
  switch (type) {
    case SysctlType::int32:
      return i32;
    case SysctlType::int64:
      return static_cast<int32_t>(i64);
    default:
      return 0;
  }
}

const char* SysctlValue::as_string() const noexcept {
  return type == SysctlType::string ? str : nullptr;
}

const void* SysctlValue::data() const noexcept {
  switch (type) {
    case SysctlType::int32:
      return &i32;
    case SysctlType::int64:
      return &i64;
    case SysctlType::string:
      return str;
    default:
      return nullptr;
  }
}

bool sysctlbyname(std::string_view name, SysctlValue& value) noexcept {
  const MachineInfo& info = machine_info();
  const CpuFeatureFlags& f = info.features;

  auto has = [&info](api::CpuCapability bit) -> SysctlValue {
    return make_flag(api::has_capability(info.capabilities, bit));
  };

  if (name == "hw.machine" || name == "hw.machine_arch") {
    value = make_string(kDefaultMachine);
    return true;
  }
  if (name == "hw.model" || name == "hw.product") {
    value = make_string(kDefaultModel);
    return true;
  }
  if (name == "hw.target") {
    value = make_string(kDefaultMachine);
    return true;
  }
  if (name == "hw.cputype") {
    value = make_i32(static_cast<int32_t>(info.cputype));
    return true;
  }
  if (name == "hw.cpusubtype") {
    value = make_i32(static_cast<int32_t>(info.cpusubtype));
    return true;
  }
  if (name == "hw.cpu64bit_capable") {
    value = make_flag(f.long_mode);
    return true;
  }
  if (name == "hw.pagesize") {
    value = make_i32(static_cast<int32_t>(kCommpagePageSize));
    return true;
  }
  if (name == "hw.pagesize32") {
    value = make_i64(static_cast<int64_t>(kCommpagePageSize));
    return true;
  }
  if (name == "hw.ncpu" || name == "hw.logicalcpu" ||
      name == "hw.logicalcpu_max") {
    value = make_i32(static_cast<int32_t>(info.logical_cpus));
    return true;
  }
  if (name == "hw.physicalcpu" || name == "hw.physicalcpu_max") {
    value = make_i32(static_cast<int32_t>(info.physical_cpus));
    return true;
  }
  if (name == "hw.activecpu" || name == "hw.availcpu") {
    value = make_i32(static_cast<int32_t>(info.active_cpus));
    return true;
  }
  if (name == "hw.nperflevels") {
    value = make_i32(1);
    return true;
  }
  if (name == "hw.byteorder") {
    value = make_i32(kByteOrderLittle);
    return true;
  }
  if (name == "hw.memsize") {
    value = make_i64(static_cast<int64_t>(info.memory_size));
    return true;
  }
  if (name == "hw.physmem" || name == "hw.usermem") {
    value = make_i32(saturate_i32(info.memory_size));
    return true;
  }
  if (name == "hw.cachelinesize") {
    value = make_i64(static_cast<int64_t>(info.cache_line_size));
    return true;
  }
  if (name == "hw.l1icachesize") {
    value = make_i64(static_cast<int64_t>(info.l1i_cache_size));
    return true;
  }
  if (name == "hw.l1dcachesize") {
    value = make_i64(static_cast<int64_t>(info.l1d_cache_size));
    return true;
  }
  if (name == "hw.l2cachesize") {
    value = make_i64(static_cast<int64_t>(info.l2_cache_size));
    return true;
  }
  if (name == "hw.l3cachesize") {
    value = make_i64(static_cast<int64_t>(info.l3_cache_size));
    return true;
  }
  if (name == "hw.cpufamily") {
    value = make_i32(static_cast<int32_t>(info.cpufamily));
    return true;
  }
  if (name == "hw.cpusubfamily") {
    value = make_i32(0);
    return true;
  }
  if (name == "hw.tbfrequency") {
    const int64_t frequency =
        (info.clock.tsc_reliable && info.clock.tsc_hz != 0)
            ? static_cast<int64_t>(info.clock.tsc_hz)
            : static_cast<int64_t>(1000000000ULL);
    value = make_i64(frequency);
    return true;
  }

  // hw.optional.*: CPUID-derived features shared with Commpage capabilities.
  if (name == "hw.optional.floatingpoint") {
    value = make_flag(f.floatingpoint);
    return true;
  }
  if (name == "hw.optional.mmx") {
    value = make_flag(f.mmx);
    return true;
  }
  if (name == "hw.optional.sse") {
    value = make_flag(f.sse);
    return true;
  }
  if (name == "hw.optional.sse2") {
    value = has(api::CpuCapability::sse2);
    return true;
  }
  if (name == "hw.optional.sse3") {
    value = has(api::CpuCapability::sse3);
    return true;
  }
  if (name == "hw.optional.supplementalsse3") {
    value = has(api::CpuCapability::ssse3);
    return true;
  }
  if (name == "hw.optional.sse4_1") {
    value = has(api::CpuCapability::sse4_1);
    return true;
  }
  if (name == "hw.optional.sse4_2") {
    value = has(api::CpuCapability::sse4_2);
    return true;
  }
  if (name == "hw.optional.x86_64") {
    value = make_flag(f.long_mode);
    return true;
  }
  if (name == "hw.optional.aes") {
    value = has(api::CpuCapability::aes);
    return true;
  }
  if (name == "hw.optional.pclmulqdq") {
    value = has(api::CpuCapability::pclmul);
    return true;
  }
  if (name == "hw.optional.avx1_0") {
    value = has(api::CpuCapability::avx);
    return true;
  }
  if (name == "hw.optional.avx2_0") {
    value = has(api::CpuCapability::avx2);
    return true;
  }
  if (name == "hw.optional.fma") {
    value = has(api::CpuCapability::fma);
    return true;
  }
  if (name == "hw.optional.f16c") {
    value = make_flag(f.f16c);
    return true;
  }
  if (name == "hw.optional.rdrand") {
    value = make_flag(f.rdrand);
    return true;
  }
  if (name == "hw.optional.fsgsbase") {
    value = has(api::CpuCapability::fsgsbase);
    return true;
  }
  if (name == "hw.optional.rdtscp") {
    value = has(api::CpuCapability::rdtscp);
    return true;
  }
  if (name == "hw.optional.invariant_tsc") {
    value = has(api::CpuCapability::invariant_tsc);
    return true;
  }
  if (name == "hw.optional.la57") {
    value = has(api::CpuCapability::la57);
    return true;
  }
  if (name == "hw.optional.xsave") {
    value = has(api::CpuCapability::xsave);
    return true;
  }
  if (name == "hw.optional.osxsave") {
    value = has(api::CpuCapability::osxsave);
    return true;
  }
  if (name == "hw.optional.avx512f") {
    value = has(api::CpuCapability::avx512f);
    return true;
  }
  if (name == "hw.optional.bmi1") {
    value = make_flag(f.bmi1);
    return true;
  }
  if (name == "hw.optional.bmi2") {
    value = make_flag(f.bmi2);
    return true;
  }
  if (name == "hw.optional.erms") {
    value = make_flag(f.erms);
    return true;
  }
  if (name == "hw.optional.rdseed") {
    value = make_flag(f.rdseed);
    return true;
  }
  if (name == "hw.optional.adx") {
    value = make_flag(f.adx);
    return true;
  }

  if (name == "kern.ostype") {
    value = make_string(kDefaultOsType);
    return true;
  }
  if (name == "kern.osrelease") {
    value = make_string(kDefaultOsRelease);
    return true;
  }
  if (name == "kern.osversion") {
    value = make_string(kDefaultOsVersion);
    return true;
  }
  if (name == "kern.osrevision") {
    value = make_i32(199506);
    return true;
  }
  if (name == "kern.version") {
    value = make_string(kDefaultKernelVersion);
    return true;
  }
  if (name == "kern.hostname") {
    value = make_string(info.hostname);
    return true;
  }
  if (name == "kern.osproductversion" ||
      name == "kern.osproductversioncompat") {
    value = make_string(kDefaultOsProductVersion);
    return true;
  }
  if (name == "kern.osbuildconfig") {
    value = make_string("user");
    return true;
  }
  if (name == "kern.osvariant_status") {
    value = make_i64(0);
    return true;
  }
  if (name == "kern.monotonicclock") {
    value = make_i32(1);
    return true;
  }
  if (name == "machdep.cpu.vendor") {
    value = make_string(info.vendor);
    return true;
  }
  if (name == "machdep.cpu.brand_string") {
    value = make_string(info.brand);
    return true;
  }
  if (name == "machdep.cpu.family") {
    value = make_i32(static_cast<int32_t>(info.family));
    return true;
  }
  if (name == "machdep.cpu.model") {
    value = make_i32(static_cast<int32_t>(info.model));
    return true;
  }
  if (name == "machdep.cpu.stepping") {
    value = make_i32(static_cast<int32_t>(info.stepping));
    return true;
  }

  value = SysctlValue{};
  return false;
}

SysctlValue sysctlbyname(std::string_view name) noexcept {
  SysctlValue value{};
  sysctlbyname(name, value);
  return value;
}

bool sysctl(const int* mib, unsigned mib_len, SysctlValue& value) noexcept {
  if (mib == nullptr || mib_len != 2) {
    value = SysctlValue{};
    return false;
  }
  const char* name = nullptr;
  switch (mib[0]) {
    case kCtlKern:
      switch (mib[1]) {
        case kKernOstype:
          name = "kern.ostype";
          break;
        case kKernOsrelease:
          name = "kern.osrelease";
          break;
        case kKernOsrevision:
          name = "kern.osrevision";
          break;
        case kKernVersion:
          name = "kern.version";
          break;
        case kKernHostname:
          name = "kern.hostname";
          break;
        case kKernOsversion:
          name = "kern.osversion";
          break;
        default:
          break;
      }
      break;
    case kCtlHw:
      switch (mib[1]) {
        case kHwMachine:
          name = "hw.machine";
          break;
        case kHwModel:
          name = "hw.model";
          break;
        case kHwNcpu:
          name = "hw.ncpu";
          break;
        case kHwByteorder:
          name = "hw.byteorder";
          break;
        case kHwPhysmem:
          name = "hw.physmem";
          break;
        case kHwUsermem:
          name = "hw.usermem";
          break;
        case kHwPagesize:
          name = "hw.pagesize";
          break;
        case kHwMachineArch:
          name = "hw.machine_arch";
          break;
        case kHwCacheline:
          name = "hw.cachelinesize";
          break;
        case kHwMemsize:
          name = "hw.memsize";
          break;
        case kHwAvailcpu:
          name = "hw.availcpu";
          break;
        case kHwTarget:
          name = "hw.target";
          break;
        case kHwProduct:
          name = "hw.product";
          break;
        default:
          break;
      }
      break;
    default:
      break;
  }
  if (name == nullptr) {
    value = SysctlValue{};
    return false;
  }
  return sysctlbyname(name, value);
}

SysctlValue sysctl(const int* mib, unsigned mib_len) noexcept {
  SysctlValue value{};
  sysctl(mib, mib_len, value);
  return value;
}

}  // namespace cider::arch::x86_64::machine
