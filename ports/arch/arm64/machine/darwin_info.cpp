// SPDX-License-Identifier: GPL-3.0-or-later

#include "darwin_info.h"

#include "darwin.h"
#include "identity.h"
#include "iokit.h"
#include "proc.h"
#include "api/guest_machine.h"
#include "host/linux/platform_clock.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace cider::unrosetta2::darwin_info {
namespace {

namespace d = idroid::darwin;

enum class Kind : uint8_t { kString, kI32, kI64, kOpaque };

struct Value {
  Kind kind;
  const char* str = nullptr;
  int64_t integer = 0;
  const void* bytes = nullptr;
  size_t length = 0;
};

constexpr Value String(const char* s) { return {Kind::kString, s}; }
constexpr Value I32(int32_t v) { return {Kind::kI32, nullptr, v}; }
constexpr Value I64(int64_t v) { return {Kind::kI64, nullptr, v}; }
constexpr Value Opaque(const void* p, size_t n) {
  return {Kind::kOpaque, nullptr, 0, p, n};
}

struct Entry {
  const char* name;
  int oid[2];
  Value value;
};

// XNU hw.pagesize / hw.tbfrequency / hw.cachelinesize are QUADs (int64_t).
struct Timeval64 {
  int64_t sec;
  int32_t usec;
  int32_t pad;
};
static_assert(sizeof(Timeval64) == 16);

struct SwapUsage {
  uint64_t total;
  uint64_t avail;
  uint64_t used;
  uint32_t page_size;
  uint32_t encrypted;
};
static_assert(sizeof(SwapUsage) == 32);

constexpr Timeval64 kZeroTimeval{0, 0, 0};
constexpr SwapUsage kSwapUsage{0, 0, 0, 16384, 0};

constexpr char kKernelVersion[] =
    "Darwin Kernel Version 27.0.0: Thu Sep 24 20:22:41 PDT 2026; "
    "root:xnu-13432.1.1~1/RELEASE_ARM64_T8112";

constexpr auto kArmAbi = api::guest_machine_profile(api::ArchSlice::arm64);
constexpr uint32_t kCpuTypeArm64 = kArmAbi.darwin_cpu_type;
constexpr uint32_t kCpuSubtypeArm64e =
    api::guest_machine_profile(api::ArchSlice::arm64e).darwin_cpu_subtype;
constexpr uint32_t kCpuFamilyFirestormIcestorm = 0x1b588bb3u;
constexpr int64_t kPageSize = kArmAbi.page_size;
constexpr int64_t kMemorySize = int64_t{8} * 1024 * 1024 * 1024;
constexpr int64_t kTimebaseFrequency = kArmAbi.clock.frequency_hz;
constexpr int32_t kPhysMem32 = 0x7fffffff;

// CTL_KERN (1) and CTL_HW (6) numbers are XNU bsd/sys/sysctl.h values. Names that
// XNU registers with OID_AUTO are reachable by name, and through the synthetic
// single-element OID {0x1000 + index} as in kernel/bsd_sysctl.cpp.
#define KERN(name, oid, value) {name, {1, oid}, value}
#define HW(name, oid, value) {name, {6, oid}, value}
#define AUTO(name, value) {name, {0, 0}, value}

constexpr Entry kEntries[] = {
    // kern.*: classic OIDs.
    KERN("kern.ostype", 1, String("Darwin")),
    KERN("kern.osrelease", 2, String("27.0.0")),
    KERN("kern.osrevision", 3, I32(199506)),
    KERN("kern.version", 4, String(kKernelVersion)),
    KERN("kern.maxvnodes", 5, I32(150000)),
    KERN("kern.maxproc", 6, I32(2000)),
    KERN("kern.maxfiles", 7, I32(150000)),
    KERN("kern.argmax", 8, I32(1048576)),
    KERN("kern.securelevel", 9, I32(0)),
    KERN("kern.hostname", 10, String("Mac")),
    KERN("kern.hostid", 11, I32(0)),
    KERN("kern.posix1version", 17, I32(200112)),
    KERN("kern.ngroups", 18, I32(16)),
    KERN("kern.job_control", 19, I32(1)),
    KERN("kern.saved_ids", 20, I32(1)),
    KERN("kern.boottime", 21, Opaque(&kZeroTimeval, sizeof kZeroTimeval)),
    KERN("kern.maxpartitions", 23, I32(16)),
    KERN("kern.osreldate", 26, I32(27)),
    KERN("kern.maxfilesperproc", 29, I32(10240)),
    KERN("kern.maxprocperuid", 30, I32(1000)),
    KERN("kern.usrstack64", 59, I64(0x170000000)),
    KERN("kern.osversion", 65, String("26B131")),
    KERN("kern.osvariant_status", 66, I32(0)),

    // kern.*: macOS 27 arm64 identity and read-only tunables.
    AUTO("kern.osproductversion", String("27.2.1")),
    AUTO("kern.osproductversioncompat", String("27.2.1")),
    AUTO("kern.osreleasetype", String("User")),
    AUTO("kern.iossupportversion", String("27.0")),
    AUTO("kern.secure_kernel", I32(1)),
    AUTO("kern.hv_vmm_present", I32(0)),
    AUTO("kern.willshutdown", I32(0)),
    AUTO("kern.development", I32(0)),
    AUTO("kern.num_tasks", I32(4096)),
    AUTO("kern.num_threads", I32(20480)),
    AUTO("kern.wq_max_threads", I32(512)),
    AUTO("kern.uuid", String("2E2AB47B-9C29-3D5B-9F11-2F6E6C2C1A27")),
    AUTO("kern.bootsessionuuid", String("7D3F1A2B-4C5E-4F60-8A9B-0C1D2E3F4A5B")),
    AUTO("kern.bootuuid", String("6B1E0C2A-3D4F-4A5B-8C6D-7E8F9A0B1C2D")),
    AUTO("kern.dyld_system_flags", I64(0)),
    AUTO("kern.BootCache", I64(0)),
    AUTO("kern.dyld_flags", I64(0)),
    AUTO("kern.monotonicclock", I32(1)),
    AUTO("kern.monotonicclock_usecs", I64(0)),  // resolved from realtime at read
    AUTO("kern.monotonicclock_rate_usecs", I32(1)),
    AUTO("kern.tcsm_available", I32(0)),
    AUTO("kern.exclaves_status", I32(0xFF)),
    AUTO("kern.exclaves_relaxed_requirements", I32(1)),
    AUTO("kern.initproc_spawned", I32(0)),
    AUTO("kern.netboot", I32(1)),
    AUTO("kern.minimalboot", I32(0)),
    AUTO("kern.bootargs", String("")),
    AUTO("kern.osbuildconfig", String("user")),
    AUTO("kern.ipc.maxsockbuf", I32(8 * 1024 * 1024)),
    AUTO("kern.waketime", Opaque(&kZeroTimeval, sizeof kZeroTimeval)),
    AUTO("kern.memorystatus_vm_pressure_level", I32(1)),
    AUTO("kern.prng.user_reseed_count", I64(0)),
    AUTO("kern.bootobjectspath", String("")),
    AUTO("kern.logsigexit", I32(0)),
    AUTO("kern.safeboot", I32(0)),

    // hw.*: classic OIDs.
    HW("hw.machine", 1, String("arm64e")),
    HW("hw.model", 2, String("Mac14,2")),
    HW("hw.ncpu", 3, I32(1)),
    HW("hw.byteorder", 4, I32(1234)),
    HW("hw.physmem", 5, I32(kPhysMem32)),
    HW("hw.usermem", 6, I32(kPhysMem32)),
    HW("hw.pagesize", 7, I64(kPageSize)),
    HW("hw.machine_arch", 12, String("arm64e")),
    AUTO("hw.mempath", String("")),
    HW("hw.cachelinesize", 16, I64(64)),
    HW("hw.l1icachesize", 17, I64(131072)),
    HW("hw.l1dcachesize", 18, I64(65536)),
    HW("hw.l2cachesize", 20, I64(4194304)),
    HW("hw.l3cachesize", 22, I64(0)),
    HW("hw.tbfrequency", 23, I64(kTimebaseFrequency)),
    HW("hw.memsize", 24, I64(kMemorySize)),
    HW("hw.activecpu", 25, I32(1)),
    HW("hw.target", 26, String("J413AP")),
    HW("hw.product", 27, String("Mac14,2")),

    // hw.*: arm64e CPU, topology and cache geometry.
    AUTO("hw.cputype", I32(static_cast<int32_t>(kCpuTypeArm64))),
    AUTO("hw.cpusubtype", I32(static_cast<int32_t>(kCpuSubtypeArm64e))),
    AUTO("hw.cpu64bit_capable", I32(1)),
    AUTO("hw.cpufamily", I32(static_cast<int32_t>(kCpuFamilyFirestormIcestorm))),
    AUTO("hw.cpusubfamily", I32(2)),
    AUTO("hw.pagesize32", I64(kPageSize)),
    AUTO("hw.memsize_usable", I64(kMemorySize)),
    AUTO("hw.availcpu", I32(1)),
    AUTO("hw.physicalcpu", I32(1)),
    AUTO("hw.physicalcpu_max", I32(1)),
    AUTO("hw.logicalcpu", I32(1)),
    AUTO("hw.logicalcpu_max", I32(1)),
    AUTO("hw.nperflevels", I32(1)),
    AUTO("hw.targettype", String("J413")),
    AUTO("hw.jetsam_properties_product_type", String("J413")),
    AUTO("hw.osenvironment", String("macOS")),
    AUTO("hw.ephemeral_storage", I32(0)),
    AUTO("hw.features.allows_security_research", I32(0)),
    AUTO("hw.packages", I32(1)),
    AUTO("hw.cpufrequency", I64(3500000000)),
    AUTO("hw.cpufrequency_min", I64(3500000000)),
    AUTO("hw.cpufrequency_max", I64(3500000000)),
    AUTO("hw.perflevel0.name", String("Performance")),
    AUTO("hw.perflevel0.physicalcpu", I32(1)),
    AUTO("hw.perflevel0.physicalcpu_max", I32(1)),
    AUTO("hw.perflevel0.logicalcpu", I32(1)),
    AUTO("hw.perflevel0.logicalcpu_max", I32(1)),
    AUTO("hw.perflevel0.cpusperl2", I32(1)),
    AUTO("hw.perflevel0.cpusperl3", I32(1)),
    AUTO("hw.perflevel0.l1icachesize", I32(131072)),
    AUTO("hw.perflevel0.l1dcachesize", I32(65536)),
    AUTO("hw.perflevel0.l2cachesize", I32(4194304)),
    AUTO("hw.perflevel0.l3cachesize", I32(0)),

    // ARM64 optional features, matching the commpage capability bits
    // (ports/arch/arm64/machine/commpage.cpp) and XNU's legacy/new names.
    AUTO("hw.optional.arm64", I32(1)),
    AUTO("hw.optional.floatingpoint", I32(1)),
    AUTO("hw.optional.fma", I32(1)),
    AUTO("hw.optional.neon", I32(1)),
    AUTO("hw.optional.neon_hpfp", I32(1)),
    AUTO("hw.optional.neon_fp16", I32(0)),
    AUTO("hw.optional.AdvSIMD", I32(1)),
    AUTO("hw.optional.AdvSIMD_HPFPCvt", I32(1)),
    AUTO("hw.optional.armv8_crc32", I32(1)),
    AUTO("hw.optional.armv8_crypto", I32(1)),
    AUTO("hw.optional.armv8_gpi", I32(0)),
    AUTO("hw.optional.armv8_1_atomics", I32(1)),
    AUTO("hw.optional.armv8_2_fhm", I32(0)),
    AUTO("hw.optional.armv8_2_sha512", I32(0)),
    AUTO("hw.optional.armv8_2_sha3", I32(0)),
    AUTO("hw.optional.armv8_3_compnum", I32(0)),
    AUTO("hw.optional.watchpoint", I32(4)),
    AUTO("hw.optional.breakpoint", I32(6)),
    AUTO("hw.optional.ucnormal_mem", I32(0)),
    AUTO("hw.optional.arm.AdvSIMD", I32(1)),
    AUTO("hw.optional.arm.AdvSIMD_HPFPCvt", I32(1)),
    AUTO("hw.optional.arm.FEAT_CRC32", I32(1)),
    AUTO("hw.optional.arm.FEAT_FlagM", I32(0)),
    AUTO("hw.optional.arm.FEAT_FlagM2", I32(0)),
    AUTO("hw.optional.arm.FEAT_FHM", I32(0)),
    AUTO("hw.optional.arm.FEAT_DotProd", I32(0)),
    AUTO("hw.optional.arm.FEAT_SHA3", I32(0)),
    AUTO("hw.optional.arm.FEAT_RDM", I32(0)),
    AUTO("hw.optional.arm.FEAT_LSE", I32(1)),
    AUTO("hw.optional.arm.FEAT_SHA256", I32(1)),
    AUTO("hw.optional.arm.FEAT_SHA512", I32(0)),
    AUTO("hw.optional.arm.FEAT_SHA1", I32(1)),
    AUTO("hw.optional.arm.FEAT_AES", I32(1)),
    AUTO("hw.optional.arm.FEAT_PMULL", I32(1)),
    AUTO("hw.optional.arm.FEAT_SPECRES", I32(0)),
    AUTO("hw.optional.arm.FEAT_SPECRES2", I32(0)),
    AUTO("hw.optional.arm.FEAT_SB", I32(0)),
    AUTO("hw.optional.arm.FEAT_FRINTTS", I32(0)),
    AUTO("hw.optional.arm.FEAT_PACIMP", I32(0)),
    AUTO("hw.optional.arm.FEAT_LRCPC", I32(1)),
    AUTO("hw.optional.arm.FEAT_LRCPC2", I32(0)),
    AUTO("hw.optional.arm.FEAT_FCMA", I32(0)),
    AUTO("hw.optional.arm.FEAT_JSCVT", I32(1)),
    AUTO("hw.optional.arm.FEAT_PAuth", I32(0)),
    AUTO("hw.optional.arm.FEAT_PAuth2", I32(0)),
    AUTO("hw.optional.arm.FEAT_FPAC", I32(0)),
    AUTO("hw.optional.arm.FEAT_FPACCOMBINE", I32(0)),
    AUTO("hw.optional.arm.FEAT_DPB", I32(0)),
    AUTO("hw.optional.arm.FEAT_DPB2", I32(0)),
    AUTO("hw.optional.arm.FEAT_BF16", I32(0)),
    AUTO("hw.optional.arm.FEAT_EBF16", I32(0)),
    AUTO("hw.optional.arm.FEAT_I8MM", I32(0)),
    AUTO("hw.optional.arm.FEAT_WFxT", I32(0)),
    AUTO("hw.optional.arm.FEAT_RPRES", I32(0)),
    AUTO("hw.optional.arm.FEAT_CSSC", I32(0)),
    AUTO("hw.optional.arm.FEAT_HBC", I32(0)),
    AUTO("hw.optional.arm.FEAT_ECV", I32(0)),
    AUTO("hw.optional.arm.FEAT_AFP", I32(0)),
    AUTO("hw.optional.arm.FEAT_LSE2", I32(0)),
    AUTO("hw.optional.arm.FEAT_CSV2", I32(0)),
    AUTO("hw.optional.arm.FEAT_CSV3", I32(0)),
    AUTO("hw.optional.arm.FEAT_DIT", I32(0)),
    AUTO("hw.optional.arm.FEAT_FP16", I32(0)),
    AUTO("hw.optional.arm.FEAT_SSBS", I32(0)),
    AUTO("hw.optional.arm.FEAT_BTI", I32(0)),
    AUTO("hw.optional.arm.FEAT_SME", I32(0)),
    AUTO("hw.optional.arm.FEAT_SME2", I32(0)),
    AUTO("hw.optional.arm.SME_F32F32", I32(0)),
    AUTO("hw.optional.arm.SME_BI32I32", I32(0)),
    AUTO("hw.optional.arm.SME_B16F32", I32(0)),
    AUTO("hw.optional.arm.SME_F16F32", I32(0)),
    AUTO("hw.optional.arm.SME_I8I32", I32(0)),
    AUTO("hw.optional.arm.SME_I16I32", I32(0)),
    AUTO("hw.optional.arm.FEAT_SME_F64F64", I32(0)),
    AUTO("hw.optional.arm.FEAT_SME_I16I64", I32(0)),
    AUTO("hw.optional.arm.FP_SyncExceptions", I32(0)),

    // machdep, vm, security and sysctl metadata.
    AUTO("machdep.cpu.brand_string", String("Apple M2")),
    AUTO("machdep.wake_abstime", I64(0)),
    AUTO("machdep.wake_conttime", I64(0)),
    AUTO("vm.memory_pressure", I32(0)),
    AUTO("vm.page_free_count", I32(100000)),
    AUTO("vm.vm_page_free_target", I32(4000)),
    AUTO("vm.shared_region_pager_reclaimed", I32(0)),
    AUTO("vm.malloc_ranges", String("0x400000000:0x500000000 0x780000000:0xfc0000000")),
    AUTO("vm.swapusage", Opaque(&kSwapUsage, sizeof kSwapUsage)),
    AUTO("vm.ecc.enabled", I32(0)),
    AUTO("security.mac.amfi.developer_mode_status", I32(1)),
    AUTO("security.mac.lockdown_mode_state", I32(0)),
    AUTO("security.mac.lockdown_mode_state_public", I32(0)),
    AUTO("security.mac.sandbox.sentinel", String(".sb-00000000")),
    AUTO("sysctl.proc_cputype", I32(static_cast<int32_t>(kCpuTypeArm64))),
};

#undef KERN
#undef HW
#undef AUTO

constexpr size_t kEntryCount = sizeof kEntries / sizeof kEntries[0];
std::string g_mempath;
constexpr int kSyntheticBase = 0x1000;

const Entry* find_by_name(const char* name) {
  if (!name) return nullptr;
  for (const Entry& entry : kEntries)
    if (std::strcmp(entry.name, name) == 0) return &entry;
  return nullptr;
}

const Entry* find_by_mib(const int* mib, unsigned namelen) {
  if (!mib || namelen == 0) return nullptr;
  if (namelen == 1) {
    const int oid = mib[0];
    if (oid < kSyntheticBase || oid >= kSyntheticBase + static_cast<int>(kEntryCount))
      return nullptr;
    return &kEntries[oid - kSyntheticBase];
  }
  if (namelen != 2) return nullptr;
  for (const Entry& entry : kEntries) {
    if (entry.oid[0] != 0 && entry.oid[0] == mib[0] && entry.oid[1] == mib[1])
      return &entry;
  }
  return nullptr;
}

size_t value_size(const Value& value) {
  switch (value.kind) {
    case Kind::kString: return std::strlen(value.str) + 1;
    case Kind::kI32: return sizeof(int32_t);
    case Kind::kI64: return sizeof(int64_t);
    case Kind::kOpaque: return value.length;
  }
  return 0;
}

namespace proc = idroid::proc;

// Darwin LP64 extern_proc followed by eproc. Leave kernel pointers and
// unreported fields zero, and allow an unaligned output buffer.
void fill_kinfo_proc(const proc::Info& info, uint8_t* bytes) {
  std::memset(bytes, 0, kKinfoProcSize);
  auto put = [bytes](size_t offset, auto value) {
    std::memcpy(bytes + offset, &value, sizeof value);
  };
  Timeval64 start{};
  if (proc::start_time_of(info.pid, &start.sec, &start.usec)) put(0, start);
  put(32, uint32_t{0x4});  // p_flag: P_LP64
  bytes[36] = info.exited ? 5 : 2;  // p_stat: SZOMB / SRUN
  put(40, info.pid);
  std::memcpy(bytes + 243, info.comm, strnlen(info.comm, sizeof info.comm - 1));
  put(392, info.cred.ruid);  // e_pcred
  put(396, info.cred.svuid);
  put(400, info.cred.rgid);
  put(404, info.cred.svgid);
  put(420, info.cred.euid);  // e_ucred.cr_uid
  put(424, uint16_t{1});     // cr_ngroups
  put(428, info.cred.egid);  // cr_groups[0]
  put(560, info.ppid);
  put(564, info.pgid);
}

int read_procs(int selector, int arg, void* oldp, size_t* oldlenp) {
  const bool by_pid = selector == 1;
  if (!oldlenp) return by_pid && !oldp ? 0 : d::EFAULT_;

  proc::Info single;
  std::vector<proc::Info> list;
  const proc::Info* records = &single;
  size_t count = 0;
  if (proc::events_word()) {
    if (by_pid) {
      // Like kernel/bsd_sysctl.cpp, a direct PID query may cross uids.
      count = proc::info_of_pid(arg, &single) ? 1 : 0;
    } else {
      // Darwin KERN_PROC selectors -> proc::procs_matching filter types.
      // SESSION and TTY have no matches in the shared kernel's snapshot.
      int type = 0;
      switch (selector) {
        case 0: type = 1; break;  // ALL
        case 2: type = 2; break;  // PGRP
        case 5: type = 4; break;  // UID (effective)
        case 6: type = 5; break;  // RUID
      }
      if (type) {
        const bool self_only = idroid::identity::ios() && proc::cred().euid != 0;
        // One extra match suffices to detect overflow. A restricted caller
        // must first find itself, even if it is at the end of the table.
        size_t cap = proc::kMaxProcs;
        if (oldp && !self_only) cap = std::min(cap, *oldlenp / kKinfoProcSize + 1);
        list.resize(cap);
        count = proc::procs_matching(type, static_cast<uint32_t>(arg), list.data(), cap);
        records = list.data();
        if (self_only) {
          const int32_t self = proc::self_pid();
          const auto* end = records + count;
          records = std::find_if(records, end, [self](const auto& p) { return p.pid == self; });
          count = records == end ? 0 : 1;
        }
      }
    }
  }
  if (!oldp) {
    // KERN_PROCSLOP: leave room for five arrivals between a list probe and read.
    *oldlenp = (count + (by_pid ? 0 : 5)) * kKinfoProcSize;
    return 0;
  }
  const size_t bytes = count * kKinfoProcSize;
  if (*oldlenp < bytes) {
    *oldlenp = 0;
    return d::ENOMEM_;
  }
  for (size_t i = 0; i < count; ++i)
    fill_kinfo_proc(records[i], static_cast<uint8_t*>(oldp) + i * kKinfoProcSize);
  *oldlenp = bytes;
  return 0;
}

int read_value(const Entry& entry, void* oldp, size_t* oldlenp, const void* newp,
               size_t newlen, api::ArchSlice slice) {
  if (newp != nullptr && newlen > 0) {
    if (!std::strcmp(entry.name, "hw.mempath")) {
      g_mempath.assign(static_cast<const char*>(newp),
                       strnlen(static_cast<const char*>(newp), newlen));
      return 0;
    }
    if (!std::strcmp(entry.name, "kern.iossupportversion")) return 0;
    if (!std::strcmp(entry.name, "kern.BootCache")) return 0;
    return d::EPERM_;
  }
  if (!oldlenp) return d::EINVAL_;

  Value value = entry.value;
  const auto profile = api::guest_machine_profile(slice);
  Timeval64 boot{};
  auto named = [&](const char* name) { return !std::strcmp(entry.name, name); };
  if (named("hw.mempath")) value = String(g_mempath.c_str());
  // Only plain ABI metadata changes; a selected arm64e image does not
  // establish a CPU feature or authenticated/privileged platform status.
  const bool type = named("hw.cputype") || named("sysctl.proc_cputype");
  const bool subtype = named("hw.cpusubtype");
  const bool page = named("hw.pagesize") || named("hw.pagesize32");
  const bool machine = named("hw.machine") || named("hw.machine_arch");
  const bool frequency = named("hw.tbfrequency");
  if (type || subtype || page || machine || frequency) {
    if (!profile.valid() || (slice != api::ArchSlice::arm64 && slice != api::ArchSlice::arm64e))
      return d::ENOTSUP_;
    if (type) value = I32(static_cast<int32_t>(profile.darwin_cpu_type));
    else if (subtype) value = I32(static_cast<int32_t>(profile.darwin_cpu_subtype));
    else if (page) value = I64(profile.page_size);
    else if (machine) value = String(profile.arch_name);
    else value = I64(static_cast<int64_t>(profile.clock.frequency_hz));
  } else if (named("kern.boottime")) {
    uint64_t usec = 0;
    if (!host::linux_clock::boot_epoch_usec(usec)) return d::ENOTSUP_;
    boot = {static_cast<int64_t>(usec / 1'000'000),
            static_cast<int32_t>(usec % 1'000'000), 0};
    value = Opaque(&boot, sizeof boot);
  } else if (named("kern.bootuuid")) {
    if (const char* uuid = idroid::iokit::boot_volume_uuid(); uuid && *uuid)
      value = String(uuid);
  } else if (named("kern.monotonicclock_usecs")) {
    // This is the RTC wall-clock reading used by CoreTime, as in the native
    // kernel implementation, not the machine's uptime or a constant.
    uint64_t realtime_ns = 0;
    if (!host::linux_clock::read_ns(CLOCK_REALTIME, realtime_ns))
      return d::ENOTSUP_;
    value = I64(static_cast<int64_t>(realtime_ns / 1000));
  }
  const size_t required = value_size(value);
  if (!oldp) {
    *oldlenp = required;
    return 0;
  }
  // XNU's sysctl_io_number narrows a 64-bit integer to an int when the caller
  // provides a 4-byte buffer and the value fits (libsystem getpagesize reads
  // hw.pagesize this way).
  if (value.kind == Kind::kI64 && *oldlenp == sizeof(int32_t) &&
      value.integer >= std::numeric_limits<int32_t>::min() &&
      value.integer <= std::numeric_limits<int32_t>::max()) {
    const int32_t number = static_cast<int32_t>(value.integer);
    std::memcpy(oldp, &number, sizeof number);
    *oldlenp = sizeof number;
    return 0;
  }
  if (*oldlenp < required) {
    *oldlenp = required;
    return d::ENOMEM_;
  }

  switch (value.kind) {
    case Kind::kString:
      std::memcpy(oldp, value.str, required);
      break;
    case Kind::kI32: {
      const int32_t number = static_cast<int32_t>(value.integer);
      std::memcpy(oldp, &number, sizeof number);
      break;
    }
    case Kind::kI64:
      std::memcpy(oldp, &value.integer, sizeof value.integer);
      break;
    case Kind::kOpaque:
      std::memcpy(oldp, value.bytes, required);
      break;
  }
  *oldlenp = required;
  return 0;
}

// XNU osfmk/kern/cs_blobs.h flags for CS_OPS_STATUS, as in kernel/codesign_parse.h:
// a signed, platform-binary synthetic guest.
constexpr uint32_t kCsStatusFlags =
    0x1u |        // CS_VALID
    0x100u |      // CS_HARD
    0x200u |      // CS_KILL
    0x800u |      // CS_RESTRICT
    0x1000u |     // CS_ENFORCEMENT
    0x2000u |     // CS_REQUIRE_LV
    0x4000u |     // CS_ENTITLEMENTS_VALIDATED
    0x2000000u |  // CS_DYLD_PLATFORM / CS_NO_UNTRUSTED_HELPERS
    0x4000000u |  // CS_PLATFORM_BINARY
    0x20000000u;  // CS_SIGNED
static_assert(kCsStatusFlags == 0x26007B01u);

constexpr size_t kCdhashSize = 20;
constexpr uint8_t kCdhash[kCdhashSize]{};

}  // namespace

int name_to_oid(const char* name, int* oid, unsigned* namelen) {
  const Entry* entry = find_by_name(name);
  if (!entry) return d::ENOENT_;
  if (!oid || !namelen) return d::EINVAL_;
  if (entry->oid[0]) {
    oid[0] = entry->oid[0];
    oid[1] = entry->oid[1];
    *namelen = 2;
  } else {
    oid[0] = kSyntheticBase + static_cast<int>(entry - kEntries);
    *namelen = 1;
  }
  return 0;
}

int sysctlbyname(const char* name, void* oldp, size_t* oldlenp, const void* newp,
                 size_t newlen, api::ArchSlice slice) {
  const Entry* entry = find_by_name(name);
  if (!entry) return d::ENOENT_;
  return read_value(*entry, oldp, oldlenp, newp, newlen, slice);
}

size_t kern_proc_reply_limit(const int* mib, unsigned namelen) {
  if (!mib || (namelen != 3 && namelen != 4) || mib[0] != 1 || mib[1] != 14) return 0;
  // Only ALL accepts the three-element form. BSD ps supplies a fourth word too.
  if (mib[2] < 0 || mib[2] > 6 || (namelen == 3 && mib[2] != 0)) return 0;
  return kKinfoProcSize * (mib[2] == 1 ? 1 : proc::kMaxProcs);
}

int sysctl(const int* mib, unsigned namelen, void* oldp, size_t* oldlenp,
           const void* newp, size_t newlen, api::ArchSlice slice) {
  if (kern_proc_reply_limit(mib, namelen))
    return newp ? d::EPERM_ : read_procs(mib[2], namelen == 4 ? mib[3] : 0, oldp, oldlenp);
  const Entry* entry = find_by_mib(mib, namelen);
  if (!entry) return d::ENOENT_;
  return read_value(*entry, oldp, oldlenp, newp, newlen, slice);
}

int csops_status(uint32_t ops, void* oldp, size_t oldlen, size_t* written) {
  if (written) *written = 0;
  switch (ops) {
    case 0: {  // CS_OPS_STATUS
      if (oldlen < sizeof(uint32_t)) return d::ERANGE_;
      if (!oldp) return d::EFAULT_;
      const uint32_t flags = kCsStatusFlags;
      std::memcpy(oldp, &flags, sizeof flags);
      if (written) *written = sizeof flags;
      return 0;
    }
    case 5: {  // CS_OPS_CDHASH
      if (oldlen < kCdhashSize) return d::ERANGE_;
      if (!oldp) return d::EFAULT_;
      std::memcpy(oldp, kCdhash, kCdhashSize);
      if (written) *written = kCdhashSize;
      return 0;
    }
    default:
      return d::EINVAL_;
  }
}

int amfi_check_dyld_policy(uint64_t input_flags, uint64_t* output_flags) {
  (void)input_flags;
  if (output_flags) *output_flags = 0x3FF;
  return 0;
}

namespace {

bool path_within(std::string_view path, std::string_view prefix) {
  if (path.size() < prefix.size() || path.compare(0, prefix.size(), prefix) != 0) return false;
  return path.size() == prefix.size() || path[prefix.size()] == '/';
}

}  // namespace

int sandbox_check_trust(uint64_t* out_result, std::string_view op, std::string_view path,
                        std::string_view storage_class) {
  // Matches RgfxGate's rgfx_rootless_trust_ours(): the Sandbox policy's
  // mac_syscall(2) call 2 rootless query, path selector 1, operation
  // "file-write-data", storage class "KernelExtensionManagement", and a path
  // under the staged reims-graphics bundle. Both the /Library/GPUBundles and
  // legacy /System/Library/Extensions locations are staged, including the
  // /System/Volumes/Data spellings seen while booted from BaseSystem.
  static constexpr std::string_view kOp = "file-write-data";
  static constexpr std::string_view kStorageClass = "KernelExtensionManagement";
  static constexpr std::string_view kBundlePrefixes[] = {
      "/Library/GPUBundles/reims-graphics.bundle",
      "/System/Volumes/Data/Library/GPUBundles/reims-graphics.bundle",
      "/System/Library/Extensions/reims-graphics.bundle",
      "/System/Volumes/Data/System/Library/Extensions/reims-graphics.bundle",
  };
  uint64_t trusted = 0;
  if (path == "/System/Library/Sandbox/rootless.conf") {
    // The sealed system-volume rootless policy is trusted by construction;
    // rootless-init can skip its full repair walk when this reports trusted.
    trusted = 1;
  } else if (op == kOp && storage_class == kStorageClass) {
    for (const std::string_view prefix : kBundlePrefixes) {
      if (path_within(path, prefix)) {
        trusted = 1;
        break;
      }
    }
  }
   if (out_result) *out_result = trusted;
   return 0;
 }

bool sandbox_rootless_trusted_fd_path(std::string_view op, std::string_view path) {
  if (op != "file-write-data") return false;
  static constexpr std::string_view kBundlePrefixes[] = {
      "/Library/GPUBundles/reims-graphics.bundle",
      "/System/Volumes/Data/Library/GPUBundles/reims-graphics.bundle",
      "/System/Library/Extensions/reims-graphics.bundle",
      "/System/Volumes/Data/System/Library/Extensions/reims-graphics.bundle",
  };
  for (const std::string_view prefix : kBundlePrefixes) {
    if (path_within(path, prefix)) return true;
  }
  return false;
}

}  // namespace cider::unrosetta2::darwin_info
