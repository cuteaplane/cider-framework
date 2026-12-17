// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup): Darwin startup BSD syscall layer.

#include "bridge/darwin/bsd_startup/bsd_startup.h"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstring>
#include <string_view>
#include <utility>

#include "arch/x86_64/machine/sysctl.h"

namespace cider::bridge::darwin::startup {
namespace {

constexpr size_t kMaxSysctlNameLength = 256;
// Largest attribute payload we produce stays below ~8 KiB; a fixed stack
// buffer keeps the noexcept dispatch path allocation-free.
constexpr size_t kMaxAttrBufferBytes = 16384;
constexpr int32_t kFsidTypeMagic = 0x1a;

uint32_t vnode_type_from_mode(uint32_t mode) noexcept {
  switch (mode & 0170000u) {
    case 0100000u:
      return 1;  // VREG
    case 0040000u:
      return 2;  // VDIR
    case 0060000u:
      return 3;  // VBLK
    case 0020000u:
      return 4;  // VCHR
    case 0120000u:
      return 5;  // VLNK
    case 0140000u:
      return 6;  // VSOCK
    case 0010000u:
      return 7;  // VFIFO
    default:
      return 0;
  }
}

bool mode_is_dir(uint32_t mode) noexcept {
  return (mode & 0170000u) == 0040000u;
}

uint32_t cmn_attr_size(int bit) noexcept {
  static const uint8_t kSizes[32] = {
      8, 4, 8, 4, 4, 8, 8, 8, 4, 16, 16, 16, 16, 16, 32, 4,
      4, 4, 4, 4, 4, 4, 8, 16, 16, 8, 8, 8, 16, 4, 4, 20};
  return bit >= 0 && bit < 32 ? kSizes[bit] : 0;
}

uint32_t vol_attr_size(int bit) noexcept {
  static const uint8_t kSizes[31] = {
      4, 4, 8, 8, 8, 8, 8, 4, 4, 4, 4, 4, 8, 8, 4, 8,
      8, 32, 16, 4, 8, 4, 4, 8, 0, 0, 0, 0, 8, 8, 40};
  return bit >= 0 && bit < 31 ? kSizes[bit] : 0;
}

uint32_t dir_attr_size(int bit) noexcept {
  static const uint8_t kSizes[6] = {4, 4, 4, 8, 4, 8};
  return bit >= 0 && bit < 6 ? kSizes[bit] : 0;
}

uint32_t file_attr_size(int bit) noexcept {
  static const uint8_t kSizes[14] = {4, 8, 8, 4, 4, 4, 4, 4, 8, 8, 8, 0, 8, 8};
  return bit >= 0 && bit < 14 ? kSizes[bit] : 0;
}

struct AttrOut {
  uint8_t* buf = nullptr;
  uint32_t cap = 0;
  uint32_t fixed = 0;
  uint32_t var = 0;
  bool overflow = false;

  void put(const void* data, uint32_t length) noexcept {
    if (length > 0) {
      if (buf != nullptr && fixed <= cap && length <= cap - fixed) {
        std::memcpy(buf + fixed, data, length);
      } else {
        overflow = true;
      }
    }
    fixed += (length + 3u) & ~3u;
  }

  void put32(uint32_t value) noexcept { put(&value, 4); }
  void put64(uint64_t value) noexcept { put(&value, 8); }

  void ref(const void* data, uint32_t length) noexcept {
    if (var < fixed) {
      overflow = true;
    }
    const uint32_t offset = var >= fixed ? var - fixed : 0;
    const uint32_t pair[2] = {offset, length};
    put(pair, 8);
    if (length > 0) {
      if (buf != nullptr && var <= cap && length <= cap - var) {
        std::memcpy(buf + var, data, length);
      } else {
        overflow = true;
      }
    }
    var += (length + 3u) & ~3u;
  }
};

void put_timespec(AttrOut& out, int64_t sec, int64_t nsec) noexcept {
  const int64_t ts[2] = {sec, nsec};
  out.put(ts, 16);
}

int32_t do_host_stat(const StartupServices& services, const char* host_path,
                     bool follow, HostStat& out) noexcept {
  if (host_path == nullptr) {
    return kDarwinEFAULT;
  }
  int (*fn)(void*, const char*, HostStat*) =
      follow ? services.file.stat : services.file.lstat;
  if (fn == nullptr) {
    return kDarwinENOSYS;
  }
  HostStat st{};
  errno = 0;
  if (fn(services.file.context, host_path, &st) != 0) {
    return darwin_errno_from_host_errno(errno);
  }
  out = st;
  return 0;
}

int32_t do_host_fstat(const StartupServices& services, int fd,
                      HostStat& out) noexcept {
  if (services.file.fstat == nullptr) {
    return kDarwinENOSYS;
  }
  HostStat st{};
  errno = 0;
  if (services.file.fstat(services.file.context, fd, &st) != 0) {
    return darwin_errno_from_host_errno(errno);
  }
  out = st;
  return 0;
}

void copy_name_truncated(uint8_t* dst, size_t cap, const char* text) noexcept {
  if (dst == nullptr || cap == 0) {
    return;
  }
  std::memset(dst, 0, cap);
  if (text == nullptr) {
    return;
  }
  size_t n = std::strlen(text);
  if (n > cap - 1) {
    n = cap - 1;
  }
  std::memcpy(dst, text, n);
}

const char* basename_of(const char* path) noexcept {
  if (path == nullptr || path[0] == '\0') {
    return "";
  }
  const char* slash = std::strrchr(path, '/');
  if (slash != nullptr && slash[1] != '\0') {
    return slash + 1;
  }
  if (slash != nullptr && slash == path && slash[1] == '\0') {
    return path;
  }
  return path;
}

void write_u32(uint8_t* dst, uint32_t value) noexcept {
  std::memcpy(dst, &value, sizeof(value));
}

void write_i32(uint8_t* dst, int32_t value) noexcept {
  std::memcpy(dst, &value, sizeof(value));
}

void write_u64(uint8_t* dst, uint64_t value) noexcept {
  std::memcpy(dst, &value, sizeof(value));
}

}  // namespace

BsdStartup::BsdStartup(GuestMemoryView memory, StartupServices services) noexcept
    : memory_(memory), services_(std::move(services)) {
  fill_missing_defaults(services_);
  guest_cwd_[0] = '/';
  guest_cwd_[1] = '\0';
}

void BsdStartup::configure_shared_region(bool ready, uint64_t base) noexcept {
  cache_ready_ = ready;
  cache_base_ = base;
}

void BsdStartup::set_shared_region_base(uint64_t base) noexcept {
  cache_base_ = base;
}

void BsdStartup::set_shared_region_ready(bool ready) noexcept {
  cache_ready_ = ready;
}

bool BsdStartup::set_guest_cwd(const char* guest_cwd) noexcept {
  if (guest_cwd == nullptr || guest_cwd[0] != '/') {
    return false;
  }
  const size_t len = std::strlen(guest_cwd);
  if (len + 1 > sizeof(guest_cwd_)) {
    return false;
  }
  std::memcpy(guest_cwd_, guest_cwd, len + 1);
  return true;
}

void BsdStartup::clear_inode_paths() noexcept {
  for (auto& entry : inode_cache_) {
    entry = InodeCacheEntry{};
  }
  next_inode_slot_ = 0;
}

void BsdStartup::record_inode_path(int32_t fsid0, uint64_t ino,
                                   const char* guest_path) noexcept {
  if (guest_path == nullptr || guest_path[0] != '/') {
    return;
  }
  const size_t len = std::strlen(guest_path);
  if (len + 1 > kDarwinPathMax) {
    return;
  }
  for (auto& entry : inode_cache_) {
    if (entry.used && entry.fsid0 == fsid0 && entry.ino == ino) {
      std::memcpy(entry.guest_path, guest_path, len + 1);
      return;
    }
  }
  InodeCacheEntry& slot =
      inode_cache_[next_inode_slot_ % kInodeCacheCapacity];
  next_inode_slot_ = (next_inode_slot_ + 1) % kInodeCacheCapacity;
  slot = InodeCacheEntry{};
  slot.fsid0 = fsid0;
  slot.ino = ino;
  slot.used = true;
  std::memcpy(slot.guest_path, guest_path, len + 1);
}

bool BsdStartup::lookup_inode_path(int32_t fsid0, uint64_t ino,
                                   char* guest_out,
                                   size_t guest_cap) const noexcept {
  if (guest_out == nullptr || guest_cap < 2) {
    return false;
  }
  for (const auto& entry : inode_cache_) {
    if (!entry.used || entry.fsid0 != fsid0 || entry.ino != ino) {
      continue;
    }
    const size_t len = std::strlen(entry.guest_path);
    if (len + 1 > guest_cap) {
      return false;
    }
    std::memcpy(guest_out, entry.guest_path, len + 1);
    return true;
  }
  return false;
}

StartupDispatchResult BsdStartup::dispatch(
    const api::TrapRequest& request) noexcept {
  if (request.contract_version != api::kTrapContractVersion ||
      request.trap_class != api::TrapClass::bsd) {
    return ignored_request();
  }
  switch (request.call_number) {
    case kBsdSharedRegionCheckNp:
      return bsd_shared_region_check_np(request);
    case kBsdSysctlbyname:
      return bsd_sysctlbyname(request);
    case kBsdProcInfo:
      return bsd_proc_info(request);
    case kBsdAccess:
      return bsd_access(request);
    case kBsdReadlink:
      return bsd_readlink(request);
    case kBsdGetattrlist:
      return bsd_getattrlist(request, false);
    case kBsdFgetattrlist:
      return bsd_getattrlist(request, true);
    case kBsdFsgetpath:
      return bsd_fsgetpath(request);
    case kBsdGetentropy:
      return bsd_getentropy(request);
    case kBsdCsrctl:
      return bsd_csrctl(request);
    case kBsdReadNocancel:
      return dispatch_nocancel(request, kBsdRead);
    case kBsdWriteNocancel:
      return dispatch_nocancel(request, kBsdWrite);
    case kBsdOpenNocancel:
      return dispatch_nocancel(request, kBsdOpen);
    case kBsdCloseNocancel:
      return dispatch_nocancel(request, kBsdClose);
    case kBsdFcntlNocancel:
      return dispatch_nocancel(request, kBsdFcntl);
    case kBsdWritevNocancel:
      return dispatch_nocancel(request, kBsdWritev);
    case kBsdPreadNocancel:
      return dispatch_nocancel(request, kBsdPread);
    default:
      return ignored_request();
  }
}

StartupDispatchResult BsdStartup::dispatch_nocancel(
    const api::TrapRequest& request, uint32_t mapped_call) noexcept {
  if (services_.forward.forward == nullptr) {
    return handled_fail(kDarwinENOSYS);
  }
  api::TrapRequest mapped = request;
  mapped.call_number = mapped_call;
  mapped.raw_call_number = darwin_syscall(kSyscallClassBsd, mapped_call);
  api::TrapResult forwarded{};
  const bool ok = services_.forward.forward(
      services_.forward.context, mapped_call, mapped, forwarded);
  if (!ok) {
    return handled_fail(kDarwinENOSYS);
  }
  return StartupDispatchResult{forwarded, true};
}

StartupDispatchResult BsdStartup::bsd_shared_region_check_np(
    const api::TrapRequest& request) noexcept {
  if (!request.has_arg(0)) {
    return handled_fail(kDarwinEFAULT);
  }
  const uint64_t ptr = request.args[0];
  // -1 (DYLD_VM_END_MWL): dyld signals it is done with the shared region.
  if (ptr == ~uint64_t{0}) {
    return handled_ok(0);
  }
  if (!guest_range_writable(memory_, ptr, sizeof(uint64_t))) {
    return handled_fail(kDarwinEFAULT);
  }
  if (!shared_region_ready()) {
    return handled_fail(kDarwinENOMEM);
  }
  const uint64_t base = cache_base_;
  if (!copy_out_bytes(memory_, ptr, &base, sizeof(base))) {
    return handled_fail(kDarwinEFAULT);
  }
  return handled_ok(0);
}

StartupDispatchResult BsdStartup::bsd_sysctlbyname(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 4)) {
    return handled_fail(kDarwinEINVAL);
  }
  const uint64_t name_guest = request.args[0];
  const uint64_t namelen_raw = request.args[1];
  if (namelen_raw == 0) {
    return handled_fail(kDarwinENOENT);
  }
  if (namelen_raw > kMaxSysctlNameLength) {
    return handled_fail(kDarwinENAMETOOLONG);
  }
  const size_t namelen = static_cast<size_t>(namelen_raw);
  char name[kMaxSysctlNameLength] = {};
  if (!copy_in_bytes(memory_, name, name_guest, namelen)) {
    return handled_fail(kDarwinEFAULT);
  }
  size_t effective = namelen;
  while (effective > 0 && name[effective - 1] == '\0') {
    --effective;
  }
  if (effective == 0) {
    return handled_fail(kDarwinENOENT);
  }

  arch::x86_64::machine::SysctlValue value{};
  if (!arch::x86_64::machine::sysctlbyname(
          std::string_view(name, effective), value)) {
    return handled_fail(kDarwinENOENT);
  }

  const uint64_t newp = arg_or_zero(request, 4);
  if (newp != 0) {
    return handled_ok(0);  // writes accepted and ignored for known keys
  }

  const uint64_t oldp = request.args[2];
  const uint64_t oldlenp = request.args[3];
  if (oldlenp == 0) {
    if (oldp == 0) {
      return handled_ok(0);
    }
    return handled_fail(kDarwinEFAULT);
  }
  if (!guest_range_readable(memory_, oldlenp, sizeof(uint64_t))) {
    return handled_fail(kDarwinEFAULT);
  }
  uint64_t capacity = 0;
  if (!copy_in_bytes(memory_, &capacity, oldlenp, sizeof(capacity))) {
    return handled_fail(kDarwinEFAULT);
  }

  const uint8_t* src = nullptr;
  size_t required = 0;
  bool scalar_i64 = false;
  int64_t scalar_value = 0;
  switch (value.type) {
    case arch::x86_64::machine::SysctlType::string: {
      const char* text = value.as_string();
      if (text == nullptr) {
        text = "";
      }
      required = std::strlen(text) + 1;
      src = reinterpret_cast<const uint8_t*>(text);
      break;
    }
    case arch::x86_64::machine::SysctlType::int32:
      required = sizeof(value.i32);
      src = reinterpret_cast<const uint8_t*>(&value.i32);
      break;
    case arch::x86_64::machine::SysctlType::int64:
      required = sizeof(value.i64);
      src = reinterpret_cast<const uint8_t*>(&value.i64);
      scalar_i64 = true;
      scalar_value = value.i64;
      break;
    default:
      return handled_fail(kDarwinENOENT);
  }

  if (!guest_range_writable(memory_, oldlenp, sizeof(uint64_t))) {
    return handled_fail(kDarwinEFAULT);
  }
  const uint64_t required64 = static_cast<uint64_t>(required);
  if (!copy_out_bytes(memory_, oldlenp, &required64, sizeof(required64))) {
    return handled_fail(kDarwinEFAULT);
  }
  if (oldp == 0) {
    return handled_ok(0);
  }
  if (capacity < required) {
    if (scalar_i64 && capacity == sizeof(int32_t) &&
        scalar_value >= INT32_MIN && scalar_value <= INT32_MAX) {
      const int32_t v32 = static_cast<int32_t>(scalar_value);
      if (!guest_range_writable(memory_, oldp, sizeof(v32))) {
        return handled_fail(kDarwinEFAULT);
      }
      if (!copy_out_bytes(memory_, oldp, &v32, sizeof(v32))) {
        return handled_fail(kDarwinEFAULT);
      }
      const uint64_t written_len = sizeof(int32_t);
      if (!copy_out_bytes(memory_, oldlenp, &written_len,
                          sizeof(written_len))) {
        return handled_fail(kDarwinEFAULT);
      }
      return handled_ok(0);
    }
    return handled_fail(kDarwinENOMEM);
  }
  if (!guest_range_writable(memory_, oldp, required)) {
    return handled_fail(kDarwinEFAULT);
  }
  if (!copy_out_bytes(memory_, oldp, src, required)) {
    return handled_fail(kDarwinEFAULT);
  }
  return handled_ok(0);
}

void BsdStartup::get_executable_path(char* out, size_t cap) const noexcept {
  if (out == nullptr || cap == 0) {
    return;
  }
  out[0] = '\0';
  if (services_.proc.executable_path != nullptr) {
    char tmp[kDarwinPathMax] = {};
    errno = 0;
    if (services_.proc.executable_path(services_.proc.context, tmp,
                                       sizeof(tmp)) == 0 &&
        tmp[0] != '\0') {
      tmp[sizeof(tmp) - 1] = '\0';
      const size_t len = std::strlen(tmp);
      const size_t copy_len = std::min(len, cap - 1);
      std::memcpy(out, tmp, copy_len);
      out[copy_len] = '\0';
      return;
    }
  }
  if (cap >= 2) {
    out[0] = '/';
    out[1] = '\0';
  }
}

int32_t BsdStartup::get_proc_pgid() const noexcept {
  if (services_.proc.getpgrp != nullptr) {
    return services_.proc.getpgrp(services_.proc.context);
  }
  if (services_.process.getpid != nullptr) {
    return services_.process.getpid(services_.process.context);
  }
  return 1;
}

int32_t BsdStartup::guest_dev_from_host_stat(
    const HostStat& host) const noexcept {
  return dev_from_linux(host.dev);
}

bool BsdStartup::lookup_parent_inode(const char* guest_path,
                                     uint64_t* out_ino) noexcept {
  if (out_ino == nullptr) {
    return false;
  }
  if (guest_path == nullptr || guest_path[0] == '\0' ||
      std::strcmp(guest_path, "/") == 0) {
    *out_ino = 1;
    return true;
  }
  char parent[kDarwinPathMax] = {};
  const char* slash = std::strrchr(guest_path, '/');
  if (slash == nullptr) {
    std::strcpy(parent, "/");
  } else if (slash == guest_path) {
    std::strcpy(parent, "/");
  } else {
    const size_t len = static_cast<size_t>(slash - guest_path);
    if (len + 1 > sizeof(parent)) {
      return false;
    }
    std::memcpy(parent, guest_path, len);
    parent[len] = '\0';
  }
  char host[kDarwinHostPathMax] = {};
  char parent_guest[kDarwinPathMax] = {};
  if (resolve_guest_path(parent, "/", true, host, sizeof(host), parent_guest,
                         sizeof(parent_guest)) != 0) {
    *out_ino = 1;
    return true;
  }
  HostStat st{};
  if (do_host_stat(services_, host, true, st) != 0) {
    *out_ino = 1;
    return true;
  }
  *out_ino = st.ino;
  return true;
}

StartupDispatchResult BsdStartup::bsd_proc_info(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 6)) {
    return handled_fail(kDarwinEINVAL);
  }
  const int32_t call = arg_i32(request.args[0]);
  const int32_t req_pid = arg_i32(request.args[1]);
  const int32_t flavor = arg_i32(request.args[2]);
  const uint64_t buf = request.args[4];
  const uint64_t cap = request.args[5];

  if (call != kProcInfoCallPidInfo) {
    return handled_fail(kDarwinENOTSUP);
  }

  const int32_t self_pid =
      services_.process.getpid != nullptr
          ? services_.process.getpid(services_.process.context)
          : static_cast<int32_t>(::getpid());
  if (req_pid != 0 && req_pid != self_pid) {
    return handled_fail(kDarwinESRCH);
  }

  const int32_t ppid = services_.process.getppid != nullptr
                           ? services_.process.getppid(services_.process.context)
                           : 0;
  const uint32_t uid = services_.process.getuid != nullptr
                           ? services_.process.getuid(services_.process.context)
                           : 0;
  const uint32_t euid =
      services_.process.geteuid != nullptr
          ? services_.process.geteuid(services_.process.context)
          : uid;
  const uint32_t gid = services_.process.getgid != nullptr
                           ? services_.process.getgid(services_.process.context)
                           : 0;
  const uint32_t egid =
      services_.process.getegid != nullptr
          ? services_.process.getegid(services_.process.context)
          : gid;
  const int32_t pgid = get_proc_pgid();

  char path[kDarwinPathMax] = {};
  get_executable_path(path, sizeof(path));
  const char* comm = basename_of(path);

  auto copy_result = [&](const void* data, size_t len) noexcept
      -> StartupDispatchResult {
    if (cap < static_cast<uint64_t>(len)) {
      return handled_fail(kDarwinENOMEM);
    }
    if (!guest_range_writable(memory_, buf, len)) {
      return handled_fail(kDarwinEFAULT);
    }
    if (!copy_out_bytes(memory_, buf, data, len)) {
      return handled_fail(kDarwinEFAULT);
    }
    return handled_ok(static_cast<uint64_t>(len));
  };

  auto fill_bsdinfo = [&](uint8_t* b) noexcept {
    std::memset(b, 0, 136);
    write_u32(b + 0, kProcFlagLp64);
    write_u32(b + 4, kProcStatusRun);
    write_u32(b + 8, 0);
    write_u32(b + 12, static_cast<uint32_t>(self_pid));
    write_u32(b + 16, static_cast<uint32_t>(ppid));
    write_u32(b + 20, euid);
    write_u32(b + 24, egid);
    write_u32(b + 28, uid);
    write_u32(b + 32, gid);
    write_u32(b + 36, euid);
    write_u32(b + 40, egid);
    write_u32(b + 44, 0);
    copy_name_truncated(b + 48, 16, comm);
    copy_name_truncated(b + 64, 32, comm);
    write_u32(b + 96, 0);
    write_u32(b + 100, static_cast<uint32_t>(pgid));
    write_u32(b + 104, 0);
    write_u32(b + 108, 0);
    write_u32(b + 112, 0);
    write_i32(b + 116, 0);
    write_u64(b + 120, services_.proc.start_time_sec);
    write_u64(b + 128, services_.proc.start_time_usec);
  };

  auto fill_taskinfo = [&](uint8_t* b) noexcept {
    std::memset(b, 0, 96);
    write_u64(b + 0, services_.proc.virtual_size);
    write_u64(b + 8, services_.proc.resident_size);
    write_i32(b + 84, 1);  // pti_threadnum
    write_i32(b + 88, 1);  // pti_numrunning
  };

  switch (flavor) {
    case kProcPidTaskAllInfo: {
      uint8_t b[232] = {};
      fill_bsdinfo(b);
      fill_taskinfo(b + 136);
      return copy_result(b, sizeof(b));
    }
    case kProcPidTBsdInfo: {
      uint8_t b[136] = {};
      fill_bsdinfo(b);
      return copy_result(b, sizeof(b));
    }
    case kProcPidTaskInfo: {
      uint8_t b[96] = {};
      fill_taskinfo(b);
      return copy_result(b, sizeof(b));
    }
    case kProcPidPathInfo: {
      const size_t len = std::strlen(path) + 1;
      if (cap < static_cast<uint64_t>(len)) {
        return handled_fail(kDarwinENOMEM);
      }
      if (!guest_range_writable(memory_, buf, len)) {
        return handled_fail(kDarwinEFAULT);
      }
      if (!copy_out_bytes(memory_, buf, path, len)) {
        return handled_fail(kDarwinEFAULT);
      }
      return handled_ok(0);
    }
    case kProcPidTShortBsdInfo: {
      uint8_t b[64] = {};
      write_u32(b + 0, static_cast<uint32_t>(self_pid));
      write_u32(b + 4, static_cast<uint32_t>(ppid));
      write_u32(b + 8, static_cast<uint32_t>(pgid));
      write_u32(b + 12, kProcStatusRun);
      copy_name_truncated(b + 16, 16, comm);
      const uint32_t tail[7] = {kProcFlagLp64, euid, egid, uid, gid, euid, egid};
      std::memcpy(b + 32, tail, sizeof(tail));
      return copy_result(b, sizeof(b));
    }
    case kProcPidUniqIdentifierInfo: {
      uint8_t b[56] = {};
      write_u64(b + 16, static_cast<uint64_t>(static_cast<uint32_t>(self_pid)));
      write_u64(b + 24,
                ppid > 0 ? static_cast<uint64_t>(static_cast<uint32_t>(ppid))
                         : 0);
      write_i32(b + 32, 1);
      return copy_result(b, sizeof(b));
    }
    case kProcPidTBsdInfoWithUniqId: {
      uint8_t b[192] = {};
      fill_bsdinfo(b);
      write_u64(b + 136 + 16,
                static_cast<uint64_t>(static_cast<uint32_t>(self_pid)));
      write_u64(b + 136 + 24,
                ppid > 0 ? static_cast<uint64_t>(static_cast<uint32_t>(ppid))
                         : 0);
      write_i32(b + 136 + 32, 1);
      return copy_result(b, sizeof(b));
    }
    case kProcPidCoalitionInfo: {
      const uint64_t ids[5] = {1, 2, 0, 0, 0};
      return copy_result(ids, sizeof(ids));
    }
    case kProcPidPlatformInfo: {
      const uint32_t platform = services_.proc.platform;
      return copy_result(&platform, sizeof(platform));
    }
    default:
      return handled_fail(kDarwinENOTSUP);
  }
}

int32_t BsdStartup::resolve_guest_path(const char* raw_guest,
                                       const char* base_guest,
                                       bool follow_final, char* host_out,
                                       size_t host_cap, char* guest_out,
                                       size_t guest_cap) noexcept {
  if (services_.path.resolve_guest_path == nullptr) {
    return kDarwinENOSYS;
  }
  if (raw_guest == nullptr || host_out == nullptr || host_cap == 0) {
    return kDarwinEFAULT;
  }
  host_out[0] = '\0';
  if (guest_out != nullptr && guest_cap > 0) {
    guest_out[0] = '\0';
  }
  const char* base = (base_guest != nullptr && base_guest[0] == '/')
                         ? base_guest
                         : "/";
  return services_.path.resolve_guest_path(
      services_.path.context, base, raw_guest, follow_final, host_out,
      host_cap, guest_out, guest_cap);
}

int32_t BsdStartup::resolve_cwd_path(const char* raw_guest, bool follow_final,
                                     char* host_out, size_t host_cap,
                                     char* guest_out,
                                     size_t guest_cap) noexcept {
  return resolve_guest_path(raw_guest, guest_cwd_, follow_final, host_out,
                            host_cap, guest_out, guest_cap);
}

bool BsdStartup::verify_live_inode(const char* guest_path, int32_t fsid0,
                                   uint64_t ino) noexcept {
  if (guest_path == nullptr || guest_path[0] != '/') {
    return false;
  }
  for (bool follow : {false, true}) {
    char host[kDarwinHostPathMax] = {};
    char gtmp[kDarwinPathMax] = {};
    if (resolve_guest_path(guest_path, "/", follow, host, sizeof(host), gtmp,
                           sizeof(gtmp)) != 0) {
      continue;
    }
    HostStat st{};
    if (do_host_stat(services_, host, follow, st) != 0) {
      continue;
    }
    if (st.ino == ino && guest_dev_from_host_stat(st) == fsid0) {
      return true;
    }
  }
  return false;
}

StartupDispatchResult BsdStartup::bsd_access(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return handled_fail(kDarwinEINVAL);
  }
  char raw[kDarwinPathMax] = {};
  int32_t status =
      read_guest_cstring(memory_, request.args[0], raw, sizeof(raw));
  if (status != 0) {
    return handled_fail(status);
  }
  char host[kDarwinHostPathMax] = {};
  char guest[kDarwinPathMax] = {};
  status = resolve_cwd_path(raw, true, host, sizeof(host), guest,
                            sizeof(guest));
  if (status != 0) {
    return handled_fail(status);
  }
  if (services_.host_fs.access_host == nullptr) {
    return handled_fail(kDarwinENOSYS);
  }
  const int32_t mode = static_cast<int32_t>(request.args[1]) & 0x7;
  const int32_t rc = services_.host_fs.access_host(
      services_.host_fs.context, host, mode);
  if (rc != 0) {
    return handled_fail(rc);
  }
  return handled_ok(0);
}

StartupDispatchResult BsdStartup::bsd_readlink(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return handled_fail(kDarwinEINVAL);
  }
  char raw[kDarwinPathMax] = {};
  int32_t status =
      read_guest_cstring(memory_, request.args[0], raw, sizeof(raw));
  if (status != 0) {
    return handled_fail(status);
  }
  char host[kDarwinHostPathMax] = {};
  char guest[kDarwinPathMax] = {};
  status = resolve_cwd_path(raw, false, host, sizeof(host), guest,
                            sizeof(guest));
  if (status != 0) {
    return handled_fail(status);
  }

  const uint64_t guest_buf = request.args[1];
  const uint64_t bufsize = request.args[2];
  if (bufsize == 0) {
    return handled_fail(kDarwinEINVAL);
  }
  if (guest_buf == 0) {
    return handled_fail(kDarwinEFAULT);
  }
  if (services_.host_fs.readlink_host == nullptr) {
    return handled_fail(kDarwinENOSYS);
  }
  char tmp[kDarwinHostPathMax] = {};
  const size_t cap =
      static_cast<size_t>(std::min<uint64_t>(bufsize, sizeof(tmp)));
  size_t out_len = 0;
  const int32_t rc = services_.host_fs.readlink_host(
      services_.host_fs.context, host, tmp, cap, &out_len);
  if (rc != 0) {
    return handled_fail(rc);
  }
  if (out_len > cap) {
    return handled_fail(kDarwinEIO);
  }
  if (out_len > 0) {
    if (!guest_range_writable(memory_, guest_buf, out_len)) {
      return handled_fail(kDarwinEFAULT);
    }
    if (!copy_out_bytes(memory_, guest_buf, tmp, out_len)) {
      return handled_fail(kDarwinEFAULT);
    }
  }
  return handled_ok(static_cast<uint64_t>(out_len));
}

StartupDispatchResult BsdStartup::bsd_getattrlist(
    const api::TrapRequest& request, bool from_fd) noexcept {
  if (!require_args(request, 4)) {
    return handled_fail(kDarwinEINVAL);
  }
  const uint64_t alist_guest = request.args[1];
  const uint64_t buf = request.args[2];
  const uint64_t size64 = request.args[3];
  const uint32_t options =
      static_cast<uint32_t>(arg_or_zero(request, 4));

  DarwinAttrList al{};
  if (!guest_range_readable(memory_, alist_guest, sizeof(al))) {
    return handled_fail(kDarwinEFAULT);
  }
  if (!copy_in_bytes(memory_, &al, alist_guest, sizeof(al))) {
    return handled_fail(kDarwinEFAULT);
  }
  if (al.bitmapcount != kDarwinAttrBitMapCount) {
    return handled_fail(kDarwinEINVAL);
  }

  const uint32_t common_req = al.commonattr;
  const uint32_t vol_req = al.volattr;
  const uint32_t dir_req = al.dirattr;
  const uint32_t file_req = al.fileattr;
  const bool returned = (common_req & kAttrCmnReturnedAttrs) != 0;
  if (!returned &&
      (((common_req & ~kDarwinCommonKnownMask) != 0) ||
       ((vol_req & ~kDarwinVolKnownMask) != 0) ||
       ((dir_req & ~kDarwinDirKnownMask) != 0) ||
       ((file_req & ~kDarwinFileKnownMask) != 0))) {
    return handled_fail(kDarwinEINVAL);
  }
  if (al.forkattr != 0) {
    return handled_fail(kDarwinEINVAL);
  }

  const bool nofollow =
      (options & (kDarwinFsOptionNoFollow | kDarwinFsOptionNoFollowAny)) != 0;

  HostStat st{};
  char host_path[kDarwinHostPathMax] = {};
  char guest_path[kDarwinPathMax] = {};

  if (from_fd) {
    const int32_t fd = arg_i32(request.args[0]);
    const int32_t status = do_host_fstat(services_, fd, st);
    if (status != 0) {
      return handled_fail(status);
    }
    if (services_.file.fd_path != nullptr &&
        services_.path.guest_path_from_host != nullptr) {
      char host_fd[kDarwinHostPathMax] = {};
      errno = 0;
      if (services_.file.fd_path(services_.file.context, fd, host_fd,
                                 sizeof(host_fd)) == 0) {
        std::memcpy(host_path, host_fd, sizeof(host_path));
        host_path[sizeof(host_path) - 1] = '\0';
        (void)services_.path.guest_path_from_host(
            services_.path.context, host_fd, guest_path, sizeof(guest_path));
      }
    }
  } else {
    char raw[kDarwinPathMax] = {};
    int32_t status =
        read_guest_cstring(memory_, request.args[0], raw, sizeof(raw));
    if (status != 0) {
      return handled_fail(status);
    }
    status = resolve_cwd_path(raw, !nofollow, host_path, sizeof(host_path),
                              guest_path, sizeof(guest_path));
    if (status != 0) {
      return handled_fail(status);
    }
    status = do_host_stat(services_, host_path, !nofollow, st);
    if (status != 0) {
      return handled_fail(status);
    }
  }

  const int32_t dev = guest_dev_from_host_stat(st);
  uint64_t parent_ino = 1;
  lookup_parent_inode(guest_path, &parent_ino);

  if (!from_fd || guest_path[0] != '\0') {
    record_inode_path(dev, st.ino, guest_path);
  }

  const bool is_dir = mode_is_dir(st.mode);
  const uint32_t common_known = kDarwinCommonKnownMask;
  const uint32_t vol_known = kDarwinVolKnownMask;
  const uint32_t rc = common_req & common_known;
  const uint32_t rv = vol_req & vol_known;
  const uint32_t rd = is_dir ? (dir_req & kDarwinDirKnownMask) : 0;
  const uint32_t rf = is_dir ? 0 : (file_req & kDarwinFileKnownMask);

  uint32_t fixed = 4 + (returned ? 20 : 0);
  for (int b = 0; b < 31; ++b) {
    if ((rc & (1u << b)) != 0) {
      fixed += (cmn_attr_size(b) + 3u) & ~3u;
    }
  }
  for (int b = 0; b < 31; ++b) {
    if ((rv & (1u << b)) != 0) {
      fixed += vol_attr_size(b);
    }
  }
  for (int b = 0; b < 6; ++b) {
    if ((rd & (1u << b)) != 0) {
      fixed += dir_attr_size(b);
    }
  }
  for (int b = 0; b < 14; ++b) {
    if ((rf & (1u << b)) != 0) {
      fixed += file_attr_size(b);
    }
  }

  const size_t build_cap = static_cast<size_t>(
      std::min<uint64_t>(size64, static_cast<uint64_t>(kMaxAttrBufferBytes)));
  std::array<uint8_t, kMaxAttrBufferBytes> out{};
  AttrOut o{out.data(), static_cast<uint32_t>(build_cap), 4, fixed, false};

  const bool error_packed = (rc & kAttrCmnError) != 0 &&
                            (!returned || (options & kDarwinFsOptionPackInvalAttrs) != 0);
  if (returned) {
    uint32_t set[5] = {
        (error_packed ? rc : (rc & ~kAttrCmnError)) | kAttrCmnReturnedAttrs,
        rv, rd, rf, 0};
    o.put(set, 20);
  }
  if (error_packed) {
    o.put32(0);
  }

  const char* name = basename_of(guest_path);
  if (guest_path[0] == '\0') {
    name = "";
  }

  for (int b = 0; b < 31; ++b) {
    if ((rc & (1u << b)) == 0) {
      continue;
    }
    switch (1u << b) {
      case kAttrCmnName:
        o.ref(name, static_cast<uint32_t>(std::strlen(name) + 1));
        break;
      case kAttrCmnDevId:
        o.put32(static_cast<uint32_t>(dev));
        break;
      case kAttrCmnFsId: {
        const int32_t f[2] = {dev, kFsidTypeMagic};
        o.put(f, 8);
        break;
      }
      case kAttrCmnObjType:
        o.put32(vnode_type_from_mode(st.mode));
        break;
      case kAttrCmnObjTag:
        o.put32(29);  // VT_APFS, mirrors upstream
        break;
      case kAttrCmnObjId:
      case kAttrCmnObjPermanentId:
        o.put64(st.ino);
        break;
      case kAttrCmnParObjId:
        o.put64(parent_ino);
        break;
      case kAttrCmnScript:
        o.put32(0);
        break;
      case kAttrCmnCrTime:
        put_timespec(o, st.ctime_sec, st.ctime_nsec);
        break;
      case kAttrCmnModTime:
        put_timespec(o, st.mtime_sec, st.mtime_nsec);
        break;
      case kAttrCmnChgTime:
        put_timespec(o, st.ctime_sec, st.ctime_nsec);
        break;
      case kAttrCmnAccTime:
        put_timespec(o, st.atime_sec, st.atime_nsec);
        break;
      case kAttrCmnBkupTime:
        put_timespec(o, 0, 0);
        break;
      case kAttrCmnFndrInfo: {
        const uint8_t zero[32] = {};
        o.put(zero, 32);
        break;
      }
      case kAttrCmnOwnerId:
        o.put32(st.uid);
        break;
      case kAttrCmnGrpId:
        o.put32(st.gid);
        break;
      case kAttrCmnAccessMask:
        o.put32(st.mode & 0177777u);
        break;
      case kAttrCmnFlags:
        o.put32(st.flags);
        break;
      case kAttrCmnGenCount2:
      case kAttrCmnDocumentId:
        o.put32(0);
        break;
      case kAttrCmnUserAccess:
        o.put32(7);
        break;
      case kAttrCmnExtendedSecurity:
        o.ref("", 0);
        break;
      case kAttrCmnUuid:
      case kAttrCmnGrpUuid: {
        const uint8_t zero[16] = {};
        o.put(zero, 16);
        break;
      }
      case kAttrCmnFileId:
        o.put64(st.ino);
        break;
      case kAttrCmnParentId:
        o.put64(parent_ino);
        break;
      case kAttrCmnFullPath: {
        const char* full = guest_path[0] != '\0' ? guest_path : name;
        o.ref(full, static_cast<uint32_t>(std::strlen(full) + 1));
        break;
      }
      case kAttrCmnAddedTime:
        put_timespec(o, st.ctime_sec, st.ctime_nsec);
        break;
      case kAttrCmnError:
        break;  // packed above
      case kAttrCmnDataProtectFlags:
        o.put32(4);
        break;
      default:
        break;
    }
  }

  if (rv != 0) {
    HostStatFs fs{};
    if (services_.host_fs.statfs_host != nullptr && host_path[0] != '\0') {
      (void)services_.host_fs.statfs_host(services_.host_fs.context, host_path,
                                          &fs);
    }
    const uint64_t total = fs.blocks * fs.block_size;
    const uint64_t free_bytes = fs.free_blocks * fs.block_size;
    const uint64_t avail_bytes = fs.avail_blocks * fs.block_size;
    const char* mount_point = guest_path[0] != '\0' ? guest_path : "/";
    static const int kVolOrder[] = {0,  1,  2,  3,  4,  23, 5,  6,  7,
                                    8,  9,  10, 11, 12, 13, 14, 15, 16,
                                    17, 18, 19, 28, 29, 30, 20, 22, 21};
    for (int bit : kVolOrder) {
      if ((rv & (1u << bit)) == 0) {
        continue;
      }
      switch (1u << bit) {
        case kAttrVolFsType:
          o.put32(kFsidTypeMagic);
          break;
        case kAttrVolSignature:
          o.put32(0x4244);
          break;
        case kAttrVolSize:
          o.put64(total);
          break;
        case kAttrVolSpaceFree:
          o.put64(free_bytes);
          break;
        case kAttrVolSpaceAvail:
          o.put64(avail_bytes);
          break;
        case kAttrVolMinAllocation:
        case kAttrVolAllocationBlocks:
          o.put64(fs.block_size != 0 ? fs.block_size : 4096);
          break;
        case kAttrVolIoSize:
          o.put32(1u << 20);
          break;
        case 0x100u:
        case 0x200u:
        case 0x400u:
        case 0x800u:
          o.put32(0);
          break;
        case kAttrVolMountPoint:
          o.ref(mount_point,
                static_cast<uint32_t>(std::strlen(mount_point) + 1));
          break;
        case kAttrVolName:
          o.ref("Data", 5);
          break;
        case kAttrVolMountFlags:
          o.put32(0x0080C000u);
          break;
        case kAttrVolMountedDevice:
          o.ref("apfs", 5);
          break;
        case kAttrVolEncodingsUsed:
          o.put64(0);
          break;
        case kAttrVolCapabilities: {
          const uint32_t fmt_caps = 0x1u | 0x2u | 0x4u | 0x40u | 0x80u |
                                    0x100u | 0x200u | 0x400u | 0x800u |
                                    0x2000u | 0x10000u | 0x20000u;
          const uint32_t caps[8] = {
              fmt_caps,
              0x2u | 0x8u | 0x80u | 0x100u | 0x200u | 0x400u | 0x800u |
                  0x4000u | 0x10000u | 0x40000u | 0x80000u,
              0, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, 0};
          o.put(caps, 32);
          break;
        }
        case kAttrVolUuid: {
          uint8_t uuid[16] = {};
          uuid[0] = static_cast<uint8_t>(dev & 0xFF);
          o.put(uuid, 16);
          break;
        }
        case kAttrVolMountExtFlags:
          o.put32(0);
          break;
        case kAttrVolFsTypeName:
          o.ref("apfs", 5);
          break;
        case kAttrVolFsSubType:
          o.put32(0);
          break;
        case kAttrVolOwner:
          o.put32(0);
          break;
        case kAttrVolSpaceUsed:
          o.put64(total > free_bytes ? total - free_bytes : 0);
          break;
        case kAttrVolQuotaSize:
        case kAttrVolReservedSize:
          o.put64(0);
          break;
        case kAttrVolAttributes: {
          const uint32_t sets[10] = {
              kDarwinCommonKnownMask, kDarwinVolKnownMask,
              kDarwinDirKnownMask, kDarwinFileKnownMask, 0,
              kDarwinCommonKnownMask, kDarwinVolKnownMask,
              kDarwinDirKnownMask, kDarwinFileKnownMask, 0};
          o.put(sets, 40);
          break;
        }
        default:
          break;
      }
    }
  }

  if (rd != 0) {
    for (int b = 0; b < 6; ++b) {
      if ((rd & (1u << b)) == 0) {
        continue;
      }
      switch (1u << b) {
        case kAttrDirLinkCount:
          o.put32(st.nlink);
          break;
        case kAttrDirEntryCount: {
          uint32_t count = 0;
          if (services_.host_fs.dir_entry_count != nullptr &&
              host_path[0] != '\0') {
            (void)services_.host_fs.dir_entry_count(services_.host_fs.context,
                                                     host_path, &count);
          }
          o.put32(count);
          break;
        }
        case kAttrDirMountStatus:
          o.put32(std::strcmp(guest_path, "/") == 0 ? 1u : 0u);
          break;
        case kAttrDirAllocSize:
          o.put64(static_cast<uint64_t>(st.blocks) * 512ull);
          break;
        case kAttrDirIosize:
          o.put32(4096);
          break;
        case kAttrDirDataLength:
          o.put64(static_cast<uint64_t>(st.size));
          break;
        default:
          break;
      }
    }
  }

  if (rf != 0) {
    for (int b = 0; b < 14; ++b) {
      if ((rf & (1u << b)) == 0) {
        continue;
      }
      switch (1u << b) {
        case kAttrFileLinkCount:
          o.put32(st.nlink);
          break;
        case kAttrFileDataLength:
        case 0x200u:
          o.put64(static_cast<uint64_t>(st.size));
          break;
        case kAttrFileAllocSize:
        case 0x400u:
          o.put64(static_cast<uint64_t>(st.blocks) * 512ull);
          break;
        case kAttrFileIosize:
        case kAttrFileClumpSize:
          o.put32(4096);
          break;
        case kAttrFileDevType:
          o.put32(static_cast<uint32_t>(dev_from_linux(st.rdev)));
          break;
        case kAttrFileDevId:
          o.put32(0);
          break;
        case kAttrFileRdev:
          o.put32(1);
          break;
        case kAttrFileViewOffset:
          o.ref("", 0);
          break;
        case kAttrFileSparse:
        case kAttrFileTpk:
          o.put64(0);
          break;
        default:
          break;
      }
    }
  }

  uint32_t total = o.var;
  if (o.overflow && (options & kDarwinFsOptionReportFullSize) == 0) {
    total = static_cast<uint32_t>(size64);
  }
  if (build_cap >= 4) {
    std::memcpy(out.data(), &total, 4);
  }
  const uint64_t write_len64 =
      std::min<uint64_t>(size64, static_cast<uint64_t>(o.var));
  const size_t write_len =
      std::min<size_t>(build_cap, static_cast<size_t>(write_len64));
  if (write_len > 0) {
    if (buf == 0 || !guest_range_writable(memory_, buf, write_len)) {
      return handled_fail(kDarwinEFAULT);
    }
    if (!copy_out_bytes(memory_, buf, out.data(), write_len)) {
      return handled_fail(kDarwinEFAULT);
    }
  }
  return handled_ok(0);
}

StartupDispatchResult BsdStartup::bsd_fsgetpath(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 4)) {
    return handled_fail(kDarwinEINVAL);
  }
  const uint64_t buf = request.args[0];
  const uint64_t size = request.args[1];
  const uint64_t fsid_guest = request.args[2];
  const uint64_t objid = request.args[3];

  if (!guest_range_readable(memory_, fsid_guest, 8)) {
    return handled_fail(kDarwinEFAULT);
  }
  int32_t fsid[2] = {};
  if (!copy_in_bytes(memory_, fsid, fsid_guest, sizeof(fsid))) {
    return handled_fail(kDarwinEFAULT);
  }
  const int32_t fsid0 = fsid[0];

  char guest_path[kDarwinPathMax] = {};
  char cached[kDarwinPathMax] = {};
  bool found = false;
  if (lookup_inode_path(fsid0, objid, cached, sizeof(cached)) &&
      verify_live_inode(cached, fsid0, objid)) {
    const size_t len = std::strlen(cached);
    if (len + 1 <= sizeof(guest_path)) {
      std::memcpy(guest_path, cached, len + 1);
      found = true;
    }
  }
  if (!found && services_.fsgetpath.lookup != nullptr) {
    char cb[kDarwinPathMax] = {};
    const int32_t rc = services_.fsgetpath.lookup(
        services_.fsgetpath.context, fsid0, objid, cb, sizeof(cb));
    if (rc == 0 && cb[0] == '/') {
      cb[sizeof(cb) - 1] = '\0';
      const size_t len = std::strlen(cb);
      if (len + 1 <= sizeof(guest_path)) {
        std::memcpy(guest_path, cb, len + 1);
        found = true;
      }
    } else if (rc != 0 && rc != kDarwinENOENT) {
      return handled_fail(rc);
    }
  }
  if (!found) {
    return handled_fail(kDarwinENOENT);
  }

  const size_t len = std::strlen(guest_path) + 1;
  if (len > size) {
    return handled_fail(kDarwinENOSPC);
  }
  if (buf == 0) {
    return handled_fail(kDarwinEFAULT);
  }
  if (!guest_range_writable(memory_, buf, len)) {
    return handled_fail(kDarwinEFAULT);
  }
  if (!copy_out_bytes(memory_, buf, guest_path, len)) {
    return handled_fail(kDarwinEFAULT);
  }
  return handled_ok(static_cast<uint64_t>(len));
}

StartupDispatchResult BsdStartup::bsd_getentropy(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return handled_fail(kDarwinEINVAL);
  }
  const uint64_t buf = request.args[0];
  const uint64_t len64 = request.args[1];
  if (len64 > 256) {
    return handled_fail(kDarwinEIO);
  }
  const size_t len = static_cast<size_t>(len64);
  if (len == 0) {
    return handled_ok(0);
  }
  if (buf == 0 || !guest_range_writable(memory_, buf, len)) {
    return handled_fail(kDarwinEFAULT);
  }
  if (services_.host_fs.fill_entropy == nullptr) {
    return handled_fail(kDarwinENOSYS);
  }
  uint8_t tmp[256] = {};
  const int32_t rc =
      services_.host_fs.fill_entropy(services_.host_fs.context, tmp, len);
  if (rc != 0) {
    return handled_fail(rc);
  }
  if (!copy_out_bytes(memory_, buf, tmp, len)) {
    return handled_fail(kDarwinEFAULT);
  }
  return handled_ok(0);
}

StartupDispatchResult BsdStartup::bsd_csrctl(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return handled_fail(kDarwinEINVAL);
  }
  const uint32_t op = static_cast<uint32_t>(request.args[0]);
  const uint64_t config_guest = request.args[1];
  const uint64_t length = request.args[2];
  if (op == kDarwinCsrSyscallGetActiveConfig && config_guest != 0 &&
      length >= 4) {
    if (!guest_range_writable(memory_, config_guest, 4)) {
      return handled_fail(kDarwinEFAULT);
    }
    const uint32_t config = 0;
    if (!copy_out_bytes(memory_, config_guest, &config, sizeof(config))) {
      return handled_fail(kDarwinEFAULT);
    }
    return handled_ok(0);
  }
  return handled_fail(kDarwinEPERM);
}

}  // namespace cider::bridge::darwin::startup
