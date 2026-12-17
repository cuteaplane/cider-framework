// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: Darwin x86_64 BSD/Mach/Machdep syscall bridge.

#include "bridge/darwin/darwin_bridge.h"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstring>
#include <ctime>
#include <limits>
#include <utility>

namespace cider::bridge::darwin {

namespace {

using api::GuestRange;
using api::MemoryProtection;
using api::RegionState;
using api::Reservation;
using api::ReserveRequest;
using api::SparseRegion;
using api::TrapRequest;
using api::TrapResult;
using api::VmError;
using api::VmStatus;

constexpr size_t kIoChunk = 8192;

int32_t arg_i32(uint64_t value) noexcept {
  return static_cast<int32_t>(static_cast<uint32_t>(value));
}

// Name-to-MIB table for XNU's sysctl({0, 3}) translation used by dyld's
// internal sysctlbyname implementation. Every target MIB is answered either
// by the B3 sysctl callback or the bridge's builtin sysctl table.
struct SysctlNameMib {
  const char* name;
  int32_t ctl;
  int32_t key;
};

constexpr SysctlNameMib kSysctlNameMibs[] = {
    {"kern.ostype", 1, 1},
    {"kern.osrelease", 1, 2},
    {"kern.osrevision", 1, 3},
    {"kern.version", 1, 4},
    {"kern.maxproc", 1, 6},
    {"kern.maxfiles", 1, 7},
    {"kern.maxfilesperproc", 1, 8},
    {"kern.argmax", 1, 9},
    {"kern.hostname", 1, 10},
    {"kern.boottime", 1, 21},
    {"kern.osversion", 1, 65},
    {"hw.machine", 6, 1},
    {"hw.model", 6, 2},
    {"hw.ncpu", 6, 3},
    {"hw.byteorder", 6, 4},
    {"hw.physmem", 6, 5},
    {"hw.usermem", 6, 6},
    {"hw.pagesize", 6, 7},
    {"hw.machine_arch", 6, 12},
    {"hw.cachelinesize", 6, 16},
    {"hw.memsize", 6, 24},
    {"hw.availcpu", 6, 25},
    {"hw.target", 6, 26},
    {"hw.product", 6, 27},
    {"hw.logicalcpu", 6, 3},
    {"hw.logicalcpu_max", 6, 3},
    {"hw.activecpu", 6, 25},
};

bool lookup_sysctl_name(const char* name, int32_t out_mib[2]) noexcept {
  if (name == nullptr || out_mib == nullptr) {
    return false;
  }
  for (const SysctlNameMib& entry : kSysctlNameMibs) {
    if (std::strcmp(name, entry.name) == 0) {
      out_mib[0] = entry.ctl;
      out_mib[1] = entry.key;
      return true;
    }
  }
  return false;
}

bool require_args(const TrapRequest& request, uint32_t count) noexcept {
  for (uint32_t i = 0; i < count; ++i) {
    if (!request.has_arg(i)) {
      return false;
    }
  }
  return true;
}

BridgeDispatchResult ok_bsd(uint64_t v0 = 0, uint64_t detail = 0) noexcept {
  return {TrapResult::ok(v0), BridgeDispatchStatus::ok, detail};
}

BridgeDispatchResult fail_bsd(int32_t darwin_errno,
                              uint64_t detail = 0) noexcept {
  return {TrapResult::fail(darwin_errno), BridgeDispatchStatus::ok, detail};
}

BridgeDispatchResult fail_bsd_host(int host_errno,
                                   uint64_t detail = 0) noexcept {
  if (host_errno == 0) {
    host_errno = EIO;
  }
  return {TrapResult::fail(darwin_errno_from_linux(host_errno)),
          BridgeDispatchStatus::ok, detail != 0 ? detail
                                                : static_cast<uint64_t>(host_errno)};
}

BridgeDispatchResult invalid_request() noexcept {
  return {TrapResult::fail(kDarwinEINVAL),
          BridgeDispatchStatus::invalid_request, 0};
}

int32_t darwin_errno_from_vm(VmStatus status) noexcept {
  switch (status) {
    case VmStatus::invalid_argument:
    case VmStatus::misaligned:
      return kDarwinEINVAL;
    case VmStatus::permission_denied:
      return kDarwinEACCES;
    case VmStatus::out_of_memory:
    case VmStatus::overflow:
    case VmStatus::address_conflict:
    case VmStatus::overlap:
    case VmStatus::not_reserved:
    case VmStatus::unmapped:
      return kDarwinENOMEM;
    default:
      return kDarwinEIO;
  }
}

bool prot_to_memory_protection(uint64_t raw, MemoryProtection& out) noexcept {
  if ((raw & ~0x7ull) != 0) {
    return false;
  }
  out = MemoryProtection::none;
  if ((raw & kDarwinProtRead) != 0) {
    out = out | MemoryProtection::read;
  }
  if ((raw & kDarwinProtWrite) != 0) {
    out = out | MemoryProtection::write;
  }
  if ((raw & kDarwinProtExec) != 0) {
    out = out | MemoryProtection::execute;
  }
  return true;
}

bool round_up_page(uint64_t value, uint64_t& out) noexcept {
  constexpr uint64_t page = api::kGuestPageSize;
  if (value > std::numeric_limits<uint64_t>::max() - (page - 1)) {
    return false;
  }
  out = (value + page - 1) & ~(page - 1);
  return true;
}

int32_t ncpu_default() noexcept {
  const long count = ::sysconf(_SC_NPROCESSORS_ONLN);
  return count > 0 ? static_cast<int32_t>(count) : 1;
}

int64_t memsize_default() noexcept {
  const long pages = ::sysconf(_SC_PHYS_PAGES);
  const long page_size = ::sysconf(_SC_PAGESIZE);
  if (pages > 0 && page_size > 0) {
    return static_cast<int64_t>(pages) * static_cast<int64_t>(page_size);
  }
  return int64_t{8} * 1024 * 1024 * 1024;
}

}  // namespace

DarwinBridge::DarwinBridge(GuestMemoryView memory,
                           BridgeConfig config) noexcept
    : memory_(memory), config_(std::move(config)) {
  launch_facts_ = config_.launch_facts;
  extension_hook_count_ = config_.extension_hook_count < kMaxBridgeExtensionHooks
                              ? config_.extension_hook_count
                              : kMaxBridgeExtensionHooks;
  for (uint32_t i = 0; i < kMaxBridgeExtensionHooks; ++i) {
    extension_hooks_[i] = config_.extension_hooks[i];
  }
  // Fill missing callbacks with POSIX defaults so constructing a bridge with
  // only a host_root works out of the box. Explicitly supplied callbacks and
  // their context pointers always win.
  const ProcessCallbacks pdef = PosixHostCallbacks::process();
  if (config_.process.getpid == nullptr) config_.process.getpid = pdef.getpid;
  if (config_.process.getppid == nullptr) config_.process.getppid = pdef.getppid;
  if (config_.process.getuid == nullptr) config_.process.getuid = pdef.getuid;
  if (config_.process.geteuid == nullptr) config_.process.geteuid = pdef.geteuid;
  if (config_.process.getgid == nullptr) config_.process.getgid = pdef.getgid;
  if (config_.process.getegid == nullptr) config_.process.getegid = pdef.getegid;
  if (config_.process.issetugid == nullptr) {
    config_.process.issetugid = pdef.issetugid;
  }

  const FileCallbacks fdef = PosixHostCallbacks::file();
  const bool fill_file_defaults = config_.file.open == nullptr;
  if (config_.file.open == nullptr) config_.file.open = fdef.open;
  if (config_.file.close == nullptr) config_.file.close = fdef.close;
  if (config_.file.read == nullptr) config_.file.read = fdef.read;
  if (config_.file.write == nullptr) config_.file.write = fdef.write;
  if (config_.file.pread == nullptr) config_.file.pread = fdef.pread;
  if (config_.file.lseek == nullptr) config_.file.lseek = fdef.lseek;
  if (config_.file.fstat == nullptr) config_.file.fstat = fdef.fstat;
  if (config_.file.stat == nullptr) config_.file.stat = fdef.stat;
  if (config_.file.lstat == nullptr) config_.file.lstat = fdef.lstat;
  if (config_.file.fcntl == nullptr) config_.file.fcntl = fdef.fcntl;
  if (config_.file.ioctl == nullptr) config_.file.ioctl = fdef.ioctl;
  if (config_.file.fd_path == nullptr) config_.file.fd_path = fdef.fd_path;
  if (fill_file_defaults && config_.file.canonicalize == nullptr) {
    config_.file.canonicalize = fdef.canonicalize;
  }

  const ClockCallbacks cdef = PosixHostCallbacks::clock();
  if (config_.clock.monotonic_ns == nullptr &&
      config_.clock.absolute_time_ticks == nullptr) {
    config_.clock.monotonic_ns = cdef.monotonic_ns;
  }
  if (config_.clock.timebase_numer == 0) {
    config_.clock.timebase_numer = kDefaultTimebaseNumer;
  }
  if (config_.clock.timebase_denom == 0) {
    config_.clock.timebase_denom = kDefaultTimebaseDenom;
  }
  timebase_numer_ = config_.clock.timebase_numer;
  timebase_denom_ = config_.clock.timebase_denom;

  guest_space_end_ = config_.guest_address_space_end != 0
                         ? config_.guest_address_space_end
                         : (uint64_t{1} << 47);
  mmap_hint_ = config_.mmap_hint != 0 ? config_.mmap_hint : 0x200000000ull;

  host_root_storage_ =
      config_.host_root != nullptr ? config_.host_root : "/";
  guest_cwd_storage_ =
      config_.guest_cwd != nullptr ? config_.guest_cwd : "/";
  config_.host_root = host_root_storage_.c_str();
  config_.guest_cwd = guest_cwd_storage_.c_str();

  // Resolve the host root first so Rootfs, canonical confinement and
  // /proc/self/fd-derived paths all compare against the same canonical base.
  // This keeps F_GETPATH and openat(dirfd) working when host_root itself is a
  // symlink to the real directory.
  std::string root_for_init = host_root_storage_;
  if (config_.file.canonicalize != nullptr) {
    char resolved_root[kDarwinHostPathMax] = {};
    errno = 0;
    if (config_.file.canonicalize(config_.file.context, root_for_init.c_str(),
                                  true, resolved_root,
                                  sizeof(resolved_root)) == 0) {
      canonical_root_ = resolved_root;
      root_for_init = canonical_root_;
    }
  }
  rootfs_ok_ = rootfs_.init(root_for_init.c_str(), config_.guest_cwd);
  if (rootfs_ok_) {
    if (canonical_root_.empty()) {
      canonical_root_ = rootfs_.host_root();
    }
    host_root_storage_ = rootfs_.host_root();
    config_.host_root = host_root_storage_.c_str();
  }
}

bool DarwinBridge::try_extensions(const TrapRequest& request,
                                  api::TrapResult& result) const noexcept {
  for (uint32_t i = 0; i < extension_hook_count_; ++i) {
    const BridgeExtensionHook& hook = extension_hooks_[i];
    if (hook.dispatch == nullptr) {
      continue;
    }
    api::TrapResult candidate{};
    if (hook.dispatch(hook.context, request, candidate, launch_facts_)) {
      result = candidate;
      return true;
    }
  }
  return false;
}

BridgeDispatchResult DarwinBridge::dispatch(const TrapRequest& request) noexcept {
  if (request.contract_version != api::kTrapContractVersion) {
    return invalid_request();
  }
  api::TrapResult extension_result{};
  if (try_extensions(request, extension_result)) {
    return {extension_result, BridgeDispatchStatus::ok, 0};
  }
  switch (request.trap_class) {
    case api::TrapClass::bsd:
      return dispatch_bsd(request);
    case api::TrapClass::mach:
      return dispatch_mach(request);
    case api::TrapClass::machdep:
      return dispatch_machdep(request);
  }
  return {TrapResult::fail(kDarwinEINVAL),
          BridgeDispatchStatus::unknown_trap_class,
          static_cast<uint64_t>(request.trap_class)};
}

uint64_t DarwinBridge::mach_absolute_time() const noexcept {
  if (config_.clock.absolute_time_ticks != nullptr) {
    return config_.clock.absolute_time_ticks(config_.clock.context);
  }
  const uint64_t ns = config_.clock.monotonic_ns != nullptr
                          ? config_.clock.monotonic_ns(config_.clock.context)
                          : 0;
  const uint32_t numer = timebase_numer_ != 0 ? timebase_numer_ : 1;
  const uint32_t denom = timebase_denom_ != 0 ? timebase_denom_ : 1;
  return (ns / numer) * denom + ((ns % numer) * denom) / numer;
}

uint32_t DarwinBridge::allocate_internal_port() noexcept {
  const uint32_t port = next_internal_port_;
  next_internal_port_ += 1;
  if (next_internal_port_ < 0x100) {
    next_internal_port_ = 0x100;
  }
  return port;
}

uint32_t DarwinBridge::handle_reply_port() noexcept {
  if (config_.mach.reply_port != nullptr) {
    return config_.mach.reply_port(config_.mach.context);
  }
  return allocate_internal_port();
}

uint32_t DarwinBridge::handle_thread_self_port() noexcept {
  if (config_.mach.thread_self_port != nullptr) {
    return config_.mach.thread_self_port(config_.mach.context);
  }
  if (default_thread_port_ == 0) {
    default_thread_port_ = allocate_internal_port();
  }
  return default_thread_port_;
}

uint32_t DarwinBridge::handle_task_self_port() noexcept {
  if (config_.mach.task_self_port != nullptr) {
    return config_.mach.task_self_port(config_.mach.context);
  }
  if (default_task_port_ == 0) {
    default_task_port_ = allocate_internal_port();
  }
  return default_task_port_;
}

uint32_t DarwinBridge::handle_host_self_port() noexcept {
  if (config_.mach.host_self_port != nullptr) {
    return config_.mach.host_self_port(config_.mach.context);
  }
  if (default_host_port_ == 0) {
    default_host_port_ = allocate_internal_port();
  }
  return default_host_port_;
}

int32_t DarwinBridge::current_pid() const noexcept {
  if (config_.process.getpid != nullptr) {
    return config_.process.getpid(config_.process.context);
  }
  return static_cast<int32_t>(::getpid());
}

int32_t DarwinBridge::read_guest_cstring(uint64_t guest_addr, char* out,
                                         size_t cap) const noexcept {
  if (out == nullptr || cap == 0) {
    return kDarwinENAMETOOLONG;
  }
  if (guest_addr == 0) {
    return kDarwinEFAULT;
  }
  size_t got = 0;
  while (got < cap) {
    const uint64_t addr = guest_addr + got;
    if (addr < guest_addr) {
      return kDarwinEFAULT;
    }
    const size_t page_remaining =
        static_cast<size_t>(4096u - (addr & (api::kGuestPageSize - 1)));
    size_t chunk = cap - got;
    if (chunk > page_remaining) {
      chunk = page_remaining;
    }
    VmError error{};
    if (memory_.copy_in(out + got, addr, chunk, error) != VmStatus::ok) {
      return kDarwinEFAULT;
    }
    if (std::memchr(out + got, '\0', chunk) != nullptr) {
      return 0;
    }
    got += chunk;
  }
  return kDarwinENAMETOOLONG;
}

bool DarwinBridge::range_has_protection(
    uint64_t address, uint64_t length,
    MemoryProtection required) const noexcept {
  if (length == 0) {
    return true;
  }
  if (address > std::numeric_limits<uint64_t>::max() - length) {
    return false;
  }
  const uint64_t end = address + length;
  uint64_t cursor = address;
  while (cursor < end) {
    SparseRegion region{};
    if (!memory_.find_region(cursor, region)) {
      return false;
    }
    if (region.state != RegionState::mapped ||
        !api::has_protection(region.protection, required)) {
      return false;
    }
    if (region.range.end <= cursor) {
      return false;
    }
    cursor = region.range.end < end ? region.range.end : end;
  }
  return true;
}

bool DarwinBridge::set_guest_cwd(const char* guest_cwd) noexcept {
  if (!rootfs_ok_ || guest_cwd == nullptr) {
    return false;
  }
  char normalized[kDarwinPathMax] = {};
  if (Rootfs::normalize_guest_path("/", guest_cwd, normalized,
                                   sizeof(normalized)) != 0) {
    return false;
  }
  if (normalized[0] != '/') {
    return false;
  }
  guest_cwd_storage_ = normalized;
  config_.guest_cwd = guest_cwd_storage_.c_str();
  cwd_overridden_ = true;
  return true;
}

int32_t DarwinBridge::resolve_guest_path(int64_t dirfd, uint64_t path_guest,
                                         char* host_out, size_t host_cap,
                                         char* guest_out,
                                         size_t guest_cap) noexcept {
  if (!rootfs_ok_) {
    return kDarwinEACCES;
  }
  char raw_path[kDarwinPathMax + 1] = {};
  const int32_t read_status =
      read_guest_cstring(path_guest, raw_path, kDarwinPathMax);
  if (read_status != 0) {
    return read_status;
  }
  const char* base_guest = "/";
  char dir_guest[kDarwinPathMax] = {};
  if (raw_path[0] != '/') {
    if (dirfd == kDarwinAT_FDCWD) {
      base_guest =
          cwd_overridden_ ? guest_cwd_storage_.c_str() : rootfs_.guest_cwd();
    } else if (dirfd >= 0) {
      if (config_.file.fd_path == nullptr) {
        return kDarwinENOSYS;
      }
      char host_dir[kDarwinHostPathMax] = {};
      errno = 0;
      if (config_.file.fd_path(config_.file.context, dirfd, host_dir,
                               sizeof(host_dir)) != 0) {
        return darwin_errno_from_linux(errno != 0 ? errno : EBADF);
      }
      const int32_t gstatus = rootfs_.guest_path_from_host(
          host_dir, dir_guest, sizeof(dir_guest));
      if (gstatus != 0) {
        return gstatus;
      }
      base_guest = dir_guest;
    } else {
      return kDarwinEBADF;
    }
  }
  return rootfs_.resolve_host_path(base_guest, raw_path, host_out, host_cap,
                                   guest_out, guest_cap);
}

int32_t DarwinBridge::confine_host_path(char* host_path, size_t cap,
                                        bool follow_final) noexcept {
  if (host_path == nullptr || cap == 0) {
    return kDarwinENAMETOOLONG;
  }
  if (config_.file.canonicalize == nullptr) {
    return 0;
  }
  char resolved[kDarwinHostPathMax] = {};
  errno = 0;
  if (config_.file.canonicalize(config_.file.context, host_path, follow_final,
                                resolved, sizeof(resolved)) != 0) {
    return darwin_errno_from_linux(errno != 0 ? errno : EACCES);
  }
  const char* root = canonical_root_.empty() ? rootfs_.host_root()
                                              : canonical_root_.c_str();
  const size_t root_len = std::strlen(root);
  const bool root_is_slash = (root_len == 1 && root[0] == '/');
  bool inside = false;
  if (root_is_slash) {
    inside = resolved[0] == '/';
  } else if (std::strncmp(resolved, root, root_len) == 0) {
    inside = resolved[root_len] == '\0' || resolved[root_len] == '/';
  }
  if (!inside) {
    return kDarwinEACCES;
  }
  const size_t len = std::strlen(resolved);
  if (len + 1 > cap) {
    return kDarwinENAMETOOLONG;
  }
  std::memcpy(host_path, resolved, len + 1);
  return 0;
}

BridgeDispatchResult DarwinBridge::dispatch_bsd(
    const TrapRequest& request) noexcept {
  switch (request.call_number) {
    case kBsdExit:
      return bsd_exit(request);
    case kBsdRead:
      return bsd_read(request);
    case kBsdWrite:
      return bsd_write(request);
    case kBsdOpen:
      return bsd_open(request);
    case kBsdOpenat:
      return bsd_openat(request);
    case kBsdClose:
      return bsd_close(request);
    case kBsdGetpid:
    case kBsdGetuid:
    case kBsdGeteuid:
    case kBsdGetppid:
    case kBsdGetegid:
    case kBsdGetgid:
    case kBsdIssetugid:
      return bsd_get_pid_like(request, request.call_number);
    case kBsdIoctl:
      return bsd_ioctl(request);
    case kBsdMunmap:
      return bsd_munmap(request);
    case kBsdMprotect:
      return bsd_mprotect(request);
    case kBsdFcntl:
      return bsd_fcntl(request);
    case kBsdWritev:
      return bsd_writev(request);
    case kBsdPread:
      return bsd_pread(request);
    case kBsdCsops:
      return bsd_csops(request);
    case kBsdMmap:
      return bsd_mmap(request);
    case kBsdLseek:
      return bsd_lseek(request);
    case kBsdSysctl:
      return bsd_sysctl(request);
    case kBsdStat64:
      return bsd_stat(request, true);
    case kBsdFstat64:
      return bsd_fstat64(request);
    case kBsdLstat64:
      return bsd_stat(request, false);
    case kBsdBsdthreadRegister:
      return bsd_bsdthread_register(request);
    default:
      return fail_bsd(kDarwinENOSYS, request.call_number);
  }
}

BridgeDispatchResult DarwinBridge::dispatch_mach(
    const TrapRequest& request) noexcept {
  auto mach_ok = [](uint64_t value, uint64_t detail = 0) noexcept {
    return BridgeDispatchResult{TrapResult::ok(value), BridgeDispatchStatus::ok,
                                detail};
  };
  switch (request.call_number) {
    case kMachReplyPort:
      return mach_ok(handle_reply_port());
    case kMachThreadSelfTrap:
      return mach_ok(handle_thread_self_port());
    case kMachTaskSelfTrap:
      return mach_ok(handle_task_self_port());
    case kMachHostSelfTrap:
      return mach_ok(handle_host_self_port());
    case kMachTimebaseInfoTrap: {
      if (!request.has_arg(0)) {
        return mach_ok(kKernInvalidArgument);
      }
      const uint32_t info[2] = {timebase_numer_, timebase_denom_};
      if (request.args[0] == 0 ||
          !memory_.copy_out_ok(request.args[0], info, sizeof(info))) {
        return mach_ok(kKernInvalidAddress);
      }
      return mach_ok(kKernSuccess);
    }
    case kMachAbsoluteTimeTrap:
    case kMachContinuousTimeTrap:
      return mach_ok(mach_absolute_time());
    default:
      return mach_ok(kKernNotSupported, request.call_number);
  }
}

BridgeDispatchResult DarwinBridge::dispatch_machdep(
    const TrapRequest& request) noexcept {
  auto machdep_ok = [](uint64_t value, uint64_t detail = 0) noexcept {
    return BridgeDispatchResult{TrapResult::ok(value), BridgeDispatchStatus::ok,
                                detail};
  };
  if (request.call_number == kMachdepThreadFastSetCthreadSelf ||
      request.call_number == kRawMachdepThreadFastSetCthreadSelf ||
      request.raw_call_number == kRawMachdepThreadFastSetCthreadSelf) {
    if (!request.has_arg(0)) {
      return {TrapResult::ok(kDarwinEINVAL),
              BridgeDispatchStatus::invalid_request, 0};
    }
    if (config_.thread.set_tsd == nullptr) {
      return machdep_ok(kDarwinENOSYS, request.args[0]);
    }
    const bool updated =
        config_.thread.set_tsd(config_.thread.context, request.args[0]);
    return machdep_ok(updated ? 0 : kDarwinEINVAL, request.args[0]);
  }
  return machdep_ok(kDarwinENOSYS, request.call_number);
}

BridgeDispatchResult DarwinBridge::bsd_exit(
    const TrapRequest& request) noexcept {
  const int32_t code =
      request.has_arg(0) ? arg_i32(request.args[0]) : 0;
  return {TrapResult::exit_process(code), BridgeDispatchStatus::ok, 0};
}

BridgeDispatchResult DarwinBridge::bsd_get_pid_like(
    const TrapRequest& request, uint32_t call_number) noexcept {
  (void)request;
  uint64_t value = 0;
  switch (call_number) {
    case kBsdGetpid:
      value = static_cast<uint32_t>(
          config_.process.getpid(config_.process.context));
      break;
    case kBsdGetppid:
      value = static_cast<uint32_t>(
          config_.process.getppid(config_.process.context));
      break;
    case kBsdGetuid:
      value = config_.process.getuid(config_.process.context);
      break;
    case kBsdGeteuid:
      value = config_.process.geteuid(config_.process.context);
      break;
    case kBsdGetgid:
      value = config_.process.getgid(config_.process.context);
      break;
    case kBsdGetegid:
      value = config_.process.getegid(config_.process.context);
      break;
    case kBsdIssetugid:
      value = config_.process.issetugid(config_.process.context) != 0 ? 1u : 0u;
      break;
    default:
      return fail_bsd(kDarwinENOSYS, call_number);
  }
  return ok_bsd(value);
}

BridgeDispatchResult DarwinBridge::open_common(int64_t dirfd,
                                               uint64_t path_guest,
                                               int32_t darwin_flags,
                                               int32_t mode) noexcept {
  char host_path[kDarwinHostPathMax] = {};
  const int32_t status =
      resolve_guest_path(dirfd, path_guest, host_path, sizeof(host_path));
  if (status != 0) {
    return fail_bsd(status);
  }
  const bool follow_final =
      (darwin_flags & (kDarwinO_NOFOLLOW | kDarwinO_SYMLINK |
                       kDarwinO_NOFOLLOW_ANY)) == 0;
  const int32_t confine =
      confine_host_path(host_path, sizeof(host_path), follow_final);
  if (confine != 0) {
    return fail_bsd(confine);
  }
  if (config_.file.open == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  const int32_t linux_flags = darwin_open_flags_to_linux(darwin_flags);
  errno = 0;
  const int fd = config_.file.open(config_.file.context, host_path, linux_flags,
                                   mode & 07777);
  if (fd < 0) {
    return fail_bsd_host(errno);
  }
  return ok_bsd(static_cast<uint64_t>(static_cast<int64_t>(fd)));
}

BridgeDispatchResult DarwinBridge::bsd_open(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return invalid_request();
  }
  const int32_t darwin_flags = arg_i32(request.args[1]);
  const int32_t mode =
      request.has_arg(2) ? (arg_i32(request.args[2]) & 07777) : 0;
  return open_common(kDarwinAT_FDCWD, request.args[0], darwin_flags, mode);
}

BridgeDispatchResult DarwinBridge::bsd_openat(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return invalid_request();
  }
  const int64_t dirfd = static_cast<int64_t>(arg_i32(request.args[0]));
  const int32_t darwin_flags = arg_i32(request.args[2]);
  const int32_t mode =
      request.has_arg(3) ? (arg_i32(request.args[3]) & 07777) : 0;
  return open_common(dirfd, request.args[1], darwin_flags, mode);
}

BridgeDispatchResult DarwinBridge::bsd_read(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const uint64_t address = request.args[1];
  const uint64_t length = request.args[2];
  if (config_.file.read == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  if (length > 0 &&
      !range_has_protection(address, length, MemoryProtection::write)) {
    return fail_bsd(kDarwinEFAULT);
  }
  uint8_t dummy = 0;
  if (length == 0) {
    errno = 0;
    const int64_t n = config_.file.read(config_.file.context, fd, &dummy, 0);
    if (n < 0) {
      return fail_bsd_host(errno);
    }
    return ok_bsd(0);
  }
  uint8_t buffer[kIoChunk];
  uint64_t total = 0;
  while (total < length) {
    const uint64_t remaining = length - total;
    const size_t chunk = static_cast<size_t>(
        remaining < kIoChunk ? remaining : kIoChunk);
    errno = 0;
    const int64_t n =
        config_.file.read(config_.file.context, fd, buffer, chunk);
    if (n < 0) {
      const int err = errno != 0 ? errno : EIO;
      if (err == EINTR) {
        continue;
      }
      return fail_bsd_host(err);
    }
    if (n == 0) {
      break;
    }
    const uint64_t got = static_cast<uint64_t>(n) < chunk
                             ? static_cast<uint64_t>(n)
                             : chunk;
    if (!memory_.copy_out_ok(address + total, buffer,
                             static_cast<size_t>(got))) {
      return fail_bsd(kDarwinEFAULT);
    }
    total += got;
    if (got < chunk) {
      break;
    }
  }
  return ok_bsd(total);
}

BridgeDispatchResult DarwinBridge::bsd_write(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const uint64_t address = request.args[1];
  const uint64_t length = request.args[2];
  if (config_.file.write == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  if (length > 0 &&
      !range_has_protection(address, length, MemoryProtection::read)) {
    return fail_bsd(kDarwinEFAULT);
  }
  uint8_t dummy = 0;
  if (length == 0) {
    errno = 0;
    const int64_t n = config_.file.write(config_.file.context, fd, &dummy, 0);
    if (n < 0) {
      return fail_bsd_host(errno);
    }
    return ok_bsd(0);
  }
  uint8_t buffer[kIoChunk];
  uint64_t total = 0;
  while (total < length) {
    const uint64_t remaining = length - total;
    const size_t chunk = static_cast<size_t>(
        remaining < kIoChunk ? remaining : kIoChunk);
    if (!memory_.copy_in_ok(buffer, address + total, chunk)) {
      return fail_bsd(kDarwinEFAULT);
    }
    size_t offset = 0;
    while (offset < chunk) {
      errno = 0;
      const int64_t n = config_.file.write(config_.file.context, fd,
                                           buffer + offset, chunk - offset);
      if (n < 0) {
        const int err = errno != 0 ? errno : EIO;
        if (err == EINTR) {
          continue;
        }
        return fail_bsd_host(err);
      }
      if (n == 0) {
        return ok_bsd(total + offset);
      }
      const size_t wrote = static_cast<size_t>(n) < chunk - offset
                               ? static_cast<size_t>(n)
                               : chunk - offset;
      offset += wrote;
    }
    total += chunk;
  }
  return ok_bsd(total);
}

BridgeDispatchResult DarwinBridge::bsd_pread(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 4)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const uint64_t address = request.args[1];
  const uint64_t length = request.args[2];
  const int64_t base_offset = static_cast<int64_t>(request.args[3]);
  if (config_.file.pread == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  if (length > 0 &&
      !range_has_protection(address, length, MemoryProtection::write)) {
    return fail_bsd(kDarwinEFAULT);
  }
  uint8_t dummy = 0;
  if (length == 0) {
    errno = 0;
    const int64_t n = config_.file.pread(config_.file.context, fd, &dummy, 0,
                                         base_offset);
    if (n < 0) {
      return fail_bsd_host(errno);
    }
    return ok_bsd(0);
  }
  if (base_offset < 0) {
    return fail_bsd(kDarwinEINVAL);
  }
  uint8_t buffer[kIoChunk];
  uint64_t total = 0;
  while (total < length) {
    const uint64_t remaining = length - total;
    const size_t chunk = static_cast<size_t>(
        remaining < kIoChunk ? remaining : kIoChunk);
    if (total > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) -
                    static_cast<uint64_t>(base_offset)) {
      return fail_bsd(kDarwinEINVAL);
    }
    const int64_t offset = base_offset + static_cast<int64_t>(total);
    errno = 0;
    const int64_t n = config_.file.pread(config_.file.context, fd, buffer,
                                         chunk, offset);
    if (n < 0) {
      const int err = errno != 0 ? errno : EIO;
      if (err == EINTR) {
        continue;
      }
      return fail_bsd_host(err);
    }
    if (n == 0) {
      break;
    }
    const uint64_t got = static_cast<uint64_t>(n) < chunk
                             ? static_cast<uint64_t>(n)
                             : chunk;
    if (!memory_.copy_out_ok(address + total, buffer,
                             static_cast<size_t>(got))) {
      return fail_bsd(kDarwinEFAULT);
    }
    total += got;
    if (got < chunk) {
      break;
    }
  }
  return ok_bsd(total);
}

BridgeDispatchResult DarwinBridge::bsd_writev(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const uint64_t iov_address = request.args[1];
  const int count = arg_i32(request.args[2]);
  if (count <= 0 || count > 1024) {
    return fail_bsd(kDarwinEINVAL);
  }
  if (config_.file.write == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }

  // First pass validates the entire vector table and all source buffers so a
  // faulting iovec never produces a partial write.
  uint64_t total_length = 0;
  for (int i = 0; i < count; ++i) {
    const uint64_t entry_addr =
        iov_address + static_cast<uint64_t>(i) * sizeof(DarwinIovec);
    if (entry_addr < iov_address) {
      return fail_bsd(kDarwinEFAULT);
    }
    DarwinIovec iov{};
    if (!memory_.copy_in_ok(&iov, entry_addr, sizeof(iov))) {
      return fail_bsd(kDarwinEFAULT);
    }
    if (iov.iov_len > std::numeric_limits<uint64_t>::max() - total_length) {
      return fail_bsd(kDarwinEINVAL);
    }
    total_length += iov.iov_len;
    if (iov.iov_len > 0 &&
        !range_has_protection(iov.iov_base, iov.iov_len,
                              MemoryProtection::read)) {
      return fail_bsd(kDarwinEFAULT);
    }
  }

  if (total_length == 0) {
    uint8_t dummy = 0;
    errno = 0;
    const int64_t n = config_.file.write(config_.file.context, fd, &dummy, 0);
    if (n < 0) {
      return fail_bsd_host(errno);
    }
    return ok_bsd(0);
  }

  uint8_t buffer[kIoChunk];
  uint64_t total = 0;
  for (int i = 0; i < count; ++i) {
    DarwinIovec iov{};
    if (!memory_.copy_in_ok(
            &iov,
            iov_address + static_cast<uint64_t>(i) * sizeof(DarwinIovec),
            sizeof(iov))) {
      return fail_bsd(kDarwinEFAULT);
    }
    uint64_t offset = 0;
    while (offset < iov.iov_len) {
      const uint64_t remaining = iov.iov_len - offset;
      const size_t chunk = static_cast<size_t>(
          remaining < kIoChunk ? remaining : kIoChunk);
      if (iov.iov_base > std::numeric_limits<uint64_t>::max() - offset) {
        return fail_bsd(kDarwinEFAULT);
      }
      if (!memory_.copy_in_ok(buffer, iov.iov_base + offset, chunk)) {
        return fail_bsd(kDarwinEFAULT);
      }
      size_t written = 0;
      while (written < chunk) {
        errno = 0;
        const int64_t n = config_.file.write(config_.file.context, fd,
                                             buffer + written, chunk - written);
        if (n < 0) {
          const int err = errno != 0 ? errno : EIO;
          if (err == EINTR) {
            continue;
          }
          return fail_bsd_host(err);
        }
        if (n == 0) {
          return ok_bsd(total + written);
        }
        const size_t wrote = static_cast<size_t>(n) < chunk - written
                                 ? static_cast<size_t>(n)
                                 : chunk - written;
        written += wrote;
      }
      offset += chunk;
      total += chunk;
    }
  }
  return ok_bsd(total);
}

BridgeDispatchResult DarwinBridge::bsd_close(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 1)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  if (config_.file.close == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  errno = 0;
  const int result = config_.file.close(config_.file.context, fd);
  if (result < 0) {
    return fail_bsd_host(errno);
  }
  return ok_bsd(0);
}

BridgeDispatchResult DarwinBridge::bsd_lseek(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const int64_t offset = static_cast<int64_t>(request.args[1]);
  const int32_t whence = arg_i32(request.args[2]);
  if (config_.file.lseek == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  errno = 0;
  const int64_t result =
      config_.file.lseek(config_.file.context, fd, offset, whence);
  if (result < 0) {
    return fail_bsd_host(errno);
  }
  return ok_bsd(static_cast<uint64_t>(result));
}

BridgeDispatchResult DarwinBridge::bsd_fstat64(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const uint64_t out_addr = request.args[1];
  if (config_.file.fstat == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  HostStat host_stat{};
  errno = 0;
  if (config_.file.fstat(config_.file.context, fd, &host_stat) != 0) {
    return fail_bsd_host(errno);
  }
  DarwinStat64 darwin_stat{};
  darwin_stat64_from_host(host_stat, darwin_stat);
  if (!memory_.copy_out_ok(out_addr, &darwin_stat, sizeof(darwin_stat))) {
    return fail_bsd(kDarwinEFAULT);
  }
  return ok_bsd(0);
}

BridgeDispatchResult DarwinBridge::bsd_stat(const TrapRequest& request,
                                            bool follow) noexcept {
  if (!require_args(request, 2)) {
    return invalid_request();
  }
  const uint64_t path_guest = request.args[0];
  const uint64_t out_addr = request.args[1];
  char host_path[kDarwinHostPathMax] = {};
  const int32_t resolve_status =
      resolve_guest_path(kDarwinAT_FDCWD, path_guest, host_path,
                         sizeof(host_path));
  if (resolve_status != 0) {
    return fail_bsd(resolve_status);
  }
  const int32_t confine =
      confine_host_path(host_path, sizeof(host_path), follow);
  if (confine != 0) {
    return fail_bsd(confine);
  }
  const auto stat_cb = follow ? config_.file.stat : config_.file.lstat;
  if (stat_cb == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  HostStat host_stat{};
  errno = 0;
  if (stat_cb(config_.file.context, host_path, &host_stat) != 0) {
    return fail_bsd_host(errno);
  }
  DarwinStat64 darwin_stat{};
  darwin_stat64_from_host(host_stat, darwin_stat);
  if (!memory_.copy_out_ok(out_addr, &darwin_stat, sizeof(darwin_stat))) {
    return fail_bsd(kDarwinEFAULT);
  }
  return ok_bsd(0);
}

BridgeDispatchResult DarwinBridge::bsd_fcntl(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const int32_t cmd = arg_i32(request.args[1]);
  const uint64_t raw_arg = request.has_arg(2) ? request.args[2] : 0;
  if (config_.file.fcntl == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }

  auto call_fcntl = [&](int32_t linux_cmd, int64_t arg) noexcept {
    errno = 0;
    return config_.file.fcntl(config_.file.context, fd, linux_cmd, arg);
  };

  switch (cmd) {
    case kDarwinF_DUPFD: {
      const int result = call_fcntl(F_DUPFD, arg_i32(raw_arg));
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(static_cast<uint64_t>(result));
    }
    case kDarwinF_DUPFD_CLOEXEC: {
#ifdef F_DUPFD_CLOEXEC
      const int32_t linux_cmd = F_DUPFD_CLOEXEC;
#else
      const int32_t linux_cmd = 1030;
#endif
      const int result = call_fcntl(linux_cmd, arg_i32(raw_arg));
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(static_cast<uint64_t>(result));
    }
    case kDarwinF_GETFD: {
      const int result = call_fcntl(F_GETFD, 0);
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(static_cast<uint64_t>(result));
    }
    case kDarwinF_SETFD: {
      const int result = call_fcntl(F_SETFD, static_cast<int32_t>(raw_arg));
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(0);
    }
    case kDarwinF_GETFL: {
      const int result = call_fcntl(F_GETFL, 0);
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(static_cast<uint64_t>(
          static_cast<uint32_t>(darwin_open_flags_from_linux(result))));
    }
    case kDarwinF_SETFL: {
      int32_t linux_flags = darwin_open_flags_to_linux(arg_i32(raw_arg));
      int32_t mutable_mask = 0;
#ifdef O_APPEND
      mutable_mask |= O_APPEND;
#endif
#ifdef O_NONBLOCK
      mutable_mask |= O_NONBLOCK;
#endif
#ifdef O_ASYNC
      mutable_mask |= O_ASYNC;
#endif
#ifdef O_DIRECT
      mutable_mask |= O_DIRECT;
#endif
      linux_flags &= mutable_mask;
      const int result = call_fcntl(F_SETFL, linux_flags);
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(0);
    }
    case kDarwinF_GETOWN: {
      const int result = call_fcntl(F_GETOWN, 0);
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(static_cast<uint64_t>(result));
    }
    case kDarwinF_SETOWN: {
      const int result = call_fcntl(F_SETOWN, arg_i32(raw_arg));
      if (result < 0) return fail_bsd_host(errno);
      return ok_bsd(0);
    }
    case kDarwinF_GETPATH:
    case kDarwinF_GETPATH_NOFIRMLINK: {
      if (config_.file.fd_path == nullptr) {
        return fail_bsd(kDarwinENOSYS);
      }
      char host_path[kDarwinHostPathMax] = {};
      errno = 0;
      if (config_.file.fd_path(config_.file.context, fd, host_path,
                               sizeof(host_path)) != 0) {
        return fail_bsd_host(errno);
      }
      char guest_path[kDarwinPathMax] = {};
      const int32_t status = rootfs_.guest_path_from_host(
          host_path, guest_path, sizeof(guest_path));
      if (status != 0) {
        return fail_bsd(status);
      }
      const size_t len = std::strlen(guest_path) + 1;
      if (len > kDarwinPathMax) {
        return fail_bsd(kDarwinENAMETOOLONG);
      }
      if (raw_arg == 0 || !memory_.copy_out_ok(raw_arg, guest_path, len)) {
        return fail_bsd(kDarwinEFAULT);
      }
      return ok_bsd(0);
    }
    case kDarwinF_ADDFILESIGS_RETURN: {
      if (raw_arg != 0 && config_.file.fstat != nullptr) {
        HostStat host_stat{};
        if (config_.file.fstat(config_.file.context, fd, &host_stat) == 0) {
          const int64_t size = host_stat.size;
          (void)memory_.copy_out_ok(raw_arg, &size, sizeof(size));
        }
      }
      return ok_bsd(0);
    }
    case kDarwinF_FULLFSYNC:
    case kDarwinF_RDADVISE:
    case kDarwinF_RDAHEAD:
    case kDarwinF_NOCACHE:
    case kDarwinF_BARRIERFSYNC:
    case kDarwinF_ADDSIGS:
    case kDarwinF_ADDFILESIGS:
    case kDarwinF_CHECK_LV:
    case kDarwinF_ADDFILESIGS_FOR_DYLD_SIM:
    case kDarwinF_ADDFILESUPP:
    case kDarwinF_SPECULATIVE_READ:
    case kDarwinF_SETCONFINED:
    case kDarwinF_FREEZE_FS:
    case kDarwinF_THAW_FS:
    case kDarwinF_SETPROTECTIONCLASS:
    case kDarwinF_SETNOSIGPIPE:
      return ok_bsd(0);
    case kDarwinF_GETCONFINED:
    case kDarwinF_GETNOSIGPIPE:
      return ok_bsd(0);
    case kDarwinF_GETPROTECTIONCLASS:
      return ok_bsd(4);
    default:
      return fail_bsd(kDarwinEINVAL, static_cast<uint64_t>(cmd));
  }
}

BridgeDispatchResult DarwinBridge::bsd_ioctl(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return invalid_request();
  }
  const int fd = arg_i32(request.args[0]);
  const uint32_t req = static_cast<uint32_t>(request.args[1]);
  const uint64_t guest_arg = request.has_arg(2) ? request.args[2] : 0;

  enum class Dir { none, in, out };
  size_t arg_len = 0;
  Dir dir = Dir::none;
  switch (req) {
    case kDarwinIoctlTioCgeta:
      arg_len = 72;
      dir = Dir::out;
      break;
    case kDarwinIoctlTioCseta:
    case kDarwinIoctlTioCsetaw:
    case kDarwinIoctlTioCsetaf:
      arg_len = 72;
      dir = Dir::in;
      break;
    case kDarwinIoctlTioCgwinsz:
      arg_len = 8;
      dir = Dir::out;
      break;
    case kDarwinIoctlTioCswinsz:
      arg_len = 8;
      dir = Dir::in;
      break;
    case kDarwinIoctlTioCgpgrp:
      arg_len = 4;
      dir = Dir::out;
      break;
    case kDarwinIoctlTioCspgrp:
      arg_len = 4;
      dir = Dir::in;
      break;
    case kDarwinIoctlFionread:
      arg_len = 4;
      dir = Dir::out;
      break;
    case kDarwinIoctlFionbio:
      arg_len = 4;
      dir = Dir::in;
      break;
    case kDarwinIoctlFioclex:
    case kDarwinIoctlFionclex:
      arg_len = 0;
      dir = Dir::none;
      break;
    default:
      return fail_bsd(kDarwinENOTTY, req);
  }
  if (config_.file.ioctl == nullptr) {
    return fail_bsd(kDarwinENOSYS);
  }
  uint8_t buffer[72] = {};
  if (dir == Dir::in) {
    if (arg_len > 0 &&
        (guest_arg == 0 ||
         !range_has_protection(guest_arg, arg_len, MemoryProtection::read) ||
         !memory_.copy_in_ok(buffer, guest_arg, arg_len))) {
      return fail_bsd(kDarwinEFAULT);
    }
  } else if (dir == Dir::out) {
    if (arg_len > 0 && !range_has_protection(guest_arg, arg_len,
                                            MemoryProtection::write)) {
      return fail_bsd(kDarwinEFAULT);
    }
  }
  errno = 0;
  const int result = config_.file.ioctl(config_.file.context, fd, req, buffer,
                                        arg_len);
  if (result < 0) {
    return fail_bsd_host(errno);
  }
  if (dir == Dir::out && arg_len > 0 &&
      !memory_.copy_out_ok(guest_arg, buffer, arg_len)) {
    return fail_bsd(kDarwinEFAULT);
  }
  return ok_bsd(0);
}

BridgeDispatchResult DarwinBridge::bsd_mmap(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 4)) {
    return invalid_request();
  }
  const uint64_t requested_addr = request.args[0];
  const uint64_t raw_length = request.args[1];
  const uint64_t darwin_prot = request.args[2];
  const uint64_t darwin_flags = request.args[3];
  const int fd = request.has_arg(4) ? arg_i32(request.args[4]) : -1;
  const uint64_t raw_offset = request.has_arg(5) ? request.args[5] : 0;

  if (raw_length == 0) {
    return fail_bsd(kDarwinEINVAL);
  }
  MemoryProtection protection = MemoryProtection::none;
  if (!prot_to_memory_protection(darwin_prot, protection)) {
    return fail_bsd(kDarwinEINVAL, darwin_prot);
  }
  const bool shared = (darwin_flags & kDarwinMapShared) != 0;
  const bool is_private = (darwin_flags & kDarwinMapPrivate) != 0;
  if (shared == is_private) {
    return fail_bsd(kDarwinEINVAL, darwin_flags);
  }
  const bool is_anon = (darwin_flags & kDarwinMapAnon) != 0;
  const bool is_fixed = (darwin_flags & kDarwinMapFixed) != 0;

  uint64_t map_length = 0;
  if (!round_up_page(raw_length, map_length)) {
    return fail_bsd(kDarwinENOMEM, raw_length);
  }

  const uint64_t base_reserve_flags =
      api::kReserveFlagFixedNoreplace | api::kReserveFlagAnonymous |
      api::kReserveFlagZeroFill;
  const MemoryProtection reserve_prot =
      is_anon ? protection
              : (MemoryProtection::read | MemoryProtection::write);

  struct ReserveAttempt {
    VmStatus vm_status = VmStatus::ok;
    int32_t darwin_errno = 0;
    bool conflict = false;
    uint64_t conflict_end = 0;
  };
  auto attempt_reserve = [&](uint64_t addr) noexcept -> ReserveAttempt {
    ReserveAttempt out{};
    ReserveRequest reserve{};
    reserve.contract_version = api::kVmContractVersion;
    reserve.flags = base_reserve_flags;
    reserve.protection = reserve_prot;
    reserve.alignment = static_cast<uint32_t>(api::kGuestPageSize);
    reserve.range = GuestRange{addr, addr + map_length};
    Reservation reservation{};
    VmError error{};
    out.vm_status = memory_.reserve_exact(reserve, reservation, error);
    if (out.vm_status == VmStatus::ok) {
      return out;
    }
    if (out.vm_status == VmStatus::overlap ||
        out.vm_status == VmStatus::address_conflict) {
      out.conflict = true;
      if (error.conflict_range.end > addr) {
        out.conflict_end = error.conflict_range.end;
      }
    } else {
      out.darwin_errno = darwin_errno_from_vm(out.vm_status);
    }
    return out;
  };

  uint64_t candidate = 0;
  if (is_fixed) {
    if ((requested_addr & (api::kGuestPageSize - 1)) != 0 ||
        requested_addr == 0 || requested_addr >= guest_space_end_ ||
        map_length > guest_space_end_ - requested_addr) {
      return fail_bsd(kDarwinEINVAL, requested_addr);
    }
    const ReserveAttempt attempt = attempt_reserve(requested_addr);
    if (attempt.vm_status != VmStatus::ok) {
      return fail_bsd(attempt.conflict ? kDarwinENOMEM
                                       : attempt.darwin_errno,
                      static_cast<uint64_t>(attempt.vm_status));
    }
    candidate = requested_addr;
  } else {
    bool placed = false;
    // An aligned non-zero address hint is tried first, then mmap_hint_.
    if (requested_addr != 0 &&
        (requested_addr & (api::kGuestPageSize - 1)) == 0 &&
        requested_addr < guest_space_end_ &&
        map_length <= guest_space_end_ - requested_addr) {
      const ReserveAttempt attempt = attempt_reserve(requested_addr);
      if (attempt.vm_status == VmStatus::ok) {
        candidate = requested_addr;
        placed = true;
      } else if (!attempt.conflict) {
        return fail_bsd(attempt.darwin_errno,
                        static_cast<uint64_t>(attempt.vm_status));
      }
    }
    if (!placed) {
      uint64_t probe = 0;
      if (!round_up_page(mmap_hint_ != 0 ? mmap_hint_ : 0x200000000ull,
                         probe)) {
        return fail_bsd(kDarwinENOMEM);
      }
      if (probe < api::kGuestPageSize) {
        probe = api::kGuestPageSize;
      }
      bool success = false;
      for (uint32_t tries = 0; tries < (1u << 20); ++tries) {
        if (probe >= guest_space_end_ ||
            map_length > guest_space_end_ - probe) {
          break;
        }
        const ReserveAttempt attempt = attempt_reserve(probe);
        if (attempt.vm_status == VmStatus::ok) {
          candidate = probe;
          success = true;
          break;
        }
        if (!attempt.conflict) {
          return fail_bsd(attempt.darwin_errno,
                          static_cast<uint64_t>(attempt.vm_status));
        }
        uint64_t next = 0;
        if (attempt.conflict_end > probe) {
          if (!round_up_page(attempt.conflict_end, next)) {
            break;
          }
        }
        if (next <= probe) {
          if (probe > std::numeric_limits<uint64_t>::max() - map_length) {
            break;
          }
          next = probe + map_length;
        }
        probe = next;
      }
      if (!success) {
        return fail_bsd(kDarwinENOMEM, mmap_hint_);
      }
    }
  }

  if (is_anon) {
    mmap_hint_ = candidate + map_length;
    return ok_bsd(candidate);
  }

  // File-backed private mapping: fill the reserved zero pages from the file.
  if (shared || fd < 0 || config_.file.pread == nullptr) {
    VmError vm_error{};
    (void)memory_.unmap(GuestRange{candidate, candidate + map_length}, vm_error);
    if (shared) {
      return fail_bsd(kDarwinENOSYS);
    }
    if (fd < 0) {
      return fail_bsd(kDarwinEBADF);
    }
    return fail_bsd(kDarwinENOSYS);
  }
  if ((raw_offset & (api::kGuestPageSize - 1)) != 0 ||
      raw_offset > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
    VmError vm_error{};
    (void)memory_.unmap(GuestRange{candidate, candidate + map_length}, vm_error);
    return fail_bsd(kDarwinEINVAL);
  }

  const int64_t file_offset = static_cast<int64_t>(raw_offset);
  uint8_t buffer[kIoChunk];
  uint64_t filled = 0;
  bool io_failed = false;
  int io_errno = 0;
  while (filled < raw_length) {
    const uint64_t remaining = raw_length - filled;
    const size_t chunk = static_cast<size_t>(
        remaining < kIoChunk ? remaining : kIoChunk);
    if (filled >
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) -
            static_cast<uint64_t>(file_offset)) {
      io_failed = true;
      io_errno = EINVAL;
      break;
    }
    errno = 0;
    const int64_t n = config_.file.pread(
        config_.file.context, fd, buffer, chunk,
        file_offset + static_cast<int64_t>(filled));
    if (n < 0) {
      io_failed = true;
      io_errno = errno != 0 ? errno : EIO;
      if (io_errno == EINTR) {
        continue;
      }
      break;
    }
    if (n == 0) {
      break;  // rest stays zero-filled
    }
    const uint64_t got = static_cast<uint64_t>(n) < chunk
                             ? static_cast<uint64_t>(n)
                             : chunk;
    if (!memory_.copy_out_ok(candidate + filled, buffer,
                             static_cast<size_t>(got))) {
      io_failed = true;
      io_errno = EFAULT;
      break;
    }
    filled += got;
    if (got < chunk) {
      break;
    }
  }
  if (!io_failed && protection !=
                         (MemoryProtection::read | MemoryProtection::write)) {
    VmError vm_error{};
    if (memory_.protect(GuestRange{candidate, candidate + map_length},
                        protection, vm_error) != VmStatus::ok) {
      io_failed = true;
      io_errno = EACCES;
    }
  }
  if (io_failed) {
    VmError vm_error{};
    (void)memory_.unmap(GuestRange{candidate, candidate + map_length}, vm_error);
    return fail_bsd_host(io_errno);
  }
  mmap_hint_ = candidate + map_length;
  return ok_bsd(candidate);
}

BridgeDispatchResult DarwinBridge::bsd_munmap(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return invalid_request();
  }
  const uint64_t addr = request.args[0];
  const uint64_t raw_length = request.args[1];
  if ((addr & (api::kGuestPageSize - 1)) != 0 || raw_length == 0) {
    return fail_bsd(kDarwinEINVAL, addr);
  }
  uint64_t map_length = 0;
  if (!round_up_page(raw_length, map_length)) {
    return fail_bsd(kDarwinEINVAL, raw_length);
  }
  if (addr >= guest_space_end_ || map_length > guest_space_end_ - addr) {
    return fail_bsd(kDarwinEINVAL, addr);
  }
  VmError error{};
  const VmStatus status =
      memory_.unmap(GuestRange{addr, addr + map_length}, error);
  if (status != VmStatus::ok) {
    if (status == VmStatus::not_reserved ||
        status == VmStatus::unmapped) {
      return fail_bsd(kDarwinEINVAL, static_cast<uint64_t>(status));
    }
    return fail_bsd(darwin_errno_from_vm(status),
                    static_cast<uint64_t>(status));
  }
  return ok_bsd(0);
}

BridgeDispatchResult DarwinBridge::bsd_mprotect(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return invalid_request();
  }
  const uint64_t addr = request.args[0];
  const uint64_t raw_length = request.args[1];
  const uint64_t darwin_prot = request.args[2];
  if ((addr & (api::kGuestPageSize - 1)) != 0) {
    return fail_bsd(kDarwinEINVAL, addr);
  }
  MemoryProtection protection = MemoryProtection::none;
  if (!prot_to_memory_protection(darwin_prot, protection)) {
    return fail_bsd(kDarwinEINVAL, darwin_prot);
  }
  if (raw_length == 0) {
    return ok_bsd(0);
  }
  if (addr > std::numeric_limits<uint64_t>::max() - raw_length) {
    return fail_bsd(kDarwinEINVAL, addr);
  }
  uint64_t end = 0;
  if (!round_up_page(addr + raw_length, end)) {
    return fail_bsd(kDarwinEINVAL, raw_length);
  }
  const uint64_t start = addr;
  if (end <= start || start >= guest_space_end_ ||
      end > guest_space_end_) {
    return fail_bsd(kDarwinEINVAL, addr);
  }
  VmError error{};
  const VmStatus status =
      memory_.protect(GuestRange{start, end}, protection, error);
  if (status != VmStatus::ok) {
    return fail_bsd(darwin_errno_from_vm(status),
                    static_cast<uint64_t>(status));
  }
  return ok_bsd(0);
}

BridgeDispatchResult DarwinBridge::bsd_sysctl(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 4)) {
    return invalid_request();
  }
  const uint64_t mib_guest = request.args[0];
  const uint32_t mib_len = static_cast<uint32_t>(request.args[1]);
  const uint64_t oldp = request.args[2];
  const uint64_t oldlenp = request.args[3];
  const uint64_t newp = request.has_arg(4) ? request.args[4] : 0;
  const uint64_t newlen = request.has_arg(5) ? request.args[5] : 0;

  if (mib_len == 0 || mib_len > 4) {
    return fail_bsd(kDarwinEINVAL, mib_len);
  }
  int32_t mib[4] = {};
  if (mib_guest == 0 ||
      !memory_.copy_in_ok(mib, mib_guest, mib_len * sizeof(int32_t))) {
    return fail_bsd(kDarwinEFAULT);
  }

  // XNU name-to-MIB translation used by dyld/libsyscall sysctlbyname:
  // sysctl({0, 3}, 2, mib_out, &mib_bytes, name, name_len).
  if (mib_len == 2 && mib[0] == 0 && mib[1] == 3) {
    if (newp == 0 || newlen == 0) {
      return fail_bsd(kDarwinEINVAL);
    }
    if (newlen > 255) {
      return fail_bsd(kDarwinENAMETOOLONG);
    }
    char name_buf[256] = {};
    if (!memory_.copy_in_ok(name_buf, newp, static_cast<size_t>(newlen))) {
      return fail_bsd(kDarwinEFAULT);
    }
    size_t effective = static_cast<size_t>(newlen);
    while (effective > 0 && name_buf[effective - 1] == '\0') {
      --effective;
    }
    name_buf[effective] = '\0';
    int32_t translated[2] = {};
    if (!lookup_sysctl_name(name_buf, translated)) {
      return fail_bsd(kDarwinENOENT);
    }
    const uint64_t required = sizeof(translated);
    if (oldlenp == 0) {
      return fail_bsd(kDarwinEFAULT);
    }
    uint64_t capacity = 0;
    if (oldp != 0 &&
        !memory_.copy_in_ok(&capacity, oldlenp, sizeof(capacity))) {
      return fail_bsd(kDarwinEFAULT);
    }
    if (!memory_.copy_out_ok(oldlenp, &required, sizeof(required))) {
      return fail_bsd(kDarwinEFAULT);
    }
    if (oldp == 0) {
      return ok_bsd(0);
    }
    if (capacity < required) {
      return fail_bsd(kDarwinENOMEM, required);
    }
    if (!memory_.copy_out_ok(oldp, translated, sizeof(translated))) {
      return fail_bsd(kDarwinEFAULT);
    }
    return ok_bsd(0);
  }

  uint8_t custom_buf[1024] = {};
  uint8_t value_buf[128] = {};
  const void* src = nullptr;
  size_t src_len = 0;
  bool numeric_i64 = false;
  int64_t numeric_value = 0;
  bool handled = false;

  if (config_.sysctl.lookup != nullptr) {
    uint64_t request_size = 0;
    const int rc = config_.sysctl.lookup(config_.sysctl.context, mib, mib_len,
                                         custom_buf, sizeof(custom_buf),
                                         &request_size);
    if (rc == 0) {
      if (request_size > sizeof(custom_buf)) {
        return fail_bsd(kDarwinENOMEM);
      }
      src = custom_buf;
      src_len = static_cast<size_t>(request_size);
      handled = true;
    } else if (rc < 0) {
      return fail_bsd(-rc);
    }
  }

  if (!handled) {
    auto set_str = [&](const char* s) noexcept {
      src = s;
      src_len = std::strlen(s) + 1;
      handled = true;
    };
    auto set_i32 = [&](int32_t v) noexcept {
      std::memcpy(value_buf, &v, sizeof(v));
      src = value_buf;
      src_len = sizeof(v);
      handled = true;
    };
    auto set_i64 = [&](int64_t v) noexcept {
      std::memcpy(value_buf, &v, sizeof(v));
      src = value_buf;
      src_len = sizeof(v);
      numeric_i64 = true;
      numeric_value = v;
      handled = true;
    };
    auto set_bytes = [&](const void* data, size_t len) noexcept {
      if (len > sizeof(value_buf)) {
        return;
      }
      std::memcpy(value_buf, data, len);
      src = value_buf;
      src_len = len;
      handled = true;
    };

    if (mib_len >= 2) {
      const int32_t ctl = mib[0];
      const int32_t key = mib[1];
      if (ctl == 1) {  // CTL_KERN
        switch (key) {
          case 1:
            set_str("Darwin");
            break;
          case 2:
            set_str("25.0.0");
            break;
          case 3:
            set_i32(199506);
            break;
          case 4:
            set_str("Darwin Kernel Version 25.0.0: Cider Framework");
            break;
          case 6:
            set_i32(2000);
            break;
          case 7:
            set_i32(150000);
            break;
          case 8:
            set_i32(1048576);
            break;
          case 9:
            set_i32(0);
            break;
          case 10:
            set_str("cider");
            break;
          case 11:
            set_i32(0);
            break;
          case 21: {  // kern.boottime: 64-bit timeval (sec i64, usec i32, pad)
            struct {
              int64_t sec;
              int32_t usec;
              int32_t pad;
            } tv{static_cast<int64_t>(std::time(nullptr)) - 60, 0, 0};
            set_bytes(&tv, sizeof(tv));
            break;
          }
          case 29:
            set_i32(10240);
            break;
          case 30:
            set_i32(1000);
            break;
          case 59:
            set_i64(0x170000000ll);
            break;
          case 65:
            set_str("26A0");
            break;
          default:
            break;
        }
      } else if (ctl == 6) {  // CTL_HW
        switch (key) {
          case 1:
            set_str("x86_64");
            break;
          case 2:
            set_str("Cider x86_64");
            break;
          case 3:
            set_i32(ncpu_default());
            break;
          case 4:
            set_i32(1234);
            break;
          case 5:
          case 6: {
            const int64_t mem = memsize_default();
            const int64_t capped =
                mem > INT32_MAX ? static_cast<int64_t>(INT32_MAX) : mem;
            set_i32(static_cast<int32_t>(capped));
            break;
          }
          case 7:
            set_i64(static_cast<int64_t>(api::kGuestPageSize));
            break;
          case 8:
            set_str("x86_64");
            break;
          case 24:
            set_i64(memsize_default());
            break;
          case 25:
            set_i32(ncpu_default());
            break;
          default:
            break;
        }
      }
    }
  }

  if (!handled) {
    return fail_bsd(kDarwinENOENT, static_cast<uint64_t>(mib_len));
  }
  if (newp != 0) {
    return ok_bsd(0);  // writes accepted and ignored for known keys
  }
  if (oldlenp == 0) {
    if (oldp == 0) {
      return ok_bsd(0);
    }
    return fail_bsd(kDarwinEFAULT);
  }
  uint64_t capacity = 0;
  if (oldp != 0 && !memory_.copy_in_ok(&capacity, oldlenp, sizeof(capacity))) {
    return fail_bsd(kDarwinEFAULT);
  }
  const uint64_t required = static_cast<uint64_t>(src_len);
  if (!memory_.copy_out_ok(oldlenp, &required, sizeof(required))) {
    return fail_bsd(kDarwinEFAULT);
  }
  if (oldp == 0) {
    return ok_bsd(0);
  }

  if (numeric_i64 && capacity == 4 && numeric_value >= INT32_MIN &&
      numeric_value <= INT32_MAX) {
    const int32_t v32 = static_cast<int32_t>(numeric_value);
    if (!memory_.copy_out_ok(oldp, &v32, sizeof(v32))) {
      return fail_bsd(kDarwinEFAULT);
    }
    return ok_bsd(0);
  }
  if (capacity < required) {
    return fail_bsd(kDarwinENOMEM, required);
  }
  if (!memory_.copy_out_ok(oldp, src, static_cast<size_t>(required))) {
    return fail_bsd(kDarwinEFAULT);
  }
  return ok_bsd(0);
}

BridgeDispatchResult DarwinBridge::bsd_csops(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 4)) {
    return invalid_request();
  }
  const int32_t pid = arg_i32(request.args[0]);
  const uint32_t ops = static_cast<uint32_t>(request.args[1]);
  const uint64_t uaddr = request.args[2];
  const uint64_t usize = request.args[3];
  if (pid != 0 && pid != current_pid()) {
    return fail_bsd(kDarwinESRCH, static_cast<uint64_t>(pid));
  }
  switch (ops) {
    case 0: {  // CS_OPS_STATUS
      const uint32_t flags = 0x1u | 0x100u | 0x200u | 0x800u | 0x1000u |
                             0x2000u | 0x4000u | 0x2000000u | 0x4000000u |
                             0x20000000u;
      if (usize >= 4 && !memory_.copy_out_ok(uaddr, &flags, sizeof(flags))) {
        return fail_bsd(kDarwinEFAULT);
      }
      return ok_bsd(0);
    }
    case 5: {  // CS_OPS_CDHASH
      if (usize < 20) {
        return fail_bsd(kDarwinERANGE, 20);
      }
      uint8_t cdhash[20] = {};
      if (!memory_.copy_out_ok(uaddr, cdhash, sizeof(cdhash))) {
        return fail_bsd(kDarwinEFAULT);
      }
      return ok_bsd(0);
    }
    case 6: {  // CS_OPS_PIDOFFSET
      if (usize < 8) {
        return fail_bsd(kDarwinERANGE, 8);
      }
      const uint64_t offset = 0;
      if (!memory_.copy_out_ok(uaddr, &offset, sizeof(offset))) {
        return fail_bsd(kDarwinEFAULT);
      }
      return ok_bsd(0);
    }
    case 17: {  // CS_OPS_VALIDATION_CATEGORY
      const uint32_t category = 1;  // platform
      if (usize >= 4 &&
          !memory_.copy_out_ok(uaddr, &category, sizeof(category))) {
        return fail_bsd(kDarwinEFAULT);
      }
      return ok_bsd(0);
    }
    case 7:   // CS_OPS_ENTITLEMENTS_BLOB
    case 10:  // CS_OPS_BLOB
    case 11:  // CS_OPS_IDENTITY
    case 14:  // CS_OPS_TEAMID
    case 16:  // CS_OPS_DER_ENTITLEMENTS_BLOB
      return fail_bsd(kDarwinENOENT);
    case 1:
    case 2:
    case 3:
    case 8:
    case 9:
    case 12:
    case 13:
    case 15:
      return ok_bsd(0);
    default:
      return fail_bsd(kDarwinEINVAL, static_cast<uint64_t>(ops));
  }
}

BridgeDispatchResult DarwinBridge::bsd_bsdthread_register(
    const TrapRequest& request) noexcept {
  if (!require_args(request, 3)) {
    return invalid_request();
  }
  reg_thread_start_ = request.args[0];
  reg_wqthread_ = request.args[1];
  reg_pthread_size_ = request.args[2];
  const uint64_t data_ptr = request.has_arg(3) ? request.args[3] : 0;
  const uint64_t data_size = request.has_arg(4) ? request.args[4] : 0;
  uint64_t dispatchqueue_offset =
      request.has_arg(5) ? request.args[5] : 0;

  if (data_ptr != 0 && data_size >= 16) {
    uint8_t prefix[16] = {};
    if (memory_.copy_in_ok(prefix, data_ptr, sizeof(prefix))) {
      std::memcpy(&dispatchqueue_offset, prefix + 8,
                  sizeof(dispatchqueue_offset));
    }
  }
  reg_dispatchqueue_offset_ = dispatchqueue_offset;

  if (data_ptr != 0 && data_size >= 56) {
    uint8_t block[56] = {};
    if (memory_.copy_in_ok(block, data_ptr, sizeof(block))) {
      std::memcpy(&reg_tsd_offset_, block + 24, sizeof(reg_tsd_offset_));
      std::memcpy(&reg_mach_thread_self_offset_, block + 32,
                  sizeof(reg_mach_thread_self_offset_));
      const uint64_t main_qos = (uint64_t{1} << 11) | 0xffull;
      const uint64_t stack_addr_hint = 0x16f000000ull;
      const uint32_t policy = 0x100u;
      std::memcpy(block + 16, &main_qos, sizeof(main_qos));
      std::memcpy(block + 40, &stack_addr_hint, sizeof(stack_addr_hint));
      std::memcpy(block + 48, &policy, sizeof(policy));
      (void)memory_.copy_out_ok(data_ptr, block, sizeof(block));
    }
  }
  return ok_bsd(0x400000DFull);
}

}  // namespace cider::bridge::darwin
