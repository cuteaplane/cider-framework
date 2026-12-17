// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (shell): Darwin /bin/sh builtin syscall layer.

#include "bridge/darwin/shell/shell_support.h"

#include <sys/resource.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

namespace cider::bridge::darwin::shell {
namespace {

using namespace cider::bridge::darwin::startup;

int linux_resource_from_darwin(int32_t resource) noexcept {
  switch (resource) {
    case kDarwinRlimitCpu:
      return RLIMIT_CPU;
    case kDarwinRlimitFsize:
      return RLIMIT_FSIZE;
    case kDarwinRlimitData:
      return RLIMIT_DATA;
    case kDarwinRlimitStack:
      return RLIMIT_STACK;
    case kDarwinRlimitCore:
      return RLIMIT_CORE;
    case kDarwinRlimitAs:
      return RLIMIT_AS;
    case kDarwinRlimitMemlock:
      return RLIMIT_MEMLOCK;
    case kDarwinRlimitNproc:
      return RLIMIT_NPROC;
    case kDarwinRlimitNofile:
      return RLIMIT_NOFILE;
    default:
      return -1;
  }
}

int32_t default_getrlimit(int32_t darwin_resource,
                          DarwinRlimit* out) noexcept {
  if (out == nullptr) {
    return kDarwinEFAULT;
  }
  const int linux_resource = linux_resource_from_darwin(darwin_resource);
  if (linux_resource < 0) {
    return kDarwinEINVAL;
  }
  struct rlimit rl {};
  errno = 0;
  if (::getrlimit(linux_resource, &rl) != 0) {
    return darwin_errno_from_host_errno(errno);
  }
  out->cur = static_cast<uint64_t>(rl.rlim_cur);
  out->max = static_cast<uint64_t>(rl.rlim_max);
  return 0;
}

void fill_shell_defaults(ShellServices& services) noexcept {
  const FileCallbacks fdef = PosixHostCallbacks::file();
  if (services.file.open == nullptr) services.file.open = fdef.open;
  if (services.file.close == nullptr) services.file.close = fdef.close;
  if (services.file.read == nullptr) services.file.read = fdef.read;
  if (services.file.write == nullptr) services.file.write = fdef.write;
  if (services.file.pread == nullptr) services.file.pread = fdef.pread;
  if (services.file.lseek == nullptr) services.file.lseek = fdef.lseek;
  if (services.file.fstat == nullptr) services.file.fstat = fdef.fstat;
  if (services.file.stat == nullptr) services.file.stat = fdef.stat;
  if (services.file.lstat == nullptr) services.file.lstat = fdef.lstat;
  if (services.file.fcntl == nullptr) services.file.fcntl = fdef.fcntl;
  if (services.file.ioctl == nullptr) services.file.ioctl = fdef.ioctl;
  if (services.file.fd_path == nullptr) services.file.fd_path = fdef.fd_path;
  if (services.file.canonicalize == nullptr) {
    services.file.canonicalize = fdef.canonicalize;
  }

  const ProcessCallbacks pdef = PosixHostCallbacks::process();
  if (services.process.getpid == nullptr) {
    services.process.getpid = pdef.getpid;
  }
  if (services.process.getppid == nullptr) {
    services.process.getppid = pdef.getppid;
  }
  if (services.process.getuid == nullptr) {
    services.process.getuid = pdef.getuid;
  }
  if (services.process.geteuid == nullptr) {
    services.process.geteuid = pdef.geteuid;
  }
  if (services.process.getgid == nullptr) {
    services.process.getgid = pdef.getgid;
  }
  if (services.process.getegid == nullptr) {
    services.process.getegid = pdef.getegid;
  }
  if (services.process.issetugid == nullptr) {
    services.process.issetugid = pdef.issetugid;
  }
}

}  // namespace

ShellSupport::ShellSupport(GuestMemoryView memory,
                           ShellServices services) noexcept
    : memory_(memory), services_(std::move(services)) {
  fill_shell_defaults(services_);
  guest_cwd_[0] = '/';
  guest_cwd_[1] = '\0';
}

bool ShellSupport::set_guest_cwd(const char* guest_cwd) noexcept {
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

StartupDispatchResult ShellSupport::dispatch(
    const api::TrapRequest& request) noexcept {
  if (request.contract_version != api::kTrapContractVersion ||
      request.trap_class != api::TrapClass::bsd) {
    return ignored_request();
  }
  switch (request.call_number) {
    case kBsdSigaction:
      return bsd_sigaction(request);
    case kBsdSigprocmask:
    case kBsdPthreadSigmask:
      return bsd_sigprocmask(request);
    case kBsdGetpgrp:
      return bsd_getpgrp(request);
    case kBsdGetrlimit:
      return bsd_getrlimit(request);
    case kBsdChdir:
      return bsd_chdir(request);
    default:
      return ignored_request();
  }
}

StartupDispatchResult ShellSupport::bsd_sigaction(
    const api::TrapRequest& request) noexcept {
  if (!request.has_arg(0)) {
    return handled_fail(kDarwinEINVAL);
  }
  const int32_t sig = arg_i32(request.args[0]);
  if (sig < 1 || sig > 31) {
    return handled_fail(kDarwinEINVAL);
  }
  const uint64_t nsa_guest = arg_or_zero(request, 1);
  const uint64_t osa_guest = arg_or_zero(request, 2);

  if (nsa_guest != 0 && (sig == kDarwinSigKill || sig == kDarwinSigStop)) {
    return handled_fail(kDarwinEINVAL);
  }

  DarwinSigActionKernel new_action{};
  if (nsa_guest != 0) {
    if (!guest_range_readable(memory_, nsa_guest, sizeof(new_action))) {
      return handled_fail(kDarwinEFAULT);
    }
    DarwinSigActionKernel raw{};
    if (!copy_in_bytes(memory_, &raw, nsa_guest, sizeof(raw))) {
      return handled_fail(kDarwinEFAULT);
    }
    new_action.handler = raw.handler;
    new_action.tramp = raw.tramp;
    new_action.mask = raw.mask & ~kDarwinUncatchableMask;
    new_action.flags = raw.flags;
  }

  if (osa_guest != 0) {
    if (!guest_range_writable(memory_, osa_guest,
                              sizeof(DarwinSigActionUser))) {
      return handled_fail(kDarwinEFAULT);
    }
  }

  const size_t index = static_cast<size_t>(sig);
  const DarwinSigActionKernel old_action = guest_actions_[index];
  if (nsa_guest != 0) {
    guest_actions_[index] = new_action;
  }
  if (osa_guest != 0) {
    DarwinSigActionUser old_user{};
    old_user.handler = old_action.handler;
    old_user.mask = old_action.mask;
    old_user.flags = old_action.flags;
    if (!copy_out_bytes(memory_, osa_guest, &old_user, sizeof(old_user))) {
      return handled_fail(kDarwinEFAULT);
    }
  }
  return handled_ok(0);
}

StartupDispatchResult ShellSupport::bsd_sigprocmask(
    const api::TrapRequest& request) noexcept {
  const int32_t how = arg_i32(arg_or_zero(request, 0));
  const uint64_t set_guest = arg_or_zero(request, 1);
  const uint64_t oset_guest = arg_or_zero(request, 2);

  if (set_guest != 0 && !guest_range_readable(memory_, set_guest, 4)) {
    return handled_fail(kDarwinEFAULT);
  }
  if (oset_guest != 0 && !guest_range_writable(memory_, oset_guest, 4)) {
    return handled_fail(kDarwinEFAULT);
  }
  if (set_guest != 0 && how != kDarwinSigBlock && how != kDarwinSigUnblock &&
      how != kDarwinSigSetmask) {
    return handled_fail(kDarwinEINVAL);
  }

  uint32_t incoming = 0;
  if (set_guest != 0) {
    if (!copy_in_bytes(memory_, &incoming, set_guest, sizeof(incoming))) {
      return handled_fail(kDarwinEFAULT);
    }
    incoming &= ~kDarwinUncatchableMask;
  }

  const uint32_t old_mask = guest_sigmask_;
  uint32_t next_mask = old_mask;
  if (set_guest != 0) {
    switch (how) {
      case kDarwinSigBlock:
        next_mask = old_mask | incoming;
        break;
      case kDarwinSigUnblock:
        next_mask = old_mask & ~incoming;
        break;
      case kDarwinSigSetmask:
      default:
        next_mask = incoming;
        break;
    }
    next_mask &= ~kDarwinUncatchableMask;
  }

  if (oset_guest != 0) {
    if (!copy_out_bytes(memory_, oset_guest, &old_mask, sizeof(old_mask))) {
      return handled_fail(kDarwinEFAULT);
    }
  }
  guest_sigmask_ = next_mask;
  return handled_ok(0);
}

StartupDispatchResult ShellSupport::bsd_getpgrp(
    const api::TrapRequest& request) noexcept {
  (void)request;
  int32_t pgid = 0;
  if (services_.getpgrp != nullptr) {
    pgid = services_.getpgrp(services_.context);
  } else if (services_.process.getpid != nullptr) {
    pgid = services_.process.getpid(services_.process.context);
  } else {
    pgid = static_cast<int32_t>(::getpgrp());
  }
  if (pgid <= 0) {
    pgid = 1;
  }
  return handled_ok(static_cast<uint64_t>(static_cast<uint32_t>(pgid)));
}

StartupDispatchResult ShellSupport::bsd_getrlimit(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 2)) {
    return handled_fail(kDarwinEINVAL);
  }
  const int32_t resource =
      static_cast<int32_t>(request.args[0] & 0xFFFu);
  if (resource < 0 || resource > kDarwinRlimitMax) {
    return handled_fail(kDarwinEINVAL);
  }
  const uint64_t rlim_guest = request.args[1];
  if (!guest_range_writable(memory_, rlim_guest, sizeof(DarwinRlimit))) {
    return handled_fail(kDarwinEFAULT);
  }
  DarwinRlimit limit{};
  int32_t rc = 0;
  if (services_.getrlimit != nullptr) {
    rc = services_.getrlimit(services_.context, resource, &limit);
  } else {
    rc = default_getrlimit(resource, &limit);
  }
  if (rc != 0) {
    return handled_fail(rc > 0 ? rc : kDarwinEIO);
  }
  if (!copy_out_bytes(memory_, rlim_guest, &limit, sizeof(limit))) {
    return handled_fail(kDarwinEFAULT);
  }
  return handled_ok(0);
}

StartupDispatchResult ShellSupport::bsd_chdir(
    const api::TrapRequest& request) noexcept {
  if (!require_args(request, 1)) {
    return handled_fail(kDarwinEINVAL);
  }
  char raw[kDarwinPathMax] = {};
  int32_t status =
      read_guest_cstring(memory_, request.args[0], raw, sizeof(raw));
  if (status != 0) {
    return handled_fail(status);
  }
  if (services_.path.resolve_guest_path == nullptr) {
    return handled_fail(kDarwinENOSYS);
  }
  char host[kDarwinHostPathMax] = {};
  char guest[kDarwinPathMax] = {};
  status = services_.path.resolve_guest_path(
      services_.path.context, guest_cwd_, raw, true, host, sizeof(host), guest,
      sizeof(guest));
  if (status != 0) {
    return handled_fail(status);
  }
  if (guest[0] != '/') {
    return handled_fail(kDarwinEINVAL);
  }
  if (services_.file.stat == nullptr) {
    return handled_fail(kDarwinENOSYS);
  }
  HostStat st{};
  errno = 0;
  if (services_.file.stat(services_.file.context, host, &st) != 0) {
    return handled_fail(darwin_errno_from_host_errno(errno));
  }
  if ((st.mode & 0170000u) != 0040000u) {
    return handled_fail(kDarwinENOTDIR);
  }
  const size_t len = std::strlen(guest);
  if (len + 1 > sizeof(guest_cwd_)) {
    return handled_fail(kDarwinENAMETOOLONG);
  }
  std::memcpy(guest_cwd_, guest, len + 1);
  if (services_.on_cwd_changed != nullptr) {
    services_.on_cwd_changed(services_.context, guest_cwd_);
  }
  return handled_ok(0);
}

}  // namespace cider::bridge::darwin::shell
