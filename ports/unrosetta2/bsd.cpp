// SPDX-License-Identifier: GPL-3.0-or-later
#include "bsd.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "bsd_lock.h"
#include "darwin.h"
#include "gen/trap_names.inc"
#include "kevent.h"
#include "upstream/signal/translated_thread.h"
#include "vfs.h"
#include "guest_memory_view.h"
#include "proc.h"
#include "signals.h"

namespace cider::unrosetta2::bsd {

static bool lookup_guest_process(const void*, int32_t pid, upstream::bsd::GuestProcessInfo& out) {
  idroid::proc::Info info{};
  if (!idroid::proc::info_of_pid(pid, &info) ||
      !idroid::proc::path_of(pid, out.executable, sizeof out.executable)) return false;
  out.ppid = info.ppid;
  out.ruid = info.cred.ruid;
  out.euid = info.cred.euid;
  out.svuid = info.cred.svuid;
  out.rgid = info.cred.rgid;
  out.egid = info.cred.egid;
  out.svgid = info.cred.svgid;
  idroid::proc::start_time_of(pid, &out.start_sec, &out.start_usec);
  uint64_t ids[2]{};
  if (idroid::proc::coalition_of_pid(pid, ids)) {
    out.coalition_resource = ids[0];
    out.coalition_jetsam = ids[1];
  }
  return true;
}

Service::Service() = default;
Service::~Service() = default;

bool Service::init(int root_fd, int guest_pid, std::string& error) {
  if (!core_.init(root_fd, guest_pid, error)) return false;
  core_.vfs_for_exec()->set_fd_hooks(idroid::kevent::fd_closed, idroid::kevent::fd_duplicated);
  return true;
}
bool Service::enable_writable_tmp(int private_dir, std::string& error) {
  return core_.enable_writable_tmp(private_dir, error);
}
bool Service::enable_writable_root(std::string& error) {
  return core_.enable_writable_root(error);
}
bool Service::enable_launchd_profile(std::string& error) {
  return core_.enable_launchd_profile(error);
}
bool Service::enable_sandbox_profile(std::string& error) {
  return core_.enable_sandbox_profile(error);
}
int Service::backing_fd(int guest_fd, int* host_fd_out, uint64_t* file_size_out) const {
  return core_.backing_fd(guest_fd, host_fd_out, file_size_out);
}
Vfs* Service::vfs_for_exec() { return core_.vfs_for_exec(); }
void Service::close_on_exec() { core_.close_on_exec(); }
void Service::set_pid(int guest_pid) { core_.set_pid(guest_pid); }
void Service::set_main_executable(const std::string& path) {
  core_.set_main_executable(path);
}

Result Service::dispatch(Guest& guest, uint64_t number, const uint64_t* args,
                         uint32_t parent, bool try_pipe_read) {
  // The runner stops/serializes the guest for the whole trap, including I/O.
  // The common service receives only checked memory and guest-specific clock
  // and thread callbacks. It never sees the ARM register file or host TID.
  if (args && (number == idroid::gen::B_fcntl || number == idroid::gen::B_fcntl_nocancel)) {
    const int cmd = static_cast<int>(args[1]);
    // The kernel implements POSIX and open-description locks, including
    // timed waits and guest owner PIDs. Bind both namespaces before entry.
    if ((cmd >= 7 && cmd <= 10) || (cmd >= 90 && cmd <= 93)) {
      auto* fs = core_.vfs_for_exec();
      if (!fs) return {.err = idroid::darwin::ENOSYS_};
      const int fd = fs->host_fd_of_guest(static_cast<int>(args[0]));
      if (fd < 0) return {.err = idroid::darwin::EBADF_};
      const idroid::ScopedTranslatedThread binding(guest.thread);
      contract::ArmGuestMemoryProvider memory(guest);
      api::ScopedGuestMemoryProvider scope(memory);
      return {.err = idroid::trap::do_fcntl_lock(fd, cmd, args[2]).err};
    }
  }
  const cider::upstream::bsd::GuestBsdContext context{
      guest_memory_view(guest), &guest,
      [](const void* opaque, uint64_t& tid) {
        const auto& g = *static_cast<const Guest*>(opaque);
        if (!g.thread) return false;
        tid = g.thread->guest_tid;
        return true;
      },
      [](const void*) { return counter_ticks(); }, parent, nullptr, lookup_guest_process,
      try_pipe_read};
  return core_.dispatch(context, number, args);
}

}  // namespace cider::unrosetta2::bsd
