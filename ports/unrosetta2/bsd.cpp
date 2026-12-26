// SPDX-License-Identifier: GPL-3.0-or-later
#include "bsd.h"
#include "guest_memory_view.h"
#include "signals.h"

namespace cider::unrosetta2::bsd {

Service::Service() = default;
Service::~Service() = default;

bool Service::init(int root_fd, int guest_pid, std::string& error) {
  return core_.init(root_fd, guest_pid, error);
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

Result Service::dispatch(Guest& guest, uint64_t number, const uint64_t* args, uint32_t parent) {
  // The runner stops/serializes the guest for the whole trap, including I/O.
  // The common service receives only checked memory and guest-specific clock
  // and thread callbacks. It never sees the ARM register file or host TID.
  const cider::upstream::bsd::GuestBsdContext context{
      guest_memory_view(guest), &guest,
      [](const void* opaque, uint64_t& tid) {
        const auto& g = *static_cast<const Guest*>(opaque);
        if (!g.thread) return false;
        tid = g.thread->guest_tid;
        return true;
      },
      [](const void*) { return counter_ticks(); }, parent};
  return core_.dispatch(context, number, args);
}

}  // namespace cider::unrosetta2::bsd
