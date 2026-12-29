// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "backend.h"
#include "../upstream/bsd/guest_service.h"

#include <cstdint>
#include <memory>
#include <string>

namespace cider::unrosetta2::bsd {
using Result = cider::upstream::bsd::Result;
using Vfs = cider::upstream::bsd::Vfs;

class Service {
 public:
  Service();
  ~Service();
  Service(const Service&) = delete;
  Service& operator=(const Service&) = delete;

  // root_fd is borrowed; AT_FDCWD selects stdio-only legacy mode.
  bool init(int root_fd, int guest_pid, std::string& error);
  // Explicit host-only opt-in: a newly created empty, private directory.
  // This directory is distinct from all source material. Its caller owns
  // cleanup; only guest /tmp and /private/tmp are mapped into this view.
  bool enable_writable_tmp(int empty_private_dir_fd, std::string& error);
  bool enable_writable_root(std::string& error);
  bool enable_launchd_profile(std::string& error);
  bool enable_sandbox_profile(std::string& error);
  Result dispatch(Guest& guest, uint64_t number, const uint64_t* args,
                  uint32_t parent = 0, bool try_pipe_read = false);
  int backing_fd(int guest_fd, int* host_fd_out, uint64_t* file_size_out) const;
  // Host-side exec preparation only. No guest syscall exposes this pointer.
  Vfs* vfs_for_exec();
  void close_on_exec();
  // Update the guest-visible PID after fork/posix_spawn child rebind.
  void set_pid(int guest_pid);
  void set_main_executable(const std::string& path);

 private:
  cider::upstream::bsd::GuestService core_;
};
}  // namespace cider::unrosetta2::bsd
