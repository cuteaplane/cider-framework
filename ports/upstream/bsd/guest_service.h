// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory.h"
#include "vfs_types.h"

#include <cstdint>
#include <memory>
#include <string>

namespace cider::upstream::bsd {

// Host-owned context for a stopped or serialized guest boundary. The caller
// grants access only to its own validated guest memory; every returned span
// must remain valid and protected until dispatch ends, including any host I/O.
// No guest argument can supply either callback, pointer or span provider.
// Native ikernel's direct-FD/CoW/process model is not this guest profile; its
// live memory cannot be adapted by trusting a transient mapping snapshot.
struct GuestBsdContext {
  api::GuestMemoryView memory{};
  const void* execution_context = nullptr;
  // Return false for the existing profile's unregistered thread (guest PID
  // fallback). A missing provider is ENOSYS, never a host TID fallback.
  bool (*thread_id)(const void*, uint64_t&) = nullptr;
  // Guest-specific absolute ticks; never infer a host clock/timebase here.
  uint64_t (*absolute_ticks)(const void*) = nullptr;
  uint32_t parent_pid = 0;  // Guest process table only, never the host parent.
};

// Ordinary BSD service for the isolated, single-process guest profile.
// Its VFS, syscall numbers, process identity and memory capabilities are
// independent from CPU execution. Native ikernel is not automatically routed
// here: permissions, multi-process state, host descriptor identity, and
// live CoW lifetime differ and require their own explicit adapter.
class GuestService {
 public:
  GuestService();
  ~GuestService();
  GuestService(const GuestService&) = delete;
  GuestService& operator=(const GuestService&) = delete;

  // root_fd is borrowed; AT_FDCWD selects stdio-only legacy mode.
  bool init(int root_fd, int guest_pid, std::string& error);
  bool enable_writable_tmp(int empty_private_dir_fd, std::string& error);
  bool enable_writable_root(std::string& error);
  bool enable_launchd_profile(std::string& error);
  bool enable_sandbox_profile(std::string& error);
  Result dispatch(const GuestBsdContext& context, uint64_t number, const uint64_t* args);
  int backing_fd(int guest_fd, int* host_fd_out, uint64_t* file_size_out) const;
  Vfs* vfs_for_exec();
  void close_on_exec();
  // Update the guest-visible PID after fork/posix_spawn without replacing the
  // guest-scoped VFS or its descriptors.
  void set_pid(int guest_pid);
  // Record the main executable's code-signature identity after exec/spawn so
  // F_CHECK_LV evaluates the real caller image rather than a synthetic state.
  void set_main_executable(const std::string& path);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace cider::upstream::bsd
