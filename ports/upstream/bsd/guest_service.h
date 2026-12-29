// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory.h"
#include "vfs_types.h"

#include <cstdint>
#include <memory>
#include <string>

namespace cider::upstream::bsd {

// Snapshot of another guest process for cross-PID proc_info queries. The
// host owns the lookup; guest arguments can never supply it. A multi-process
// profile (such as unrosetta2) populates this from its shared process table;
// an isolated single-process profile leaves lookup_process null, so any
// non-self PID is ESRCH exactly as before.
struct GuestProcessInfo {
  int32_t ppid = 0;
  int64_t start_sec = 0;
  int32_t start_usec = 0;
  uint32_t ruid = 0;
  uint32_t euid = 0;
  uint32_t svuid = 0;
  uint32_t rgid = 0;
  uint32_t egid = 0;
  uint32_t svgid = 0;
  uint64_t coalition_resource = 1;
  uint64_t coalition_jetsam = 2;
  char executable[1024] = {};
};

using GuestProcessLookup = bool (*)(const void*, int32_t pid, GuestProcessInfo& out);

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
  // Optional cross-PID process lookup for a multi-process guest profile.
  // Called only for a PIDINFO request naming a PID other than self; false
  // means ESRCH. Never consulted for single-process self queries.
  const void* process_context = nullptr;
  GuestProcessLookup lookup_process = nullptr;
  // Only callers that can park a guest thread may opt in. Blocking scalar
  // pipe reads then return EAGAIN internally until the read can complete.
  bool try_pipe_read = false;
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
