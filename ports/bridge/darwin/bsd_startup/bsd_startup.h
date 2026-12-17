// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup): Darwin startup BSD syscall layer.
//
// Owns the BSD-class calls needed before and during dyld + basic CLI startup:
//   shared_region_check_np(294), sysctlbyname(274), *_nocancel forwarding
//   (396-399, 406, 412, 414), proc_info(336), access(33), readlink(58),
//   getattrlist(220), fgetattrlist(228), fsgetpath(427), getentropy(500),
//   csrctl(483).
//
// All path-based calls resolve guest paths and enforce rootfs confinement
// exclusively through NarrowPathCallbacks (bound to B5). No host path is built
// locally and no sandbox check is duplicated here.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "api/trap.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/bsd_startup/startup_abi.h"
#include "bridge/darwin/bsd_startup/startup_common.h"
#include "bridge/darwin/bsd_startup/startup_services.h"

namespace cider::bridge::darwin::startup {

class BsdStartup {
 public:
  static constexpr size_t kInodeCacheCapacity = 1024;

  explicit BsdStartup(GuestMemoryView memory,
                      StartupServices services = {}) noexcept;

  BsdStartup(const BsdStartup&) = delete;
  BsdStartup& operator=(const BsdStartup&) = delete;

  // Dispatch a BSD-class trap request. handled == false means the call number
  // is outside D3's ownership and must be routed to B5/D4.
  StartupDispatchResult dispatch(const api::TrapRequest& request) noexcept;

  // Cache readiness consumed by shared_region_check_np(294). Only ready with
  // a nonzero base address reports success.
  void configure_shared_region(bool ready, uint64_t base) noexcept;
  void set_shared_region_base(uint64_t base) noexcept;
  void set_shared_region_ready(bool ready) noexcept;
  bool shared_region_ready() const noexcept {
    return cache_ready_ && cache_base_ != 0;
  }
  uint64_t shared_region_base() const noexcept { return cache_base_; }

  // Guest current working directory for relative path resolution (synced by
  // the shell module / integrator when chdir succeeds).
  bool set_guest_cwd(const char* guest_cwd) noexcept;
  const char* guest_cwd() const noexcept { return guest_cwd_; }

  // Inode path cache used by fsgetpath (also seedable by the integrator).
  void record_inode_path(int32_t fsid0, uint64_t ino,
                         const char* guest_path) noexcept;
  bool lookup_inode_path(int32_t fsid0, uint64_t ino, char* guest_out,
                         size_t guest_cap) const noexcept;
  void clear_inode_paths() noexcept;

 private:
  struct InodeCacheEntry {
    int32_t fsid0 = 0;
    uint64_t ino = 0;
    char guest_path[kDarwinPathMax] = {};
    bool used = false;
  };

  StartupDispatchResult dispatch_nocancel(
      const api::TrapRequest& request, uint32_t mapped_call) noexcept;
  StartupDispatchResult bsd_shared_region_check_np(
      const api::TrapRequest& request) noexcept;
  StartupDispatchResult bsd_sysctlbyname(
      const api::TrapRequest& request) noexcept;
  StartupDispatchResult bsd_proc_info(const api::TrapRequest& request) noexcept;
  StartupDispatchResult bsd_access(const api::TrapRequest& request) noexcept;
  StartupDispatchResult bsd_readlink(const api::TrapRequest& request) noexcept;
  StartupDispatchResult bsd_getattrlist(const api::TrapRequest& request,
                                        bool from_fd) noexcept;
  StartupDispatchResult bsd_fsgetpath(const api::TrapRequest& request) noexcept;
  StartupDispatchResult bsd_getentropy(const api::TrapRequest& request) noexcept;
  StartupDispatchResult bsd_csrctl(const api::TrapRequest& request) noexcept;

  int32_t resolve_guest_path(const char* raw_guest, const char* base_guest,
                             bool follow_final, char* host_out,
                             size_t host_cap, char* guest_out,
                             size_t guest_cap) noexcept;
  int32_t resolve_cwd_path(const char* raw_guest, bool follow_final,
                           char* host_out, size_t host_cap, char* guest_out,
                           size_t guest_cap) noexcept;
  bool verify_live_inode(const char* guest_path, int32_t fsid0,
                         uint64_t ino) noexcept;
  void get_executable_path(char* out, size_t cap) const noexcept;
  int32_t get_proc_pgid() const noexcept;
  int32_t guest_dev_from_host_stat(const HostStat& host) const noexcept;
  bool lookup_parent_inode(const char* guest_path, uint64_t* out_ino) noexcept;

  GuestMemoryView memory_{};
  StartupServices services_{};
  bool cache_ready_ = false;
  uint64_t cache_base_ = 0;
  char guest_cwd_[kDarwinPathMax] = "/";
  std::array<InodeCacheEntry, kInodeCacheCapacity> inode_cache_{};
  size_t next_inode_slot_ = 0;
};

}  // namespace cider::bridge::darwin::startup
