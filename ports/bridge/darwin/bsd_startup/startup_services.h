// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup): narrow callback services.
//
// The D3 BSD/netadata syscalls never build host paths or open host files on
// their own. Guest path resolution and canonical rootfs confinement are
// delegated to NarrowPathCallbacks (bound by the integrator to B5's Rootfs /
// canonicalize checks). File metadata operations reuse B5's FileCallbacks and
// ProcessCallbacks; the few POSIX primitives B5 does not expose (access,
// readlink, statfs, directory entry count, entropy) are also narrow callbacks
// with safe POSIX defaults that only receive already-confined host paths.

#pragma once

#include <cstddef>
#include <cstdint>

#include "api/trap.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/host_services.h"

namespace cider::bridge::darwin::startup {

// Minimal statfs view for ATTR_VOL_* attributes.
struct HostStatFs {
  uint64_t block_size = 4096;
  uint64_t blocks = 0;
  uint64_t free_blocks = 0;
  uint64_t avail_blocks = 0;
  uint64_t files = 0;
  uint64_t free_files = 0;
};

// Path resolution callback contract. Implementations MUST normalize the guest
// path relative to base_guest and enforce B5's rootfs + canonical confinement
// (including symlink target confinement when follow_final is true and dangling
// symlink rejection). On success host_out receives the confined host path and
// guest_out (when guest_cap > 0) receives the normalized absolute guest path.
// Returns 0 or a positive Darwin errno.
struct NarrowPathCallbacks {
  void* context = nullptr;
  int32_t (*resolve_guest_path)(void* context, const char* base_guest,
                                const char* raw_guest, bool follow_final,
                                char* host_out, size_t host_cap,
                                char* guest_out, size_t guest_cap) = nullptr;
  // Strip the B5 host root prefix from a host path returned by FileCallbacks
  // (e.g. fd_path). Returns 0 or a positive Darwin errno.
  int32_t (*guest_path_from_host)(void* context, const char* host_path,
                                  char* guest_out, size_t guest_cap) = nullptr;
};

// Host-side filesystem primitives applied after B5 path confinement.
// All return 0 on success or a positive Darwin errno.
struct HostFsCallbacks {
  void* context = nullptr;
  int32_t (*access_host)(void* context, const char* host_path,
                         int32_t darwin_mode) = nullptr;
  int32_t (*readlink_host)(void* context, const char* host_path, char* out,
                           size_t cap, size_t* out_len) = nullptr;
  int32_t (*statfs_host)(void* context, const char* host_path,
                         HostStatFs* out) = nullptr;
  int32_t (*dir_entry_count)(void* context, const char* host_path,
                             uint32_t* out) = nullptr;
  int32_t (*fill_entropy)(void* context, uint8_t* out, size_t len) = nullptr;
};

// Process identity details not present in B5's ProcessCallbacks.
struct ProcStartupInfo {
  void* context = nullptr;
  // Write the guest executable path (NUL-terminated) into out. Returns 0 or a
  // positive Darwin errno. When null the path is treated as "/".
  int32_t (*executable_path)(void* context, char* out, size_t cap) = nullptr;
  // Optional process group override. When null BsdStartup/Shell use PID as PGID.
  int32_t (*getpgrp)(void* context) = nullptr;
  uint32_t platform = 1;  // PLATFORM_MACOS
  uint64_t virtual_size = uint64_t{1} << 32;
  uint64_t resident_size = uint64_t{64} << 20;
  uint64_t start_time_sec = 0;
  uint64_t start_time_usec = 0;
};

// nocancel forwarding: the integrator maps the *_nocancel number to its B5
// counterpart, clones the TrapRequest with the mapped call number and calls
// DarwinBridge::dispatch (so FD, flags, rootfs and error semantics are exactly
// B5's).
struct ForwardBsdCallbacks {
  void* context = nullptr;
  bool (*forward)(void* context, uint32_t mapped_call_number,
                  const api::TrapRequest& request,
                  api::TrapResult& out) = nullptr;
};

// Optional inode -> guest path lookup for fsgetpath; the bridge keeps a
// bounded in-process cache populated by getattrlist/fgetattrlist and falls
// back to this callback for loader/cache-known paths.
struct FsgetpathCallbacks {
  void* context = nullptr;
  int32_t (*lookup)(void* context, int32_t fsid0, uint64_t objid,
                    char* guest_out, size_t guest_cap) = nullptr;
};

struct StartupServices {
  NarrowPathCallbacks path{};
  HostFsCallbacks host_fs{};
  FileCallbacks file{};
  ProcessCallbacks process{};
  ProcStartupInfo proc{};
  ForwardBsdCallbacks forward{};
  FsgetpathCallbacks fsgetpath{};
};

// POSIX implementations for HostFsCallbacks. Callers may use them as defaults
// or override individual callbacks.
HostFsCallbacks posix_host_fs_callbacks() noexcept;

// Fill null HostFsCallbacks / FileCallbacks / ProcessCallbacks fields with
// POSIX defaults (mirroring DarwinBridge's constructor).
void fill_missing_defaults(StartupServices& services) noexcept;

}  // namespace cider::bridge::darwin::startup
