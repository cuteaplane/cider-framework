// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: callback interfaces for the Darwin bridge.
//
// The bridge core never performs host syscalls directly (except optional
// process/clock fallbacks when a callback is left null). Each service family
// is a small C callback table with an opaque context so tests and runners can
// substitute virtual filesystems, credential models, TSD/GS updates, Mach
// port allocation and clocks without coupling to a particular runner.

#pragma once

#include <cstddef>
#include <cstdint>

#include "bridge/darwin/darwin_abi.h"

namespace cider::bridge::darwin {

// ---------------------------------------------------------------------------
// Process identity and credentials.
// ---------------------------------------------------------------------------
struct ProcessCallbacks {
  void* context = nullptr;
  int32_t (*getpid)(void* context) = nullptr;
  int32_t (*getppid)(void* context) = nullptr;
  uint32_t (*getuid)(void* context) = nullptr;
  uint32_t (*geteuid)(void* context) = nullptr;
  uint32_t (*getgid)(void* context) = nullptr;
  uint32_t (*getegid)(void* context) = nullptr;
  int (*issetugid)(void* context) = nullptr;
};

// ---------------------------------------------------------------------------
// File operations.
//
// All callbacks speak Linux host conventions:
//   - open() receives Linux open flags (translated by the bridge) and returns
//     a host descriptor or -1 with errno set.
//   - read/write/pread/lseek return the host byte count/offset or -1 with
//     errno set.
//   - fstat/stat/lstat fill HostStat and return 0, or -1 with errno set.
//   - fcntl() receives an already translated Linux fcntl command/argument.
//   - ioctl() receives the raw Darwin request and a host-side argument buffer
//     of arg_len bytes (the bridge copies to/from guest memory).
//   - fd_path() writes the host path of an open fd (for openat relative paths
//     and F_GETPATH); it returns 0 or -1 with errno set.
// ---------------------------------------------------------------------------
struct FileCallbacks {
  void* context = nullptr;
  int (*open)(void* context, const char* host_path, int32_t linux_flags,
              int32_t mode) = nullptr;
  int (*close)(void* context, int fd) = nullptr;
  int64_t (*read)(void* context, int fd, void* host_buf, uint64_t length) = nullptr;
  int64_t (*write)(void* context, int fd, const void* host_buf,
                   uint64_t length) = nullptr;
  int64_t (*pread)(void* context, int fd, void* host_buf, uint64_t length,
                   int64_t offset) = nullptr;
  int64_t (*lseek)(void* context, int fd, int64_t offset,
                   int32_t whence) = nullptr;
  int (*fstat)(void* context, int fd, HostStat* out) = nullptr;
  int (*stat)(void* context, const char* host_path, HostStat* out) = nullptr;
  int (*lstat)(void* context, const char* host_path, HostStat* out) = nullptr;
  int (*fcntl)(void* context, int fd, int32_t linux_cmd, int64_t arg) = nullptr;
  int (*ioctl)(void* context, int fd, uint64_t darwin_request, void* host_arg,
               size_t arg_len) = nullptr;
  int (*fd_path)(void* context, int fd, char* host_path_out, size_t cap) = nullptr;
  // Optional host path confinement helper: resolves an existing path (or its
  // parent when the final component is absent or follow_final is false) to a
  // canonical absolute host path. The bridge verifies the result stays under
  // the configured root before calling open/stat.
  int (*canonicalize)(void* context, const char* host_path, bool follow_final,
                      char* resolved_out, size_t cap) = nullptr;
};

// ---------------------------------------------------------------------------
// Thread-local TSD (%gs) update for machdep thread_fast_set_cthread_self.
// set_tsd returns true on success, false if the backend rejected the update.
// ---------------------------------------------------------------------------
struct ThreadCallbacks {
  void* context = nullptr;
  bool (*set_tsd)(void* context, uint64_t tsd_base) = nullptr;
  uint64_t (*get_tsd)(void* context) = nullptr;
};

// ---------------------------------------------------------------------------
// Minimal Mach port allocation. A null callback selects the bridge's internal
// monotonic port-name allocator (nonzero names starting at 0x100).
// ---------------------------------------------------------------------------
struct MachCallbacks {
  void* context = nullptr;
  uint32_t (*reply_port)(void* context) = nullptr;
  uint32_t (*thread_self_port)(void* context) = nullptr;
  uint32_t (*task_self_port)(void* context) = nullptr;
  uint32_t (*host_self_port)(void* context) = nullptr;
};

// ---------------------------------------------------------------------------
// Clock and timebase for mach_timebase_info / mach_absolute_time stubs.
// tick = monotonic_ns * timebase_denom / timebase_numer.
// absolute_time_ticks, when set, overrides the monotonic_ns conversion.
// ---------------------------------------------------------------------------
struct ClockCallbacks {
  void* context = nullptr;
  uint64_t (*monotonic_ns)(void* context) = nullptr;
  uint64_t (*absolute_time_ticks)(void* context) = nullptr;
  uint32_t timebase_numer = kDefaultTimebaseNumer;
  uint32_t timebase_denom = kDefaultTimebaseDenom;
};

// ---------------------------------------------------------------------------
// Optional sysctl value provider. Return 0 when handled (writing up to cap
// bytes into out and storing the full required byte size in *out_size),
// return 1 when not handled (the bridge falls back to its builtin table), or
// return a negative value for an explicit Darwin errno failure.
// ---------------------------------------------------------------------------
struct SysctlCallbacks {
  void* context = nullptr;
  int (*lookup)(void* context, const int32_t* mib, uint32_t mib_len, void* out,
                uint64_t cap, uint64_t* out_size) = nullptr;
};

// Ready-made POSIX/Linux host callback implementations (no context needed).
// File paths passed to these callbacks are already rootfs-mapped by the
// bridge, so the callbacks operate on real host descriptors/files directly.
struct PosixHostCallbacks {
  static ProcessCallbacks process() noexcept;
  static FileCallbacks file() noexcept;
  static ClockCallbacks clock() noexcept;
};

}  // namespace cider::bridge::darwin
