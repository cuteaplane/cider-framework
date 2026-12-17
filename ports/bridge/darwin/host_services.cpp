// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: default POSIX/Linux host callbacks.

#include "bridge/darwin/host_services.h"

#include <fcntl.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <limits.h>
#include <limits>
#include <cstdlib>

namespace cider::bridge::darwin {

namespace {

void host_stat_from_posix(const struct ::stat& st, HostStat& out) noexcept {
  out = HostStat{};
  out.dev = static_cast<uint64_t>(st.st_dev);
  out.ino = static_cast<uint64_t>(st.st_ino);
  out.mode = static_cast<uint32_t>(st.st_mode);
  out.nlink = static_cast<uint32_t>(st.st_nlink);
  out.uid = static_cast<uint32_t>(st.st_uid);
  out.gid = static_cast<uint32_t>(st.st_gid);
  out.rdev = static_cast<uint64_t>(st.st_rdev);
  out.size = static_cast<int64_t>(st.st_size);
  out.blocks = static_cast<int64_t>(st.st_blocks);
  out.blksize = static_cast<int32_t>(st.st_blksize);
  out.atime_sec = static_cast<int64_t>(st.st_atim.tv_sec);
  out.atime_nsec = static_cast<int64_t>(st.st_atim.tv_nsec);
  out.mtime_sec = static_cast<int64_t>(st.st_mtim.tv_sec);
  out.mtime_nsec = static_cast<int64_t>(st.st_mtim.tv_nsec);
  out.ctime_sec = static_cast<int64_t>(st.st_ctim.tv_sec);
  out.ctime_nsec = static_cast<int64_t>(st.st_ctim.tv_nsec);
  out.has_birthtime = false;
}

int posix_open_cb(void*, const char* host_path, int32_t linux_flags,
                  int32_t mode) noexcept {
  return ::open(host_path, linux_flags, static_cast<mode_t>(mode));
}

int posix_close_cb(void*, int fd) noexcept { return ::close(fd); }

int64_t posix_read_cb(void*, int fd, void* host_buf,
                      uint64_t length) noexcept {
  if (length > static_cast<uint64_t>(std::numeric_limits<ssize_t>::max())) {
    errno = EINVAL;
    return -1;
  }
  return static_cast<int64_t>(::read(fd, host_buf, static_cast<size_t>(length)));
}

int64_t posix_write_cb(void*, int fd, const void* host_buf,
                       uint64_t length) noexcept {
  if (length > static_cast<uint64_t>(std::numeric_limits<ssize_t>::max())) {
    errno = EINVAL;
    return -1;
  }
  return static_cast<int64_t>(::write(fd, host_buf, static_cast<size_t>(length)));
}

int64_t posix_pread_cb(void*, int fd, void* host_buf, uint64_t length,
                       int64_t offset) noexcept {
  if (length > static_cast<uint64_t>(std::numeric_limits<ssize_t>::max())) {
    errno = EINVAL;
    return -1;
  }
  return static_cast<int64_t>(
      ::pread(fd, host_buf, static_cast<size_t>(length),
              static_cast<off_t>(offset)));
}

int64_t posix_lseek_cb(void*, int fd, int64_t offset,
                       int32_t whence) noexcept {
  return static_cast<int64_t>(
      ::lseek(fd, static_cast<off_t>(offset), static_cast<int>(whence)));
}

int posix_fstat_cb(void*, int fd, HostStat* out) noexcept {
  if (out == nullptr) {
    errno = EINVAL;
    return -1;
  }
  struct ::stat st {};
  if (::fstat(fd, &st) != 0) {
    return -1;
  }
  host_stat_from_posix(st, *out);
  return 0;
}

int posix_stat_cb(void*, const char* host_path, HostStat* out) noexcept {
  if (out == nullptr) {
    errno = EINVAL;
    return -1;
  }
  struct ::stat st {};
  if (::stat(host_path, &st) != 0) {
    return -1;
  }
  host_stat_from_posix(st, *out);
  return 0;
}

int posix_lstat_cb(void*, const char* host_path, HostStat* out) noexcept {
  if (out == nullptr) {
    errno = EINVAL;
    return -1;
  }
  struct ::stat st {};
  if (::lstat(host_path, &st) != 0) {
    return -1;
  }
  host_stat_from_posix(st, *out);
  return 0;
}

int posix_fcntl_cb(void*, int fd, int32_t linux_cmd, int64_t arg) noexcept {
  switch (linux_cmd) {
#ifdef F_DUPFD
    case F_DUPFD:
#endif
#ifdef F_GETFD
    case F_GETFD:
#endif
#ifdef F_SETFD
    case F_SETFD:
#endif
#ifdef F_GETFL
    case F_GETFL:
#endif
#ifdef F_SETFL
    case F_SETFL:
#endif
#ifdef F_GETOWN
    case F_GETOWN:
#endif
#ifdef F_SETOWN
    case F_SETOWN:
#endif
#ifdef F_DUPFD_CLOEXEC
    case F_DUPFD_CLOEXEC:
#endif
      return ::fcntl(fd, linux_cmd, static_cast<int>(arg));
    default:
      errno = EINVAL;
      return -1;
  }
}

int posix_ioctl_cb(void*, int fd, uint64_t darwin_request, void* host_arg,
                   size_t arg_len) noexcept {
  switch (darwin_request) {
    case kDarwinIoctlTioCgwinsz:
      if (arg_len < 8) {
        errno = EINVAL;
        return -1;
      }
      return ::ioctl(fd, TIOCGWINSZ, host_arg) < 0 ? -1 : 0;
    case kDarwinIoctlTioCswinsz:
      if (arg_len < 8) {
        errno = EINVAL;
        return -1;
      }
      return ::ioctl(fd, TIOCSWINSZ, host_arg) < 0 ? -1 : 0;
    case kDarwinIoctlTioCgpgrp:
      if (arg_len < 4) {
        errno = EINVAL;
        return -1;
      }
      return ::ioctl(fd, TIOCGPGRP, host_arg) < 0 ? -1 : 0;
    case kDarwinIoctlTioCspgrp:
      if (arg_len < 4) {
        errno = EINVAL;
        return -1;
      }
      return ::ioctl(fd, TIOCSPGRP, host_arg) < 0 ? -1 : 0;
    case kDarwinIoctlFionread:
      if (arg_len < 4) {
        errno = EINVAL;
        return -1;
      }
      return ::ioctl(fd, FIONREAD, host_arg) < 0 ? -1 : 0;
    case kDarwinIoctlFionbio: {
      if (arg_len < 4) {
        errno = EINVAL;
        return -1;
      }
      int on = 0;
      std::memcpy(&on, host_arg, sizeof(on));
      int flags = ::fcntl(fd, F_GETFL);
      if (flags < 0) {
        return -1;
      }
      if (on != 0) {
        flags |= O_NONBLOCK;
      } else {
        flags &= ~O_NONBLOCK;
      }
      return ::fcntl(fd, F_SETFL, flags) < 0 ? -1 : 0;
    }
    case kDarwinIoctlFioclex:
      return ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ? -1 : 0;
    case kDarwinIoctlFionclex:
      return ::fcntl(fd, F_SETFD, 0) < 0 ? -1 : 0;
    default:
      errno = ENOTTY;
      return -1;
  }
}

int copy_canonical_path(const char* path, char* out, size_t cap) noexcept {
  if (path == nullptr || out == nullptr || cap < 2) {
    errno = EINVAL;
    return -1;
  }
  const size_t len = std::strlen(path);
  if (len + 1 > cap) {
    errno = ENAMETOOLONG;
    return -1;
  }
  std::memcpy(out, path, len + 1);
  return 0;
}

int posix_canonicalize_cb(void*, const char* host_path, bool follow_final,
                          char* resolved_out, size_t cap) noexcept {
  if (host_path == nullptr || resolved_out == nullptr || cap < 2) {
    errno = EINVAL;
    return -1;
  }
  char resolved[PATH_MAX] = {};
  if (follow_final) {
    if (::realpath(host_path, resolved) != nullptr) {
      return copy_canonical_path(resolved, resolved_out, cap);
    }
    if (errno != ENOENT && errno != ENOTDIR) {
      return -1;
    }
    // realpath() fails with ENOENT for a dangling symlink as well as for a
    // missing path. A dangling final symlink must not be allowed to reach
    // open(O_CREAT): following it could create the target outside the root.
    struct ::stat lst {};
    if (::lstat(host_path, &lst) == 0 && S_ISLNK(lst.st_mode)) {
      errno = EACCES;
      return -1;
    }
  }

  // Canonicalize the parent directory and keep the final component verbatim.
  const char* slash = std::strrchr(host_path, '/');
  if (slash == nullptr) {
    errno = EINVAL;
    return -1;
  }
  char parent[PATH_MAX] = {};
  if (slash == host_path) {
    parent[0] = '/';
    parent[1] = '\0';
  } else {
    const size_t plen = static_cast<size_t>(slash - host_path);
    if (plen + 1 > sizeof(parent)) {
      errno = ENAMETOOLONG;
      return -1;
    }
    std::memcpy(parent, host_path, plen);
    parent[plen] = '\0';
  }
  const char* base = slash + 1;
  char parent_real[PATH_MAX] = {};
  if (::realpath(parent, parent_real) == nullptr) {
    return -1;
  }
  const size_t prlen = std::strlen(parent_real);
  const size_t blen = std::strlen(base);
  const bool parent_is_root = (prlen == 1 && parent_real[0] == '/');
  const size_t total = prlen + (parent_is_root ? 0 : 1) + blen;
  if (total + 1 > sizeof(resolved)) {
    errno = ENAMETOOLONG;
    return -1;
  }
  std::memcpy(resolved, parent_real, prlen);
  size_t offset = prlen;
  if (!parent_is_root) {
    resolved[offset++] = '/';
  }
  std::memcpy(resolved + offset, base, blen);
  resolved[offset + blen] = '\0';
  return copy_canonical_path(resolved, resolved_out, cap);
}

int posix_fd_path_cb(void*, int fd, char* host_path_out,
                     size_t cap) noexcept {
  if (host_path_out == nullptr || cap < 2) {
    errno = EINVAL;
    return -1;
  }
  char proc[64] = {};
  const int n = std::snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
  if (n <= 0 || static_cast<size_t>(n) >= sizeof(proc)) {
    errno = EINVAL;
    return -1;
  }
  const ssize_t got = ::readlink(proc, host_path_out, cap - 1);
  if (got < 0) {
    return -1;
  }
  if (static_cast<size_t>(got) >= cap - 1) {
    errno = ENAMETOOLONG;
    return -1;
  }
  host_path_out[got] = '\0';
  return 0;
}

int32_t posix_getpid_cb(void*) noexcept { return static_cast<int32_t>(::getpid()); }
int32_t posix_getppid_cb(void*) noexcept { return static_cast<int32_t>(::getppid()); }
uint32_t posix_getuid_cb(void*) noexcept { return static_cast<uint32_t>(::getuid()); }
uint32_t posix_geteuid_cb(void*) noexcept { return static_cast<uint32_t>(::geteuid()); }
uint32_t posix_getgid_cb(void*) noexcept { return static_cast<uint32_t>(::getgid()); }
uint32_t posix_getegid_cb(void*) noexcept { return static_cast<uint32_t>(::getegid()); }

int posix_issetugid_cb(void*) noexcept {
#if defined(__linux__)
  return ::getauxval(AT_SECURE) != 0 ? 1 : 0;
#else
  return (::getuid() != ::geteuid() || ::getgid() != ::getegid()) ? 1 : 0;
#endif
}

uint64_t posix_monotonic_ns_cb(void*) noexcept {
  struct timespec ts {};
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<uint64_t>(ts.tv_nsec);
}

}  // namespace

ProcessCallbacks PosixHostCallbacks::process() noexcept {
  ProcessCallbacks callbacks{};
  callbacks.getpid = &posix_getpid_cb;
  callbacks.getppid = &posix_getppid_cb;
  callbacks.getuid = &posix_getuid_cb;
  callbacks.geteuid = &posix_geteuid_cb;
  callbacks.getgid = &posix_getgid_cb;
  callbacks.getegid = &posix_getegid_cb;
  callbacks.issetugid = &posix_issetugid_cb;
  return callbacks;
}

FileCallbacks PosixHostCallbacks::file() noexcept {
  FileCallbacks callbacks{};
  callbacks.open = &posix_open_cb;
  callbacks.close = &posix_close_cb;
  callbacks.read = &posix_read_cb;
  callbacks.write = &posix_write_cb;
  callbacks.pread = &posix_pread_cb;
  callbacks.lseek = &posix_lseek_cb;
  callbacks.fstat = &posix_fstat_cb;
  callbacks.stat = &posix_stat_cb;
  callbacks.lstat = &posix_lstat_cb;
  callbacks.fcntl = &posix_fcntl_cb;
  callbacks.ioctl = &posix_ioctl_cb;
  callbacks.fd_path = &posix_fd_path_cb;
  callbacks.canonicalize = &posix_canonicalize_cb;
  return callbacks;
}

ClockCallbacks PosixHostCallbacks::clock() noexcept {
  ClockCallbacks callbacks{};
  callbacks.monotonic_ns = &posix_monotonic_ns_cb;
  return callbacks;
}

}  // namespace cider::bridge::darwin
