// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup): POSIX default narrow callbacks.

#include "bridge/darwin/bsd_startup/startup_services.h"

#include <dirent.h>
#include <sys/random.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "bridge/darwin/bsd_startup/startup_common.h"

namespace cider::bridge::darwin::startup {
namespace {

int32_t posix_access_host(void*, const char* host_path,
                          int32_t darwin_mode) noexcept {
  if (host_path == nullptr) {
    return kDarwinEFAULT;
  }
  errno = 0;
  if (::access(host_path, static_cast<int>(darwin_mode & 0x7)) != 0) {
    return darwin_errno_from_host_errno(errno);
  }
  return 0;
}

int32_t posix_readlink_host(void*, const char* host_path, char* out,
                            size_t cap, size_t* out_len) noexcept {
  if (host_path == nullptr || out == nullptr || out_len == nullptr) {
    return kDarwinEFAULT;
  }
  if (cap == 0) {
    return kDarwinEINVAL;
  }
  errno = 0;
  const ssize_t n = ::readlink(host_path, out, cap);
  if (n < 0) {
    return darwin_errno_from_host_errno(errno);
  }
  *out_len = static_cast<size_t>(n);
  return 0;
}

int32_t posix_statfs_host(void*, const char* host_path,
                          HostStatFs* out) noexcept {
  if (host_path == nullptr || out == nullptr) {
    return kDarwinEFAULT;
  }
  struct statfs st {};
  errno = 0;
  if (::statfs(host_path, &st) != 0) {
    return darwin_errno_from_host_errno(errno);
  }
  out->block_size =
      st.f_bsize > 0 ? static_cast<uint64_t>(st.f_bsize) : 4096ull;
  out->blocks = static_cast<uint64_t>(st.f_blocks);
  out->free_blocks = static_cast<uint64_t>(st.f_bfree);
  out->avail_blocks = static_cast<uint64_t>(st.f_bavail);
  out->files = static_cast<uint64_t>(st.f_files);
  out->free_files = static_cast<uint64_t>(st.f_ffree);
  return 0;
}

int32_t posix_dir_entry_count(void*, const char* host_path,
                              uint32_t* out) noexcept {
  if (host_path == nullptr || out == nullptr) {
    return kDarwinEFAULT;
  }
  DIR* dir = ::opendir(host_path);
  if (dir == nullptr) {
    return darwin_errno_from_host_errno(errno);
  }
  uint32_t count = 0;
  while (dirent* entry = ::readdir(dir)) {
    if (std::strcmp(entry->d_name, ".") == 0 ||
        std::strcmp(entry->d_name, "..") == 0) {
      continue;
    }
    ++count;
  }
  ::closedir(dir);
  *out = count;
  return 0;
}

int32_t posix_fill_entropy(void*, uint8_t* out, size_t len) noexcept {
  if (len == 0) {
    return 0;
  }
  if (out == nullptr) {
    return kDarwinEFAULT;
  }
  size_t done = 0;
  while (done < len) {
    errno = 0;
    const ssize_t n = ::getrandom(out + done, len - done, 0);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return darwin_errno_from_host_errno(errno);
    }
    if (n == 0) {
      return kDarwinEIO;
    }
    done += static_cast<size_t>(n);
  }
  return 0;
}

}  // namespace

HostFsCallbacks posix_host_fs_callbacks() noexcept {
  HostFsCallbacks callbacks{};
  callbacks.access_host = &posix_access_host;
  callbacks.readlink_host = &posix_readlink_host;
  callbacks.statfs_host = &posix_statfs_host;
  callbacks.dir_entry_count = &posix_dir_entry_count;
  callbacks.fill_entropy = &posix_fill_entropy;
  return callbacks;
}

void fill_missing_defaults(StartupServices& services) noexcept {
  const HostFsCallbacks hdef = posix_host_fs_callbacks();
  if (services.host_fs.access_host == nullptr) {
    services.host_fs.access_host = hdef.access_host;
  }
  if (services.host_fs.readlink_host == nullptr) {
    services.host_fs.readlink_host = hdef.readlink_host;
  }
  if (services.host_fs.statfs_host == nullptr) {
    services.host_fs.statfs_host = hdef.statfs_host;
  }
  if (services.host_fs.dir_entry_count == nullptr) {
    services.host_fs.dir_entry_count = hdef.dir_entry_count;
  }
  if (services.host_fs.fill_entropy == nullptr) {
    services.host_fs.fill_entropy = hdef.fill_entropy;
  }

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

}  // namespace cider::bridge::darwin::startup
