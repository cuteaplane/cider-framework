// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 Linux session manager implementation.

#include "session/session.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "session/path_safety.h"

// Linux FICLONE without pulling <linux/fs.h> into a libc-only build.
#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif

namespace cider::session {

namespace {

std::string dir_name(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string::npos) {
    return ".";
  }
  if (slash == 0) {
    return "/";
  }
  return path.substr(0, slash);
}

std::string base_name(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string trim_trailing_space(std::string text) {
  while (!text.empty() &&
         (text.back() == '\n' || text.back() == '\r' || text.back() == ' ' ||
          text.back() == '\t')) {
    text.pop_back();
  }
  return text;
}

// Creates every missing component of `path` with 0700 and then requires the
// result to be a private directory owned by this user.
bool make_private_dir(const std::string& path_in, std::string& error) {
  const std::string path = strip_trailing_slashes(path_in);
  if (!is_absolute_path(path)) {
    error = "not an absolute directory: " + path_in;
    return false;
  }
  std::string current = "/";
  std::size_t pos = 1;
  while (pos <= path.size()) {
    const std::size_t end = path.find('/', pos);
    const std::string part =
        path.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    if (!part.empty() && part != ".") {
      if (part == "..") {
        error = "path has a '..' component: " + path;
        return false;
      }
      if (current.back() != '/') {
        current.push_back('/');
      }
      current += part;
      if (::mkdir(current.c_str(), kSessionDirMode) != 0 && errno != EEXIST) {
        error = "cannot create directory " + current + ": " + std::strerror(errno);
        return false;
      }
    }
    if (end == std::string::npos) {
      break;
    }
    pos = end + 1;
  }
  return check_private_dir(path, error, /*exact_mode=*/false);
}

bool random_bytes(unsigned char* buf, std::size_t len) {
  std::size_t off = 0;
  while (off < len) {
    const ssize_t n = ::getrandom(buf + off, len - off, 0);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    off += static_cast<std::size_t>(n);
  }
  if (off == len) {
    return true;
  }
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  off = 0;
  while (off < len) {
    const ssize_t n = ::read(fd, buf + off, len - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      ::close(fd);
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  ::close(fd);
  return true;
}

bool random_session_suffix(std::string& out, std::string& error) {
  unsigned char raw[8] = {};
  if (!random_bytes(raw, sizeof raw)) {
    error = std::string("cannot read random bytes: ") + std::strerror(errno);
    return false;
  }
  static constexpr char kHex[] = "0123456789abcdef";
  out.clear();
  for (unsigned char byte : raw) {
    out.push_back(kHex[byte >> 4]);
    out.push_back(kHex[byte & 0x0f]);
  }
  return true;
}

// Removes `name` below `parent_fd`. Directories are opened with O_NOFOLLOW and
// walked; symbolic links are unlinked, never followed.
bool remove_tree_at(int parent_fd, const char* name, std::string& error) {
  struct stat st {};
  if (::fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
    if (errno == ENOENT) {
      return true;
    }
    error = std::string("cannot stat ") + name + ": " + std::strerror(errno);
    return false;
  }
  if (!S_ISDIR(st.st_mode)) {
    if (::unlinkat(parent_fd, name, 0) != 0 && errno != ENOENT) {
      error = std::string("cannot remove ") + name + ": " + std::strerror(errno);
      return false;
    }
    return true;
  }
  const int fd = ::openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    error = std::string("cannot open ") + name + ": " + std::strerror(errno);
    return false;
  }
  DIR* dir = ::fdopendir(fd);
  if (dir == nullptr) {
    error = std::string("cannot read ") + name + ": " + std::strerror(errno);
    ::close(fd);
    return false;
  }
  bool ok = true;
  while (dirent* entry = ::readdir(dir)) {
    if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0) {
      continue;
    }
    if (!remove_tree_at(::dirfd(dir), entry->d_name, error)) {
      ok = false;
      break;
    }
  }
  ::closedir(dir);  // closes fd
  if (!ok) {
    return false;
  }
  if (::unlinkat(parent_fd, name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
    error = std::string("cannot remove directory ") + name + ": " + std::strerror(errno);
    return false;
  }
  return true;
}

bool remove_tree_path(const std::string& path_in, std::string& error) {
  const std::string path = strip_trailing_slashes(path_in);
  const std::string parent = dir_name(path);
  const std::string name = base_name(path);
  if (name.empty() || name == "." || name == "..") {
    error = "refusing to remove " + path;
    return false;
  }
  const int pfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (pfd < 0) {
    if (errno == ENOENT) {
      return true;
    }
    error = "cannot open " + parent + ": " + std::strerror(errno);
    return false;
  }
  const bool ok = remove_tree_at(pfd, name.c_str(), error);
  ::close(pfd);
  return ok;
}

bool process_alive(pid_t pid) {
  if (pid <= 0) {
    return false;
  }
  if (pid == ::getpid()) {
    return true;
  }
  if (::kill(pid, 0) == 0) {
    return true;
  }
  return errno == EPERM;
}

bool clone_regular_file(const std::string& src, const std::string& dst,
                        const struct stat& st, CloneStats& stats, std::string& error) {
  const int in = ::open(src.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (in < 0) {
    error = "cannot open " + src + ": " + std::strerror(errno);
    return false;
  }
  struct stat opened {};
  if (::fstat(in, &opened) != 0 || opened.st_dev != st.st_dev || opened.st_ino != st.st_ino ||
      !S_ISREG(opened.st_mode)) {
    error = "source changed while copying: " + src;
    ::close(in);
    return false;
  }
  if (st.st_size > 0) {
    struct statvfs vfs {};
    if (::statvfs(dir_name(dst).c_str(), &vfs) == 0) {
      const unsigned long long avail =
          static_cast<unsigned long long>(vfs.f_bavail) *
          static_cast<unsigned long long>(vfs.f_frsize);
      const unsigned long long needed =
          static_cast<unsigned long long>(st.st_size) + (1ull << 20);
      if (avail < needed) {
        error = "not enough free space for " + dst;
        ::close(in);
        return false;
      }
    }
  }
  const int out = ::open(dst.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                         st.st_mode & 0777);
  if (out < 0) {
    error = "cannot create " + dst + ": " + std::strerror(errno);
    ::close(in);
    return false;
  }
  bool ok = true;
  bool reflinked = false;
  if (st.st_size > 0) {
    reflinked = ::ioctl(out, FICLONE, in) == 0;
  }
  if (reflinked) {
    ++stats.reflinked;
  } else {
    if (::ftruncate(out, 0) != 0) {
      error = "cannot reset " + dst + ": " + std::strerror(errno);
      ok = false;
    }
    char buf[1 << 20];
    std::size_t copied = 0;
    while (ok) {
      const ssize_t n = ::read(in, buf, sizeof buf);
      if (n == 0) {
        break;
      }
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        error = "read failed for " + src + ": " + std::strerror(errno);
        ok = false;
        break;
      }
      ssize_t off = 0;
      while (off < n) {
        const ssize_t written =
            ::write(out, buf + off, static_cast<std::size_t>(n - off));
        if (written < 0) {
          if (errno == EINTR) {
            continue;
          }
          error = "write failed for " + dst + ": " + std::strerror(errno);
          ok = false;
          break;
        }
        off += written;
      }
      if (!ok) {
        break;
      }
      copied += static_cast<std::size_t>(n);
    }
    if (ok && st.st_size > 0 && copied != static_cast<std::size_t>(st.st_size)) {
      error = "short copy for " + dst;
      ok = false;
    }
    if (ok) {
      ++stats.copied;
    }
  }
  if (ok && ::fchmod(out, st.st_mode & 0777) != 0) {
    error = "chmod failed for " + dst + ": " + std::strerror(errno);
    ok = false;
  }
  if (ok) {
    const struct timespec times[2] = {st.st_atim, st.st_mtim};
    (void)::futimens(out, times);  // timestamps are best effort
  }
  if (::close(out) != 0 && ok) {
    error = "close failed for " + dst + ": " + std::strerror(errno);
    ok = false;
  }
  ::close(in);
  if (!ok) {
    ::unlink(dst.c_str());
  }
  return ok;
}

bool clone_tree_impl(const std::string& src, const std::string& dst, CloneStats& stats,
                     std::string& error) {
  DIR* dir = ::opendir(src.c_str());
  if (dir == nullptr) {
    error = "cannot open " + src + ": " + std::strerror(errno);
    return false;
  }
  bool ok = true;
  while (dirent* entry = ::readdir(dir)) {
    if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0) {
      continue;
    }
    const std::string src_path = src + "/" + entry->d_name;
    const std::string dst_path = dst + "/" + entry->d_name;
    struct stat st {};
    if (::lstat(src_path.c_str(), &st) != 0) {
      error = "lstat failed for " + src_path + ": " + std::strerror(errno);
      ok = false;
      break;
    }
    if (S_ISDIR(st.st_mode)) {
      if (::mkdir(dst_path.c_str(), kSessionDirMode) != 0) {
        error = "cannot create " + dst_path + ": " + std::strerror(errno);
        ok = false;
        break;
      }
      ++stats.dirs;
      if (!clone_tree_impl(src_path, dst_path, stats, error)) {
        ok = false;
        break;
      }
      (void)::chmod(dst_path.c_str(), st.st_mode & 0777);
      continue;
    }
    if (S_ISREG(st.st_mode)) {
      ++stats.files;
      if (!clone_regular_file(src_path, dst_path, st, stats, error)) {
        ok = false;
        break;
      }
      continue;
    }
    if (S_ISLNK(st.st_mode)) {
      char target[PATH_MAX] = {};
      const ssize_t n = ::readlink(src_path.c_str(), target, sizeof target - 1);
      if (n < 0) {
        error = "readlink failed for " + src_path + ": " + std::strerror(errno);
        ok = false;
        break;
      }
      target[n] = '\0';
      if (::symlink(target, dst_path.c_str()) != 0) {
        error = "symlink failed for " + dst_path + ": " + std::strerror(errno);
        ok = false;
        break;
      }
      ++stats.symlinks;
      continue;
    }
    // Device nodes, sockets and fifos are not part of a guest image copy.
    ++stats.skipped;
  }
  ::closedir(dir);
  return ok;
}

bool remove_disk_dir(const std::string& disk_in, const std::string& id, std::string& error) {
  const std::string disk = strip_trailing_slashes(disk_in);
  if (base_name(disk) != id) {
    error = "disk directory does not belong to session " + id + ": " + disk;
    return false;
  }
  struct stat st {};
  if (::lstat(disk.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      return true;
    }
    error = "cannot stat disk directory " + disk + ": " + std::strerror(errno);
    return false;
  }
  if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid()) {
    error = "refusing to remove disk directory " + disk;
    return false;
  }
  return remove_tree_path(disk, error);
}

}  // namespace

const char* status_name(Status status) noexcept {
  switch (status) {
    case Status::ok:
      return "ok";
    case Status::invalid:
      return "invalid";
    case Status::unsafe:
      return "unsafe";
    case Status::not_found:
      return "not_found";
    case Status::not_owner:
      return "not_owner";
    case Status::busy:
      return "busy";
    case Status::io_error:
      return "io_error";
  }
  return "unknown";
}

std::string default_base_dir() {
  const char* runtime = std::getenv("XDG_RUNTIME_DIR");
  if (runtime != nullptr && runtime[0] == '/') {
    return std::string(runtime) + "/cider";
  }
  if (::access("/run/user", F_OK) == 0) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "/run/user/%u/cider",
                  static_cast<unsigned>(::geteuid()));
    return buf;
  }
  char buf[64];
  std::snprintf(buf, sizeof buf, "/tmp/cider-%u", static_cast<unsigned>(::geteuid()));
  return buf;
}

std::string default_disk_base() {
  const char* state = std::getenv("XDG_STATE_HOME");
  if (state != nullptr && state[0] == '/') {
    return std::string(state) + "/cider/disk";
  }
  const char* home = std::getenv("HOME");
  if (home != nullptr && home[0] == '/') {
    return std::string(home) + "/.local/state/cider/disk";
  }
  return {};
}

void SessionLock::release() noexcept {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

Status acquire_session_lock(const std::string& session_dir_in, SessionLock& out,
                            std::string& error) {
  out = SessionLock{};
  error.clear();
  const std::string dir = strip_trailing_slashes(session_dir_in);
  if (dir.empty()) {
    error = "empty session directory";
    return Status::invalid;
  }
  const int dir_fd =
      ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (dir_fd < 0) {
    error = "cannot open session directory " + dir + ": " + std::strerror(errno);
    return errno == ENOENT ? Status::not_found : Status::io_error;
  }
  const int lock_fd = ::openat(dir_fd, ".session.lock",
                               O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  ::close(dir_fd);
  if (lock_fd < 0) {
    error = std::string("cannot open session lock: ") + std::strerror(errno);
    return Status::io_error;
  }
  if (::flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
    const int err = errno;
    ::close(lock_fd);
    if (err == EWOULDBLOCK) {
      // Another live launcher owns this session; the caller must not clear shm.
      error = "session is already held by another launcher";
      return Status::busy;
    }
    error = std::string("cannot lock session: ") + std::strerror(err);
    return Status::io_error;
  }
  // Best-effort diagnostics only: record this launcher's PID in the lock file.
  const std::string pid_text = std::to_string(static_cast<long>(::getpid())) + "\n";
  (void)::ftruncate(lock_fd, 0);
  (void)::pwrite(lock_fd, pid_text.data(), pid_text.size(), 0);
  out.fd_ = lock_fd;
  return Status::ok;
}

Status acquire_session_lock(const Session& session, SessionLock& out,
                            std::string& error) {
  return acquire_session_lock(session.layout.dir, out, error);
}

Status clone_tree(const std::string& src, const std::string& dst, CloneStats& stats,
                  std::string& error) {  stats = CloneStats{};
  error.clear();
  struct stat st {};
  if (::lstat(src.c_str(), &st) != 0) {
    error = "cannot stat source root " + src + ": " + std::strerror(errno);
    return Status::invalid;
  }
  if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
    error = "source root is not a plain directory: " + src;
    return Status::invalid;
  }
  if (::mkdir(dst.c_str(), kSessionDirMode) != 0) {
    error = "cannot create " + dst + ": " + std::strerror(errno);
    return Status::io_error;
  }
  ++stats.dirs;
  if (!clone_tree_impl(src, dst, stats, error)) {
    return Status::io_error;
  }
  (void)::chmod(dst.c_str(), st.st_mode & 0777);
  return Status::ok;
}

Status create_session(const CreateOptions& options, Session& out, std::string& error) {
  out = Session{};
  error.clear();
  const std::string base =
      options.base_dir.empty() ? default_base_dir() : strip_trailing_slashes(options.base_dir);
  if (base.empty()) {
    error = "no session base directory";
    return Status::invalid;
  }
  if (!make_private_dir(base, error)) {
    return Status::unsafe;
  }

  std::string name;
  std::string dir;
  bool created = false;
  for (int attempt = 0; attempt < 32; ++attempt) {
    std::string suffix;
    if (!random_session_suffix(suffix, error)) {
      return Status::io_error;
    }
    name = std::string(kSessionPrefix) + suffix;
    dir = base + "/" + name;
    if (::mkdir(dir.c_str(), kSessionDirMode) == 0) {
      created = true;
      break;
    }
    if (errno != EEXIST) {
      error = "cannot create session directory " + dir + ": " + std::strerror(errno);
      return Status::io_error;
    }
  }
  if (!created) {
    error = "cannot create a unique session directory below " + base;
    return Status::io_error;
  }

  auto fail = [&](Status status) {
    std::string ignored;
    (void)remove_tree_path(dir, ignored);
    return status;
  };

  if (!check_session_dir(dir, error)) {
    return fail(Status::unsafe);
  }

  Session session;
  session.id = name;
  session.layout.dir = dir;
  session.layout.root = dir + "/root";
  session.layout.shm = dir + "/.ikernel-shm";
  session.layout.logs = dir + "/logs";
  session.layout.sockets = dir + "/sockets";
  session.owner = ::geteuid();
  session.owner_pid = ::getpid();

  const std::string subdirs[] = {session.layout.shm, session.layout.logs,
                                 session.layout.sockets};
  for (const std::string& sub : subdirs) {
    if (::mkdir(sub.c_str(), kSessionDirMode) != 0) {
      error = "cannot create " + sub + ": " + std::strerror(errno);
      return fail(Status::io_error);
    }
  }
  // An empty source root still gets a root directory; clone_tree creates the
  // copy root itself when a source root is supplied.
  if (options.source_root.empty() &&
      ::mkdir(session.layout.root.c_str(), kSessionDirMode) != 0) {
    error = "cannot create " + session.layout.root + ": " + std::strerror(errno);
    return fail(Status::io_error);
  }

  const int dir_fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (dir_fd < 0) {
    error = "cannot open " + dir + ": " + std::strerror(errno);
    return fail(Status::io_error);
  }
  auto write_meta = [&](const std::string& rel, const std::string& data) {
    return write_file_at(dir_fd, rel, data, 0600, error);
  };
  bool meta_ok = write_meta("owner.pid", std::to_string(::getpid()) + "\n");
  if (meta_ok && !options.label.empty()) {
    meta_ok = write_meta("label", options.label + "\n");
  }

  const std::string disk_base =
      options.disk_base.empty() ? default_disk_base() : strip_trailing_slashes(options.disk_base);
  if (meta_ok && !disk_base.empty()) {
    if (make_private_dir(disk_base, error)) {
      const std::string disk = disk_base + "/" + name;
      if (::mkdir(disk.c_str(), kSessionDirMode) == 0) {
        session.layout.disk = disk;
        meta_ok = write_meta("disk.path", disk + "\n");
      } else if (errno != EEXIST) {
        error = "cannot create disk directory " + disk + ": " + std::strerror(errno);
        meta_ok = false;
      } else {
        error = "disk directory already exists: " + disk;
        meta_ok = false;
      }
    } else {
      meta_ok = false;
    }
  }
  ::close(dir_fd);
  if (!meta_ok) {
    return fail(Status::io_error);
  }

  if (!options.source_root.empty()) {
    CloneStats stats;
    if (clone_tree(options.source_root, session.layout.root, stats, error) != Status::ok) {
      return fail(Status::io_error);
    }
  }

  out = session;
  return Status::ok;
}

Status open_session(const std::string& dir_in, Session& out, std::string& error) {
  out = Session{};
  error.clear();
  const std::string dir = strip_trailing_slashes(dir_in);
  if (dir.empty()) {
    error = "empty session directory";
    return Status::invalid;
  }
  struct stat st {};
  if (::lstat(dir.c_str(), &st) != 0) {
    error = "cannot stat session directory " + dir + ": " + std::strerror(errno);
    return errno == ENOENT ? Status::not_found : Status::io_error;
  }
  if (st.st_uid != ::geteuid()) {
    error = "session directory is not owned by this user: " + dir;
    return Status::not_owner;
  }
  if (!check_session_dir(dir, error)) {
    return Status::unsafe;
  }

  Session session;
  session.id = base_name(dir);
  session.owner = st.st_uid;
  session.layout.dir = dir;
  session.layout.root = dir + "/root";
  session.layout.shm = dir + "/.ikernel-shm";
  session.layout.logs = dir + "/logs";
  session.layout.sockets = dir + "/sockets";

  const std::string required[] = {session.layout.root, session.layout.logs,
                                  session.layout.sockets};
  for (const std::string& sub : required) {
    struct stat sst {};
    if (::lstat(sub.c_str(), &sst) != 0) {
      error = "session is missing " + sub + ": " + std::strerror(errno);
      return Status::invalid;
    }
    if (S_ISLNK(sst.st_mode) || !S_ISDIR(sst.st_mode) || sst.st_uid != ::geteuid()) {
      error = "session entry is not a plain directory owned by this user: " + sub;
      return Status::unsafe;
    }
  }

  std::string pid_text;
  if (read_file(dir + "/owner.pid", pid_text)) {
    session.owner_pid =
        static_cast<pid_t>(std::strtol(pid_text.c_str(), nullptr, 10));
  }
  std::string disk;
  if (read_file(dir + "/disk.path", disk)) {
    session.layout.disk = strip_trailing_slashes(trim_trailing_space(disk));
  }
  out = session;
  return Status::ok;
}

Status destroy_session(const Session& session, std::string& error) {
  Session checked;
  const Status status = open_session(session.layout.dir, checked, error);
  if (status != Status::ok) {
    return status;
  }
  if (!checked.layout.disk.empty()) {
    if (!remove_disk_dir(checked.layout.disk, checked.id, error)) {
      return Status::unsafe;
    }
  }
  const std::string parent = dir_name(checked.layout.dir);
  const std::string name = base_name(checked.layout.dir);
  const int pfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (pfd < 0) {
    error = "cannot open " + parent + ": " + std::strerror(errno);
    return Status::io_error;
  }
  const bool ok = remove_tree_at(pfd, name.c_str(), error);
  ::close(pfd);
  return ok ? Status::ok : Status::io_error;
}

Status cleanup_owned_sessions(const std::string& base_in, std::size_t& removed,
                              std::string& error) {
  removed = 0;
  error.clear();
  const std::string base = strip_trailing_slashes(base_in);
  if (!check_private_dir(base, error, /*exact_mode=*/false)) {
    return Status::unsafe;
  }
  const int base_fd = ::open(base.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (base_fd < 0) {
    error = "cannot open " + base + ": " + std::strerror(errno);
    return Status::io_error;
  }
  DIR* dir = ::fdopendir(base_fd);
  if (dir == nullptr) {
    error = "cannot read " + base + ": " + std::strerror(errno);
    ::close(base_fd);
    return Status::io_error;
  }
  bool ok = true;
  while (dirent* entry = ::readdir(dir)) {
    const std::string name(entry->d_name);
    if (name.rfind(kSessionPrefix, 0) != 0) {
      continue;
    }
    struct stat st {};
    if (::fstatat(::dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      continue;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid()) {
      continue;
    }
    Session session;
    std::string session_error;
    if (open_session(base + "/" + name, session, session_error) != Status::ok) {
      // Never remove a directory that cannot be verified as one of our sessions.
      continue;
    }
    if (process_alive(session.owner_pid)) {
      continue;
    }
    std::string remove_error;
    if (destroy_session(session, remove_error) == Status::ok) {
      ++removed;
    } else {
      error = remove_error;
      ok = false;
    }
  }
  ::closedir(dir);
  return ok ? Status::ok : Status::io_error;
}

Status write_session_file(const Session& session, const std::string& rel,
                          const std::string& data, mode_t mode, std::string& error) {
  error.clear();
  if (session.layout.dir.empty()) {
    error = "session has no directory";
    return Status::invalid;
  }
  const int fd =
      ::open(session.layout.dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    error = "cannot open session directory " + session.layout.dir + ": " +
            std::strerror(errno);
    return Status::io_error;
  }
  const bool ok = write_file_at(fd, rel, data, mode, error);
  ::close(fd);
  return ok ? Status::ok : Status::unsafe;
}

Status resolve_device_links(const Session& session, const std::string* panel_socket,
                            const std::string* audio_socket, DeviceLinks& out,
                            std::string& error) {
  out = DeviceLinks{};
  error.clear();
  if (panel_socket == nullptr && audio_socket == nullptr) {
    return Status::ok;  // no device links at all: TCP and Unix listeners stay off
  }
  if (session.layout.dir.empty()) {
    error = "device sockets require a session directory";
    return Status::invalid;
  }
  if (panel_socket != nullptr) {
    if (!validate_socket_path(session.layout.dir, *panel_socket, error)) {
      return Status::unsafe;
    }
    out.panel_socket = *panel_socket;
  }
  if (audio_socket != nullptr) {
    if (!validate_socket_path(session.layout.dir, *audio_socket, error)) {
      return Status::unsafe;
    }
    out.audio_socket = *audio_socket;
  }
  return Status::ok;
}

Status run_session_child(const Session& session, const LaunchOptions& options,
                         LaunchResult& out, std::string& error) {
  out = LaunchResult{};
  error.clear();
  if (options.argv.empty()) {
    error = "empty command";
    return Status::invalid;
  }
  const int dir_fd =
      ::open(session.layout.dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (dir_fd < 0) {
    error = "cannot open session directory " + session.layout.dir + ": " +
            std::strerror(errno);
    return Status::io_error;
  }
  int out_fd = -1;
  int err_fd = -1;
  if (!open_append_at(dir_fd, "logs/" + options.stdout_name, 0600, out_fd, error) ||
      !open_append_at(dir_fd, "logs/" + options.stderr_name, 0600, err_fd, error)) {
    if (out_fd >= 0) {
      ::close(out_fd);
    }
    ::close(dir_fd);
    return Status::io_error;
  }
  std::fflush(stdout);
  std::fflush(stderr);

  const pid_t pid = ::fork();
  if (pid < 0) {
    error = std::string("fork failed: ") + std::strerror(errno);
    ::close(out_fd);
    ::close(err_fd);
    ::close(dir_fd);
    return Status::io_error;
  }
  if (pid == 0) {
    (void)::setpgid(0, 0);
    const int devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull >= 0) {
      (void)::dup2(devnull, STDIN_FILENO);
      ::close(devnull);
    }
    (void)::dup2(out_fd, STDOUT_FILENO);
    (void)::dup2(err_fd, STDERR_FILENO);
    ::close(out_fd);
    ::close(err_fd);
    ::close(dir_fd);
    ::setenv("CIDER_SESSION_ID", session.id.c_str(), 1);
    ::setenv("CIDER_SESSION_DIR", session.layout.dir.c_str(), 1);
    ::setenv("CIDER_SESSION_ROOT", session.layout.root.c_str(), 1);
    ::setenv("CIDER_SESSION_SHM", session.layout.shm.c_str(), 1);
    ::setenv("CIDER_SESSION_LOGS", session.layout.logs.c_str(), 1);
    ::setenv("CIDER_SESSION_SOCKETS", session.layout.sockets.c_str(), 1);
    for (const auto& [key, value] : options.env) {
      ::setenv(key.c_str(), value.c_str(), 1);
    }
    std::vector<char*> argv;
    argv.reserve(options.argv.size() + 1);
    for (const std::string& arg : options.argv) {
      argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    std::fprintf(stderr, "cider session: exec %s failed: %s\n", argv[0],
                 std::strerror(errno));
    _exit(127);
  }
  (void)::setpgid(pid, pid);  // also set from the parent to avoid the race
  ::close(out_fd);
  ::close(err_fd);
  ::close(dir_fd);

  out.pid = pid;
  int status = 0;
  bool timed_out = false;
  if (options.timeout_ms <= 0) {
    while (::waitpid(pid, &status, 0) < 0) {
      if (errno != EINTR) {
        error = std::string("waitpid failed: ") + std::strerror(errno);
        return Status::io_error;
      }
    }
  } else {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(options.timeout_ms);
    while (true) {
      const pid_t waited = ::waitpid(pid, &status, WNOHANG);
      if (waited == pid) {
        break;
      }
      if (waited < 0) {
        if (errno == EINTR) {
          continue;
        }
        error = std::string("waitpid failed: ") + std::strerror(errno);
        return Status::io_error;
      }
      if (std::chrono::steady_clock::now() >= deadline) {
        (void)::kill(-pid, SIGKILL);
        (void)::kill(pid, SIGKILL);
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        timed_out = true;
        break;
      }
      const struct timespec nap = {0, 5 * 1000 * 1000};
      (void)::nanosleep(&nap, nullptr);
    }
  }

  if (WIFEXITED(status)) {
    out.exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    out.signaled = true;
    out.signal = WTERMSIG(status);
    out.exit_code = 128 + out.signal;
  }
  if (timed_out) {
    out.timed_out = true;
    out.exit_code = 124;
  }
  return Status::ok;
}

bool tcp_port_open(int port, int timeout_ms) {
  if (port <= 0 || port > 65535) {
    return false;
  }
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) {
    return false;
  }
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  bool open = false;
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0) {
    open = true;
  } else if (errno == EINPROGRESS) {
    pollfd pfd{fd, POLLOUT, 0};
    const int ready = ::poll(&pfd, 1, timeout_ms);
    if (ready > 0) {
      int so_error = 0;
      socklen_t len = sizeof so_error;
      if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) == 0 && so_error == 0) {
        open = true;
      }
    }
  }
  ::close(fd);
  return open;
}

std::size_t count_banner_occurrences(const std::string& text) {
  static constexpr std::string_view kNeedle =
      "Welcome to Cider Framework Environment alpha 0.2.";
  std::size_t count = 0;
  std::size_t pos = 0;
  while ((pos = text.find(kNeedle, pos)) != std::string::npos) {
    ++count;
    pos += kNeedle.size();
  }
  return count;
}

}  // namespace cider::session
