// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 session path safety helpers.
//
// Header-only so that both the session manager library (ports/session) and the
// upstream boot layer (ports/upstream/boot/upstream_boot.cpp) share one
// implementation without adding a link dependency: `cider` already has
// ${CIDER_PORTS_DIR} on its include path.
//
// Every write performed by Cider itself inside a session goes through an
// O_NOFOLLOW component walk rooted at a directory file descriptor, so a guest
// image that contains a symbolic link cannot redirect a host write outside the
// session, and a ".." component can never be smuggled into a relative path.

#pragma once

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace cider::session {

// Linux sockaddr_un::sun_path capacity (108 bytes on every supported target).
inline constexpr std::size_t kSunPathCapacity = sizeof(sockaddr_un::sun_path);

// Session directory naming and permissions required by the Phase 2 plan.
inline constexpr std::string_view kSessionPrefix = "cider-";
inline constexpr mode_t kSessionDirMode = 0700;

inline std::string strip_trailing_slashes(std::string path) {
  while (path.size() > 1 && path.back() == '/') {
    path.pop_back();
  }
  return path;
}

inline bool is_absolute_path(const std::string& path) {
  return !path.empty() && path[0] == '/';
}

// True when a path has a ".." component. Checked lexically so it also catches
// paths that do not exist yet.
inline bool has_parent_component(const std::string& path) {
  std::size_t pos = 0;
  while (pos <= path.size()) {
    const std::size_t end = path.find('/', pos);
    const std::string part =
        path.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    if (part == "..") {
      return true;
    }
    if (end == std::string::npos) {
      break;
    }
    pos = end + 1;
  }
  return false;
}

// Splits a relative path into components. Absolute paths, ".." components and
// paths that name nothing are rejected. "." components are dropped.
inline bool split_relative(const std::string& rel, std::vector<std::string>& parts,
                           std::string& error) {
  parts.clear();
  if (rel.empty()) {
    error = "empty path";
    return false;
  }
  if (rel[0] == '/') {
    error = "absolute path is not allowed here: " + rel;
    return false;
  }
  if (rel.find('\0') != std::string::npos) {
    error = "path contains a NUL byte: " + rel;
    return false;
  }
  std::size_t pos = 0;
  while (pos <= rel.size()) {
    const std::size_t end = rel.find('/', pos);
    const std::string part =
        rel.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    if (part == "..") {
      error = "path escapes its base: " + rel;
      return false;
    }
    if (!part.empty() && part != ".") {
      parts.push_back(part);
    }
    if (end == std::string::npos) {
      break;
    }
    pos = end + 1;
  }
  if (parts.empty()) {
    error = "path names no entry: " + rel;
    return false;
  }
  return true;
}

// Lexical containment: `path` is `base` or lies below it, with no "..".
inline bool path_within(const std::string& base_in, const std::string& path_in) {
  const std::string base = strip_trailing_slashes(base_in);
  const std::string path = strip_trailing_slashes(path_in);
  if (base.empty() || path.empty()) {
    return false;
  }
  if (has_parent_component(path)) {
    return false;
  }
  if (path == base) {
    return true;
  }
  if (path.size() <= base.size() || path.compare(0, base.size(), base) != 0) {
    return false;
  }
  return path[base.size()] == '/';
}

// Verifies that `dir` is an absolute, canonical, user-owned directory that no
// other user can write to. With exact_mode the permissions must be exactly
// 0700, as required for a session directory.
inline bool check_private_dir(const std::string& dir_in, std::string& error,
                              bool exact_mode = false) {
  const std::string dir = strip_trailing_slashes(dir_in);
  if (dir.empty() || !is_absolute_path(dir)) {
    error = "not an absolute path: " + dir_in;
    return false;
  }
  if (has_parent_component(dir)) {
    error = "path has a '..' component: " + dir;
    return false;
  }
  struct stat st {};
  if (::lstat(dir.c_str(), &st) != 0) {
    error = "cannot stat " + dir + ": " + std::strerror(errno);
    return false;
  }
  if (S_ISLNK(st.st_mode)) {
    error = "path is a symbolic link: " + dir;
    return false;
  }
  if (!S_ISDIR(st.st_mode)) {
    error = "path is not a directory: " + dir;
    return false;
  }
  if (st.st_uid != ::geteuid()) {
    error = "directory is not owned by this user: " + dir;
    return false;
  }
  const mode_t mode = st.st_mode & 0777;
  if (exact_mode ? (mode != kSessionDirMode) : ((mode & 0077) != 0)) {
    char text[64];
    std::snprintf(text, sizeof text, "%04o", static_cast<unsigned>(mode));
    error = std::string(exact_mode ? "session directory permissions are not 0700: "
                                   : "directory is writable by other users: ") +
            dir + " (" + text + ")";
    return false;
  }
  char resolved[PATH_MAX] = {};
  if (::realpath(dir.c_str(), resolved) == nullptr) {
    error = "cannot resolve " + dir + ": " + std::strerror(errno);
    return false;
  }
  if (dir != resolved) {
    error = "path is not canonical (a parent is a symbolic link?): " + dir;
    return false;
  }
  return true;
}

// A session directory: a private 0700 directory named cider-<random>.
inline bool check_session_dir(const std::string& dir_in, std::string& error) {
  const std::string dir = strip_trailing_slashes(dir_in);
  if (!check_private_dir(dir, error, /*exact_mode=*/true)) {
    return false;
  }
  const std::size_t slash = dir.find_last_of('/');
  const std::string name = slash == std::string::npos ? dir : dir.substr(slash + 1);
  if (name.rfind(kSessionPrefix, 0) != 0 || name.size() <= kSessionPrefix.size()) {
    error = "not a cider session directory: " + dir;
    return false;
  }
  return true;
}

// Opens (optionally creating) the directory named by `parts` below `base_fd`.
// Every component is opened with O_NOFOLLOW, so a symbolic link anywhere in the
// walk is an error instead of a redirect. On success `out` owns a new fd.
inline bool open_dir_at(int base_fd, const std::vector<std::string>& parts, bool create,
                        mode_t mode, int& out, std::string& error) {
  int cur = ::openat(base_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (cur < 0) {
    error = std::string("cannot open directory: ") + std::strerror(errno);
    return false;
  }
  for (const std::string& part : parts) {
    int next = ::openat(cur, part.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (next < 0 && errno == ENOENT && create) {
      if (::mkdirat(cur, part.c_str(), mode) != 0 && errno != EEXIST) {
        error = "cannot create directory " + part + ": " + std::strerror(errno);
        ::close(cur);
        return false;
      }
      next = ::openat(cur, part.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    }
    if (next < 0) {
      error = "path component is not a plain directory: " + part + ": " +
              std::strerror(errno);
      ::close(cur);
      return false;
    }
    ::close(cur);
    cur = next;
  }
  out = cur;
  return true;
}

// Writes `data` to `rel` below `base_fd`, creating parent directories (0700)
// as needed. The final component is created with O_CREAT|O_EXCL|O_NOFOLLOW and
// any previous entry is unlinked first (which removes a link, never follows
// it), so an existing symbolic link can never receive the write.
inline bool write_file_at(int base_fd, const std::string& rel, const std::string& data,
                          mode_t mode, std::string& error) {
  std::vector<std::string> parts;
  if (!split_relative(rel, parts, error)) {
    return false;
  }
  const std::string name = parts.back();
  parts.pop_back();
  int dir = -1;
  if (!open_dir_at(base_fd, parts, /*create=*/true, 0700, dir, error)) {
    return false;
  }
  struct stat existing {};
  if (::fstatat(dir, name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
    if (S_ISLNK(existing.st_mode)) {
      error = "refusing to replace symbolic link: " + rel;
      ::close(dir);
      return false;
    }
    if (S_ISDIR(existing.st_mode)) {
      error = "refusing to replace directory with a file: " + rel;
      ::close(dir);
      return false;
    }
    if (::unlinkat(dir, name.c_str(), 0) != 0 && errno != ENOENT) {
      error = "cannot replace " + rel + ": " + std::strerror(errno);
      ::close(dir);
      return false;
    }
  } else if (errno != ENOENT) {
    error = "cannot stat " + rel + ": " + std::strerror(errno);
    ::close(dir);
    return false;
  }
  const int fd = ::openat(dir, name.c_str(),
                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                          mode & 0777);
  if (fd < 0) {
    error = "cannot create " + rel + ": " + std::strerror(errno);
    ::close(dir);
    return false;
  }
  bool ok = true;
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      error = "write failed for " + rel + ": " + std::strerror(errno);
      ok = false;
      break;
    }
    off += static_cast<std::size_t>(n);
  }
  if (ok && ::fchmod(fd, mode & 0777) != 0) {
    error = "chmod failed for " + rel + ": " + std::strerror(errno);
    ok = false;
  }
  if (::close(fd) != 0 && ok) {
    error = "close failed for " + rel + ": " + std::strerror(errno);
    ok = false;
  }
  ::close(dir);
  return ok;
}

// Opens (creating if needed) `rel` below `base_fd` for appending, with the same
// O_NOFOLLOW component walk as write_file_at.
inline bool open_append_at(int base_fd, const std::string& rel, mode_t mode, int& out,
                           std::string& error) {
  std::vector<std::string> parts;
  if (!split_relative(rel, parts, error)) {
    return false;
  }
  const std::string name = parts.back();
  parts.pop_back();
  int dir = -1;
  if (!open_dir_at(base_fd, parts, /*create=*/true, 0700, dir, error)) {
    return false;
  }
  const int fd = ::openat(dir, name.c_str(),
                          O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW,
                          mode & 0777);
  ::close(dir);
  if (fd < 0) {
    error = "cannot open " + rel + ": " + std::strerror(errno);
    return false;
  }
  out = fd;
  return true;
}

inline bool read_file(const std::string& path, std::string& out) {
  out.clear();
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    return false;
  }
  char buf[4096];
  bool ok = true;
  while (true) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n == 0) {
      break;
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ok = false;
      break;
    }
    out.append(buf, static_cast<std::size_t>(n));
    if (out.size() > 64 * 1024) {
      ok = false;
      break;
    }
  }
  ::close(fd);
  return ok;
}

// Validates a --panel-socket / --audio-socket path: inside the prepared session
// directory, short enough for sun_path, parent a real directory (no symbolic
// link), and an existing entry must be a socket owned by this user.
inline bool validate_socket_path(const std::string& session_dir_in,
                                 const std::string& path_in, std::string& error) {
  const std::string session_dir = strip_trailing_slashes(session_dir_in);
  const std::string path = strip_trailing_slashes(path_in);
  if (session_dir.empty()) {
    error = "a --session-dir is required for Unix device sockets";
    return false;
  }
  if (path.empty()) {
    error = "socket path is empty";
    return false;
  }
  if (!is_absolute_path(path)) {
    error = "socket path is not absolute: " + path;
    return false;
  }
  if (path.size() + 1 > kSunPathCapacity) {
    error = "socket path is too long for sun_path (" + std::to_string(path.size() + 1) +
            " > " + std::to_string(kSunPathCapacity) + " bytes): " + path;
    return false;
  }
  if (has_parent_component(path)) {
    error = "socket path has a '..' component: " + path;
    return false;
  }
  if (path == session_dir || !path_within(session_dir, path)) {
    error = "socket path is outside the session directory: " + path;
    return false;
  }
  const std::size_t slash = path.find_last_of('/');
  const std::string parent = slash == 0 ? "/" : path.substr(0, slash);
  if (!path_within(session_dir, parent)) {
    error = "socket path parent is outside the session directory: " + path;
    return false;
  }
  struct stat pst {};
  if (::lstat(parent.c_str(), &pst) != 0) {
    error = "socket directory does not exist: " + parent;
    return false;
  }
  if (S_ISLNK(pst.st_mode) || !S_ISDIR(pst.st_mode)) {
    error = "socket directory is not a plain directory: " + parent;
    return false;
  }
  if (pst.st_uid != ::geteuid()) {
    error = "socket directory is not owned by this user: " + parent;
    return false;
  }
  char resolved[PATH_MAX] = {};
  if (::realpath(parent.c_str(), resolved) == nullptr) {
    error = "cannot resolve socket directory " + parent + ": " + std::strerror(errno);
    return false;
  }
  if (parent != resolved || !path_within(session_dir, resolved)) {
    error = "socket directory resolves outside the session (symbolic link?): " + parent;
    return false;
  }
  struct stat st {};
  if (::lstat(path.c_str(), &st) == 0) {
    if (S_ISLNK(st.st_mode)) {
      error = "socket path is a symbolic link: " + path;
      return false;
    }
    if (!S_ISSOCK(st.st_mode)) {
      error = "socket path exists and is not a socket: " + path;
      return false;
    }
    if (st.st_uid != ::geteuid()) {
      error = "socket is not owned by this user: " + path;
      return false;
    }
  } else if (errno != ENOENT) {
    error = "cannot stat socket path " + path + ": " + std::strerror(errno);
    return false;
  }
  return true;
}

}  // namespace cider::session
