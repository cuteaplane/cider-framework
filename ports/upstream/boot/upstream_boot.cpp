// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel boot sequence (K0).
//
// Follows the initialization order of upstream kernel/main.cpp (section 3.4 of
// upstream_kernel_reuse_plan.md), using the direct-compiled upstream kernel
// objects and the K1-K7 platform adapters:
//
//   fd limit -> log -> writable identity/root view -> macOS identity + SSV
//   -> CPU topology -> shared arena -> fd status lock + inode cache
//   -> panel/soft-device state -> IOKit
//   -> ipc::init -> proc::init_first -> fileport::init -> memobj::init
//   -> iosurface::init -> iokit::init_input
//   -> A4 vm::reserve_all -> commpage::install -> signal handlers
//   -> proc::exec_image
//
// The original guest root is never modified: the boot layer builds an
// independent writable view beside it (directories + hardlinked files, with a
// fresh identity file matching the guest's SystemVersion.plist) and points
// idroid::path at that view.  This keeps identity::mac(),
// darwin::g_macos_ssv and loader::g_platform == 1 consistent for the Intel
// macOS guest without writing to the source image.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "upstream/boot/boot.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "battery.h"
#include "commpage.h"
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif
#include "cpu_topo.h"
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
#include "darwin.h"
#include "device_id.h"
#include "fileport.h"
#include "gpu.h"
#include "host/linux/sud/selector.h"
#include "hostlink.h"
#include "identity.h"
#include "iokit.h"
#include "ipc.h"
#include "iosurface.h"
#include "loader.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "sandbox.h"
#include "sensors.h"
#include "sysv_sem.h"
#include "tcp_endpoints.h"
#include "session/path_safety.h"
#include "shm.h"
#include "signals.h"
#include "upstream/signal/signal_delivery.h"
#include "threads.h"
#include "torch.h"
#include "trap.h"
#include "vm.h"
#include "wifi.h"
#include "arch/x86_64/tsd/guest_tsd.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace cider::upstream {
namespace {

// 将 --log 逗号分隔的日志分类名解析为 idroid::g_log_mask 位掩码。
uint32_t parse_log_categories(const char* s) {
  using idroid::Log;
  uint32_t m = 0;
  struct { const char* n; Log l; } kNames[] = {
      {"trap", Log::kTrap}, {"missing", Log::kMissing}, {"load", Log::kLoad},
      {"vm", Log::kVm}, {"path", Log::kPath}, {"enter", Log::kEnter}, {"caller", Log::kCaller},
      {"frames", Log::kFrames}};
  char buf[256];
  std::snprintf(buf, sizeof buf, "%s", s ? s : "");
  for (char* tok = std::strtok(buf, ","); tok; tok = std::strtok(nullptr, ","))
    for (auto& n : kNames)
      if (std::strcmp(tok, n.n) == 0) m |= static_cast<uint32_t>(n.l);
  return m;
}

std::string dir_name(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string::npos) return ".";
  if (slash == 0) return "/";
  return path.substr(0, slash);
}

std::string base_name(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string::npos) return path;
  if (slash + 1 >= path.size()) return "root";
  return path.substr(slash + 1);
}

bool mkdir_p(const std::string& path, std::string& error) {
  if (path.empty() || path == "/") return true;
  std::string current;
  if (path[0] == '/') current = "/";
  std::size_t pos = 0;
  while (pos < path.size()) {
    while (pos < path.size() && path[pos] == '/') ++pos;
    if (pos >= path.size()) break;
    const std::size_t end = path.find('/', pos);
    const std::string part =
        path.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    if (!current.empty() && current.back() != '/') current.push_back('/');
    current.append(part);
    if (mkdir(current.c_str(), 0755) != 0 && errno != EEXIST) {
      error = "cannot create directory " + current + ": " + std::strerror(errno);
      return false;
    }
    pos = end == std::string::npos ? path.size() : end + 1;
  }
  struct stat st {};
  if (stat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
    error = "path is not a directory: " + path;
    return false;
  }
  return true;
}

bool copy_file(const std::string& src, const std::string& dst, mode_t mode,
               std::string& error) {
  int in = open(src.c_str(), O_RDONLY | O_CLOEXEC);
  if (in < 0) {
    error = "cannot open " + src + ": " + std::strerror(errno);
    return false;
  }
  int out = open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode & 0777);
  if (out < 0) {
    error = "cannot create " + dst + ": " + std::strerror(errno);
    close(in);
    return false;
  }
  bool ok = true;
  char buf[65536];
  while (true) {
    const ssize_t n = read(in, buf, sizeof buf);
    if (n == 0) break;
    if (n < 0) {
      if (errno == EINTR) continue;
      error = "read failed for " + src + ": " + std::strerror(errno);
      ok = false;
      break;
    }
    ssize_t off = 0;
    while (off < n) {
      const ssize_t w = write(out, buf + off, static_cast<std::size_t>(n - off));
      if (w < 0) {
        if (errno == EINTR) continue;
        error = "write failed for " + dst + ": " + std::strerror(errno);
        ok = false;
        break;
      }
      off += w;
    }
    if (!ok) break;
  }
  if (close(out) != 0 && ok) {
    error = "close failed for " + dst + ": " + std::strerror(errno);
    ok = false;
  }
  close(in);
  return ok;
}

bool mirror_tree(const std::string& src, const std::string& dst, std::string& error) {
  DIR* dir = opendir(src.c_str());
  if (dir == nullptr) {
    error = "cannot open guest root " + src + ": " + std::strerror(errno);
    return false;
  }
  bool ok = true;
  while (dirent* entry = readdir(dir)) {
    if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0) continue;
    const std::string src_path = src + "/" + entry->d_name;
    const std::string dst_path = dst + "/" + entry->d_name;
    struct stat st {};
    if (lstat(src_path.c_str(), &st) != 0) {
      error = "lstat failed for " + src_path + ": " + std::strerror(errno);
      ok = false;
      break;
    }
    if (S_ISDIR(st.st_mode)) {
      if (mkdir(dst_path.c_str(), 0755) != 0 && errno != EEXIST) {
        error = "cannot create view directory " + dst_path + ": " + std::strerror(errno);
        ok = false;
        break;
      }
      if (!mirror_tree(src_path, dst_path, error)) {
        ok = false;
        break;
      }
      continue;
    }
    if (S_ISREG(st.st_mode)) {
      if (link(src_path.c_str(), dst_path.c_str()) == 0) continue;
      if (errno == EEXIST) {
        struct stat existing {};
        if (lstat(dst_path.c_str(), &existing) == 0 && existing.st_dev == st.st_dev &&
            existing.st_ino == st.st_ino) {
          continue;
        }
        unlink(dst_path.c_str());
        if (link(src_path.c_str(), dst_path.c_str()) == 0) continue;
      }
      if (!copy_file(src_path, dst_path, st.st_mode, error)) {
        ok = false;
        break;
      }
      continue;
    }
    if (S_ISLNK(st.st_mode)) {
      char target[PATH_MAX];
      const ssize_t n = readlink(src_path.c_str(), target, sizeof target - 1);
      if (n < 0) {
        error = "readlink failed for " + src_path + ": " + std::strerror(errno);
        ok = false;
        break;
      }
      target[n] = '\0';
      if (symlink(target, dst_path.c_str()) != 0) {
        if (errno != EEXIST) {
          error = "symlink failed for " + dst_path + ": " + std::strerror(errno);
          ok = false;
          break;
        }
        unlink(dst_path.c_str());
        if (symlink(target, dst_path.c_str()) != 0) {
          error = "symlink failed for " + dst_path + ": " + std::strerror(errno);
          ok = false;
          break;
        }
      }
      continue;
    }
    // Device nodes and other special files are not needed by the guest image
    // view; path::resolve forwards /dev/* directly to the host.
  }
  closedir(dir);
  return ok;
}

bool extract_plist_string(const std::string& text, const std::string& key,
                          std::string& out) {
  const std::string needle = "<key>" + key + "</key>";
  std::size_t pos = text.find(needle);
  if (pos == std::string::npos) return false;
  pos = text.find("<string>", pos + needle.size());
  if (pos == std::string::npos) return false;
  pos += std::strlen("<string>");
  const std::size_t end = text.find("</string>", pos);
  if (end == std::string::npos || end <= pos) return false;
  out = text.substr(pos, end - pos);
  return !out.empty();
}

bool read_guest_version(const std::string& root, std::string& version,
                        std::string& build) {
  version = "15.8.3";
  build = "24H241";
  const std::string plist_path =
      root + "/System/Library/CoreServices/SystemVersion.plist";
  int fd = open(plist_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  std::string text;
  char buf[4096];
  while (true) {
    const ssize_t n = read(fd, buf, sizeof buf);
    if (n == 0) break;
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    text.append(buf, static_cast<std::size_t>(n));
    if (text.size() > 64 * 1024) break;
  }
  close(fd);
  extract_plist_string(text, "ProductVersion", version);
  extract_plist_string(text, "ProductBuildVersion", build);
  return true;
}

// Reads a small regular file without following a final symlink. Returns false if
// the path is missing, is not a regular file, or cannot be read.
bool read_regular_file_nofollow(const std::string& path, std::string& out) {
  out.clear();
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  struct stat st {};
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
  char buf[4096];
  while (ok) {
    const ssize_t n = read(fd, buf, sizeof buf);
    if (n == 0) break;
    if (n < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    out.append(buf, static_cast<std::size_t>(n));
    if (out.size() > 64 * 1024) break;
  }
  close(fd);
  return ok;
}

// A preset identity is valid when it parses like idroid::identity::get() and
// names a Mac: the fields fwprep writes (machine, board, target_type and the
// SystemVersion-derived os_build/os_version) must be present and non-empty, and
// machine must be a Mac model. Such a file is preserved byte-for-byte instead of
// being overwritten with a fixed machine.
bool identity_file_valid(const std::string& text, std::string& reason) {
  bool has_machine = false;
  bool has_board = false;
  bool has_target = false;
  bool has_build = false;
  bool has_version = false;
  std::string machine;
  std::size_t pos = 0;
  while (pos < text.size()) {
    std::size_t nl = text.find('\n', pos);
    if (nl == std::string::npos) nl = text.size();
    const std::string line = text.substr(pos, nl - pos);
    pos = nl >= text.size() ? text.size() : nl + 1;
    const std::size_t eq = line.find('=');
    if (eq == std::string::npos) continue;
    const std::string key = line.substr(0, eq);
    const std::string value = line.substr(eq + 1);
    if (key == "machine") {
      has_machine = !value.empty();
      machine = value;
    } else if (key == "board") {
      has_board = !value.empty();
    } else if (key == "target_type") {
      has_target = !value.empty();
    } else if (key == "os_build") {
      has_build = !value.empty();
    } else if (key == "os_version") {
      has_version = !value.empty();
    }
  }
  if (!has_machine || machine.rfind("Mac", 0) != 0) {
    reason = "machine is not a Mac model";
    return false;
  }
  if (!has_board) {
    reason = "missing board";
    return false;
  }
  if (!has_target) {
    reason = "missing target_type";
    return false;
  }
  if (!has_build) {
    reason = "missing os_build";
    return false;
  }
  if (!has_version) {
    reason = "missing os_version";
    return false;
  }
  return true;
}

std::string identity_content(const std::string& version, const std::string& build) {
  return "machine=MacBookPro18,3\n"
         "board=J313AP\n"
         "target_type=J313\n"
         "hostname=Mac\n"
         "os_build=" + build + "\n"
         "os_version=" + version + "\n"
         "kern_version=Darwin Kernel Version 24.6.0: Cider x86_64\n";
}

bool write_identity_file(const std::string& view_root, const std::string& version,
                         const std::string& build, std::string& error) {
  const std::string identity_dir = view_root + "/System/Library/Caches/idroid";
  if (!mkdir_p(identity_dir, error)) return false;
  const std::string identity_path = identity_dir + "/identity";
  // Preserve a valid preset identity (e.g. a MacBookPro16,2 file already in the
  // guest root) byte-for-byte instead of overwriting it with a fixed machine.
  std::string existing;
  std::string reason;
  if (read_regular_file_nofollow(identity_path, existing) &&
      identity_file_valid(existing, reason)) {
    return true;
  }
  // Legacy CLI fallback: only reached when there is truly no valid preset. The
  // view may have hardlinked an identity file from the source root; unlink it in
  // the view first so the source inode is never modified.
  unlink(identity_path.c_str());
  const std::string content = identity_content(version, build);
  int fd = open(identity_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) {
    error = "cannot write identity view " + identity_path + ": " + std::strerror(errno);
    return false;
  }
  std::size_t off = 0;
  while (off < content.size()) {
    const ssize_t n = write(fd, content.data() + off, content.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      error = "write failed for " + identity_path + ": " + std::strerror(errno);
      close(fd);
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  if (close(fd) != 0) {
    error = "close failed for " + identity_path + ": " + std::strerror(errno);
    return false;
  }
  return true;
}

// Phase 2: writes the identity file below a prepared session root. Every
// component is opened with O_NOFOLLOW from the session root, so a symbolic link
// in the guest image is never followed and nothing can be written outside the
// session directory.
//
// A valid preset identity (e.g. MacBookPro16,2 from the device tree) is kept
// byte-for-byte. A present-but-invalid identity is an inconsistent import and is
// never silently replaced. Only the legacy CLI boot (allow_fallback) writes the
// fixed MacBookPro18,3 default when the session truly has no preset file.
bool write_identity_file_in_session(const std::string& session_root,
                                    const std::string& version, const std::string& build,
                                    bool allow_fallback, std::string& error) {
  const int root_fd = open(session_root.c_str(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (root_fd < 0) {
    error = "cannot open session root " + session_root + ": " + std::strerror(errno);
    return false;
  }
  const std::string rel = "System/Library/Caches/idroid/identity";
  // Preserve an existing valid preset identity byte-for-byte.
  const int existing = openat(root_fd, rel.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (existing >= 0) {
    struct stat st {};
    std::string text;
    bool readable = fstat(existing, &st) == 0 && S_ISREG(st.st_mode);
    char buf[4096];
    while (readable) {
      const ssize_t n = read(existing, buf, sizeof buf);
      if (n == 0) break;
      if (n < 0) {
        if (errno == EINTR) continue;
        readable = false;
        break;
      }
      text.append(buf, static_cast<std::size_t>(n));
      if (text.size() > 64 * 1024) break;
    }
    close(existing);
    std::string reason;
    if (readable && identity_file_valid(text, reason)) {
      close(root_fd);
      return true;  // preserved without writing anything
    }
    error = "session identity is present but invalid (" +
            (readable ? reason : std::string("unreadable")) + "): " + rel;
    close(root_fd);
    return false;
  }
  if (errno != ENOENT) {
    error = "cannot inspect session identity: " + std::string(std::strerror(errno));
    close(root_fd);
    return false;
  }
  if (!allow_fallback) {
    error = "session has no preset identity file (desktop boot requires one): " + rel;
    close(root_fd);
    return false;
  }
  const std::string content = identity_content(version, build);
  const bool ok = cider::session::write_file_at(root_fd, rel, content, 0644, error);
  close(root_fd);
  return ok;
}

// Phase 2: opens and validates a session directory prepared by the launcher.
// The session root is the private writable copy, so the fixed-path hardlink
// mirror (prepare_identity_view) is skipped entirely.
bool prepare_session_view(const std::string& session_dir_in, bool allow_identity_fallback,
                          std::string& view_base, std::string& view_root,
                          std::string& error) {
  const std::string session_dir = cider::session::strip_trailing_slashes(session_dir_in);
  if (!cider::session::check_session_dir(session_dir, error)) return false;
  view_base = session_dir;
  view_root = session_dir + "/root";
  struct stat st {};
  if (lstat(view_root.c_str(), &st) != 0) {
    error = "session root is missing: " + view_root + ": " + std::strerror(errno);
    return false;
  }
  if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
    error = "session root is not a plain directory owned by this user: " + view_root;
    return false;
  }
  std::string version;
  std::string build;
  read_guest_version(view_root, version, build);
  return write_identity_file_in_session(view_root, version, build,
                                        allow_identity_fallback, error);
}

// Phase 2: Intel device links. `hostlink::g_port` always starts at 0 so the
// TCP panel (27042) and audio (27043) listeners stay off; Unix sockets are only
// accepted when they validate inside the prepared session directory. Without
// --panel-socket/--audio-socket no listener is created at all.
std::string g_panel_socket_storage;
std::string g_audio_socket_storage;
std::string g_gpu_socket_storage;

bool apply_device_links(const cider::runner::CliOptions& options, std::string& error) {
  idroid::hostlink::g_port = 0;
  idroid::hostlink::g_panel_socket = nullptr;
  idroid::hostlink::g_audio_socket = nullptr;
  if (options.has_refresh_hz && options.refresh_hz > 0) {
    idroid::hostlink::g_refresh_hz = options.refresh_hz;
  }
  if (options.has_panel_size && options.panel_width > 0 && options.panel_height > 0) {
    idroid::iokit::g_panel_width = options.panel_width;
    idroid::iokit::g_panel_height = options.panel_height;
  }
  if (!options.has_panel_socket && !options.has_audio_socket) return true;
  if (!options.has_session_dir || options.session_dir.empty()) {
    error = "--panel-socket/--audio-socket require --session-dir";
    return false;
  }
  if (options.has_panel_socket) {
    if (!cider::session::validate_socket_path(options.session_dir, options.panel_socket,
                                              error)) {
      return false;
    }
    g_panel_socket_storage = options.panel_socket;
    idroid::hostlink::g_panel_socket = g_panel_socket_storage.c_str();
  }
  if (options.has_audio_socket) {
    if (!cider::session::validate_socket_path(options.session_dir, options.audio_socket,
                                              error)) {
      return false;
    }
    g_audio_socket_storage = options.audio_socket;
    idroid::hostlink::g_audio_socket = g_audio_socket_storage.c_str();
  }
  return true;
}

bool prepare_identity_view(const std::string& original_root, std::string& view_base,
                           std::string& view_root, std::string& error) {
  const std::string parent = dir_name(original_root);
  const std::string name = base_name(original_root);
  view_base = parent + "/." + name + ".cider-view";
  if (!mkdir_p(view_base, error)) return false;
  view_root = view_base + "/root";
  if (!mkdir_p(view_root, error)) return false;
  if (!mirror_tree(original_root, view_root, error)) return false;

  std::string version;
  std::string build;
  read_guest_version(original_root, version, build);
  return write_identity_file(view_root, version, build, error);
}

void clear_shm_dir() {
  const char* shm = idroid::path::shm_dir();
  if (shm == nullptr || !*shm) return;
  DIR* dir = opendir(shm);
  if (dir == nullptr) return;
  while (dirent* entry = readdir(dir)) {
    if (entry->d_name[0] == '.') continue;
    char file[idroid::path::kMax + 300];
    std::snprintf(file, sizeof file, "%s/%s", shm, entry->d_name);
    unlink(file);
  }
  closedir(dir);
}

// Exclusive single-instance lock for the running session, held until this
// process (which supervises the whole guest process tree in-process) exits.
// It takes the same `<session>/.session.lock` file that
// cider::session::acquire_session_lock() uses, so a boot launcher and the
// session tool contend correctly. It must be acquired BEFORE clear_shm_dir() so
// a second launcher can never take over an active session and wipe the first
// launcher's shared memory. flock is released by the kernel on process exit
// (including SIGKILL), so no cooperative unlock is needed.
int g_session_lock_fd = -1;

bool acquire_boot_session_lock(const std::string& session_dir_in, std::string& error) {
  const std::string dir = cider::session::strip_trailing_slashes(session_dir_in);
  const int dir_fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (dir_fd < 0) {
    error = "cannot open session directory " + dir + ": " + std::strerror(errno);
    return false;
  }
  const int lock_fd = openat(dir_fd, ".session.lock",
                             O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  close(dir_fd);
  if (lock_fd < 0) {
    error = std::string("cannot open session lock: ") + std::strerror(errno);
    return false;
  }
  if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
    const int err = errno;
    close(lock_fd);
    if (err == EWOULDBLOCK) {
      error = "session is already in use by another launcher";
    } else {
      error = std::string("cannot lock session: ") + std::strerror(err);
    }
    return false;
  }
  // Keep the fd open for the process lifetime; the lock lives with it.
  g_session_lock_fd = lock_fd;
  const std::string pid_text = std::to_string(static_cast<long>(getpid())) + "\n";
  const int trunc_rc = ftruncate(lock_fd, 0);
  const ssize_t write_rc = pwrite(lock_fd, pid_text.data(), pid_text.size(), 0);
  (void)trunc_rc;  // diagnostics only; the lock itself is already valid
  (void)write_rc;
  return true;
}

std::string guest_program_path(const cider::runner::CliOptions& options) {
  if (options.dyld_mode) return options.guest_path;
  const std::string& path = options.macho_path;
  const std::string& root = options.root_path;
  if (!root.empty() && root != "/" && path.size() > root.size() &&
      path.compare(0, root.size(), root) == 0 && path[root.size()] == '/') {
    return path.substr(root.size());
  }
  if (!path.empty() && path[0] == '/') return path;
  return "/" + path;
}

// A2 SUD callback: adapt the saved Linux SyscallFrame to a ucontext_t and
// hand it to the upstream idroid::trap::dispatch() bridge (K1), then copy the
// result back into the frame. The A3 encode path updates RAX/RDX/CF and
// preserves handler rewrites of RIP/RSP/GPRs (K6 workq restarts).
void sud_syscall_handler(cider::sud::SyscallFrame& frame, void* /*user_data*/) noexcept {
  // 优先复用 SIGSYS 的真实 ucontext_t，确保延迟信号投递与 sigreturn 能完整读写
  // callee-saved 寄存器 (RBX/RBP/R12-R15)、fpregs (FXSAVE/XMM) 以及 uc_sigmask。
  ucontext_t fallback_uc{};
  ucontext_t* const uc = frame.host_ucontext != nullptr
                             ? static_cast<ucontext_t*>(frame.host_ucontext)
                             : &fallback_uc;
  greg_t* const g = uc->uc_mcontext.gregs;
  if (frame.host_ucontext == nullptr) {
    g[REG_RAX] = static_cast<greg_t>(frame.rax);
    g[REG_RDI] = static_cast<greg_t>(frame.rdi);
    g[REG_RSI] = static_cast<greg_t>(frame.rsi);
    g[REG_RDX] = static_cast<greg_t>(frame.rdx);
    g[REG_R10] = static_cast<greg_t>(frame.r10);
    g[REG_R8] = static_cast<greg_t>(frame.r8);
    g[REG_R9] = static_cast<greg_t>(frame.r9);
    g[REG_RCX] = static_cast<greg_t>(frame.rcx);
    g[REG_R11] = static_cast<greg_t>(frame.r11);
    g[REG_RIP] = static_cast<greg_t>(frame.rip);
    g[REG_RSP] = static_cast<greg_t>(frame.rsp);
    g[REG_EFL] = static_cast<greg_t>(frame.rflags);
  }

  idroid::trap::dispatch(uc);

  // Syscall-return delivery point: consume any Darwin signals queued while this
  // thread was inside the host syscall and, for a caught/unblocked one, install a
  // signal frame into the ucontext that is about to resume the guest. This is the
  // deferred path paired with the host-signal-handler delivery.
  if (idroid::ThreadHost* const th = idroid::current_thread()) {
    (void)idroid_deliver_pending_signals(th, uc);
  }

  frame.rax = static_cast<uint64_t>(g[REG_RAX]);
  frame.rdi = static_cast<uint64_t>(g[REG_RDI]);
  frame.rsi = static_cast<uint64_t>(g[REG_RSI]);
  frame.rdx = static_cast<uint64_t>(g[REG_RDX]);
  frame.r10 = static_cast<uint64_t>(g[REG_R10]);
  frame.r8 = static_cast<uint64_t>(g[REG_R8]);
  frame.r9 = static_cast<uint64_t>(g[REG_R9]);
  frame.rcx = static_cast<uint64_t>(g[REG_RCX]);
  frame.r11 = static_cast<uint64_t>(g[REG_R11]);
  frame.rip = static_cast<uint64_t>(g[REG_RIP]);
  frame.rsp = static_cast<uint64_t>(g[REG_RSP]);
  frame.rflags = static_cast<uint64_t>(g[REG_EFL]);
}

}  // namespace

int boot_main(const cider::runner::CliOptions& options) {
  if (!options.has_root && !options.has_session_dir) {
    std::fprintf(stderr, "cider: --root <rootfs-dir> is required\n");
    return cider::runner::kExitUsage;
  }
  if (options.load_only) {
    std::fprintf(stderr,
                 "cider: --load-only is not supported by the upstream "
                 "kernel boot path\n");
    return cider::runner::kExitUsage;
  }

  const std::string program = guest_program_path(options);
  if (program.empty()) {
    std::fprintf(stderr, "cider: missing guest program path\n");
    return cider::runner::kExitUsage;
  }
  if (options.boot_mode == cider::runner::BootMode::kLaunchd &&
      program != "/sbin/launchd") {
    std::fprintf(stderr,
                 "cider: --boot-mode launchd only runs guest /sbin/launchd "
                 "(got %s)\n",
                 program.c_str());
    return cider::runner::kExitUsage;
  }

  // 0. Intel device links: TCP listeners always start off (hostlink::g_port=0).
  // Unix sockets are only accepted inside the prepared session directory.
  {
    std::string link_error;
    if (!apply_device_links(options, link_error)) {
      std::fprintf(stderr, "cider: invalid device link: %s\n", link_error.c_str());
      return cider::runner::kExitUsage;
    }
  }

  // 1. File descriptor limit and kernel log, as upstream kernel/main.cpp.
  rlimit was{};
  rlimit files{};
  const bool have_limits = idroid::fileport::raise_open_files(was, files);
  idroid::log_init();
  if (!options.log.empty()) idroid::g_log_mask |= parse_log_categories(options.log.c_str());
  if (!have_limits) {
    idroid::logf("cider: cannot read open-file limit");
  }

  // 2. Writable view of the guest root carrying the macOS identity metadata;
  // the original image stays untouched. A prepared --session-dir already holds
  // the private reflink/copy root, so the fixed-path hardlink mirror is skipped
  // and only the session directory is written.
  std::string view_base;
  std::string view_root;
  std::string error;
  const bool session_mode = options.has_session_dir;
  // Only the legacy CLI boot (default --boot-mode cli) may fall back to the fixed
  // identity when a session truly has no preset file; a launchd desktop session
  // requires a prepared preset identity.
  const bool allow_identity_fallback =
      options.boot_mode == cider::runner::BootMode::kCli;
  if (session_mode) {
    // Take the exclusive single-instance lock before touching shared memory, so a
    // second launcher for the same active session is rejected here instead of
    // after it has already wiped this session's shared memory. The lock lives
    // until this process exits.
    if (!acquire_boot_session_lock(options.session_dir, error)) {
      std::fprintf(stderr, "cider: %s\n", error.c_str());
      return cider::runner::kExitExecutionError;
    }
    if (!prepare_session_view(options.session_dir, allow_identity_fallback,
                              view_base, view_root, error)) {
      std::fprintf(stderr, "cider: session view failed: %s\n", error.c_str());
      return cider::runner::kExitExecutionError;
    }
  } else if (!prepare_identity_view(options.root_path, view_base, view_root, error)) {
    std::fprintf(stderr, "cider: identity view failed: %s\n", error.c_str());
    return cider::runner::kExitExecutionError;
  }
  idroid::path::set_shm_parent(view_base.c_str());
  idroid::path::set_root(view_root.c_str());
  if (session_mode) {
    // Shared memory being emptied must belong to this session.
    const char* shm_dir = idroid::path::shm_dir();
    if (shm_dir == nullptr || !cider::session::path_within(options.session_dir, shm_dir)) {
      std::fprintf(stderr,
                   "cider: shared memory directory is outside the session: %s\n",
                   shm_dir == nullptr ? "(null)" : shm_dir);
      return cider::runner::kExitExecutionError;
    }
  }

  // 3. macOS identity, SSV policy and build platform must agree.
  const bool is_mac = idroid::identity::mac();
  if (!is_mac) {
    std::fprintf(stderr,
                 "cider: identity view did not select macOS identity\n");
    return cider::runner::kExitExecutionError;
  }
  idroid::darwin::g_macos_ssv = is_mac;
  idroid::loader::g_platform = 1;  // PLATFORM_MACOS
  std::snprintf(idroid::g_exe_path, sizeof idroid::g_exe_path, "%s", program.c_str());

  idroid::threads::qos_nice_init();
  clear_shm_dir();

  // 4. CPU topology, shared arena, shared locks/caches and soft devices.
  // 在首次 fork 前初始化全局唯一的 kern.bootsessionuuid，避免 timed 等守护进程读到空 UUID 崩溃。
  idroid::trap::init_boot_session_uuid();
  idroid::device_id::init();
  idroid::cpu_topo::init();
  idroid::shm::init();
  idroid::sandbox::init();
  idroid::hostlink::init();
  // 必须在 shm::init() 之后、iokit::init() 之前连接 gpu-host：
  // gpu::use_host() 依赖共享内存分配 GonePorts，且 iokit::init() 根据 gpu::present() 发布 RgfxAccelerator。
  if (options.has_gpu_socket && !options.gpu_socket.empty()) {
    g_gpu_socket_storage = options.gpu_socket;
    if (!idroid::gpu::use_host(g_gpu_socket_storage.c_str())) {
      std::fprintf(stderr, "cider: failed to connect to --gpu host socket: %s\n",
                   g_gpu_socket_storage.c_str());
      return cider::runner::kExitExecutionError;
    }
  }
  idroid::trap::init_status_lock();
  idroid::trap::init_ino_cache();
  idroid::iokit::init_panel_power();
  idroid::battery::init();
  idroid::sensors::init();
  idroid::wifi::init();
  idroid::iokit::init();
  idroid::torch::init();

  // 5. First process: the cli mode keeps the ordinary guest PID 100 (avoiding
  // the PID 1 system-boot paths in a single-program run); --boot-mode launchd
  // starts the guest's /sbin/launchd as PID 1 and passes the same value to
  // both ipc::init and proc::init_first.
  const int32_t first_pid = cider::runner::first_guest_pid(options.boot_mode);
  idroid::ipc::init(first_pid);
  idroid::proc::init_first(first_pid);
  idroid::sysv_sem::init();
  idroid::fileport::init();
  if (idroid::darwin::g_macos_ssv) idroid::tcp_endpoints::init();
  idroid::memobj::init();
  idroid::iosurface::init();
  idroid::iokit::init_input();

  // 6. A4 address-space reservation, B3 Commpage, signal entry.
  idroid::vm::reserve_all();
  idroid::commpage::install();
  idroid::install_seccomp();

  // 7. Main thread guest TSD (%gs) + A2 SUD selector. enter_process() flips
  // the selector to BLOCK only immediately before A1 enter_guest and restores
  // ALLOW when the guest returns.
  idroid::ThreadHost* th = idroid::current_thread();
  if (th == nullptr) {
    th = idroid::thread_prepare();
  }
  void* tsd_page = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (tsd_page == MAP_FAILED) {
    std::fprintf(stderr, "cider: guest TSD mmap failed: %s\n",
                 std::strerror(errno));
    return cider::runner::kExitExecutionError;
  }
  const uint64_t tsd_base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tsd_page));
  *static_cast<uint64_t*>(tsd_page) = tsd_base;  // gs:0 self pointer
  int gs_errno = 0;
  if (!cider::arch::x86_64::tsd::write_gs_base(tsd_base, &gs_errno)) {
    std::fprintf(stderr, "cider: bind guest %%gs failed: %s\n",
                 std::strerror(gs_errno));
    return cider::runner::kExitExecutionError;
  }
  th->tsd = tsd_base;
  // Install the raw handlers (with the SUD-safe restorer) after the lazy
  // fsgsbase execution probe in write_gs_base has run and restored its
  // temporary signal actions.
  idroid::install_signal_handlers();
  cider::sud::SudError sud_error{};
  cider::sud::ThreadOptions sud_options{};
  sud_options.handler = &sud_syscall_handler;
  sud_options.user_data = nullptr;
  if (cider::sud::prepare_thread(sud_options, sud_error) != cider::sud::SudStatus::ok) {
    std::fprintf(stderr,
                 "cider: SUD prepare failed: status=%d host_errno=%d\n",
                 static_cast<int>(sud_error.status), sud_error.host_errno);
    return cider::runner::kExitExecutionError;
  }

  // The shared cache mapped without a host-layout conflict; drop the internal
  // re-exec retry variable so it can never be observed by the guest.
  unsetenv("CIDER_INTERNAL_REEXEC_TRIES");

  // 真实 Darwin/XNU 下 PID 1 (launchd) 默认 umask 为 0022。
  // 宿主机启动脚本可能为保护临时目录设置更严格的 umask（如 0077），
  // 需在移交 launchd 前复位为 0022，避免守护进程（如 sysextd）新建目录权限变成 0700 触发自检失败。
  if (options.boot_mode == cider::runner::BootMode::kLaunchd) {
    ::umask(0022);
  }

  // 8. Enter the upstream exec_image path (disk dyld + shared cache + stack).
  std::vector<const char*> argv;
  argv.push_back(program.c_str());
  if (options.dyld_mode) {
    for (const std::string& arg : options.guest_args) argv.push_back(arg.c_str());
  }
  argv.push_back(nullptr);

  const auto term = cider::runner::guest_term_env(options.boot_mode, std::getenv("TERM"));
  const char* envp[] = {
      "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
      "HOME=/var/root",
      "TMPDIR=/tmp/",
      term.empty() ? nullptr : term.c_str(),
      nullptr,
  };

  idroid::proc::exec_image(program.c_str(), program.c_str(), argv.data(), envp);
  return cider::runner::kExitExecutionError;
}

}  // namespace cider::upstream
