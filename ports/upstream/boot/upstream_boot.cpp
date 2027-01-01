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
#include "upstream/dispatch/sud_profile.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#include "arch/x86_64/machine/sysctl.h"
#include "battery.h"
#include "commpage.h"
#include "platform_profile.h"
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif
#include "cpu_topo.h"
#include "hybrid_cpu.h"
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
#include "kcdata.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "sandbox.h"
#include "sensors.h"
#include "sysv_sem.h"
#include "sysv_shm.h"
#include "fsevents.h"
#include "cellular.h"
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

constexpr char kIdentityRel[] = "System/Library/Caches/idroid/identity";
constexpr char kPlatformRel[] = "System/Library/Caches/idroid/platform";

// Reads a small regular file below a root without following a final symlink.
// Missing files are not errors; any other entry type is rejected so a session
// import cannot redirect a read outside the root.
bool read_root_regular(const std::string& path, bool& exists, std::string& out,
                       std::string& error) {
  exists = false;
  out.clear();
  struct stat st {};
  if (lstat(path.c_str(), &st) != 0) {
    if (errno == ENOENT) return true;
    error = "cannot inspect " + path + ": " + std::strerror(errno);
    return false;
  }
  if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
    error = path + " is not a regular file";
    return false;
  }
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    error = "cannot open " + path + ": " + std::strerror(errno);
    return false;
  }
  char buf[4096];
  bool ok = true;
  while (true) {
    const ssize_t n = read(fd, buf, sizeof buf);
    if (n == 0) break;
    if (n < 0) {
      if (errno == EINTR) continue;
      error = "read failed for " + path + ": " + std::strerror(errno);
      ok = false;
      break;
    }
    out.append(buf, static_cast<std::size_t>(n));
    if (out.size() > 64 * 1024) break;
  }
  close(fd);
  if (ok) exists = true;
  return ok;
}

// Session-root variant: every path component is opened with O_NOFOLLOW from
// root_fd, so a symlink in the guest image can never redirect a read.
bool read_session_regular(int root_fd, const std::string& rel, bool& exists,
                          std::string& out, std::string& error) {
  exists = false;
  out.clear();
  int cur = openat(root_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (cur < 0) {
    error = std::string("cannot open session root: ") + std::strerror(errno);
    return false;
  }
  std::size_t pos = 0;
  std::string name;
  while (pos <= rel.size()) {
    const std::size_t slash = rel.find('/', pos);
    const bool last = slash == std::string::npos;
    const std::string part = last ? rel.substr(pos) : rel.substr(pos, slash - pos);
    if (!part.empty() && part != ".") {
      if (last) {
        name = part;
        break;
      }
      const int next = openat(cur, part.c_str(),
                              O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      if (next < 0) {
        const int err = errno;
        close(cur);
        if (err == ENOENT) return true;
        error = "inspect " + rel + ": " + std::strerror(err);
        return false;
      }
      close(cur);
      cur = next;
    }
    if (last) {
      close(cur);
      error = "invalid empty path";
      return false;
    }
    pos = slash + 1;
  }
  const int fd = openat(cur, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  close(cur);
  if (fd < 0) {
    if (errno == ENOENT) return true;
    error = "inspect " + rel + ": " + std::strerror(errno);
    return false;
  }
  struct stat st {};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    error = rel + " is not a regular file";
    return false;
  }
  char buf[4096];
  while (true) {
    const ssize_t n = read(fd, buf, sizeof buf);
    if (n == 0) break;
    if (n < 0) {
      if (errno == EINTR) continue;
      error = "read failed for " + rel + ": " + std::strerror(errno);
      close(fd);
      return false;
    }
    out.append(buf, static_cast<std::size_t>(n));
    if (out.size() > 64 * 1024) break;
  }
  close(fd);
  exists = true;
  return true;
}

bool write_root_identity_file(const std::string& path, const std::string& content,
                              bool unlink_first, std::string& error) {
  if (unlink_first) unlink(path.c_str());
  const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) {
    error = "cannot write " + path + ": " + std::strerror(errno);
    return false;
  }
  std::size_t off = 0;
  while (off < content.size()) {
    const ssize_t n = write(fd, content.data() + off, content.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      error = "write failed for " + path + ": " + std::strerror(errno);
      close(fd);
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  if (close(fd) != 0) {
    error = "close failed for " + path + ": " + std::strerror(errno);
    return false;
  }
  return true;
}

std::string fallback_identity_content(const platform::Profile& profile,
                                      const std::string& version,
                                      const std::string& build) {
  return platform::format_identity_text(
      profile, version, build, "Darwin Kernel Version 24.6.0: Cider x86_64");
}

// Kept visible for callers/tests that validate a preset identity file on its
// own. The actual rules live in platform_profile.h so boot, fwprep and the
// host tests share one definition.
[[maybe_unused]] bool identity_file_valid(const std::string& text, std::string& reason) {
  platform::IdentityRecord id;
  if (!platform::parse_identity_text(text, id, reason)) return false;
  return platform::validate_identity_standalone(id, reason);
}

// Writes/prepares the identity (and, when falling back or selecting from an
// explicit platform sidecar, the platform profile) below a writable view root.
// A legal preset identity/platform pair is preserved byte-for-byte; a conflict
// between them is reported instead of silently overwriting either side.
bool write_identity_file(const std::string& view_root, const std::string& version,
                         const std::string& build,
                         platform::RuntimeIdentity& effective, std::string& error) {
  const std::string identity_dir = view_root + "/System/Library/Caches/idroid";
  if (!mkdir_p(identity_dir, error)) return false;
  const std::string identity_path = identity_dir + "/identity";
  const std::string platform_path = identity_dir + "/platform";

  bool has_platform = false;
  std::string platform_text;
  if (!read_root_regular(platform_path, has_platform, platform_text, error)) return false;
  platform::Profile selected = platform::default_profile();
  if (has_platform) {
    std::string reason;
    if (!platform::parse_profile_text(platform_text, selected, reason)) {
      error = "platform profile is invalid (" + reason + "): " + platform_path;
      return false;
    }
  }

  bool has_identity = false;
  bool identity_valid = false;
  std::string identity_text;
  if (!read_root_regular(identity_path, has_identity, identity_text, error)) return false;
  if (has_identity) {
    platform::IdentityRecord id;
    std::string reason;
    if (platform::parse_identity_text(identity_text, id, reason) &&
        platform::validate_identity_standalone(id, reason)) {
      identity_valid = true;
      if (has_platform) {
        if (!platform::identity_matches_profile(id, selected, reason)) {
          error = "identity conflicts with platform profile (" + reason + "): " + identity_path;
          return false;
        }
        effective = platform::runtime_from_profile(selected);
      } else {
        // Legacy/custom legal identity without a platform sidecar is preserved
        // byte-for-byte; its own machine/product/target fields configure B3.
        effective = platform::runtime_from_identity(id);
      }
      return true;
    }
    if (has_platform) {
      error = "identity conflicts with platform profile (" + reason + "): " + identity_path;
      return false;
    }
    // Legacy CLI view fallback: replace only in the writable view, never the
    // source root, when there is no explicit platform preset.
  }

  // No valid identity: either derive it from an explicit platform profile or use
  // the Intel default fallback. Hardlinked view files are unlinked first so the
  // source inode is never modified.
  if (!identity_valid && !has_platform) {
    selected = platform::default_profile();
  }
  if (!identity_valid) {
    const std::string content = fallback_identity_content(selected, version, build);
    if (!write_root_identity_file(identity_path, content, true, error)) return false;
  }
  if (!has_platform) {
    const std::string ptext = platform::format_profile_text(selected);
    if (!write_root_identity_file(platform_path, ptext, false, error)) return false;
  }
  effective = platform::runtime_from_profile(selected);
  return true;
}

// Phase 2: validates/prepares the identity and platform profile below a
// prepared session root. Every component is opened with O_NOFOLLOW from the
// session root, so symbolic links in the guest image are never followed and
// nothing can be written outside the session directory.
//
// A legal preset (identity matching the platform sidecar, or a legacy custom
// identity without a sidecar) is preserved byte-for-byte. A present-but-invalid
// identity, invalid/mismatched platform sidecar, or conflict is an inconsistent
// import and is never silently replaced. Only the legacy CLI boot
// (allow_fallback) writes the default Intel profile when the session truly has
// no preset at all.
bool write_identity_file_in_session(const std::string& session_root,
                                    const std::string& version, const std::string& build,
                                    bool allow_fallback,
                                    platform::RuntimeIdentity& effective,
                                    std::string& error) {
  const int root_fd = open(session_root.c_str(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (root_fd < 0) {
    error = "cannot open session root " + session_root + ": " + std::strerror(errno);
    return false;
  }

  bool has_platform = false;
  std::string platform_text;
  if (!read_session_regular(root_fd, kPlatformRel, has_platform, platform_text, error)) {
    close(root_fd);
    return false;
  }
  platform::Profile selected = platform::default_profile();
  if (has_platform) {
    std::string reason;
    if (!platform::parse_profile_text(platform_text, selected, reason)) {
      close(root_fd);
      error = "session platform profile is present but invalid (" + reason + "): " +
              std::string(kPlatformRel);
      return false;
    }
  }

  bool has_identity = false;
  std::string identity_text;
  if (!read_session_regular(root_fd, kIdentityRel, has_identity, identity_text, error)) {
    close(root_fd);
    return false;
  }
  if (has_identity) {
    platform::IdentityRecord id;
    std::string reason;
    if (!platform::parse_identity_text(identity_text, id, reason) ||
        !platform::validate_identity_standalone(id, reason)) {
      close(root_fd);
      error = "session identity is present but invalid (" + reason + "): " +
              std::string(kIdentityRel);
      return false;
    }
    if (has_platform) {
      if (!platform::identity_matches_profile(id, selected, reason)) {
        close(root_fd);
        error = "session identity conflicts with platform profile (" + reason + "): " +
                std::string(kIdentityRel) + " vs " + std::string(kPlatformRel);
        return false;
      }
      effective = platform::runtime_from_profile(selected);
    } else {
      effective = platform::runtime_from_identity(id);
    }
    close(root_fd);
    return true;  // preserved without writing anything
  }

  // No preset identity: an explicit platform sidecar selects the profile even
  // for launchd boot; otherwise only the legacy CLI fallback may write default.
  if (!has_platform && !allow_fallback) {
    close(root_fd);
    error = "session has no preset identity file (desktop boot requires one): " +
            std::string(kIdentityRel);
    return false;
  }
  const std::string content = fallback_identity_content(selected, version, build);
  if (!cider::session::write_file_at(root_fd, kIdentityRel, content, 0644, error)) {
    close(root_fd);
    return false;
  }
  if (!has_platform) {
    const std::string ptext = platform::format_profile_text(selected);
    if (!cider::session::write_file_at(root_fd, kPlatformRel, ptext, 0644, error)) {
      close(root_fd);
      return false;
    }
  }
  effective = platform::runtime_from_profile(selected);
  close(root_fd);
  return true;
}

// Phase 2: opens and validates a session directory prepared by the launcher.
// The session root is the private writable copy, so the fixed-path hardlink
// mirror (prepare_identity_view) is skipped entirely.
bool prepare_session_view(const std::string& session_dir_in, bool allow_identity_fallback,
                          std::string& view_base, std::string& view_root,
                          platform::RuntimeIdentity& effective, std::string& error) {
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
                                        allow_identity_fallback, effective, error);
}

// Phase 2: Intel device links. `hostlink::g_port` always starts at 0 so the
// TCP panel (27042) and audio (27043) listeners stay off; Unix sockets are only
// accepted when they validate inside the prepared session directory. Without
// --panel-socket/--audio-socket/--battery-socket no listener is created at all.
std::string g_panel_socket_storage;
std::string g_audio_socket_storage;
std::string g_battery_socket_storage;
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
    if (options.has_panel_ppi && options.panel_ppi >= 120 && options.panel_ppi <= 1000) {
      idroid::iokit::g_panel_ppi = options.panel_ppi;
    }
  }
  if (!options.has_panel_socket && !options.has_audio_socket &&
      !options.has_battery_socket) {
    return true;
  }
  if (!options.has_session_dir || options.session_dir.empty()) {
    error = "--panel-socket/--audio-socket/--battery-socket require --session-dir";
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
  if (options.has_battery_socket) {
    if (!cider::session::validate_socket_path(options.session_dir, options.battery_socket,
                                              error)) {
      return false;
    }
    g_battery_socket_storage = options.battery_socket;
  }
  return true;
}

bool prepare_identity_view(const std::string& original_root, std::string& view_base,
                           std::string& view_root, platform::RuntimeIdentity& effective,
                           std::string& error) {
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
  return write_identity_file(view_root, version, build, effective, error);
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

// Shared with spawned guest threads (ports/upstream/dispatch/thread_sud.cpp):
// dispatches the real SIGSYS ucontext_t and delivers deferred pending signals.
extern "C" void cider_host_sud_dispatch_ucontext(
    ucontext_t* uc, void* user_data) noexcept;

// A2 SUD callback: hand the real SIGSYS ucontext_t to the shared K1 dispatch
// + deferred-signal path used by spawned guest threads. No SyscallFrame
// snapshot is built or copied; the A3 encode path updates RAX/RDX/CF and
// preserves handler rewrites of RIP/RSP/GPRs (K6 workq restarts).
void sud_syscall_handler(ucontext_t* uc, void* user_data) noexcept {
  cider_host_sud_dispatch_ucontext(uc, user_data);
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
  platform::RuntimeIdentity runtime_identity;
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
    std::optional<cider::runner::SessionMaterial> material;
    if (!cider::runner::read_session_material(options.session_dir,
                                              cider::runner::GuestArch::kX86_64,
                                              material, error)) {
      std::fprintf(stderr, "cider: %s\n", error.c_str());
      return cider::runner::kExitExecutionError;
    }
    if (!prepare_session_view(options.session_dir, allow_identity_fallback,
                              view_base, view_root, runtime_identity, error)) {
      std::fprintf(stderr, "cider: session view failed: %s\n", error.c_str());
      return cider::runner::kExitExecutionError;
    }
  } else if (!prepare_identity_view(options.root_path, view_base, view_root,
                                    runtime_identity, error)) {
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

  const char* sud_trace = std::getenv("CIDER_TRACE_SUD");
  if (session_mode && sud_trace && std::strcmp(sud_trace, "1") == 0) {
    using namespace cider::upstream::sud_profile;
    const auto path = options.session_dir + "/sud.bin";
    const int fd = open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    void* map = MAP_FAILED;
    if (fd >= 0) {
      if (ftruncate(fd, sizeof(Counters)) == 0)
        map = mmap(nullptr, sizeof(Counters), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
      close(fd);
    }
    if (map == MAP_FAILED) {
      std::fprintf(stderr, "cider: cannot create SUD counters at %s\n", path.c_str());
      return cider::runner::kExitExecutionError;
    }
    counters = new (map) Counters{};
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
  // Publish the same model/product/target the identity and IORegistry use to
  // B3 once, before guest threads start; sysctl reads it from memory afterwards.
  cider::arch::x86_64::machine::set_platform_identity(
      runtime_identity.model, runtime_identity.product_name,
      runtime_identity.target_type);

  idroid::threads::qos_nice_init();
  clear_shm_dir();

  // 4. CPU topology, shared arena, shared locks/caches and soft devices.
  // 在首次 fork 前初始化全局唯一的 kern.bootsessionuuid，避免 timed 等守护进程读到空 UUID 崩溃。
  idroid::device_id::init();
  idroid::cpu_topo::init();
  const char* ws_cores = std::getenv("CIDER_INTEL_WS_P_CORES");
  if (session_mode && ws_cores && std::strcmp(ws_cores, "1") == 0) {
    // Before the first fork. Keep masks and perflevel counts consistent.
    // proc::exec_affinity intersects with the original allowed set and
    // restores it when a child replaces its image with another program.
    auto& topo = idroid::cpu_topo::g_info;
    if (cider::upstream::boot::linux_hybrid_masks(topo)) {
      idroid::proc::g_p_core_programs = "WindowServer";
      std::fprintf(stderr, "cider: hybrid PMUs (%d P, %d E), requesting WindowServer on P cores\n",
                   topo.p_cpus, topo.e_cpus);
    } else {
      std::fprintf(stderr, "cider: incomplete hybrid CPU masks, keeping default scheduling\n");
    }
  }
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
  idroid::trap::init_boot_session();
  idroid::iokit::init_panel_power();
  idroid::battery::init();
  idroid::cellular::init();
  idroid::sensors::init();
  idroid::wifi::init();
  // Serve the battery link before iokit::init() (upstream kernel/main.cpp order)
  // so the first report can arrive before MobileGestalt/powerd read
  // BatteryInstalled. A requested socket that cannot be served aborts boot
  // instead of silently pretending the host has no battery.
  bool battery_link_started = false;
  if (!g_battery_socket_storage.empty()) {
    if (!idroid::hostlink::serve_battery(g_battery_socket_storage.c_str())) {
      std::fprintf(stderr, "cider: failed to serve --battery socket: %s\n",
                   g_battery_socket_storage.c_str());
      return cider::runner::kExitExecutionError;
    }
    idroid::battery::enable();
    battery_link_started = true;
  }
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
  idroid::sysv_shm::init();
  idroid::fileport::init();
  idroid::fsevents::init();
  if (idroid::darwin::g_macos_ssv) idroid::tcp_endpoints::init();
  idroid::memobj::init();
  idroid::kcdata::init();
  if (first_pid == 1) idroid::memobj::start_collector();
  idroid::iosurface::init();
  idroid::iokit::init_input();

  // 6. A4 address-space reservation, B3 Commpage, signal entry.
  idroid::vm::reserve_all();
  idroid::commpage::install();
  if (battery_link_started) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    if (!idroid::battery::wait_for_report_until(deadline)) {
      idroid::logf("cider: battery link: no initial reading before guest start");
    }
  }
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
  sud_options.ucontext_handler = &sud_syscall_handler;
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
