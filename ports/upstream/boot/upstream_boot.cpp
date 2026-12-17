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
#include <sys/mman.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdio>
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
#include "fileport.h"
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
#include "sensors.h"
#include "session/path_safety.h"
#include "shm.h"
#include "signals.h"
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
  // The view may have hardlinked an identity file from the source root; unlink
  // it in the view first so the source inode is never modified.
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
bool write_identity_file_in_session(const std::string& session_root,
                                    const std::string& version, const std::string& build,
                                    std::string& error) {
  const int root_fd = open(session_root.c_str(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (root_fd < 0) {
    error = "cannot open session root " + session_root + ": " + std::strerror(errno);
    return false;
  }
  const std::string content = identity_content(version, build);
  const bool ok = cider::session::write_file_at(
      root_fd, "System/Library/Caches/idroid/identity", content, 0644, error);
  close(root_fd);
  return ok;
}

// Phase 2: opens and validates a session directory prepared by the launcher.
// The session root is the private writable copy, so the fixed-path hardlink
// mirror (prepare_identity_view) is skipped entirely.
bool prepare_session_view(const std::string& session_dir_in, std::string& view_base,
                          std::string& view_root, std::string& error) {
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
  return write_identity_file_in_session(view_root, version, build, error);
}

// Phase 2: Intel device links. `hostlink::g_port` always starts at 0 so the
// TCP panel (27042) and audio (27043) listeners stay off; Unix sockets are only
// accepted when they validate inside the prepared session directory. Without
// --panel-socket/--audio-socket no listener is created at all.
std::string g_panel_socket_storage;
std::string g_audio_socket_storage;

bool apply_device_links(const cider::runner::CliOptions& options, std::string& error) {
  idroid::hostlink::g_port = 0;
  idroid::hostlink::g_panel_socket = nullptr;
  idroid::hostlink::g_audio_socket = nullptr;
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
  ucontext_t uc{};
  greg_t* const g = uc.uc_mcontext.gregs;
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

  idroid::trap::dispatch(&uc);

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
  if (session_mode) {
    if (!prepare_session_view(options.session_dir, view_base, view_root, error)) {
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
  idroid::cpu_topo::init();
  idroid::shm::init();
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
  idroid::fileport::init();
  idroid::memobj::init();
  idroid::iosurface::init();
  idroid::iokit::init_input();

  // 6. A4 address-space reservation, B3 Commpage, signal entry.
  idroid::vm::reserve_all();
  idroid::commpage::install();
  idroid::install_signal_handlers();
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

  // 8. Enter the upstream exec_image path (disk dyld + shared cache + stack).
  std::vector<const char*> argv;
  argv.push_back(program.c_str());
  if (options.dyld_mode) {
    for (const std::string& arg : options.guest_args) argv.push_back(arg.c_str());
  }
  argv.push_back(nullptr);

  const char* envp[] = {
      "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
      "HOME=/var/root",
      "TMPDIR=/tmp/",
      nullptr,
  };

  idroid::proc::exec_image(program.c_str(), argv.data(), envp);
  return cider::runner::kExitExecutionError;
}

}  // namespace cider::upstream
