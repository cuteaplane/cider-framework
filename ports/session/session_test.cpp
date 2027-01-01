// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 isolated session test suite (`cider_session_test
// --self-test`, registered as CTest case `session`).
//
// Covers the task A delivery checks:
//   - boot-mode/CLI parsing and first guest PID selection (100 cli / 1 launchd)
//   - official three-line welcome banner written once by cider's CLI only
//   - child exit value propagation (normal, error, signal, timeout, exec fail)
//   - concurrent sessions A/B: in-place write, truncate, rename, delete and
//     symbolic-link escape in A leave the source image and B untouched; no
//     hard links are created; a killed session only reclaims A
//   - path escape / symbolic-link / permission rejection
//   - device links: TCP listeners off by default, Unix sockets only inside the
//     prepared session and bounded by sun_path

#include "session/path_safety.h"
#include "session/session.h"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "runner/cli.h"

namespace {

std::string g_tmp;

std::string trim_newline(std::string text) {
  while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) {
    text.pop_back();
  }
  return text;
}

bool path_exists(const std::string& path) {
  struct stat st {};
  return ::lstat(path.c_str(), &st) == 0;
}

bool is_dir_path(const std::string& path) {
  struct stat st {};
  return ::lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

std::string self_exe() {
  char buf[PATH_MAX] = {};
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
  return n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : std::string();
}

bool read_all(const std::string& path, std::string& out) {
  out.clear();
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  char buf[8192];
  while (true) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n == 0) {
      break;
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ::close(fd);
      return false;
    }
    out.append(buf, static_cast<std::size_t>(n));
  }
  ::close(fd);
  return true;
}

bool write_all(const std::string& path, const std::string& data, mode_t mode = 0644) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (fd < 0) {
    return false;
  }
  std::size_t off = 0;
  bool ok = true;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ok = false;
      break;
    }
    off += static_cast<std::size_t>(n);
  }
  if (::close(fd) != 0) {
    ok = false;
  }
  return ok;
}

bool mkdirs(const std::string& path, mode_t mode = 0755) {
  std::error_code ec;
  std::filesystem::create_directories(path, ec);
  if (ec) {
    return false;
  }
  ::chmod(path.c_str(), mode);
  return true;
}

uint64_t fnv1a(uint64_t hash, const void* data, std::size_t len) {
  const auto* bytes = static_cast<const unsigned char*>(data);
  for (std::size_t i = 0; i < len; ++i) {
    hash ^= bytes[i];
    hash *= 1099511628211ull;
  }
  return hash;
}

void digest_tree_rec(const std::string& dir, const std::string& rel, uint64_t& hash) {
  DIR* handle = ::opendir(dir.c_str());
  if (handle == nullptr) {
    return;
  }
  std::vector<std::string> names;
  while (dirent* entry = ::readdir(handle)) {
    if (std::strcmp(entry->d_name, ".") == 0 || std::strcmp(entry->d_name, "..") == 0) {
      continue;
    }
    names.emplace_back(entry->d_name);
  }
  ::closedir(handle);
  std::sort(names.begin(), names.end());
  for (const std::string& name : names) {
    const std::string path = dir + "/" + name;
    const std::string child_rel = rel.empty() ? name : rel + "/" + name;
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0) {
      continue;
    }
    const uint64_t meta = (static_cast<uint64_t>(st.st_mode) << 32) ^
                          static_cast<uint64_t>(st.st_size);
    hash = fnv1a(hash, child_rel.data(), child_rel.size());
    hash = fnv1a(hash, &meta, sizeof meta);
    if (S_ISDIR(st.st_mode)) {
      digest_tree_rec(path, child_rel, hash);
    } else if (S_ISREG(st.st_mode)) {
      std::string content;
      if (read_all(path, content)) {
        hash = fnv1a(hash, content.data(), content.size());
      }
    } else if (S_ISLNK(st.st_mode)) {
      char target[PATH_MAX] = {};
      const ssize_t n = ::readlink(path.c_str(), target, sizeof target - 1);
      if (n > 0) {
        hash = fnv1a(hash, target, static_cast<std::size_t>(n));
      }
    }
  }
}

uint64_t digest_tree(const std::string& root) {
  uint64_t hash = 1469598103934665603ull;
  digest_tree_rec(root, "", hash);
  return hash;
}

template <typename Fn>
std::string run_capturing_stderr(const std::string& capture_path, Fn&& fn) {
  std::fflush(stderr);
  const int saved = ::dup(STDERR_FILENO);
  const int fd = ::open(capture_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (saved < 0 || fd < 0) {
    if (saved >= 0) {
      ::close(saved);
    }
    if (fd >= 0) {
      ::close(fd);
    }
    fn();
    return {};
  }
  (void)::dup2(fd, STDERR_FILENO);
  fn();
  std::fflush(stderr);
  (void)::dup2(saved, STDERR_FILENO);
  ::close(saved);
  std::string text;
  (void)::lseek(fd, 0, SEEK_SET);
  char buf[4096];
  while (true) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n <= 0) {
      break;
    }
    text.append(buf, static_cast<std::size_t>(n));
  }
  ::close(fd);
  return text;
}

pid_t spawn_self(const std::vector<std::string>& args, const std::string& out_path = {},
                 const std::string& err_path = {}) {
  std::vector<std::string> full;
  full.push_back(self_exe());
  for (const std::string& arg : args) {
    full.push_back(arg);
  }
  std::fflush(stdout);
  std::fflush(stderr);
  const pid_t pid = ::fork();
  if (pid != 0) {
    return pid;
  }
  if (!out_path.empty()) {
    const int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
      (void)::dup2(fd, STDOUT_FILENO);
      ::close(fd);
    }
  }
  if (!err_path.empty()) {
    const int fd = ::open(err_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
      (void)::dup2(fd, STDERR_FILENO);
      ::close(fd);
    }
  }
  std::vector<char*> argv;
  argv.reserve(full.size() + 1);
  for (std::string& arg : full) {
    argv.push_back(const_cast<char*>(arg.c_str()));
  }
  argv.push_back(nullptr);
  ::execv(argv[0], argv.data());
  _exit(127);
}

int wait_child(pid_t pid, int& status) {
  status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      return -1;
    }
  }
  return 0;
}

bool wait_for_file(const std::string& path, std::string& content, int timeout_ms = 5000) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    if (read_all(path, content) && !content.empty()) {
      return true;
    }
    const struct timespec nap = {0, 10 * 1000 * 1000};
    (void)::nanosleep(&nap, nullptr);
  }
  return false;
}

bool make_source_tree(const std::string& root, std::string& detail) {
  if (!mkdirs(root + "/sub/deep", 0755)) {
    detail = "cannot create source tree";
    return false;
  }
  std::string binary;
  for (int i = 0; i < 1024; ++i) {
    binary.push_back(static_cast<char>(i & 0xff));
  }
  if (!write_all(root + "/a.txt", "alpha\n") || !write_all(root + "/delete-me.txt", "bye\n") ||
      !write_all(root + "/sub/b.bin", binary) || !write_all(root + "/sub/deep/c.txt", "gamma\n")) {
    detail = "cannot write source files";
    return false;
  }
  if (::symlink("a.txt", (root + "/link_rel").c_str()) != 0) {
    detail = "cannot create source symlink";
    return false;
  }
  return true;
}

bool make_session(const std::string& base, const std::string& disk_base,
                  const std::string& source, cider::session::Session& session,
                  std::string& detail) {
  cider::session::CreateOptions options;
  options.base_dir = base;
  options.disk_base = disk_base;
  options.source_root = source;
  std::string error;
  if (cider::session::create_session(options, session, error) !=
      cider::session::Status::ok) {
    detail = "create_session failed: " + error;
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Case 1: boot mode parsing and first guest PID selection
// ---------------------------------------------------------------------------
bool case_boot_mode_pid(std::string& detail) {
  using namespace cider::runner;
  BootMode mode = BootMode::kLaunchd;
  if (!parse_boot_mode("cli", mode) || mode != BootMode::kCli) {
    detail = "parse_boot_mode(cli) failed";
    return false;
  }
  if (!parse_boot_mode("launchd", mode) || mode != BootMode::kLaunchd) {
    detail = "parse_boot_mode(launchd) failed";
    return false;
  }
  if (parse_boot_mode("bogus", mode)) {
    detail = "parse_boot_mode accepted bogus";
    return false;
  }
  if (first_guest_pid(BootMode::kCli) != 100) {
    detail = "cli first guest PID is not 100";
    return false;
  }
  if (first_guest_pid(BootMode::kLaunchd) != 1) {
    detail = "launchd first guest PID is not 1";
    return false;
  }

  if (guest_term_env(BootMode::kCli, "xterm-256color") != "TERM=xterm-256color" ||
      !guest_term_env(BootMode::kLaunchd, "xterm").empty() ||
      !guest_term_env(BootMode::kCli, nullptr).empty() ||
      !guest_term_env(BootMode::kCli, "").empty() ||
      !guest_term_env(BootMode::kCli, "../xterm").empty() ||
      !guest_term_env(BootMode::kCli, "xterm\n").empty() ||
      !guest_term_env(BootMode::kCli, std::string(256, 'x').c_str()).empty()) {
    detail = "客体 TERM 传递或隔离失败";
    return false;
  }

  const std::string root = g_tmp + "/case1-rootfs";
  if (!mkdirs(root, 0755)) {
    detail = "cannot create fake rootfs";
    return false;
  }
  const std::string session = g_tmp + "/case1-session";
  const std::string sockets = session + "/sockets";
  if (!mkdirs(sockets, 0700)) {
    detail = "cannot create fake session sockets dir";
    return false;
  }
  const std::string panel_socket = sockets + "/panel.sock";
  const std::string audio_socket = sockets + "/audio.sock";
  const std::string battery_socket = sockets + "/battery.sock";
  const std::string not_socket = sockets + "/not-a-socket";
  if (!write_all(not_socket, "x")) {
    detail = "cannot create non-socket file";
    return false;
  }
  const std::string capture = g_tmp + "/case1-stderr.txt";
  auto parse = [&](const std::vector<std::string>& args, CliOptions& opts, int& code) {
    std::vector<std::string> store;
    store.push_back("cider");
    store.insert(store.end(), args.begin(), args.end());
    std::vector<char*> argv;
    for (std::string& s : store) {
      argv.push_back(const_cast<char*>(s.c_str()));
    }
    bool ok = false;
    (void)run_capturing_stderr(capture, [&] {
      ok = prepare_cli(static_cast<int>(argv.size()), argv.data(), opts, code);
    });
    return ok;
  };

  {
    CliOptions opts;
    int code = 0;
    if (!parse({"--root", root, "--dyld", "--", "/usr/bin/hello"}, opts, code)) {
      detail = "default CLI parse failed";
      return false;
    }
    if (opts.boot_mode != BootMode::kCli || first_guest_pid(opts.boot_mode) != 100) {
      detail = "default boot mode is not cli/100";
      return false;
    }
    if (opts.has_session_dir || opts.has_panel_socket || opts.has_audio_socket ||
        opts.has_gpu_socket || opts.has_wifi_socket || !opts.wifi_socket.empty() ||
        opts.has_battery_socket || !opts.battery_socket.empty()) {
      detail = "default session/socket flags unexpectedly set";
      return false;
    }
  }
  {
    CliOptions opts;
    int code = 0;
    if (!parse({"--boot-mode", "launchd", "--root", root, "--dyld", "--", "/sbin/launchd"},
               opts, code)) {
      detail = "launchd parse failed";
      return false;
    }
    if (opts.boot_mode != BootMode::kLaunchd || first_guest_pid(opts.boot_mode) != 1 ||
        opts.guest_path != "/sbin/launchd") {
      detail = "launchd mode/pid/guest path mismatch";
      return false;
    }
  }
  {
    CliOptions opts;
    int code = 0;
    const auto wifi = sockets + "/wifi.sock";
    if (!parse({"--session-dir", session, "--wifi-socket", wifi, "--dyld", "--",
                "/usr/bin/hello"}, opts, code) || !opts.has_wifi_socket || opts.wifi_socket != wifi) {
      detail = "Intel Wi-Fi socket parse failed";
      return false;
    }
  }
  for (const auto& bad : std::vector<std::pair<std::vector<std::string>, std::string>>{
           {{"--boot-mode", "launchd", "--root", root, "--dyld", "--", "/bin/sh"},
            "launchd accepted non-/sbin/launchd"},
           {{"--boot-mode", "launchd", "--root", root, "--", "/sbin/launchd"},
            "launchd accepted without --dyld"},
           {{"--boot-mode", "bogus", "--root", root, "--dyld", "--", "/sbin/launchd"},
            "bogus boot mode accepted"},
           {{"--panel-socket", "/tmp/x.sock", "--root", root, "--dyld", "--", "/usr/bin/x"},
            "socket without session dir accepted"},
           {{"--wifi-socket", "/tmp/x.sock", "--root", root, "--dyld", "--", "/usr/bin/x"},
            "wifi without session dir accepted"},
           {{"--session-dir", session, "--wifi-socket", g_tmp + "/outside.sock", "--dyld", "--", "/usr/bin/x"},
            "wifi outside session accepted"},
           {{"--session-dir", session, "--wifi-socket", sockets + "/./panel.sock",
             "--panel-socket", panel_socket, "--dyld", "--", "/usr/bin/x"},
            "wifi alias of panel socket accepted"},
           {{"--arch", "arm64e", "--session-dir", session, "--wifi-socket", panel_socket,
             "--dyld", "--", "/usr/bin/x"}, "Intel wifi socket accepted for ARM64e"},
           {{"--battery-socket", "/tmp/x.sock", "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket without session dir accepted"},
           {{"--session-dir", session, "--root", root, "--dyld", "--battery-socket"},
            "battery socket without value accepted"},
           {{"--session-dir", session, "--battery-socket", "battery.sock",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "relative battery socket accepted"},
           {{"--session-dir", session, "--battery-socket=",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "empty battery socket accepted"},
           {{"--session-dir", session, "--battery-socket", sockets + "/../battery.sock",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket with '..' accepted"},
           {{"--session-dir", session, "--battery-socket", session,
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket equal to session dir accepted"},
           {{"--session-dir", session, "--battery-socket", g_tmp + "/outside.sock",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket outside session accepted"},
           {{"--session-dir", session, "--battery-socket", session + "/missing/battery.sock",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket with missing parent accepted"},
           {{"--session-dir", session, "--battery-socket", not_socket,
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket on a regular file accepted"},
           {{"--session-dir", session, "--battery-socket",
             sockets + "/" + std::string(120, 'b'),
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "oversized battery socket accepted"},
           {{"--session-dir", session, "--panel-socket", panel_socket,
             "--battery-socket", panel_socket,
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket sharing panel path accepted"},
           {{"--session-dir", session, "--audio-socket", audio_socket,
             "--battery-socket", audio_socket,
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket sharing audio path accepted"},
           {{"--session-dir", session, "--panel-socket", panel_socket,
             "--battery-socket", sockets + "//panel.sock",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket aliasing panel path with repeated slashes accepted"},
           {{"--session-dir", session, "--audio-socket", audio_socket,
             "--battery-socket", sockets + "/./audio.sock",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket aliasing audio path with '.' accepted"},
           {{"--session-dir", session, "--panel-socket", panel_socket,
             "--battery-socket", panel_socket + "/",
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "battery socket aliasing panel path with trailing slash accepted"},
           {{"--session-dir", session, "--panel-socket", panel_socket,
             "--audio-socket", panel_socket,
             "--root", root, "--dyld", "--", "/usr/bin/x"},
            "panel and audio sockets sharing a path accepted"},
       }) {
    CliOptions opts;
    int code = 0;
    if (parse(bad.first, opts, code)) {
      detail = bad.second;
      return false;
    }
    if (code != kExitUsage) {
      detail = bad.second + " (exit code != 2)";
      return false;
    }
  }
  {
    CliOptions opts;
    int code = 0;
    if (!parse({"--battery-socket", battery_socket, "--session-dir", session,
                "--root", root, "--dyld", "--", "/usr/bin/hello"}, opts, code)) {
      detail = "battery socket parse failed";
      return false;
    }
    if (!opts.has_battery_socket || opts.battery_socket != battery_socket) {
      detail = "battery socket fields mismatch";
      return false;
    }
    if (!opts.has_session_dir || opts.has_panel_socket || opts.has_audio_socket ||
        opts.has_gpu_socket || opts.guest_path != "/usr/bin/hello") {
      detail = "battery socket changed unrelated options";
      return false;
    }
  }
  {
    CliOptions opts;
    int code = 0;
    const std::string first = sockets + "/battery-first.sock";
    const std::string second = sockets + "/battery-second.sock";
    if (!parse({"--session-dir", session,
                "--panel-socket", first,
                "--battery-socket", first,
                "--battery-socket=" + second,
                "--root", root, "--dyld", "--", "/usr/bin/hello"}, opts, code)) {
      detail = "duplicate battery socket parse failed";
      return false;
    }
    if (!opts.has_panel_socket || opts.panel_socket != first ||
        !opts.has_battery_socket || opts.battery_socket != second) {
      detail = "duplicate --battery-socket did not keep the last value";
      return false;
    }
  }
  {
    CliOptions opts;
    int code = 0;
    if (!parse({"--session-dir", session,
                "--panel-socket", panel_socket,
                "--audio-socket", audio_socket,
                "--battery-socket", battery_socket,
                "--root", root, "--dyld", "--", "/usr/bin/hello"}, opts, code)) {
      detail = "distinct panel/audio/battery socket paths rejected";
      return false;
    }
    if (!opts.has_panel_socket || opts.panel_socket != panel_socket ||
        !opts.has_audio_socket || opts.audio_socket != audio_socket ||
        !opts.has_battery_socket || opts.battery_socket != battery_socket) {
      detail = "distinct socket path fields mismatch";
      return false;
    }
  }
  {
    CliOptions opts;
    int code = 0;
    if (parse({"--session-dir", session,
               "--panel-socket", panel_socket,
               "--battery-socket", session + "/sockets//./panel.sock",
               "--root", root, "--dyld", "--", "/usr/bin/hello"}, opts, code)) {
      detail = "aliased battery/panel socket collision accepted";
      return false;
    }
    std::string text;
    if (code != kExitUsage || !read_all(capture, text) ||
        text.find("--panel-socket") == std::string::npos ||
        text.find("--battery-socket") == std::string::npos ||
        text.find("same socket path") == std::string::npos) {
      detail = "aliased battery/panel socket collision was not clearly rejected";
      return false;
    }
  }
  {
    CliOptions opts;
    int code = 0;
    if (!parse({"--root", root, "--dyld", "--", "/usr/bin/hello",
                "--battery-socket", battery_socket}, opts, code)) {
      detail = "guest argv containing --battery-socket parse failed";
      return false;
    }
    if (opts.has_battery_socket || !opts.battery_socket.empty() ||
        opts.guest_path != "/usr/bin/hello" ||
        opts.guest_args != std::vector<std::string>{"--battery-socket", battery_socket}) {
      detail = "--battery-socket after guest path was not passed through as guest argv";
      return false;
    }
  }
  const std::string usage(usage_text());
  for (const char* token : {"--boot-mode", "--session-dir", "--panel-socket",
                            "--audio-socket", "--battery-socket", "--dyld"}) {
    if (usage.find(token) == std::string::npos) {
      detail = std::string("usage text missing ") + token;
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Case 2: official three-line banner printed once by cider's CLI only
// ---------------------------------------------------------------------------
bool case_banner_once(std::string& detail) {
  const std::string banner_path = g_tmp + "/case2-banner.err";
  const pid_t child = ::fork();
  if (child == 0) {
    const int fd = ::open(banner_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
      (void)::dup2(fd, STDERR_FILENO);
      ::close(fd);
    }
    std::vector<std::string> store = {"cider", "--help"};
    std::vector<char*> argv;
    for (std::string& s : store) {
      argv.push_back(const_cast<char*>(s.c_str()));
    }
    cider::runner::CliOptions opts;
    int code = 0;
    (void)cider::runner::prepare_cli(static_cast<int>(argv.size()), argv.data(), opts, code);
    _exit(code);
  }
  int status = 0;
  if (child < 0 || wait_child(child, status) != 0 || !WIFEXITED(status) ||
      WEXITSTATUS(status) != 0) {
    detail = "cider --help child did not exit 0";
    return false;
  }
  std::string text;
  if (!read_all(banner_path, text)) {
    detail = "cannot read captured banner";
    return false;
  }
  if (cider::session::count_banner_occurrences(text) != 1) {
    detail = "welcome banner occurred other than once";
    return false;
  }
  const std::string head = "ALL Drivers OK!\nHooray!\nWelcome to Cider Framework Environment alpha 0.2.";
  if (text.rfind(head, 0) != 0) {
    detail = "stderr does not start with the official three-line banner";
    return false;
  }
  const std::size_t third_end = text.find('\n', head.size());
  if (third_end == std::string::npos || third_end + 1 < 6 ||
      text.compare(third_end - 2, 2, " !") != 0) {
    detail = "banner version line does not end with ' !' followed by newline";
    return false;
  }
  std::size_t first_lines = 0;
  for (std::size_t pos = 0; pos < text.size() && first_lines < 3; ++pos) {
    if (text[pos] == '\n') {
      ++first_lines;
    }
  }
  if (first_lines != 3) {
    detail = "banner is not three lines";
    return false;
  }

  // The session launcher itself must never emit the banner; only the guest /
  // cider process writes it, and its own streams are captured in the logs.
  cider::session::Session session;
  if (!make_session(g_tmp + "/case2/base", g_tmp + "/case2/disk", "", session, detail)) {
    return false;
  }
  cider::session::LaunchOptions options;
  options.argv = {"/bin/sh", "-c", "echo child-out; echo child-err >&2; exit 0"};
  cider::session::LaunchResult result;
  std::string error;
  const std::string launcher_err = run_capturing_stderr(g_tmp + "/case2-launcher.err", [&] {
    (void)cider::session::run_session_child(session, options, result, error);
  });
  if (cider::session::count_banner_occurrences(launcher_err) != 0 ||
      launcher_err.find("ALL Drivers OK!") != std::string::npos) {
    detail = "session launcher wrote a welcome banner to stderr";
    return false;
  }
  std::string out_log;
  std::string err_log;
  if (!read_all(session.layout.logs + "/child.out", out_log) ||
      !read_all(session.layout.logs + "/child.err", err_log) ||
      out_log != "child-out\n" || err_log != "child-err\n") {
    detail = "child logs missing or wrong";
    return false;
  }
  const std::string ignored = run_capturing_stderr(g_tmp + "/case2-destroy.err", [&] {
    std::string destroy_error;
    (void)cider::session::destroy_session(session, destroy_error);
  });
  (void)ignored;
  return true;
}

// ---------------------------------------------------------------------------
// Case 3: exit values propagated by the session launcher
// ---------------------------------------------------------------------------
bool case_exit_values(std::string& detail) {
  cider::session::Session session;
  if (!make_session(g_tmp + "/case3/base", g_tmp + "/case3/disk", "", session, detail)) {
    return false;
  }
  std::string error;
  auto run = [&](std::vector<std::string> argv, int timeout_ms,
                 cider::session::LaunchResult& result) {
    cider::session::LaunchOptions options;
    options.argv = std::move(argv);
    options.timeout_ms = timeout_ms;
    if (cider::session::run_session_child(session, options, result, error) !=
        cider::session::Status::ok) {
      detail = "run_session_child failed: " + error;
      return false;
    }
    return true;
  };
  cider::session::LaunchResult result;
  if (!run({"/bin/sh", "-c", "exit 7"}, 0, result)) {
    return false;
  }
  if (result.exit_code != 7 || result.signaled || result.timed_out) {
    detail = "exit 7 not propagated";
    return false;
  }
  if (!run({"/bin/sh", "-c", "exit 0"}, 0, result) || result.exit_code != 0) {
    detail = "exit 0 not propagated";
    return false;
  }
  if (!run({"/bin/sh", "-c", "kill -TERM $$"}, 0, result)) {
    return false;
  }
  if (!result.signaled || result.signal != SIGTERM ||
      result.exit_code != 128 + SIGTERM) {
    detail = "signal death not reported as 128+SIGTERM";
    return false;
  }
  const auto start = std::chrono::steady_clock::now();
  if (!run({"/bin/sh", "-c", "sleep 5"}, 250, result)) {
    return false;
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - start)
                           .count();
  if (!result.timed_out || result.exit_code != 124 || elapsed > 3000) {
    detail = "timeout not enforced with exit code 124";
    return false;
  }
  if (!run({"/nonexistent/cider-session-prog"}, 0, result) || result.exit_code != 127) {
    detail = "exec failure not reported as 127";
    return false;
  }
  std::string destroy_error;
  (void)cider::session::destroy_session(session, destroy_error);
  return true;
}

// ---------------------------------------------------------------------------
// Case 4: concurrent sessions A/B isolation and symlink/path escape rejection
// ---------------------------------------------------------------------------
bool case_session_isolation(std::string& detail) {
  const std::string root = g_tmp + "/case4";
  const std::string source = root + "/source";
  if (!make_source_tree(source, detail)) {
    return false;
  }
  const uint64_t digest0 = digest_tree(source);

  cider::session::Session a;
  cider::session::Session b;
  if (!make_session(root + "/base", root + "/disk", source, a, detail) ||
      !make_session(root + "/base", root + "/disk", source, b, detail)) {
    return false;
  }
  if (a.layout.dir == b.layout.dir) {
    detail = "A and B share a session directory";
    return false;
  }

  // No hard links: every copied file has nlink == 1 and a distinct inode.
  for (const cider::session::Session* session : {&a, &b}) {
    for (const char* rel : {"a.txt", "delete-me.txt", "sub/b.bin", "sub/deep/c.txt"}) {
      const std::string sp = source + "/" + rel;
      const std::string dp = session->layout.root + "/" + rel;
      struct stat src_st {};
      struct stat dst_st {};
      if (::lstat(sp.c_str(), &src_st) != 0 || ::lstat(dp.c_str(), &dst_st) != 0) {
        detail = std::string("missing clone entry ") + rel;
        return false;
      }
      if (dst_st.st_nlink != 1) {
        detail = std::string("hard link detected for ") + rel;
        return false;
      }
      if (dst_st.st_dev == src_st.st_dev && dst_st.st_ino == src_st.st_ino) {
        detail = std::string("clone shares source inode for ") + rel;
        return false;
      }
    }
  }

  // A misbehaves: in-place write, truncate, rename, delete and link escapes.
  const std::string a_a = a.layout.root + "/a.txt";
  const int fd = ::open(a_a.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0 || ::pwrite(fd, "ALPHA", 5, 0) != 5) {
    if (fd >= 0) {
      ::close(fd);
    }
    detail = "in-place write in A failed";
    return false;
  }
  ::close(fd);
  if (::truncate((a.layout.root + "/sub/b.bin").c_str(), 3) != 0) {
    detail = "truncate in A failed";
    return false;
  }
  if (::rename((a.layout.root + "/sub/deep/c.txt").c_str(),
               (a.layout.root + "/sub/deep/moved.txt").c_str()) != 0) {
    detail = "rename in A failed";
    return false;
  }
  if (::unlink((a.layout.root + "/sub/deep/moved.txt").c_str()) != 0 ||
      ::unlink((a.layout.root + "/delete-me.txt").c_str()) != 0) {
    detail = "delete in A failed";
    return false;
  }

  std::string error;
  if (::symlink((source + "/a.txt").c_str(), (a.layout.root + "/escape").c_str()) != 0 ||
      ::symlink(source.c_str(), (a.layout.root + "/srcdir").c_str()) != 0) {
    detail = "cannot create escape symlinks in A";
    return false;
  }
  if (cider::session::write_session_file(a, "root/escape", "pwn", 0644, error) ==
      cider::session::Status::ok) {
    detail = "write through a file symlink was not rejected";
    return false;
  }
  if (cider::session::write_session_file(a, "root/srcdir/a.txt", "pwn", 0644, error) ==
      cider::session::Status::ok) {
    detail = "write through a directory symlink was not rejected";
    return false;
  }
  if (cider::session::write_session_file(a, "../source/a.txt", "pwn", 0644, error) ==
      cider::session::Status::ok) {
    detail = "write with '..' escape was not rejected";
    return false;
  }
  if (cider::session::write_session_file(a, source + "/a.txt", "pwn", 0644, error) ==
      cider::session::Status::ok) {
    detail = "write with absolute path was not rejected";
    return false;
  }
  if (cider::session::write_session_file(a, "logs/note.txt", "inside", 0644, error) !=
      cider::session::Status::ok) {
    detail = "legitimate in-session write failed: " + error;
    return false;
  }
  std::string note;
  if (!read_all(a.layout.dir + "/logs/note.txt", note) || note != "inside") {
    detail = "in-session write not visible";
    return false;
  }

  // A's own mutations applied.
  std::string a_content;
  struct stat b_st {};
  if (!read_all(a_a, a_content) || a_content.rfind("ALPHA\n", 0) != 0) {
    detail = "in-place write content wrong in A";
    return false;
  }
  if (::lstat((a.layout.root + "/sub/b.bin").c_str(), &b_st) != 0 || b_st.st_size != 3 ||
      !path_exists(a.layout.dir + "/logs/note.txt") ||
      path_exists(a.layout.root + "/sub/deep/moved.txt") ||
      path_exists(a.layout.root + "/delete-me.txt")) {
    detail = "A mutations not reflected";
    return false;
  }

  // Source and B are unchanged.
  if (digest_tree(source) != digest0) {
    detail = "source tree changed after A mutations";
    return false;
  }
  if (digest_tree(b.layout.root) != digest0) {
    detail = "session B changed after A mutations";
    return false;
  }

  // A symlinked session path is rejected; cleanup never treats it as a session.
  const std::string link_dir = root + "/base/cider-symlinked";
  if (::symlink(a.layout.dir.c_str(), link_dir.c_str()) == 0) {
    cider::session::Session linked;
    std::string link_error;
    if (cider::session::open_session(link_dir, linked, link_error) ==
        cider::session::Status::ok) {
      detail = "open_session accepted a symlinked session path";
      return false;
    }
    ::unlink(link_dir.c_str());
  }

  std::string destroy_error;
  if (cider::session::destroy_session(a, destroy_error) != cider::session::Status::ok ||
      cider::session::destroy_session(b, destroy_error) != cider::session::Status::ok) {
    detail = "destroy failed: " + destroy_error;
    return false;
  }
  if (path_exists(a.layout.dir) || path_exists(b.layout.dir)) {
    detail = "session directories still exist after destroy";
    return false;
  }
  if (digest_tree(source) != digest0) {
    detail = "source tree changed after destroy";
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Case 5: concurrent holders; SIGKILL A, cleanup reclaims only A, B survives
// ---------------------------------------------------------------------------
bool case_concurrent_kill_cleanup(std::string& detail) {
  const std::string root = g_tmp + "/case5";
  const std::string source = root + "/source";
  const std::string base = root + "/base";
  if (!make_source_tree(source, detail)) {
    return false;
  }
  const uint64_t digest0 = digest_tree(source);
  const std::string report_a = root + "/report-a.txt";
  const std::string report_b = root + "/report-b.txt";
  const std::vector<std::string> common = {"hold", "--base", base,
                                           "--source", source, "--disk-base",
                                           root + "/disk", "--seconds", "30"};
  std::vector<std::string> args_a = common;
  args_a.push_back("--report");
  args_a.push_back(report_a);
  std::vector<std::string> args_b = common;
  args_b.push_back("--report");
  args_b.push_back(report_b);
  const pid_t holder_a = spawn_self(args_a);
  const pid_t holder_b = spawn_self(args_b);
  if (holder_a < 0 || holder_b < 0) {
    detail = "cannot spawn holders";
    return false;
  }
  std::string text_a;
  std::string text_b;
  if (!wait_for_file(report_a, text_a) || !wait_for_file(report_b, text_b)) {
    ::kill(holder_a, SIGKILL);
    ::kill(holder_b, SIGKILL);
    detail = "holders did not report session directories";
    return false;
  }
  const std::string dir_a = trim_newline(text_a);
  const std::string dir_b = trim_newline(text_b);
  if (dir_a == dir_b || !is_dir_path(dir_a) || !is_dir_path(dir_b)) {
    ::kill(holder_a, SIGKILL);
    ::kill(holder_b, SIGKILL);
    detail = "holders created invalid/duplicate session directories";
    return false;
  }
  cider::session::Session session_b;
  std::string error;
  if (cider::session::open_session(dir_b, session_b, error) !=
      cider::session::Status::ok) {
    ::kill(holder_a, SIGKILL);
    ::kill(holder_b, SIGKILL);
    detail = "cannot open B: " + error;
    return false;
  }
  if (cider::session::write_session_file(session_b, "logs/b-before.txt", "b0", 0644,
                                         error) != cider::session::Status::ok) {
    ::kill(holder_a, SIGKILL);
    ::kill(holder_b, SIGKILL);
    detail = "cannot write B before kill: " + error;
    return false;
  }

  // Hard-kill A's owner; B's owner stays alive.
  ::kill(holder_a, SIGKILL);
  int status = 0;
  (void)wait_child(holder_a, status);
  std::size_t removed = 0;
  if (cider::session::cleanup_owned_sessions(base, removed, error) !=
      cider::session::Status::ok) {
    ::kill(holder_b, SIGKILL);
    (void)wait_child(holder_b, status);
    detail = "cleanup failed: " + error;
    return false;
  }
  if (removed != 1) {
    ::kill(holder_b, SIGKILL);
    (void)wait_child(holder_b, status);
    detail = "cleanup removed " + std::to_string(removed) + " sessions, expected 1";
    return false;
  }
  if (path_exists(dir_a)) {
    ::kill(holder_b, SIGKILL);
    (void)wait_child(holder_b, status);
    detail = "killed session A was not removed";
    return false;
  }
  if (!is_dir_path(dir_b)) {
    ::kill(holder_b, SIGKILL);
    (void)wait_child(holder_b, status);
    detail = "live session B was removed";
    return false;
  }

  // B is still usable after A's teardown and source is untouched.
  cider::session::Session reopened_b;
  if (cider::session::open_session(dir_b, reopened_b, error) !=
          cider::session::Status::ok ||
      cider::session::write_session_file(reopened_b, "logs/b-after.txt", "b1", 0644,
                                         error) != cider::session::Status::ok) {
    ::kill(holder_b, SIGKILL);
    (void)wait_child(holder_b, status);
    detail = "session B unusable after A cleanup: " + error;
    return false;
  }
  std::string b_after;
  if (!read_all(dir_b + "/logs/b-after.txt", b_after) || b_after != "b1") {
    ::kill(holder_b, SIGKILL);
    (void)wait_child(holder_b, status);
    detail = "B read-back failed after A cleanup";
    return false;
  }
  if (digest_tree(source) != digest0) {
    ::kill(holder_b, SIGKILL);
    (void)wait_child(holder_b, status);
    detail = "source changed after cleanup";
    return false;
  }

  ::kill(holder_b, SIGKILL);
  (void)wait_child(holder_b, status);
  removed = 0;
  if (cider::session::cleanup_owned_sessions(base, removed, error) !=
          cider::session::Status::ok ||
      removed != 1 || path_exists(dir_b)) {
    detail = "cleanup did not reclaim B after its owner exited";
    return false;
  }
  if (digest_tree(source) != digest0) {
    detail = "source changed after final cleanup";
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Case 6: device links off by default (no TCP listener), Unix sockets bounded
// ---------------------------------------------------------------------------
bool case_device_links(std::string& detail) {
  const std::string root = g_tmp + "/case6";
  cider::session::Session session;
  if (!make_session(root + "/base", root + "/disk", "", session, detail)) {
    return false;
  }
  const int panel_port = 27042;
  const int audio_port = 27043;

  cider::session::DeviceLinks links;
  std::string error;
  if (cider::session::resolve_device_links(session, nullptr, nullptr, links, error) !=
      cider::session::Status::ok) {
    detail = "default device plan failed: " + error;
    return false;
  }
  if (links.tcp_port != 0 || !links.panel_socket.empty() || !links.audio_socket.empty()) {
    detail = "default device plan is not closed";
    return false;
  }
  if (cider::session::tcp_port_open(panel_port) || cider::session::tcp_port_open(audio_port)) {
    detail = "a TCP listener is already present on 27042/27043 before the child ran";
    return false;
  }

  // Child applies the default plan and holds; no listener may appear.
  const std::string report = root + "/plan.txt";
  const pid_t child =
      spawn_self({"device-plan", "--session", session.layout.dir, "--report", report,
                  "--hold-ms", "900"});
  if (child < 0) {
    detail = "cannot spawn device-plan child";
    return false;
  }
  std::string plan;
  if (!wait_for_file(report, plan)) {
    ::kill(child, SIGKILL);
    int status = 0;
    (void)wait_child(child, status);
    detail = "device-plan child did not report";
    return false;
  }
  if (plan.find("tcp_port=0") == std::string::npos ||
      plan.find("panel_socket= audio_socket=") == std::string::npos) {
    ::kill(child, SIGKILL);
    int status = 0;
    (void)wait_child(child, status);
    detail = "unexpected device plan: " + trim_newline(plan);
    return false;
  }
  if (cider::session::tcp_port_open(panel_port) || cider::session::tcp_port_open(audio_port)) {
    ::kill(child, SIGKILL);
    int status = 0;
    (void)wait_child(child, status);
    detail = "TCP listener present with devices omitted";
    return false;
  }
  int status = 0;
  if (wait_child(child, status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    detail = "device-plan child failed";
    return false;
  }

  const std::string panel = session.layout.sockets + "/panel.sock";
  const std::string audio = session.layout.sockets + "/audio.sock";
  if (cider::session::resolve_device_links(session, &panel, nullptr, links, error) !=
          cider::session::Status::ok ||
      links.tcp_port != 0 || links.panel_socket != panel || !links.audio_socket.empty()) {
    detail = "panel socket inside session rejected: " + error;
    return false;
  }
  if (cider::session::resolve_device_links(session, &panel, &audio, links, error) !=
          cider::session::Status::ok ||
      links.tcp_port != 0 || links.panel_socket != panel || links.audio_socket != audio) {
    detail = "panel+audio sockets inside session rejected: " + error;
    return false;
  }
  const std::string outside = root + "/outside.sock";
  if (cider::session::resolve_device_links(session, &outside, nullptr, links, error) ==
      cider::session::Status::ok) {
    detail = "socket outside the session was accepted";
    return false;
  }
  const std::string too_long = session.layout.sockets + "/" + std::string(120, 'a') + ".sock";
  if (cider::session::resolve_device_links(session, &too_long, nullptr, links, error) ==
      cider::session::Status::ok) {
    detail = "socket path longer than sun_path was accepted";
    return false;
  }
  const std::string dotdot = session.layout.sockets + "/../sockets/x.sock";
  if (cider::session::resolve_device_links(session, &dotdot, nullptr, links, error) ==
      cider::session::Status::ok) {
    detail = "socket path with '..' was accepted";
    return false;
  }
  const std::string plain = session.layout.sockets + "/plain";
  if (!write_all(plain, "not a socket")) {
    detail = "cannot create plain file";
    return false;
  }
  if (cider::session::resolve_device_links(session, &plain, nullptr, links, error) ==
      cider::session::Status::ok) {
    detail = "socket path pointing at a regular file was accepted";
    return false;
  }
  const std::string link = session.layout.sockets + "/link.sock";
  if (::symlink(plain.c_str(), link.c_str()) == 0) {
    if (cider::session::resolve_device_links(session, &link, nullptr, links, error) ==
        cider::session::Status::ok) {
      detail = "symlink socket path was accepted";
      return false;
    }
  }
  const std::string missing_parent = session.layout.dir + "/nosuch/x.sock";
  if (cider::session::resolve_device_links(session, &missing_parent, nullptr, links,
                                           error) == cider::session::Status::ok) {
    detail = "socket path with missing parent was accepted";
    return false;
  }
  const std::string self_path = session.layout.dir;
  if (cider::session::resolve_device_links(session, &self_path, nullptr, links, error) ==
      cider::session::Status::ok) {
    detail = "session directory itself accepted as socket";
    return false;
  }
  std::string destroy_error;
  (void)cider::session::destroy_session(session, destroy_error);
  return true;
}

// ---------------------------------------------------------------------------
// Case 7: permissions, ownership, symbolic links and ".." rejection
// ---------------------------------------------------------------------------
bool case_path_safety(std::string& detail) {
  const std::string root = g_tmp + "/case7";
  const std::string base = root + "/base";

  // An existing base directory that other users can write is refused.
  if (!mkdirs(base, 0755)) {
    detail = "cannot create open base";
    return false;
  }
  cider::session::CreateOptions options;
  options.base_dir = base;
  options.disk_base = root + "/disk";
  cider::session::Session session;
  std::string error;
  if (cider::session::create_session(options, session, error) ==
      cider::session::Status::ok) {
    detail = "create_session accepted a world-writable base directory";
    return false;
  }
  ::rmdir(base.c_str());

  if (!make_session(base, root + "/disk", "", session, detail)) {
    return false;
  }
  // A symlink pointing at the session is not a session path.
  const std::string link = root + "/cider-symlink";
  if (::symlink(session.layout.dir.c_str(), link.c_str()) != 0) {
    detail = "cannot create session symlink";
    return false;
  }
  cider::session::Session other;
  if (cider::session::open_session(link, other, error) ==
      cider::session::Status::ok) {
    detail = "open_session accepted a symlink";
    return false;
  }
  ::unlink(link.c_str());

  // Writes that escape by absolute path, "..", or a bad name are rejected.
  for (const char* bad : {"/etc/passwd", "a/../../b", "..", ".", ""}) {
    if (cider::session::write_session_file(session, bad, "x", 0644, error) ==
        cider::session::Status::ok) {
      detail = std::string("write_session_file accepted '") + bad + "'";
      return false;
    }
  }
  // Device validation needs a session directory.
  const std::string sock = base + "/panel.sock";
  if (cider::session::validate_socket_path("", sock, error)) {
    detail = "validate_socket_path accepted an empty session dir";
    return false;
  }

  // destroy_session refuses a directory that is not a cooked session.
  const std::string foreign = root + "/foreign";
  if (!mkdirs(foreign, 0700) || !write_all(foreign + "/keep.txt", "keep")) {
    detail = "cannot create foreign directory";
    return false;
  }
  cider::session::Session forged;
  forged.layout.dir = foreign;
  forged.id = "foreign";
  if (cider::session::destroy_session(forged, error) ==
      cider::session::Status::ok) {
    detail = "destroy_session removed a non-session directory";
    return false;
  }
  if (!path_exists(foreign + "/keep.txt")) {
    detail = "foreign directory was modified";
    return false;
  }

  // cleanup leaves foreign directories and symlinks inside the base alone.
  const std::string important = base + "/important";
  if (!mkdirs(important, 0700) || !write_all(important + "/keep.txt", "keep")) {
    detail = "cannot create important directory in base";
    return false;
  }
  const std::string link_in_base = base + "/cider-link";
  if (::symlink(important.c_str(), link_in_base.c_str()) != 0) {
    detail = "cannot create symlink in base";
    return false;
  }
  // The creator process is still alive; give the session a dead owner PID so
  // cleanup reclaims it (this process being alive must keep it).
  const pid_t dead = ::fork();
  if (dead == 0) {
    _exit(0);
  }
  int dead_status = 0;
  if (dead < 0 || wait_child(dead, dead_status) != 0) {
    detail = "cannot obtain a dead owner pid";
    return false;
  }
  if (!write_all(session.layout.dir + "/owner.pid", std::to_string(dead) + "\n", 0600)) {
    detail = "cannot rewrite owner.pid";
    return false;
  }
  std::size_t removed = 0;
  if (cider::session::cleanup_owned_sessions(base, removed, error) !=
      cider::session::Status::ok) {
    detail = "cleanup_owned_sessions failed: " + error;
    return false;
  }
  if (removed != 1 || path_exists(session.layout.dir)) {
    detail = "cleanup did not remove the dead session";
    return false;
  }
  if (!path_exists(important + "/keep.txt") || !path_exists(link_in_base) ||
      !is_dir_path(important)) {
    detail = "cleanup touched foreign entries in the base";
    return false;
  }
  ::unlink(link_in_base.c_str());

  // Session directory permissions must be exactly 0700.
  cider::session::Session chmod_session;
  if (!make_session(root + "/base2", root + "/disk", "", chmod_session, detail)) {
    return false;
  }
  if (::chmod(chmod_session.layout.dir.c_str(), 0755) != 0) {
    detail = "cannot chmod session";
    return false;
  }
  if (cider::session::open_session(chmod_session.layout.dir, other, error) ==
      cider::session::Status::ok) {
    detail = "open_session accepted 0755 session directory";
    return false;
  }
  (void)::chmod(chmod_session.layout.dir.c_str(), 0700);
  if (cider::session::destroy_session(chmod_session, error) !=
      cider::session::Status::ok) {
    detail = "destroy after chmod restore failed: " + error;
    return false;
  }

  // Default directories follow XDG variables (checked in a child so the test
  // process environment stays untouched).
  const pid_t child = ::fork();
  if (child == 0) {
    ::setenv("XDG_RUNTIME_DIR", "/run/xdg-test", 1);
    ::setenv("XDG_STATE_HOME", "/state/test", 1);
    const bool ok = cider::session::default_base_dir() == "/run/xdg-test/cider" &&
                    cider::session::default_disk_base() == "/state/test/cider/disk";
    _exit(ok ? 0 : 1);
  }
  int status = 0;
  if (child < 0 || wait_child(child, status) != 0 || !WIFEXITED(status) ||
      WEXITSTATUS(status) != 0) {
    detail = "XDG default directory derivation wrong";
    return false;
  }
  return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// Case 8: exclusive single-instance lock rejects a second launcher until exit
// ---------------------------------------------------------------------------
bool case_exclusive_lock(std::string& detail) {
  const std::string root = g_tmp + "/case8";
  cider::session::Session session;
  if (!make_session(root + "/base", root + "/disk", "", session, detail)) {
    return false;
  }

  int pipefd[2] = {-1, -1};
  if (::pipe(pipefd) != 0) {
    detail = "cannot create handshake pipe";
    return false;
  }

  const pid_t holder = ::fork();
  if (holder == 0) {
    ::close(pipefd[0]);
    cider::session::SessionLock lock;
    std::string error;
    const auto status = cider::session::acquire_session_lock(session, lock, error);
    const char code = (status == cider::session::Status::ok) ? 'A' : 'X';
    const ssize_t wrote = ::write(pipefd[1], &code, 1);
    (void)wrote;
    ::close(pipefd[1]);
    if (status != cider::session::Status::ok) {
      ::_exit(2);
    }
    // Hold the exclusive lock until killed (simulates a live launcher and its
    // guest process tree running against this session).
    for (int i = 0; i < 500; ++i) {
      const struct timespec ts = {0, 20 * 1000 * 1000};
      ::nanosleep(&ts, nullptr);
    }
    ::_exit(0);
  }
  ::close(pipefd[1]);
  char code = 0;
  const ssize_t got = ::read(pipefd[0], &code, 1);
  ::close(pipefd[0]);
  if (holder < 0 || got != 1 || code != 'A') {
    if (holder > 0) {
      ::kill(holder, SIGKILL);
      int st = 0;
      (void)wait_child(holder, st);
    }
    detail = "holder child could not acquire the session lock";
    return false;
  }

  // While the holder lives, a second launcher must be refused with busy and the
  // session directory must remain intact (its shared memory is not cleared).
  cider::session::SessionLock probe;
  std::string error;
  const auto probe_status =
      cider::session::acquire_session_lock(session, probe, error);
  if (probe_status != cider::session::Status::busy || probe.held()) {
    ::kill(holder, SIGKILL);
    int st = 0;
    (void)wait_child(holder, st);
    detail = std::string("second launcher was not rejected as busy: status=") +
             cider::session::status_name(probe_status);
    return false;
  }
  if (!is_dir_path(session.layout.dir) || !is_dir_path(session.layout.logs)) {
    ::kill(holder, SIGKILL);
    int st = 0;
    (void)wait_child(holder, st);
    detail = "contended session directory was disturbed";
    return false;
  }

  // After the holder exits the lock is released and a fresh acquire succeeds.
  ::kill(holder, SIGKILL);
  int st = 0;
  (void)wait_child(holder, st);
  cider::session::SessionLock after;
  bool acquired = false;
  for (int i = 0; i < 100 && !acquired; ++i) {
    error.clear();
    if (cider::session::acquire_session_lock(session, after, error) ==
        cider::session::Status::ok) {
      acquired = true;
    } else {
      const struct timespec ts = {0, 10 * 1000 * 1000};
      ::nanosleep(&ts, nullptr);
    }
  }
  if (!acquired) {
    detail = "session lock was not released after the holder died: " + error;
    return false;
  }
  after.release();

  std::string destroy_error;
  (void)cider::session::destroy_session(session, destroy_error);
  return true;
}

int cider_session_self_test() {
  char tmpl[] = "/tmp/cider-session-selftest-XXXXXX";
  const char* created = ::mkdtemp(tmpl);
  if (created == nullptr) {
    std::fprintf(stderr, "session self-test: cannot create temp directory\n");
    return 1;
  }
  g_tmp = created;

  struct TestCase {
    const char* name;
    bool (*fn)(std::string&);
  };
  const TestCase cases[] = {
      {"boot-mode-pid", &case_boot_mode_pid},
      {"banner-once", &case_banner_once},
      {"exit-values", &case_exit_values},
      {"session-isolation", &case_session_isolation},
      {"concurrent-kill-cleanup", &case_concurrent_kill_cleanup},
      {"device-links", &case_device_links},
      {"path-safety", &case_path_safety},
      {"exclusive-lock", &case_exclusive_lock},
  };
  int failed = 0;
  int passed = 0;
  for (const TestCase& test : cases) {
    std::string detail;
    if (test.fn(detail)) {
      ++passed;
      std::printf("[PASS] %s\n", test.name);
    } else {
      ++failed;
      std::printf("[FAIL] %s: %s\n", test.name, detail.c_str());
    }
    std::fflush(stdout);
  }
  std::error_code ec;
  std::filesystem::remove_all(g_tmp, ec);
  std::printf("session self-test: %d passed, %d failed\n", passed, failed);
  return failed == 0 ? 0 : 1;
}
