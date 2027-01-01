// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework shared host CLI front-end implementation.

#include "runner/cli.h"

#include <array>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <utility>

#include "runner/banner.h"
#include "session/path_safety.h"

namespace cider::runner {

namespace {

constexpr const char* kUsage =
    "Usage: cider [--load-only] [--root <rootfs-dir>] [--dyld] <macho-path>\n"
    "       cider --root <rootfs-dir> --dyld [--load-only] -- <guest-path> [args...]\n"
    "       cider [--boot-mode cli|launchd] [--session-dir <dir>]\n"
    "             [--panel-socket <path>] [--audio-socket <path>]\n"
    "             [--battery-socket <path>] [--wifi-socket <path>]\n"
    "             --root <rootfs-dir> --dyld -- <guest-path> [args...]\n"
    "       cider --arch arm64e --root <rootfs-dir> --dyld -- /guest/program [args...]\n"
    "       cider --arch arm64e --session-dir <private-dir> -- /static-arm64.macho [args...]\n"
    "  --arch x86_64|arm64e  guest ABI / experimental translated mode (default x86_64)\n"
    "  --require-pointer-authentication  require genuine pointer authentication\n"
    "                      currently unsupported; fail before guest execution (exit 2)\n"
    "  --boot-mode cli     single guest program as guest PID 100 (default)\n"
    "  --boot-mode launchd guest /sbin/launchd as guest PID 1\n"
    "  --session-dir DIR   prepared private session directory (0700) holding\n"
    "                      the writable guest root copy, shm, logs and sockets\n"
    "  --panel-socket PATH Unix panel socket inside the session directory\n"
    "  --audio-socket PATH Unix audio socket inside the session directory\n"
    "  --wifi-socket PATH Intel Wi-Fi socket inside the session directory\n"
    "  --battery-socket PATH Unix battery socket inside the session directory\n"
    "  --panel WxH[@PPI]   guest framebuffer resolution and physical PPI\n";

// Validates and canonicalizes a directory argument for the named option.
bool canonicalize_dir(const char* option, const std::string& raw, std::string& canonical,
                      std::string& error) {
  if (raw.empty()) {
    error = std::string("cider: ") + option + " requires a non-empty directory\n";
    return false;
  }
  char resolved[PATH_MAX] = {};
  if (::realpath(raw.c_str(), resolved) == nullptr) {
    error = std::string("cider: invalid ") + option + " " + raw + ": " +
            std::strerror(errno) + "\n";
    return false;
  }
  struct stat dir_stat {};
  if (::stat(resolved, &dir_stat) != 0 || !S_ISDIR(dir_stat.st_mode)) {
    error = std::string("cider: ") + option + " is not a directory: " + raw + "\n";
    return false;
  }
  canonical = resolved;
  return true;
}

bool contains_parent_reference(const std::string& path) {
  return cider::session::has_parent_component(path);
}

// Lexical socket-path identity: collapses repeated slashes, drops "." segments
// and trailing slashes so aliases like /a//b/./c.sock compare equal to
// /a/b/c.sock. ".." and relative paths are rejected before this is used.
std::string normalize_socket_path(std::string_view raw) {
  const bool absolute = !raw.empty() && raw[0] == '/';
  std::string normalized;
  if (absolute) {
    normalized.push_back('/');
  }
  std::size_t pos = 0;
  while (pos < raw.size()) {
    while (pos < raw.size() && raw[pos] == '/') {
      ++pos;
    }
    if (pos >= raw.size()) {
      break;
    }
    const std::size_t end = raw.find('/', pos);
    const std::size_t limit = end == std::string_view::npos ? raw.size() : end;
    const std::string_view part = raw.substr(pos, limit - pos);
    if (part != ".") {
      if (!normalized.empty() && normalized.back() != '/') {
        normalized.push_back('/');
      }
      normalized.append(part.data(), part.size());
    }
    pos = limit;
  }
  return normalized;
}

}  // namespace

const char* usage_text() noexcept { return kUsage; }

void print_usage(std::FILE* stream) noexcept {
  if (stream == nullptr) {
    return;
  }
  std::fprintf(stream, "%s", kUsage);
}

const char* guest_arch_name(GuestArch arch) noexcept {
  return arch == GuestArch::kArm64e ? "arm64e" : "x86_64";
}
bool parse_guest_arch(std::string_view text, GuestArch& arch) noexcept {
  if (text == "x86_64") { arch = GuestArch::kX86_64; return true; }
  if (text == "arm64e") { arch = GuestArch::kArm64e; return true; }
  return false;
}

const char* boot_mode_name(BootMode mode) noexcept {
  switch (mode) {
    case BootMode::kCli:
      return "cli";
    case BootMode::kLaunchd:
      return "launchd";
  }
  return "cli";
}

bool parse_boot_mode(std::string_view name, BootMode& out) noexcept {
  if (name == "cli") {
    out = BootMode::kCli;
    return true;
  }
  if (name == "launchd") {
    out = BootMode::kLaunchd;
    return true;
  }
  return false;
}

int32_t first_guest_pid(BootMode mode) noexcept {
  switch (mode) {
    case BootMode::kCli:
      return 100;
    case BootMode::kLaunchd:
      return 1;
  }
  return 100;
}

std::string guest_term_env(BootMode mode, const char* term) {
  if (mode != BootMode::kCli || !term || !*term) return {};
  // terminfo 用终端名拼接文件路径，限制为单个文件名。
  const std::string_view name(term);
  if (name.size() > 255 || name == "." || name == "..") return {};
  for (unsigned char c : name) {
    if (c <= ' ' || c >= 127 || c == '/') return {};
  }
  return std::string("TERM=") + term;
}

bool canonicalize_root(const std::string& raw, std::string& canonical,
                       std::string& error) {
  return canonicalize_dir("--root", raw, canonical, error);
}

bool canonicalize_session_dir(const std::string& raw, std::string& canonical,
                              std::string& error) {
  return canonicalize_dir("--session-dir", raw, canonical, error);
}

bool read_session_material(const std::string& session_dir, GuestArch arch,
                           std::optional<SessionMaterial>& out, std::string& error) {
  out.reset();
  error.clear();
  if (!session::check_session_dir(session_dir, error)) return false;
  int dir = ::open(session_dir.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dir < 0) { error = "cannot open session material directory"; return false; }
  int fd = ::openat(dir, "guest.materials", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  const int open_error = errno;
  ::close(dir);
  if (fd < 0) {
    if (open_error == ENOENT) return true;
    error = "cannot open private session guest.materials";
    return false;
  }
  struct stat st{};
  std::array<char, 256> bytes{};
  bool valid = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
      st.st_uid == ::geteuid() && st.st_nlink == 1 && (st.st_mode & 0777) == 0600 &&
      st.st_size > 0 && st.st_size < static_cast<off_t>(bytes.size());
  size_t done = 0;
  if (valid) {
    // Bounded, exact read on the opened object; reject concurrent changes.
    while (done < static_cast<size_t>(st.st_size)) {
      const ssize_t n = ::pread(fd, bytes.data() + done, st.st_size - done, done);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) { valid = false; break; }
      done += static_cast<size_t>(n);
    }
    char extra = 0;
    valid = valid && ::pread(fd, &extra, 1, done) == 0;
  }
  ::close(fd);
  auto bad = [&] { error = "invalid private session guest.materials descriptor"; return false; };
  if (!valid) return bad();
  std::string_view remaining(bytes.data(), done);
  auto field = [&](std::string_view key, std::string_view& value) {
    const size_t end = remaining.find('\n');
    if (end == std::string_view::npos || !remaining.starts_with(key) || end < key.size())
      return false;
    value = remaining.substr(key.size(), end - key.size());
    remaining.remove_prefix(end + 1);
    return true;
  };
  std::string_view version, architecture, build, subtype, uuid, digest;
  if (!field("version=", version) || version != "1" ||
      !field("arch=", architecture) || architecture != "arm64e" ||
      !field("build=", build) || build.empty() || build.size() > 64 ||
      !field("dyld_subtype=", subtype) || (subtype != "0" && subtype != "2") ||
      !field("cache_uuid=", uuid) || uuid.size() != 36 ||
      !field("version_sha256=", digest) || digest.size() != 64 || !remaining.empty()) return bad();
  for (unsigned char c : build) {
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
          (c >= 'a' && c <= 'z') || c == '_' || c == '-' || c == '.')) return bad();
  }
  bool nonzero = false;
  for (size_t i = 0; i < uuid.size(); ++i) {
    const char c = uuid[i];
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (c != '-') return bad();
    } else {
      if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return bad();
      nonzero |= c != '0';
    }
  }
  if (!nonzero) return bad();
  for (char c : digest)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return bad();
  if (arch != GuestArch::kArm64e) {
    error = "session material architecture arm64e conflicts with requested x86_64";
    return false;
  }
  out.emplace(SessionMaterial{GuestArch::kArm64e, std::string(build),
                              subtype == "2" ? 2u : 0u, std::string(uuid),
                              std::string(digest)});
  return true;
}

bool prepare_cli(int argc, char** argv, CliOptions& out, int& exit_code) {
  exit_code = kExitOk;

  // Startup banner always goes to stderr so guest stdout stays pristine. When
  // this process is an internal self re-exec for a non-conflicting shared-cache
  // layout (A2), the banner was already printed by the first attempt: suppress
  // it so the guest boot never emits it twice.
  if (std::getenv("CIDER_INTERNAL_REEXEC_TRIES") == nullptr &&
      !print_banner(stderr)) {
    std::fprintf(stderr, "cider: failed to write startup banner\n");
    exit_code = kExitImageError;
    return false;
  }

  bool load_only = false;
  bool has_root = false;
  bool dyld_mode = false;
  bool raw_args = false;
  std::string root_arg;
  bool has_arch = false;
  std::string arch_arg;
  bool has_boot_mode = false;
  std::string boot_mode_arg;
  bool has_session_dir = false;
  std::string session_dir_arg;
  bool has_panel_socket = false;
  bool has_log = false;
  std::string log_arg;
  std::string panel_socket_arg;
  bool has_audio_socket = false;
  std::string audio_socket_arg;
  bool has_wifi_socket = false;
  std::string wifi_socket_arg;
  bool has_battery_socket = false;
  std::string battery_socket_arg;
  bool has_gpu_socket = false;
  std::string gpu_socket_arg;
  bool has_refresh = false;
  std::string refresh_arg;
  bool has_panel = false;
  std::string panel_arg;
  std::vector<std::string> positional;

  struct ValueOption {
    const char* name;
    std::string* value;
    bool* seen;
  };
  const ValueOption value_options[] = {
      {"--arch", &arch_arg, &has_arch},
      {"--boot-mode", &boot_mode_arg, &has_boot_mode},
      {"--session-dir", &session_dir_arg, &has_session_dir},
      {"--panel-socket", &panel_socket_arg, &has_panel_socket},
      {"--audio-socket", &audio_socket_arg, &has_audio_socket},
      {"--wifi-socket", &wifi_socket_arg, &has_wifi_socket},
      {"--battery-socket", &battery_socket_arg, &has_battery_socket},
      {"--gpu", &gpu_socket_arg, &has_gpu_socket},
      {"--log", &log_arg, &has_log},
      {"--refresh", &refresh_arg, &has_refresh},
      {"--panel", &panel_arg, &has_panel},
  };

  for (int i = 1; i < argc; ++i) {
    const char* raw = argv[i];
    if (raw == nullptr) {
      continue;
    }
    if (raw_args) {
      positional.emplace_back(raw);
      continue;
    }
    const std::string_view arg(raw);
    if (arg == "--help" || arg == "-h") {
      print_usage(stderr);
      exit_code = kExitOk;
      return false;
    }
    if (arg == kRequirePointerAuthentication) {
      std::fprintf(stderr, "cider: %s\n", kPointerAuthenticationUnsupported);
      exit_code = kExitUsage;
      return false;
    }
    if (arg == "--load-only") {
      load_only = true;
      continue;
    }
    if (arg == "--dyld") {
      dyld_mode = true;
      continue;
    }
    if (arg == "--root") {
      if (i + 1 >= argc || argv[i + 1] == nullptr) {
        std::fprintf(stderr, "cider: --root requires a directory argument\n");
        print_usage(stderr);
        exit_code = kExitUsage;
        return false;
      }
      root_arg = argv[++i];
      has_root = true;
      continue;
    }
    if (arg.rfind("--root=", 0) == 0) {
      root_arg = std::string(arg.substr(7));
      has_root = true;
      continue;
    }

    bool handled_value = false;
    for (const ValueOption& option : value_options) {
      const std::string_view name(option.name);
      if (arg == name || arg.rfind(std::string(name) + "=", 0) == 0) {
        std::string value;
        if (arg == name) {
          if (i + 1 >= argc || argv[i + 1] == nullptr) {
            std::fprintf(stderr, "cider: %s requires a value argument\n", option.name);
            print_usage(stderr);
            exit_code = kExitUsage;
            return false;
          }
          value = argv[++i];
        } else {
          value = std::string(arg.substr(name.size() + 1));
        }
        if (option.seen == &has_arch && has_arch) {
          std::fprintf(stderr, "cider: repeated --arch\n");
          exit_code = kExitUsage;
          return false;
        }
        *option.value = std::move(value);
        *option.seen = true;
        handled_value = true;
        break;
      }
    }
    if (handled_value) {
      continue;
    }

    if (arg == "--") {
      raw_args = true;
      continue;
    }
    if (!arg.empty() && arg[0] == '-') {
      std::fprintf(stderr, "cider: unknown option: %s\n", raw);
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
    positional.emplace_back(raw);
    if (dyld_mode || (has_arch && arch_arg == "arm64e")) {
      // Remaining tokens after the guest path belong verbatim to the guest.
      raw_args = true;
    }
  }

  GuestArch arch = GuestArch::kX86_64;
  if (has_arch && !parse_guest_arch(arch_arg, arch)) {
    std::fprintf(stderr, "cider: invalid --arch %s (expected x86_64 or arm64e)\n",
                 arch_arg.c_str());
    exit_code = kExitUsage;
    return false;
  }

  BootMode boot_mode = BootMode::kCli;
  if (has_boot_mode && !parse_boot_mode(boot_mode_arg, boot_mode)) {
    std::fprintf(stderr, "cider: invalid --boot-mode %s (expected cli or launchd)\n",
                 boot_mode_arg.c_str());
    print_usage(stderr);
    exit_code = kExitUsage;
    return false;
  }

  if (positional.empty()) {
    std::fprintf(stderr, "cider: missing %s\n",
                 dyld_mode ? "guest path" : "Mach-O path");
    print_usage(stderr);
    exit_code = kExitUsage;
    return false;
  }

  std::string macho_path;
  std::string guest_path;
  std::vector<std::string> guest_args;
  if (dyld_mode) {
    if (!has_root && !has_session_dir) {
      std::fprintf(stderr, "cider: --dyld requires --root <rootfs-dir>\n");
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
    guest_path = positional.front();
    if (guest_path.empty() || guest_path[0] != '/') {
      std::fprintf(stderr,
                   "cider: --dyld requires an absolute guest path after --\n");
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
    guest_args.assign(positional.begin() + 1, positional.end());
  } else {
    if (positional.size() != 1 && arch != GuestArch::kArm64e) {
      std::fprintf(stderr, "cider: expected exactly one Mach-O path\n");
      exit_code = kExitUsage;
      return false;
    }
    macho_path = positional.front();
    if (arch == GuestArch::kArm64e) {
      if (has_root) {
        std::fprintf(stderr, "cider: ARM64e --root requires --dyld; static programs use --session-dir\n");
        exit_code = kExitUsage;
        return false;
      }
      if (has_session_dir && (macho_path.empty() || macho_path.front() != '/')) {
        std::fprintf(stderr, "cider: static ARM64e program must be an absolute session-root path\n");
        exit_code = kExitUsage;
        return false;
      }
      guest_args.assign(positional.begin() + 1, positional.end());
    }
    if (macho_path.empty()) {
      std::fprintf(stderr, "cider: missing Mach-O path\n");
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
  }

  // Phase 2 launchd mode: the guest's /sbin/launchd is the only entry point
  // accepted as guest PID 1.
  if (boot_mode == BootMode::kLaunchd) {
    if (!dyld_mode) {
      std::fprintf(stderr, "cider: --boot-mode launchd requires --dyld\n");
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
    if (guest_path != "/sbin/launchd") {
      std::fprintf(stderr,
                   "cider: --boot-mode launchd only runs guest /sbin/launchd "
                   "(got %s)\n",
                   guest_path.c_str());
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
  }

  std::string root_path;
  if (has_root) {
    std::string root_error;
    if (!canonicalize_root(root_arg, root_path, root_error)) {
      std::fprintf(stderr, "%s", root_error.c_str());
      // Empty root prints usage in the legacy CLI; other root errors do not.
      if (root_arg.empty()) {
        print_usage(stderr);
      }
      exit_code = kExitUsage;
      return false;
    }
  }

  std::string session_dir;
  if (has_session_dir) {
    std::string session_error;
    if (!canonicalize_session_dir(session_dir_arg, session_dir, session_error)) {
      std::fprintf(stderr, "%s", session_error.c_str());
      if (session_dir_arg.empty()) {
        print_usage(stderr);
      }
      exit_code = kExitUsage;
      return false;
    }
  }

  // Device sockets are only accepted inside a prepared session directory.
  if (has_wifi_socket && arch != GuestArch::kX86_64) {
    std::fprintf(stderr, "cider: --wifi-socket requires --arch x86_64\n");
    exit_code = kExitUsage;
    return false;
  }
  if (has_panel_socket || has_audio_socket || has_battery_socket || has_wifi_socket) {
    if (!has_session_dir) {
      std::fprintf(stderr,
                   "cider: --panel-socket/--audio-socket/--battery-socket/--wifi-socket "
                   "require --session-dir\n");
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
    struct SocketOption {
      const char* name;
      const std::string* value;
      bool seen;
    };
    const SocketOption socket_options[] = {
        {"--panel-socket", &panel_socket_arg, has_panel_socket},
        {"--audio-socket", &audio_socket_arg, has_audio_socket},
        {"--wifi-socket", &wifi_socket_arg, has_wifi_socket},
        {"--battery-socket", &battery_socket_arg, has_battery_socket},
    };
    const std::size_t socket_option_count =
        sizeof(socket_options) / sizeof(socket_options[0]);
    for (const SocketOption& option : socket_options) {
      if (!option.seen) {
        continue;
      }
      if (option.value->empty() || (*option.value)[0] != '/') {
        std::fprintf(stderr, "cider: %s requires an absolute path\n", option.name);
        print_usage(stderr);
        exit_code = kExitUsage;
        return false;
      }
      if (contains_parent_reference(*option.value)) {
        std::fprintf(stderr, "cider: %s must not contain '..'\n", option.name);
        print_usage(stderr);
        exit_code = kExitUsage;
        return false;
      }
      if (option.value->size() + 1 > cider::session::kSunPathCapacity) {
        std::fprintf(stderr, "cider: %s is too long for a Unix socket path\n",
                     option.name);
        print_usage(stderr);
        exit_code = kExitUsage;
        return false;
      }
    }

    // Each listener separately binds its own Unix socket; sharing an address
    // (including "//" or "./" aliases) would overwrite or collide with another
    // listener at startup.
    for (std::size_t i = 0; i < socket_option_count; ++i) {
      if (!socket_options[i].seen) {
        continue;
      }
      const std::string left = normalize_socket_path(*socket_options[i].value);
      for (std::size_t j = i + 1; j < socket_option_count; ++j) {
        if (!socket_options[j].seen) {
          continue;
        }
        if (left == normalize_socket_path(*socket_options[j].value)) {
          std::fprintf(stderr,
                       "cider: %s and %s cannot use the same socket path: %s\n",
                       socket_options[i].name, socket_options[j].name,
                       left.c_str());
          print_usage(stderr);
          exit_code = kExitUsage;
          return false;
        }
      }
    }

    for (const SocketOption& option : socket_options) {
      if (!option.seen) {
        continue;
      }
      std::string socket_error;
      if (!cider::session::validate_socket_path(session_dir, *option.value,
                                                socket_error)) {
        std::fprintf(stderr, "cider: invalid %s: %s\n", option.name,
                     socket_error.c_str());
        print_usage(stderr);
        exit_code = kExitUsage;
        return false;
      }
    }
  }

  int refresh_hz = 0;
  if (has_refresh) {
    char* end = nullptr;
    const long val = std::strtol(refresh_arg.c_str(), &end, 10);
    if (end == refresh_arg.c_str() || *end != '\0' || val < 15 || val > 240) {
      std::fprintf(stderr, "cider: invalid --refresh value: %s (expected 15..240)\n",
                   refresh_arg.c_str());
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
    refresh_hz = static_cast<int>(val);
  }

  uint32_t panel_width = 0;
  uint32_t panel_height = 0;
  uint32_t panel_ppi = 0;
  bool has_panel_ppi = false;
  if (has_panel) {
    const std::string::size_type at = panel_arg.find('@');
    const std::string geometry = at == std::string::npos ? panel_arg : panel_arg.substr(0, at);
    unsigned pw = 0, ph = 0;
    char trailing = '\0';
    bool valid = std::sscanf(geometry.c_str(), "%ux%u%c", &pw, &ph, &trailing) == 2 &&
                 pw >= 320 && pw <= 7680 && ph >= 200 && ph <= 4320;
    if (valid && at != std::string::npos) {
      const std::string suffix = panel_arg.substr(at + 1);
      unsigned ppi = 0;
      valid = !suffix.empty() && std::sscanf(suffix.c_str(), "%u%c", &ppi, &trailing) == 1 &&
              ppi >= 120 && ppi <= 1000;
      if (valid) {
        panel_ppi = ppi;
        has_panel_ppi = true;
      }
    }
    if (!valid) {
      std::fprintf(stderr,
                   "cider: invalid --panel value: %s (expected WxH or WxH@PPI, e.g. 2880x1800@280)\n",
                   panel_arg.c_str());
      print_usage(stderr);
      exit_code = kExitUsage;
      return false;
    }
    panel_width = pw;
    panel_height = ph;
  }

  out = CliOptions{};
  out.arch = arch;
  out.load_only = load_only;
  out.has_root = has_root;
  out.dyld_mode = dyld_mode;
  out.macho_path = std::move(macho_path);
  out.guest_path = std::move(guest_path);
  out.root_path = std::move(root_path);
  out.guest_args = std::move(guest_args);
  out.boot_mode = boot_mode;
  out.has_session_dir = has_session_dir;
  out.session_dir = std::move(session_dir);
  out.has_panel_socket = has_panel_socket;
  out.panel_socket = std::move(panel_socket_arg);
  out.has_audio_socket = has_audio_socket;
  out.audio_socket = std::move(audio_socket_arg);
  out.has_wifi_socket = has_wifi_socket;
  out.wifi_socket = std::move(wifi_socket_arg);
  out.has_battery_socket = has_battery_socket;
  out.battery_socket = std::move(battery_socket_arg);
  out.has_gpu_socket = has_gpu_socket;
  out.gpu_socket = std::move(gpu_socket_arg);
  out.has_log = has_log;
  out.log = std::move(log_arg);
  out.has_refresh_hz = has_refresh;
  out.refresh_hz = refresh_hz;
  out.has_panel_size = has_panel;
  out.panel_width = panel_width;
  out.panel_height = panel_height;
  out.has_panel_ppi = has_panel_ppi;
  out.panel_ppi = panel_ppi;
  exit_code = kExitOk;
  return true;
}

}  // namespace cider::runner
