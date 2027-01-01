// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework shared host CLI front-end.
//
// Pure host-side argument parsing, startup banner, usage text and --root
// validation. Shared by the legacy `cider-legacy` runner (which keeps the
// B5/D3/D4 self-bridge, built only with CIDER_BUILD_LEGACY_BRIDGE=ON) and the
// default upstream-kernel `cider` boot entry so both executables expose
// identical CLI semantics without pulling any bridge code into `cider`.

#pragma once

#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cider::runner {

inline constexpr int kExitOk = 0;
inline constexpr int kExitImageError = 1;
inline constexpr int kExitUsage = 2;
inline constexpr int kExitExecutionError = 4;

// A requirement, never a compatibility override. No current execution
// backend establishes genuine ARM pointer-authentication semantics.
inline constexpr char kRequirePointerAuthentication[] =
    "--require-pointer-authentication";
inline constexpr char kPointerAuthenticationUnsupported[] =
    "genuine pointer authentication is unsupported by the current execution backends";

// How the guest's first process is started.
//   kCli:     one guest program, guest PID 100 (the G6 command line).
//   kLaunchd: the guest's /sbin/launchd as guest PID 1 (system boot).
enum class BootMode {
  kCli = 0,
  kLaunchd = 1,
};

const char* boot_mode_name(BootMode mode) noexcept;
bool parse_boot_mode(std::string_view name, BootMode& out) noexcept;

// The guest PID of the first process. The same value is passed to ipc::init and
// proc::init_first: 100 for a single-program cli run, 1 for a launchd boot.
int32_t first_guest_pid(BootMode mode) noexcept;

// 仅 CLI 继承宿主终端类型。空字符串表示省略该环境变量。
std::string guest_term_env(BootMode mode, const char* term);

// The default native Intel ABI is independent of optional translated guests.
enum class GuestArch { kX86_64, kArm64e };
const char* guest_arch_name(GuestArch arch) noexcept;
bool parse_guest_arch(std::string_view text, GuestArch& arch) noexcept;

// A versioned private-session descriptor written by fwprep after checking
// source and session material identities. It contains no executable paths.
struct SessionMaterial {
  GuestArch arch = GuestArch::kArm64e;
  std::string build;
  uint32_t dyld_subtype = 0;
  std::string cache_uuid;  // canonical uppercase, hyphenated UUID
  std::string version_sha256;  // lower-case SHA256 of the verified version plist
};
// Must be called while holding the existing session lock. Missing descriptor
// is the legacy case; a present but malformed/conflicting one is an error.
bool read_session_material(const std::string& session_dir, GuestArch arch,
                           std::optional<SessionMaterial>& out, std::string& error);

struct CliOptions {
  GuestArch arch = GuestArch::kX86_64;
  bool load_only = false;
  bool has_root = false;
  bool dyld_mode = false;
  std::string macho_path;
  std::string guest_path;
  std::string root_path;  // canonicalized absolute path when has_root is true
  std::vector<std::string> guest_args;

  BootMode boot_mode = BootMode::kCli;
  bool has_session_dir = false;
  std::string session_dir;  // canonicalized absolute path when has_session_dir
  bool has_panel_socket = false;
  std::string panel_socket;
  bool has_audio_socket = false;
  std::string audio_socket;
  bool has_wifi_socket = false;
  std::string wifi_socket;
  bool has_battery_socket = false;
  std::string battery_socket;
  bool has_gpu_socket = false;
  std::string gpu_socket;
  bool has_log = false;
  std::string log;  // --log categories (trap,missing,...,frames)
  bool has_refresh_hz = false;
  int refresh_hz = 0;  // --refresh HZ：面板与 DisplayPipe 刷新率
  bool has_panel_size = false;
  uint32_t panel_width = 0;
  uint32_t panel_height = 0;  // --panel WxH[@PPI]：面板与 IOFramebuffer 分辨率
  bool has_panel_ppi = false;
  uint32_t panel_ppi = 0;
};

const char* usage_text() noexcept;
void print_usage(std::FILE* stream) noexcept;

// Validates and canonicalizes a --root directory argument. On failure `error`
// contains the complete diagnostic line (including trailing newline).
bool canonicalize_root(const std::string& raw, std::string& canonical,
                       std::string& error);

// Validates and canonicalizes a --session-dir argument (it must already have
// been prepared by the launcher: an existing directory). On failure `error`
// contains the complete diagnostic line (including trailing newline).
bool canonicalize_session_dir(const std::string& raw, std::string& canonical,
                              std::string& error);

// Runs the shared CLI front half: writes the official three-line banner to
// stderr, parses arguments, validates --root and fills `out`.
// Returns true when the caller should proceed with `out`; returns false when
// the process should exit with `exit_code` (help, usage error or banner
// failure). Diagnostics are written to stderr exactly as the legacy runner
// did.
bool prepare_cli(int argc, char** argv, CliOptions& out, int& exit_code);

}  // namespace cider::runner
