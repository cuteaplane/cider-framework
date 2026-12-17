// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework shared host CLI front-end implementation.

#include "runner/cli.h"

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <sys/stat.h>
#include <utility>

#include "runner/banner.h"

namespace cider::runner {

namespace {

constexpr const char* kUsage =
    "Usage: cider [--load-only] [--root <rootfs-dir>] [--dyld] <macho-path>\n"
    "       cider --root <rootfs-dir> --dyld [--load-only] -- <guest-path> [args...]\n";

}  // namespace

const char* usage_text() noexcept { return kUsage; }

void print_usage(std::FILE* stream) noexcept {
  if (stream == nullptr) {
    return;
  }
  std::fprintf(stream, "%s", kUsage);
}

bool canonicalize_root(const std::string& raw, std::string& canonical,
                       std::string& error) {
  if (raw.empty()) {
    error = "cider: --root requires a non-empty directory\n";
    return false;
  }
  char resolved[PATH_MAX] = {};
  if (::realpath(raw.c_str(), resolved) == nullptr) {
    error = "cider: invalid --root " + raw + ": " + std::strerror(errno) + "\n";
    return false;
  }
  struct stat root_stat {};
  if (::stat(resolved, &root_stat) != 0 || !S_ISDIR(root_stat.st_mode)) {
    error = "cider: --root is not a directory: " + raw + "\n";
    return false;
  }
  canonical = resolved;
  return true;
}

bool prepare_cli(int argc, char** argv, CliOptions& out, int& exit_code) {
  exit_code = kExitOk;

  // Startup banner always goes to stderr so guest stdout stays pristine.
  if (!print_banner(stderr)) {
    std::fprintf(stderr, "cider: failed to write startup banner\n");
    exit_code = kExitImageError;
    return false;
  }

  bool load_only = false;
  bool has_root = false;
  bool dyld_mode = false;
  bool raw_args = false;
  std::string root_arg;
  std::vector<std::string> positional;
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
    if (dyld_mode) {
      // Remaining tokens after the guest path belong verbatim to the guest.
      raw_args = true;
    }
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
    if (!has_root) {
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
    if (positional.size() != 1) {
      std::fprintf(stderr, "cider: expected exactly one Mach-O path\n");
      exit_code = kExitUsage;
      return false;
    }
    macho_path = positional.front();
    if (macho_path.empty()) {
      std::fprintf(stderr, "cider: missing Mach-O path\n");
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

  out = CliOptions{};
  out.load_only = load_only;
  out.has_root = has_root;
  out.dyld_mode = dyld_mode;
  out.macho_path = std::move(macho_path);
  out.guest_path = std::move(guest_path);
  out.root_path = std::move(root_path);
  out.guest_args = std::move(guest_args);
  exit_code = kExitOk;
  return true;
}

}  // namespace cider::runner
