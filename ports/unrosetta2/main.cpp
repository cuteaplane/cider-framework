// SPDX-License-Identifier: GPL-3.0-or-later

#include "runner/arm64e.h"

#include <cstdio>
#include <cstring>

int main(int argc, char** argv) {
  using namespace cider;
  if (argc > 1 && std::strcmp(argv[1], runner::kRequirePointerAuthentication) == 0) {
    std::fprintf(stderr, "unrosetta2: %s\n",
                 runner::kPointerAuthenticationUnsupported);
    return runner::kExitUsage;
  }
  const bool dynamic = argc > 1 && std::strcmp(argv[1], "--root") == 0;
  const bool static_session = argc > 1 && std::strcmp(argv[1], "--session-dir") == 0;
  if ((!dynamic && !static_session) || argc < 5 ||
      std::strcmp(argv[3], "--") || argv[4][0] != '/') {
    std::fprintf(stderr, "usage: unrosetta2 --session-dir DIR -- /static-arm64.macho [args...]\n"
                         "       unrosetta2 --root DIR -- /guest/executable [args...]\n"
                         "       unrosetta2 --require-pointer-authentication (currently unsupported)\n");
    return runner::kExitUsage;
  }
  const int start = 4;
  runner::CliOptions options;
  options.arch = runner::GuestArch::kArm64e;
  options.dyld_mode = dynamic;
  if (dynamic) {
    options.has_root = true;
    std::string error;
    if (!runner::canonicalize_root(argv[2], options.root_path, error)) {
      std::fputs(error.c_str(), stderr);
      return runner::kExitImageError;
    }
    options.guest_path = argv[start];
  } else {
    options.has_session_dir = true;
    std::string error;
    if (!runner::canonicalize_session_dir(argv[2], options.session_dir, error)) {
      std::fputs(error.c_str(), stderr);
      return runner::kExitImageError;
    }
    options.macho_path = argv[start];
  }
  options.guest_args.assign(argv + start + 1, argv + argc);
  return runner::boot_arm64e(options);
}
