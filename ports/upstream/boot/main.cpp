// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel host entry point.

#include "upstream/boot/boot.h"
#ifdef CIDER_HAS_UNROSETTA2
#include "runner/arm64e.h"
#endif

int main(int argc, char** argv) {
  cider::runner::CliOptions options;
  int exit_code = cider::runner::kExitOk;
  if (!cider::runner::prepare_cli(argc, argv, options, exit_code)) {
    return exit_code;
  }
  if (options.arch == cider::runner::GuestArch::kArm64e) {
#ifdef CIDER_HAS_UNROSETTA2
    return cider::runner::boot_arm64e(options);
#else
    std::fprintf(stderr, "cider: --arch arm64e requires CIDER_BUILD_UNROSETTA2=ON at build time\n");
    return cider::runner::kExitUsage;
#endif
  }
  return cider::upstream::boot_main(options);
}
