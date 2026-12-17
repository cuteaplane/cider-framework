// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel host entry point.

#include "upstream/boot/boot.h"

int main(int argc, char** argv) {
  cider::runner::CliOptions options;
  int exit_code = cider::runner::kExitOk;
  if (!cider::runner::prepare_cli(argc, argv, options, exit_code)) {
    return exit_code;
  }
  return cider::upstream::boot_main(options);
}
