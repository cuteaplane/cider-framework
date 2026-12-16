// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A `cider` CLI entry point.

#include "runner/runner.h"

int main(int argc, char** argv) {
  return cider::runner::cider_main(argc, argv);
}
