// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel host boot entry (K0).
//
// `cider` is the default production target that directly compiles the 34
// selected upstream kernel/*.cpp sources in place and links them with the
// K1-K7 platform adapters. It intentionally does NOT link the legacy
// B5/D3/D4/minimal self-bridge or cider_runner_core. The `cider-upstream`
// custom target is kept as a compatibility alias for G1/G2 audit scripts.

#pragma once

#include "runner/cli.h"

namespace cider::upstream {

// Runs the upstream-kernel boot sequence using the shared host CLI options.
// Implemented in boot/upstream_boot.cpp.
int boot_main(const cider::runner::CliOptions& options);

}  // namespace cider::upstream
