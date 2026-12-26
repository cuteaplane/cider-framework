// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "runner/cli.h"

namespace cider::runner {
// ARM guest path of the upstream runner. Supports the shared CLI and launchd
// boot/device options using the ARM64e runtime's own guest services.
int boot_arm64e(const CliOptions& options);
}
