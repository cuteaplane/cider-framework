// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <span>

namespace cider::runner { struct CliOptions; struct SessionMaterial; }

namespace cider::unrosetta2 {

// Both modes use a pinned O_PATH guest root and an absolute guest argv[0].
// Static mode is selected explicitly by the CLI and requires a validated
// private session root. Dynamic mode also accepts a direct self-supplied root.
// `material` is the dynamic private-session descriptor written by fwprep.
int run(int root_fd, std::span<char*> argv,
        const runner::SessionMaterial* material = nullptr,
        const runner::CliOptions* cli = nullptr);

}  // namespace cider::unrosetta2
