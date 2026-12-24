// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <span>

namespace cider::unrosetta2 {
struct Image;

// One guest per process. A successful Darwin exit terminates the runner in ikernel.
int run(Image& image, std::span<char*> argv);
}  // namespace cider::unrosetta2
