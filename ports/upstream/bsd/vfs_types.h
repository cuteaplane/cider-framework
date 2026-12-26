// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace cider::upstream::bsd {
// Normalized BSD service result, independent of CPU registers or backend.
struct Result {
  int err = 0;  // Positive Darwin errno.
  uint64_t v0 = 0;
  uint64_t v1 = 0;
};

class Vfs;
class OwnedFd;
}  // namespace cider::upstream::bsd
