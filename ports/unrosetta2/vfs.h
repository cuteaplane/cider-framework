// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Compatibility for translated runtime/exec users of the old private header.
// There is only one guest-scoped VFS implementation, in ports/upstream/bsd.
#include "../upstream/bsd/guest_vfs.h"

namespace cider::unrosetta2::bsd {
using Result = cider::upstream::bsd::Result;
using Vfs = cider::upstream::bsd::Vfs;
using OwnedFd = cider::upstream::bsd::OwnedFd;
using AttrList = cider::upstream::bsd::AttrList;
}  // namespace cider::unrosetta2::bsd
