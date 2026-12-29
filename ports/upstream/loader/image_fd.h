// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "fileport.h"

namespace idroid::loader {

bool is_shared_cache_fd(int fd);

// The executable and the sealed, relocated dyld data are both part of the
// inherited image. CLOEXEC_DEFAULT also scans high fds. Do not reserve the
// whole range, as it can contain guest descriptors.
inline bool is_image_descriptor(int fd, int executable) {
  return fd >= 0 && (fd == executable || (fd >= fileport::kPrivate && is_shared_cache_fd(fd)));
}

}  // namespace idroid::loader
