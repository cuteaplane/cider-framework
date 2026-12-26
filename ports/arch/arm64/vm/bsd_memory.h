// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"

#include <cstdint>

namespace cider::unrosetta2::bsd_memory {

struct Result {
  int err = 0;
  uint64_t v0 = 0;
};

// Lookup returns a positive Darwin errno or an owned CLOEXEC read-only
// regular-file descriptor and its size. On success dispatch closes the copy,
// including on mmap failure; the original guest descriptor remains valid.
using BackingFdLookup = int (*)(void* context, int guest_fd, int* host_fd_out,
                                uint64_t* file_size_out);

// Args are already shifted for indirect syscalls. Anonymous mappings need
// no lookup. Without a callback, file-backed mmap fails closed.
Result dispatch(Guest& guest, uint64_t number, const uint64_t* args,
                BackingFdLookup backing_fd = nullptr, void* context = nullptr);

}  // namespace cider::unrosetta2::bsd_memory
