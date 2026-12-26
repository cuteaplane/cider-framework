// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: UnRosetta2 prepared arm64e shared cache premap plan.

#pragma once

#include "image.h"
#include "host/linux/image/guest_input.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cider::unrosetta2 {

// Owns the prepared dyld_shared_cache files and synthesized v4 Dynamic Region
// backing the segments emitted by load_cache(). File-backed spans alias the
// mmapped InputFiles; the dynamic segment's span aliases dynamic_region.
struct Cache {
  uint64_t base = 0;
  uint64_t size = 0;
  std::string uuid;  // uppercase 8-4-4-4-12 main cache UUID
  std::vector<InputFile> files;  // main cache first, then declared subcaches
  std::vector<std::byte> dynamic_region;
  uint64_t dynamic_address = 0;
};

// Plans the optional prepared arm64e WSM shared cache under `root_fd`
// (/System/Library/dyld first, then /System/Cryptexes/OS/System/Library/dyld).
// File-backed mappings become segments with a full-range data span, absolute
// file offset and the owning file descriptor. A declared v4 Dynamic Region is
// emitted as one anonymous (fd == -1) 16 KiB segment. Alignment and overlap
// are validated by the caller. When neither cache path exists, returns true
// with cache.base == 0, an empty segment list and an empty error.
bool load_cache(int root_fd, Cache& cache, std::vector<Segment>& segments,
                std::string& error);

}  // namespace cider::unrosetta2
