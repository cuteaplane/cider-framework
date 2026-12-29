// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/image/image.h"
#include "host/linux/image/guest_input.h"
#include "upstream/bsd/vfs_types.h"
#include "api/cpu.h"
#include "api/exec_transaction.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace cider::unrosetta2 {
struct Guest;
namespace bsd { using Vfs = cider::upstream::bsd::Vfs; }

namespace exec {

// Keep this object alive until Guest::install has copied its image segments.
// These are immutable snapshots, never executable host file descriptors.
struct Prepared {
  std::string path;  // canonical guest path (never a host path)
  std::vector<std::string> argv, envp;
  InputFile main_file, dyld_file;
  Image main, dyld;
  bool dynamic = false;
};

// Prepare guest BSD syscall 59. On error returns a positive Darwin errno and
// leaves out, the original Guest, and open descriptions unchanged. A zero
// only means "ready to stage"; it is NOT a return value to the old program.
int prepare(const Guest& old, bsd::Vfs& vfs, uint64_t path, uint64_t argv,
            uint64_t envp, std::unique_ptr<Prepared>& out, std::string& why);
// Host-string variant for posix_spawn: the runtime has already copied and
// validated the guest path/argv/envp before forking the child.
int prepare_host(bsd::Vfs& vfs, const std::string& path,
                 std::vector<std::string> argv, std::vector<std::string> envp,
                 uint32_t requested_platform, std::unique_ptr<Prepared>& out,
                 std::string& why);

// Write [mh?], argc, argv/NULL, envp/NULL, apple/NULL to an already mapped
// stack in the NEW Guest. sp is changed only after all ranges are checked.
// The caller supplies guest-derived apple strings (not the host environment).
int write_stack(Guest& next, const Prepared& req, uint64_t bottom, uint64_t top,
                std::span<const std::string> apple);

// Add the runtime's existing common/cache segments to the main image (and
// dyld for dynamic exec). They must include the writable stack and guard.
// On failure the active Guest and out are unchanged. On success the caller
// owns an unbound candidate with initial PC and SP, *not* a running thread.
struct Layout {
  std::span<const Segment> support;
  std::span<const std::string> apple;
  uint64_t stack_bottom, stack_top, cache_base, cache_size;
};
int stage(const Guest& old, const Prepared& req, const Layout& layout,
          std::unique_ptr<Guest>& out, std::string& why);

// Runtime uses a single pending replacement slot. Stage leaves it and the
// active Guest untouched on any failure. A second pending exec returns EAGAIN.
// Architecture metadata is published together with the image; the runtime
// owns the actual commit boundary, backend teardown and FD/thread lifecycle.
struct ImageTag {
  api::ArchSlice process_slice = api::ArchSlice::unknown;
  api::ArchSlice entry_slice = api::ArchSlice::unknown;
  DyldInfo dyld_info{};
};
using Transaction = api::StagedImage<Guest, ImageTag>;
int stage(const Guest& old, const Prepared& req, const Layout& layout,
          Transaction& transaction, std::string& why);

}  // namespace exec
}  // namespace cider::unrosetta2
