// SPDX-License-Identifier: GPL-3.0-or-later
//
// K5 (loader): internal state shared between the shared-cache and image
// translation units of the x86_64 idroid::loader adapter.

#pragma once

#include <cstdint>

#include "api/cpu.h"

namespace idroid::loader {

struct CacheDiagnostics {
  bool ready = false;
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t dynamic_addr = 0;
  uint64_t dynamic_len = 0;
  uint32_t ro_ranges = 0;
  uint32_t wr_maps = 0;
  int baseline_fd = -1;
  uint32_t wr_files = 0;
  uint32_t cache_entries = 0;
  uint32_t rebased_pointers = 0;
};

// Non-fatal shared-cache mapping used by reset_and_map_shared_cache() and
// tests. Returns 0 or a Darwin errno; on failure leaves no cache mappings
// behind in the guest address space.
int map_shared_cache_checked(const char* guest_dir);

// Clears the per-exec image plan (cached disk dyld mapping) before a fresh
// exec. Called by reset_and_map_shared_cache().
void reset_exec_state();

// Resets the known-file table (device/inode -> guest path).
void reset_known_files();

// Diagnostic view of the currently mapped shared cache.
CacheDiagnostics cache_diagnostics();

// Guest path of the main cache file selected for the current mapping.
const char* mapped_cache_guest_path();

// Host CPU profile used for B2 slice selection (x86_64 with AVX2 capability
// when the host supports it, so x86_64h slices/caches are preferred exactly
// when they can execute).
cider::api::CpuProfile host_cpu_profile();

}  // namespace idroid::loader
