// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B (dyld): read-only launch facts contract shared by
// the runner (D1), cache mapper (D2), BSD/shell startup extensions (D3) and
// Mach/thread startup extensions (D4).
//
// Values are plain fixed-width fields copied into a POD so extensions can
// inspect the launched process without owning or mutating runner state.
// Guest paths are normalized absolute guest paths; host paths are canonical
// host paths inside --root. No host pointers or private environment data.

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace cider::bridge::darwin {

inline constexpr uint32_t kLaunchFactsVersion = 1;

inline constexpr size_t kLaunchGuestPathMax = 1024;
inline constexpr size_t kLaunchHostPathMax = 4096;

// Flags describing which launch components are present/ready.
inline constexpr uint32_t kLaunchFactDiskDyld = 1u << 0;
inline constexpr uint32_t kLaunchFactCacheReady = 1u << 1;
inline constexpr uint32_t kLaunchFactCacheUuid = 1u << 2;
inline constexpr uint32_t kLaunchFactSlidDyld = 1u << 3;

// First internal Mach port allocated by the B5 DarwinBridge allocator. Used
// for the "th_port" apple[] entry and verified against the bridge at run time.
inline constexpr uint32_t kLaunchDefaultMainThreadPort = 0x100;

// Image classification used by launch facts / trace diagnostics.
enum class LaunchImage : uint8_t {
  other = 0,
  main = 1,
  dyld = 2,
  shared_cache = 3,
};

struct LaunchFacts {
  uint32_t contract_version = kLaunchFactsVersion;
  uint32_t flags = 0;

  // Normalized guest paths and canonical host root.
  char guest_path[kLaunchGuestPathMax] = {};
  char interpreter_path[kLaunchGuestPathMax] = {};
  char host_root[kLaunchHostPathMax] = {};

  // Main MH_EXECUTE image facts (slide already applied when nonzero).
  uint64_t main_mh = 0;
  uint64_t main_entry_rip = 0;
  uint64_t main_slide = 0;
  uint64_t main_range_start = 0;
  uint64_t main_range_end = 0;

  // On-disk MH_DYLINKER image facts (slide already applied).
  uint64_t dyld_mh = 0;
  uint64_t dyld_entry_rip = 0;
  uint64_t dyld_slide = 0;
  uint64_t dyld_range_start = 0;
  uint64_t dyld_range_end = 0;

  // Shared cache facts; cache_ready is set only after cache mapping completes.
  uint64_t cache_base = 0;
  uint64_t cache_size = 0;
  uint64_t cache_mapping_count = 0;
  uint8_t cache_uuid[16] = {};

  // Host file identities for apple[] executable_file / dyld_file entries.
  uint64_t executable_dev = 0;
  uint64_t executable_ino = 0;
  uint64_t dyld_dev = 0;
  uint64_t dyld_ino = 0;

  // Main thread Mach port placed in apple[] th_port.
  uint32_t main_thread_port = 0;
  uint32_t reserved0 = 0;

  bool has_disk_dyld() const noexcept {
    return (flags & kLaunchFactDiskDyld) != 0;
  }
  bool cache_ready() const noexcept {
    return (flags & kLaunchFactCacheReady) != 0;
  }
  bool has_cache_uuid() const noexcept {
    return (flags & kLaunchFactCacheUuid) != 0;
  }
  bool dyld_was_slid() const noexcept {
    return (flags & kLaunchFactSlidDyld) != 0;
  }

  // Classifies an address as main/dyld/shared-cache/other and computes the
  // offset relative to that image's range start. Returns other with rel=0
  // when the address lies outside all known image ranges.
  LaunchImage classify(uint64_t address, uint64_t& relative_pc) const noexcept {
    relative_pc = 0;
    if (dyld_range_end > dyld_range_start && address >= dyld_range_start &&
        address < dyld_range_end) {
      relative_pc = address - dyld_range_start;
      return LaunchImage::dyld;
    }
    if (main_range_end > main_range_start && address >= main_range_start &&
        address < main_range_end) {
      relative_pc = address - main_range_start;
      return LaunchImage::main;
    }
    if (cache_ready() && cache_size > 0 && address >= cache_base &&
        address - cache_base < cache_size) {
      relative_pc = address - cache_base;
      return LaunchImage::shared_cache;
    }
    return LaunchImage::other;
  }

  // The first instruction executed for an on-disk dyld launch belongs to the
  // relocated MH_DYLINKER image.
  bool first_rip_is_dyld() const noexcept {
    uint64_t rel = 0;
    return classify(dyld_entry_rip, rel) == LaunchImage::dyld;
  }
};

// Safe bounded copies for the fixed char buffers.
inline bool set_launch_guest_path(LaunchFacts& facts, const char* guest_path,
                                  bool is_interpreter = false) noexcept {
  if (guest_path == nullptr) {
    return false;
  }
  const size_t len = std::strlen(guest_path);
  if (len == 0 || len + 1 > kLaunchGuestPathMax) {
    return false;
  }
  char* dst = is_interpreter ? facts.interpreter_path : facts.guest_path;
  std::memcpy(dst, guest_path, len + 1);
  return true;
}

inline bool set_launch_host_root(LaunchFacts& facts, const char* host_root) noexcept {
  if (host_root == nullptr) {
    return false;
  }
  const size_t len = std::strlen(host_root);
  if (len == 0 || len + 1 > kLaunchHostPathMax) {
    return false;
  }
  std::memcpy(facts.host_root, host_root, len + 1);
  return true;
}

static_assert(kLaunchGuestPathMax >= 1024, "guest path buffer must fit PATH_MAX");
static_assert(sizeof(LaunchFacts) <= 8192, "LaunchFacts must stay small and POD-like");

}  // namespace cider::bridge::darwin
