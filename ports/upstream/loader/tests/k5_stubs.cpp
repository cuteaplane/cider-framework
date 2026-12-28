// SPDX-License-Identifier: GPL-3.0-or-later
//
// Standalone K5 test stubs: a minimal idroid::vm interval ledger backed by
// host mmap/munmap (mirroring K3's ownership of the guest address space) and
// the guest device-number seam (volume_dev) normally provided by kernel/bsd_fs.cpp.

#include <sys/mman.h>
#include <sys/stat.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include "path.h"
#include "trap.h"
#include "vm.h"

namespace {

constexpr uint64_t kPage = 4096;

struct Iv {
  uint64_t lo = 0;
  uint64_t hi = 0;
};

std::vector<Iv> g_used;
std::vector<Iv> g_ro;
bool g_ro_dirty = false;

uint64_t align_down(uint64_t v) { return v & ~(kPage - 1); }
uint64_t align_up(uint64_t v) { return (v + kPage - 1) & ~(kPage - 1); }

bool overlaps(uint64_t lo, uint64_t hi, const Iv& iv) {
  return lo < iv.hi && iv.lo < hi;
}

}  // namespace

namespace k5_test {
void set_ro_cache_dirty(bool dirty) { g_ro_dirty = dirty; }
}  // namespace k5_test

namespace idroid::vm {

void reset() {
  for (const auto& iv : g_used) {
    if (iv.hi > iv.lo) munmap(reinterpret_cast<void*>(iv.lo), iv.hi - iv.lo);
  }
  g_used.clear();
  g_ro.clear();
  g_ro_dirty = false;
}

void reset_keeping(const Range* kept, int nkept) {
  std::vector<Iv> ks;
  for (int i = 0; i < nkept; ++i) {
    if (kept[i].hi > kept[i].lo) ks.push_back(Iv{kept[i].lo, kept[i].hi});
  }
  std::sort(ks.begin(), ks.end(),
            [](const Iv& a, const Iv& b) { return a.lo < b.lo; });
  std::vector<Iv> next;
  for (const auto& iv : g_used) {
    // Unmap the parts of this mapping not covered by any kept range, then
    // retain its intersection with the kept ranges.
    uint64_t cur = iv.lo;
    for (const auto& k : ks) {
      if (k.hi <= cur || k.lo >= iv.hi) continue;
      if (k.lo > cur) {
        const uint64_t end = std::min(k.lo, iv.hi);
        if (end > cur) munmap(reinterpret_cast<void*>(cur), end - cur);
      }
      if (k.hi > cur) cur = std::min(k.hi, iv.hi);
      if (cur >= iv.hi) break;
    }
    if (cur < iv.hi) munmap(reinterpret_cast<void*>(cur), iv.hi - cur);
    for (const auto& k : ks) {
      const uint64_t lo = std::max(iv.lo, k.lo);
      const uint64_t hi = std::min(iv.hi, k.hi);
      if (hi > lo) next.push_back(Iv{lo, hi});
    }
  }
  std::sort(next.begin(), next.end(),
            [](const Iv& a, const Iv& b) { return a.lo < b.lo; });
  std::vector<Iv> merged;
  for (const auto& iv : next) {
    if (!merged.empty() && iv.lo <= merged.back().hi) {
      if (iv.hi > merged.back().hi) merged.back().hi = iv.hi;
    } else {
      merged.push_back(iv);
    }
  }
  g_used = std::move(merged);
  g_ro_dirty = false;
}

void set_ro_cache_ranges(const Range* ranges, int nranges) {
  g_ro.clear();
  for (int i = 0; i < nranges; ++i) {
    if (ranges[i].hi > ranges[i].lo) g_ro.push_back(Iv{ranges[i].lo, ranges[i].hi});
  }
}

void note_ro_cache_write(uint64_t, uint64_t) { g_ro_dirty = true; }

bool ro_cache_dirty() { return g_ro_dirty; }

void clear_ro_cache_dirty() { g_ro_dirty = false; }

void mark(uint64_t addr, uint64_t len, bool used) {
  if (len == 0) return;
  const uint64_t lo = align_down(addr);
  const uint64_t hi = align_up(addr + len);
  if (hi <= lo) return;
  if (used) {
    g_used.push_back(Iv{lo, hi});
    std::sort(g_used.begin(), g_used.end(),
              [](const Iv& a, const Iv& b) { return a.lo < b.lo; });
    std::vector<Iv> merged;
    for (const auto& iv : g_used) {
      if (!merged.empty() && iv.lo <= merged.back().hi) {
        if (iv.hi > merged.back().hi) merged.back().hi = iv.hi;
      } else {
        merged.push_back(iv);
      }
    }
    g_used = std::move(merged);
  } else {
    std::vector<Iv> next;
    for (const auto& iv : g_used) {
      if (!overlaps(lo, hi, iv)) {
        next.push_back(iv);
        continue;
      }
      if (iv.lo < lo) next.push_back(Iv{iv.lo, lo});
      if (hi < iv.hi) next.push_back(Iv{hi, iv.hi});
    }
    g_used = std::move(next);
  }
}

bool is_free(uint64_t addr, uint64_t len) {
  if (len == 0) return true;
  const uint64_t lo = align_down(addr);
  const uint64_t hi = align_up(addr + len);
  for (const auto& iv : g_used) {
    if (overlaps(lo, hi, iv)) return false;
  }
  return true;
}

}  // namespace idroid::vm

namespace idroid::trap {
int32_t volume_dev(const char* host_path, bool* at_root) {
  if (at_root) *at_root = host_path && std::strcmp(host_path, path::root()) == 0;
  struct stat st;
  if (!host_path || stat(host_path, &st) != 0) return -1;
  return static_cast<int32_t>(100 + (static_cast<uint32_t>(st.st_dev) & 0xffu));
}
}  // namespace idroid::trap
