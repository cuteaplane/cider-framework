// SPDX-License-Identifier: GPL-3.0-or-later
//
// K5 (loader): x86_64 shared-cache mapping for idroid::loader.
//
// Reuses the verified B1 parser/mapping-plan (ports/arch/x86_64/cache/
// dsc_parser.*) and D2 plan-to-file-map validation (dsc_mapper.*) for
// dyld_shared_cache_x86_64[h] plus its declared subcaches, then places the
// validated segments 1:1 into the host address space at their guest addresses
// and records them in the idroid::vm ledger (K3/A4).
//
// On top of the raw mappings it performs the work XNU's shared-cache pager
// does for x86_64 caches:
//   - decodes dyld_cache_slide_info v2 rebase chains (the on-disk x86_64 cache
//     keeps encoded pointers even at slide 0);
//   - maps the trailing dynamic data region and writes the dyld_data v3 header
//     (FileIdTuple, osCryptexPathOffset, cachePathOffset, cache path);
//   - records read-only ranges for reuse across exec (vm::set_ro_cache_ranges /
//     vm::reset_keeping) and remaps writable segments fresh per process.

#include "loader_internal.h"
#include "image_fd.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "arch/x86_64/cache/dsc_parser.h"
#include "darwin.h"
#include "fileport.h"
#include "loader.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "slide_info.h"
#include "upstream/machine/machine_abi.h"
#include "vm.h"

namespace idroid::trap {
int32_t volume_dev(const char* host_path, bool* at_root = nullptr);
}

namespace idroid::loader {

namespace {

// Non-zero sentinel returned by map_shared_cache_checked() when a target cache
// segment / dynamic page collides with an existing host mapping under
// MAP_FIXED_NOREPLACE (EEXIST) — in practice the ASLR-placed startup stack
// landing inside the guest fixed region. The caller re-execs to obtain a fresh
// layout instead of silently clobbering the host mapping.
constexpr int kCacheLayoutConflict = 4000;
bool g_layout_conflict = false;

constexpr uint64_t kPage = 4096;
constexpr uint64_t kGuestLo = 0x100000000ull;
constexpr uint64_t kGuestLimit = 1ull << 47;

constexpr uint32_t kProtRead = 1u;
constexpr uint32_t kProtWrite = 2u;
constexpr uint32_t kProtExec = 4u;

inline uint64_t page_up(uint64_t v) { return (v + kPage - 1) & ~(kPage - 1); }
inline bool guest_range_ok(uint64_t addr, uint64_t len) {
  return addr >= kGuestLo && addr <= kGuestLimit && len <= kGuestLimit - addr;
}
inline bool has_prot(uint32_t prot, uint32_t bit) { return (prot & bit) != 0; }

int to_host_prot(uint32_t prot) {
  int r = 0;
  if (prot & kProtRead) r |= PROT_READ;
  if (prot & kProtWrite) r |= PROT_WRITE;
  if (prot & kProtExec) r |= PROT_EXEC;
  return r;
}

struct WrMap {
  uint64_t addr = 0;
  uint64_t size = 0;
  uint64_t file_off = 0;
  uint64_t baseline_off = 0;
  uint32_t init_prot = 0;
  uint32_t file_idx = 0;
  bool has_baseline = false;
};

// One validated B1 plan segment ready to be placed 1:1 into guest memory
// (same file-offset/protection contract D2's build_file_map_request uses).
struct MapReq {
  uint64_t start = 0;
  uint64_t size = 0;
  uint64_t file_off = 0;
  uint32_t prot = 0;
  uint32_t max_prot = 0;
  const std::string* path = nullptr;
};

struct SlideMap {
  uint64_t vm_addr = 0;
  uint64_t vm_size = 0;
  uint64_t slide_offset = 0;
  uint64_t slide_size = 0;
  uint32_t init_prot = 0;
  uint32_t max_prot = 0;
  bool writable = false;
  std::string host_path;
};

struct KnownFile {
  uint64_t dev = 0;
  uint64_t ino = 0;
  char path[path::kMax] = {};
};

constexpr int kMaxKnown = 32;
KnownFile g_known[kMaxKnown];
int g_nknown = 0;

char g_cache_dir[path::kMax];
char g_cache_guest_file[path::kMax];
char g_cache_main_host[path::kMax];
bool g_cache_ready = false;
bool g_cache_has_overlap = false;
uint64_t g_cache_slide = 0;
uint64_t g_dynamic_addr = 0;
uint64_t g_dynamic_len = 0;
uint32_t g_cache_entries = 0;
uint32_t g_rebased_pointers = 0;
std::vector<WrMap> g_wr_maps;
std::vector<std::string> g_wr_files;
std::vector<vm::Range> g_ro_ranges;
std::vector<SlideMap> g_slide_maps;
int g_wr_baseline_fd = -1;

void close_wr_baseline() {
  if (g_wr_baseline_fd >= 0) {
    close(g_wr_baseline_fd);
    g_wr_baseline_fd = -1;
  }
  for (auto& w : g_wr_maps) {
    w.baseline_off = 0;
    w.has_baseline = false;
  }
}

void reset_cache_state() {
  close_wr_baseline();
  g_cache = SharedCache{};
  g_cache_ready = false;
  g_cache_has_overlap = false;
  g_cache_slide = 0;
  g_dynamic_addr = 0;
  g_dynamic_len = 0;
  g_cache_entries = 0;
  g_rebased_pointers = 0;
  g_wr_maps.clear();
  g_wr_files.clear();
  g_ro_ranges.clear();
  g_slide_maps.clear();
  g_cache_dir[0] = '\0';
  g_cache_guest_file[0] = '\0';
  g_cache_main_host[0] = '\0';
}

bool host_prefers_x86_64h() {
  // Single source of truth for the x86_64h decision: the full Haswell feature
  // set (FMA, MOVBE, OSXSAVE, AVX, BMI1/2, AVX2, LZCNT) with XCR0 XMM/YMM
  // state, so the cache slice and the reported guest CPU subtype agree.
  return idroid::machine::host_is_haswell();
}

std::string join_guest(const char* dir, const char* name) {
  std::string out = dir ? dir : "";
  while (out.size() > 1 && out.back() == '/') out.pop_back();
  if (out.empty() || out == "/") {
    out.clear();
  }
  out += '/';
  out += name;
  return out;
}

bool select_cache_name(const char* host_dir, const char* guest_dir,
                       std::string* host_out, std::string* guest_out) {
  const char* names[2];
  int count = 0;
  if (host_prefers_x86_64h()) {
    names[count++] = "dyld_shared_cache_x86_64h";
    names[count++] = "dyld_shared_cache_x86_64";
  } else {
    names[count++] = "dyld_shared_cache_x86_64";
  }
  for (int i = 0; i < count; ++i) {
    char host[path::kMax];
    int n = std::snprintf(host, sizeof host, "%s/%s", host_dir, names[i]);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof host) continue;
    if (access(host, R_OK) != 0) continue;
    *host_out = host;
    *guest_out = join_guest(guest_dir, names[i]);
    return true;
  }
  return false;
}

bool has_prefix_path(const char* s, const char* prefix) {
  if (!s || !prefix) return false;
  size_t n = std::strlen(prefix);
  if (std::strncmp(s, prefix, n) != 0) return false;
  return s[n] == '\0' || s[n] == '/';
}

int pread_full(int fd, void* dst, size_t len, uint64_t offset) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(fd, p + done, len - done, static_cast<off_t>(offset + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    done += static_cast<size_t>(n);
  }
  return 0;
}

// Applies a dyld_cache_slide_info v2 blob to one mapped segment. On success
// `rebased` is incremented by the number of pointer words rewritten.
int apply_slide_mapping(const SlideMap& sm, uint64_t slide, uint32_t* rebased) {
  if (sm.slide_size == 0) return 0;
  if (!guest_range_ok(sm.vm_addr, sm.vm_size) ||
      (sm.vm_addr & (kPage - 1)) != 0 || (sm.vm_size & (kPage - 1)) != 0) {
    return 8;
  }
  if (!has_prot(sm.max_prot, kProtWrite)) {
    ILOG(kLoad, "slide %#llx: maxprot %u lacks write", static_cast<unsigned long long>(sm.vm_addr),
         sm.max_prot);
    return 22;
  }
  if (sm.slide_size < 40 || sm.slide_size > (64u << 20)) {
    ILOG(kLoad, "slide %#llx: bad blob size %llu", static_cast<unsigned long long>(sm.vm_addr),
         static_cast<unsigned long long>(sm.slide_size));
    return 22;
  }

  int fd = open(sm.host_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return darwin::err(errno);
  std::vector<uint8_t> blob(static_cast<size_t>(sm.slide_size));
  const int rr = pread_full(fd, blob.data(), blob.size(), sm.slide_offset);
  close(fd);
  if (rr != 0) return 5;  // EIO

  slide::SlideInfoV2 info;
  if (!slide::parse_v2(blob.data(), blob.size(), info)) {
    ILOG(kLoad, "slide %#llx: malformed slide_info v2 blob (%zu bytes)",
         static_cast<unsigned long long>(sm.vm_addr), blob.size());
    return 22;
  }
  if (static_cast<uint64_t>(info.starts_count) * info.page_size != sm.vm_size) {
    ILOG(kLoad, "slide %#llx: size %#llx != %u pages of %u",
         static_cast<unsigned long long>(sm.vm_addr),
         static_cast<unsigned long long>(sm.vm_size), info.starts_count, info.page_size);
    return 22;
  }

  int prot = to_host_prot(sm.init_prot);
  if (sm.init_prot) prot |= PROT_READ;
  const bool restore_prot = (prot & PROT_WRITE) == 0;
  void* mapped = reinterpret_cast<void*>(sm.vm_addr);
  if (restore_prot) {
    if (mprotect(mapped, sm.vm_size, PROT_READ | PROT_WRITE) != 0)
      return darwin::err(errno);
  }

  // Walk the page-starts / page-extras chains on the private mapping.  Handles
  // no-rebase pages, single chains and multi-chain (page_extras) pages; a
  // malformed chain (page escape, missing terminator, out-of-range extras
  // index or arithmetic overflow) fails the whole mapping.
  const slide::Status st = slide::apply_v2(
      reinterpret_cast<uint8_t*>(sm.vm_addr), static_cast<size_t>(sm.vm_size),
      blob.data(), blob.size(), slide, rebased);
  int result = (st == slide::Status::ok) ? 0 : 22;
  if (result != 0) {
    ILOG(kLoad, "slide %#llx: rebase chain rejected (status %d)",
         static_cast<unsigned long long>(sm.vm_addr), static_cast<int>(st));
  }
  if (restore_prot) {
    if (mprotect(mapped, sm.vm_size, prot) != 0 && result == 0)
      result = darwin::err(errno);
  }
  return result;
}

void collect_slide_maps(const cider::cache::DscSharedCache& cache) {
  auto add = [&](const std::string& path,
                 const std::vector<cider::cache::DscSlideMapping>& maps) {
    for (const auto& m : maps) {
      if (m.slide_info_size == 0) continue;
      SlideMap sm;
      sm.vm_addr = m.vm_addr;
      sm.vm_size = m.vm_size;
      sm.slide_offset = m.slide_info_offset;
      sm.slide_size = m.slide_info_size;
      sm.init_prot = static_cast<uint32_t>(m.initial_protection);
      sm.max_prot = static_cast<uint32_t>(m.maximum_protection);
      sm.writable = has_prot(sm.max_prot, kProtWrite) || has_prot(sm.init_prot, kProtWrite);
      sm.host_path = path;
      g_slide_maps.push_back(std::move(sm));
    }
  };
  add(cache.main.path, cache.main.slide_mappings);
  for (const auto& sub : cache.subcaches) {
    if (sub.loaded) add(sub.path, sub.slide_mappings);
  }
}

int pwrite_full(int fd, const void* src, size_t len, uint64_t offset) {
  const uint8_t* p = static_cast<const uint8_t*>(src);
  size_t done = 0;
  while (done < len) {
    ssize_t n = pwrite(fd, p + done, len - done, static_cast<off_t>(offset + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    done += static_cast<size_t>(n);
  }
  return 0;
}

bool wr_map_has_addr(uint64_t addr, uint64_t size) {
  for (const auto& w : g_wr_maps) {
    if (w.addr == addr && w.size == size) return true;
  }
  return false;
}

bool wr_map_has_baseline(uint64_t addr, uint64_t size) {
  if (g_wr_baseline_fd < 0) return false;
  for (const auto& w : g_wr_maps) {
    if (w.addr == addr && w.size == size) return w.has_baseline;
  }
  return false;
}

// 在首次完整 slide 成功且 guest 尚未执行时，为所有可读可写/DATA_CONST 段建立
// 只读封存的 memfd 基线，并把当前进程也切回从基线 MAP_PRIVATE 映射。
// 后续 exec 直接从基线 MAP_PRIVATE 映射并跳过二次 rebase，大幅降低私有 COW 内存。
void seal_wr_baseline() {
  close_wr_baseline();
  if (g_wr_maps.empty()) return;

  uint64_t total = 0;
  for (const auto& w : g_wr_maps) {
    if ((to_host_prot(w.init_prot) & PROT_READ) == 0) continue;
    const uint64_t sz = page_up(w.size);
    if (sz == 0 || sz > UINT64_MAX - total) return;
    total += sz;
  }
  if (total == 0) return;

  int raw_fd = memfd_create("cider-dsc-wr-baseline", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (raw_fd < 0) return;
  // Publish this descriptor to the image guard only after sealing and
  // remapping. A high number alone does not protect it across guest spawn.
  int fd = fcntl(raw_fd, F_DUPFD_CLOEXEC, fileport::kPrivate);
  close(raw_fd);
  if (fd < 0) return;
  if (ftruncate(fd, static_cast<off_t>(total)) != 0) {
    close(fd);
    return;
  }

  uint64_t off = 0;
  std::vector<std::pair<size_t, uint64_t>> written;
  written.reserve(g_wr_maps.size());
  for (size_t i = 0; i < g_wr_maps.size(); ++i) {
    const auto& w = g_wr_maps[i];
    if ((to_host_prot(w.init_prot) & PROT_READ) == 0) continue;
    if (pwrite_full(fd, reinterpret_cast<const void*>(w.addr), static_cast<size_t>(w.size), off) != 0) {
      close(fd);
      return;
    }
    written.emplace_back(i, off);
    off += page_up(w.size);
  }

  if (fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) != 0) {
    close(fd);
    return;
  }

  // 先将当前首进程（如 launchd）的对应段切为基线 MAP_PRIVATE 共享，释放首进程私有页。
  for (const auto& item : written) {
    const auto& w = g_wr_maps[item.first];
    int prot = to_host_prot(w.init_prot);
    void* r = mmap(reinterpret_cast<void*>(w.addr), w.size, prot,
                   MAP_PRIVATE | MAP_FIXED, fd, static_cast<off_t>(item.second));
    if (r == MAP_FAILED) {
      // 极罕见失败：保持已有部分映射不受损，仅不启用未完成基线。
      close(fd);
      return;
    }
    vm::mark(w.addr, w.size, true);
  }
  memobj::bump_maps_gen();

  g_wr_baseline_fd = fd;
  for (const auto& item : written) {
    g_wr_maps[item.first].baseline_off = item.second;
    g_wr_maps[item.first].has_baseline = true;
  }
  ILOG(kLoad, "shared cache wr baseline sealed (%zu/%zu maps, %llu bytes)",
       written.size(), g_wr_maps.size(), static_cast<unsigned long long>(total));
}

int make_dynamic_region(const char* guest_dir) {
  if (g_cache.dynamic_offset == 0 || g_cache.dynamic_size == 0) return 0;
  if ((g_cache.dynamic_offset & (kPage - 1)) != 0) return 22;
  if (g_cache.base > UINT64_MAX - g_cache.dynamic_offset) return 22;
  const uint64_t addr = g_cache.base + g_cache.dynamic_offset;
  const uint64_t len = page_up(g_cache.dynamic_size);
  if (len == 0 || !guest_range_ok(addr, len)) return 22;
  for (const auto& w : g_wr_maps) {
    if (addr < w.addr + w.size && w.addr < addr + len) return 22;
  }
  for (const auto& r : g_ro_ranges) {
    if (addr < r.hi && r.lo < addr + len) return 22;
  }
  void* p = mmap(reinterpret_cast<void*>(addr), len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (p == MAP_FAILED) {
    const int de = errno;
    if (de == EEXIST) {
      g_layout_conflict = true;
      return kCacheLayoutConflict;
    }
    return darwin::err(de);
  }
  uint8_t* bytes = static_cast<uint8_t*>(p);
  static const char kMagic[16] = {'d', 'y', 'l', 'd', '_', 'd', 'a', 't',
                                  'a', ' ', ' ', ' ', ' ', 'v', '3', '\0'};
  std::memcpy(bytes, kMagic, sizeof kMagic);
  const uint32_t fsid[2] = {static_cast<uint32_t>(g_cache.dev), 0};
  const uint32_t objid[2] = {static_cast<uint32_t>(g_cache.ino),
                             static_cast<uint32_t>(g_cache.ino >> 32)};
  std::memcpy(bytes + 16, fsid, sizeof fsid);
  std::memcpy(bytes + 24, objid, sizeof objid);
  static const char kCryptex[] = "/System/Cryptexes/OS";
  const bool cryptex = has_prefix_path(guest_dir, kCryptex);
  const char* cryptex_str = cryptex ? kCryptex : "";
  const char* cache_str = g_cache_guest_file;
  const size_t cryptex_len = std::strlen(cryptex_str);
  const size_t cache_len = std::strlen(cache_str);
  uint32_t cryptex_off = 80;
  uint32_t cache_off = 256;
  if (static_cast<uint64_t>(cache_off) + cache_len + 1 > len) {
    cache_off = static_cast<uint32_t>(page_up(cryptex_off + cryptex_len + 1));
    if (static_cast<uint64_t>(cache_off) + cache_len + 1 > len) {
      munmap(p, len);
      memobj::bump_maps_gen();
      return 28;  // ENOSPC
    }
  }
  std::memcpy(bytes + 32, &cryptex_off, 4);
  std::memcpy(bytes + 36, &cache_off, 4);
  std::memcpy(bytes + cryptex_off, cryptex_str, cryptex_len + 1);
  std::memcpy(bytes + cache_off, cache_str, cache_len + 1);
  if (mprotect(p, len, PROT_READ) != 0) {
    const int e = darwin::err(errno);
    munmap(p, len);
    memobj::bump_maps_gen();
    return e;
  }
  // Record in the idroid::vm ledger after the final RO protection is in place
  // so K3's host-mapping scan records the authoritative protection.
  vm::mark(addr, len, true);
  memobj::bump_maps_gen();
  g_dynamic_addr = addr;
  g_dynamic_len = len;
  g_ro_ranges.push_back(vm::Range{addr, addr + len});
  return 0;
}

int map_status_to_errno(cider::cache::DscStatus st) {
  switch (st) {
    case cider::cache::DscStatus::ok:
      return 0;
    case cider::cache::DscStatus::file_not_found:
      return 2;  // ENOENT
    case cider::cache::DscStatus::io_error:
      return 5;  // EIO
    default:
      return 8;  // ENOEXEC
  }
}

void rollback_mapped(const std::vector<std::pair<uint64_t, uint64_t>>& mapped) {
  for (auto it = mapped.rbegin(); it != mapped.rend(); ++it) {
    munmap(reinterpret_cast<void*>(it->first), it->second);
    vm::mark(it->first, it->second, false);
  }
  if (!mapped.empty()) memobj::bump_maps_gen();
}

}  // namespace

SharedCache g_cache;
bool is_shared_cache_fd(int fd) { return fd >= 0 && fd == g_wr_baseline_fd; }
uint32_t g_platform = 1;  // PLATFORM_MACOS by default; updated from LC_BUILD_VERSION

void reset_known_files() { g_nknown = 0; }

void register_file(uint64_t dev, uint64_t ino, const char* guest_path) {
  if (!guest_path) return;
  for (int i = 0; i < g_nknown; ++i) {
    if (static_cast<uint32_t>(g_known[i].dev) == static_cast<uint32_t>(dev) &&
        g_known[i].ino == ino) {
      std::snprintf(g_known[i].path, sizeof g_known[i].path, "%s", guest_path);
      return;
    }
  }
  if (g_nknown >= kMaxKnown) return;
  g_known[g_nknown] = KnownFile{};
  g_known[g_nknown].dev = dev;
  g_known[g_nknown].ino = ino;
  std::snprintf(g_known[g_nknown].path, sizeof g_known[0].path, "%s", guest_path);
  ++g_nknown;
}

const char* known_path(uint64_t dev, uint64_t ino) {
  for (int i = 0; i < g_nknown; ++i) {
    if (static_cast<uint32_t>(g_known[i].dev) == static_cast<uint32_t>(dev) &&
        g_known[i].ino == ino) {
      return g_known[i].path;
    }
  }
  return nullptr;
}

const char* shared_cache_dir() {
  static const char* const kDirs[] = {
      "/System/Library/dyld",
      "/System/Cryptexes/OS/System/Library/dyld",
      "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
      "/System/Library/Caches/com.apple.dyld",
  };
  const char* names[2] = {"dyld_shared_cache_x86_64",
                          "dyld_shared_cache_x86_64h"};
  for (const char* dir : kDirs) {
    for (const char* name : names) {
      std::string guest = join_guest(dir, name);
      char host[path::kMax];
      if (path::resolve(guest.c_str(), true, host) == 0 && access(host, R_OK) == 0) {
        return dir;
      }
    }
  }
  return kDirs[0];
}

int map_shared_cache_checked(const char* guest_dir) {
  reset_known_files();
  reset_cache_state();
  g_layout_conflict = false;
  if (!guest_dir || !guest_dir[0]) return 22;
  if (std::strlen(guest_dir) >= sizeof g_cache_dir) return 63;
  std::snprintf(g_cache_dir, sizeof g_cache_dir, "%s", guest_dir);

  char host_dir[path::kMax];
  int e = path::resolve(guest_dir, true, host_dir);
  if (e != 0) return e;
  std::string host_main, guest_main;
  if (!select_cache_name(host_dir, guest_dir, &host_main, &guest_main)) return 2;
  if (host_main.size() >= sizeof g_cache_main_host ||
      guest_main.size() >= sizeof g_cache_guest_file) {
    return 63;
  }
  std::snprintf(g_cache_main_host, sizeof g_cache_main_host, "%s", host_main.c_str());
  std::snprintf(g_cache_guest_file, sizeof g_cache_guest_file, "%s", guest_main.c_str());

  cider::cache::DscSharedCache cache{};
  cider::cache::DscMappingPlan plan{};
  cider::cache::DscError derr{};
  cider::cache::DscStatus st =
      cider::cache::load_shared_cache_plan(host_main, cache, plan, &derr);
  if (st != cider::cache::DscStatus::ok) {
    ILOG(kLoad, "cache parse failed for %s: %s", host_main.c_str(),
         cider::cache::status_name(st));
    return map_status_to_errno(st);
  }

  st = cider::cache::validate_mapping_plan(plan, &derr);
  if (st != cider::cache::DscStatus::ok) {
    ILOG(kLoad, "cache plan rejected for %s: %s", host_main.c_str(),
         cider::cache::status_name(st));
    return map_status_to_errno(st);
  }
  if (plan.entry_count == 0) return 8;

  std::vector<MapReq> reqs;
  reqs.reserve(plan.entry_count);
  uint64_t base = UINT64_MAX;
  uint64_t max_end = 0;
  for (uint32_t i = 0; i < plan.entry_count; ++i) {
    const cider::cache::DscMappingPlanEntry& entry = plan.entries[i];
    const std::string* path = nullptr;
    uint64_t file_size = 0;
    if (entry.source_index == 0) {
      path = &cache.main.path;
      file_size = cache.main.file_size;
    } else {
      const uint32_t sub = entry.source_index - 1;
      if (sub >= cache.subcaches.size() || !cache.subcaches[sub].loaded) return 8;
      path = &cache.subcaches[sub].path;
      file_size = cache.subcaches[sub].file_size;
    }
    if (!path || path->empty()) return 8;
    const uint64_t start = entry.range.start;
    const uint64_t end = entry.range.end;
    if (end <= start) return 8;
    const uint64_t size = end - start;
    if ((start & (kPage - 1)) != 0 || (size & (kPage - 1)) != 0 ||
        !guest_range_ok(start, size) || (entry.file_offset & (kPage - 1)) != 0 ||
        entry.file_offset > file_size || size > file_size - entry.file_offset) {
      return 8;
    }
    MapReq req;
    req.start = start;
    req.size = size;
    req.file_off = entry.file_offset;
    req.prot = static_cast<uint32_t>(entry.initial_protection);
    req.max_prot = static_cast<uint32_t>(entry.maximum_protection);
    req.path = path;
    reqs.push_back(req);
    if (start < base) base = start;
    if (end > max_end) max_end = end;
  }
  if (base == UINT64_MAX || max_end <= base) return 8;

  struct stat stbuf;
  if (stat(g_cache_main_host, &stbuf) != 0) return darwin::err(errno);
  g_cache.base = base;
  g_cache.size = max_end - base;
  std::memcpy(g_cache.uuid, cache.main.header.uuid.data(), sizeof g_cache.uuid);
  g_cache.dyld_mh = cache.main.header.dyld_in_cache_mh;
  g_cache.dyld_entry = cache.main.header.dyld_in_cache_entry;
  g_cache.dynamic_offset = cache.main.header.dynamic_data_offset;
  g_cache.dynamic_size = cache.main.header.dynamic_data_max_size;
  g_cache.dev = static_cast<uint32_t>(trap::volume_dev(g_cache_main_host));
  g_cache.ino = static_cast<uint64_t>(stbuf.st_ino);
  g_cache_entries = static_cast<uint32_t>(reqs.size());

  std::vector<std::pair<uint64_t, uint64_t>> mapped;
  mapped.reserve(reqs.size() + 1);

  // Phase 1: atomically reserve every actual cache segment with
  // MAP_FIXED_NOREPLACE. If a host mapping already occupies one of these exact
  // segment windows (in practice the ASLR startup stack inside the guest fixed
  // region) we must NOT clobber it: roll back this round's reservations, flag a
  // layout conflict and let the caller re-exec into a fresh address-space
  // layout. Only our own reservations are later replaced (Phase 2), never
  // another mapping.
  std::vector<std::pair<uint64_t, uint64_t>> reserved;
  reserved.reserve(reqs.size());
  auto unreserve_all = [&]() {
    for (const auto& rr : reserved) {
      munmap(reinterpret_cast<void*>(rr.first), rr.second);
    }
    reserved.clear();
  };
  for (const MapReq& req : reqs) {
    void* rp = mmap(reinterpret_cast<void*>(req.start), req.size, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (rp == MAP_FAILED) {
      const int re = errno;
      unreserve_all();
      reset_cache_state();
      if (re == EEXIST) {
        g_layout_conflict = true;
        return kCacheLayoutConflict;
      }
      return darwin::err(re);
    }
    reserved.emplace_back(req.start, req.size);
  }

  for (const MapReq& req : reqs) {
    const uint64_t start = req.start;
    const uint64_t size = req.size;
    int fd = open(req.path->c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      const int oe = darwin::err(errno);
      unreserve_all();
      rollback_mapped(mapped);
      reset_cache_state();
      return oe;
    }
    int prot = to_host_prot(req.prot);
    void* r = mmap(reinterpret_cast<void*>(start), size, prot,
                   MAP_PRIVATE | MAP_FIXED, fd, static_cast<off_t>(req.file_off));
    const int saved = errno;
    close(fd);
    if (r == MAP_FAILED) {
      unreserve_all();
      rollback_mapped(mapped);
      reset_cache_state();
      return darwin::err(saved);
    }
    mapped.emplace_back(start, size);
    vm::mark(start, size, true);
    memobj::bump_maps_gen();

    const uint32_t init_prot = req.prot;
    const uint32_t max_prot = req.max_prot;
    if (has_prot(max_prot, kProtWrite) || has_prot(init_prot, kProtWrite)) {
      uint32_t file_idx = 0;
      bool found = false;
      for (uint32_t f = 0; f < g_wr_files.size(); ++f) {
        if (g_wr_files[f] == *req.path) {
          file_idx = f;
          found = true;
          break;
        }
      }
      if (!found) {
        file_idx = static_cast<uint32_t>(g_wr_files.size());
        g_wr_files.push_back(*req.path);
      }
      g_wr_maps.push_back(WrMap{start, size, req.file_off, 0, init_prot, file_idx, false});
    } else {
      g_ro_ranges.push_back(vm::Range{start, start + size});
    }
  }

  collect_slide_maps(cache);
  const uint64_t shared_start = cache.main.header.shared_region_start;
  if (base < shared_start) {
    rollback_mapped(mapped);
    reset_cache_state();
    return 8;
  }
  const uint64_t slide = base - shared_start;
  g_cache_slide = slide;
  for (const auto& sm : g_slide_maps) {
    if (sm.slide_size == 0) continue;
    int se = apply_slide_mapping(sm, slide, &g_rebased_pointers);
    if (se != 0) {
      rollback_mapped(mapped);
      reset_cache_state();
      return se;
    }
  }

  e = make_dynamic_region(guest_dir);
  if (e != 0) {
    rollback_mapped(mapped);
    reset_cache_state();
    return e;
  }

  // Sort and merge the kept read-only ranges, then verify they never overlap a
  // writable segment that is remapped fresh per exec.
  std::sort(g_ro_ranges.begin(), g_ro_ranges.end(),
            [](const vm::Range& a, const vm::Range& b) { return a.lo < b.lo; });
  std::vector<vm::Range> merged;
  for (const auto& r : g_ro_ranges) {
    if (!merged.empty() && r.lo <= merged.back().hi) {
      if (r.hi > merged.back().hi) merged.back().hi = r.hi;
    } else {
      merged.push_back(r);
    }
  }
  g_ro_ranges = std::move(merged);
  for (const auto& w : g_wr_maps) {
    const uint64_t whi = w.addr + w.size;
    for (const auto& r : g_ro_ranges) {
      if (w.addr < r.hi && r.lo < whi) g_cache_has_overlap = true;
    }
  }
  if (g_cache_has_overlap) {
    rollback_mapped(mapped);
    reset_cache_state();
    return 8;
  }
  vm::set_ro_cache_ranges(g_ro_ranges.empty() ? nullptr : g_ro_ranges.data(),
                          static_cast<int>(g_ro_ranges.size()));
  seal_wr_baseline();
  g_cache_ready = true;
  register_file(g_cache.dev, g_cache.ino, g_cache_guest_file);
  ILOG(kLoad, "shared cache %s base %#llx span %#llx dyld %#llx/%#llx ro %zu wr %zu/%zu dyn %#llx+%#llx rebased %u",
       g_cache_guest_file, static_cast<unsigned long long>(g_cache.base),
       static_cast<unsigned long long>(g_cache.size),
       static_cast<unsigned long long>(g_cache.dyld_mh),
       static_cast<unsigned long long>(g_cache.dyld_entry), g_ro_ranges.size(),
       g_wr_maps.size(), g_wr_files.size(), static_cast<unsigned long long>(g_dynamic_addr),
       static_cast<unsigned long long>(g_dynamic_len), g_rebased_pointers);
  return 0;
}

// A2: the guest shared cache is mapped at fixed guest addresses inside
// [0x7ff800000000,0x7fff00000000). Under ASLR the host startup stack can land
// inside one of those exact segment windows; MAP_FIXED would clobber it and
// crash. When Phase 1 detects that (MAP_FIXED_NOREPLACE EEXIST), re-exec our own
// image a bounded number of times to obtain a fresh, non-conflicting layout. The
// retry count rides in an internal env var that is never passed to the guest
// (the guest envp is explicit). execv keeps the environment; the session lock fd
// is O_CLOEXEC so it is released on exec and re-acquired by the new image. Banner
// re-printing is suppressed by the same env var in prepare_cli().
void reexec_for_cache_layout(const char* guest_dir) {
  const char* t = std::getenv("CIDER_INTERNAL_REEXEC_TRIES");
  const int tries = t ? std::atoi(t) : 0;
  if (tries >= 16) {
    fatal("guest shared-cache fixed region conflicts with a host mapping in %s after %d re-exec attempts",
          guest_dir ? guest_dir : "(null)", tries);
  }
  char cnt[16];
  std::snprintf(cnt, sizeof cnt, "%d", tries + 1);
  setenv("CIDER_INTERNAL_REEXEC_TRIES", cnt, 1);
  static char cmdbuf[8192];
  static std::vector<char*> argv;
  int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
  const ssize_t n = fd >= 0 ? read(fd, cmdbuf, sizeof cmdbuf - 1) : -1;
  if (fd >= 0) close(fd);
  argv.clear();
  if (n > 0) {
    cmdbuf[n] = '\0';
    for (ssize_t i = 0; i < n;) {
      argv.push_back(&cmdbuf[i]);
      while (i < n && cmdbuf[i] != '\0') ++i;
      ++i;
    }
  } else {
    static char exe[] = "/proc/self/exe";
    argv.push_back(exe);
  }
  argv.push_back(nullptr);
  execv("/proc/self/exe", argv.data());
  fatal("re-exec for shared-cache layout failed: %s", std::strerror(errno));
}

void map_shared_cache(const char* guest_dir) {
  const int e = map_shared_cache_checked(guest_dir);
  if (e == kCacheLayoutConflict) {
    reexec_for_cache_layout(guest_dir);  // returns only if retries exhausted / execv failed
    return;
  }
  if (e != 0) fatal("cannot map shared cache %s: errno %d", guest_dir ? guest_dir : "(null)", e);
}

void reset_and_map_shared_cache(const char* guest_dir) {
  reset_exec_state();
  if (g_cache_ready && guest_dir && std::strcmp(guest_dir, g_cache_dir) == 0 &&
      !vm::ro_cache_dirty()) {
    vm::reset_keeping(g_ro_ranges.data(), static_cast<int>(g_ro_ranges.size()));
    vm::set_ro_cache_ranges(g_ro_ranges.empty() ? nullptr : g_ro_ranges.data(),
                            static_cast<int>(g_ro_ranges.size()));
    reset_known_files();
    register_file(g_cache.dev, g_cache.ino, g_cache_guest_file);
    size_t baseline_hits = 0;
    bool need_raw_files = false;
    for (const auto& wm : g_wr_maps) {
      if (wm.has_baseline && g_wr_baseline_fd >= 0) {
        int prot = to_host_prot(wm.init_prot);
        void* r = mmap(reinterpret_cast<void*>(wm.addr), wm.size, prot,
                       MAP_PRIVATE | MAP_FIXED, g_wr_baseline_fd,
                       static_cast<off_t>(wm.baseline_off));
        if (r == MAP_FAILED) {
          ILOG(kLoad, "remap baseline @ %#llx failed (%s); falling back to raw cache files",
               static_cast<unsigned long long>(wm.addr), std::strerror(errno));
          close_wr_baseline();
          need_raw_files = true;
          break;
        }
        vm::mark(wm.addr, wm.size, true);
        ++baseline_hits;
      } else {
        need_raw_files = true;
      }
    }
    if (need_raw_files) {
      for (uint32_t f = 0; f < g_wr_files.size(); ++f) {
        int fd = open(g_wr_files[f].c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) fatal("open %s: %s", g_wr_files[f].c_str(), std::strerror(errno));
        for (const auto& wm : g_wr_maps) {
          if (wm.file_idx != f) continue;
          if (wm.has_baseline && g_wr_baseline_fd >= 0) continue;
          int prot = to_host_prot(wm.init_prot);
          void* r = mmap(reinterpret_cast<void*>(wm.addr), wm.size, prot,
                         MAP_PRIVATE | MAP_FIXED, fd, static_cast<off_t>(wm.file_off));
          if (r == MAP_FAILED) {
            const int saved = errno;
            close(fd);
            fatal("remap %s @ %#llx: %s", g_wr_files[f].c_str(),
                  static_cast<unsigned long long>(wm.addr), std::strerror(saved));
          }
          vm::mark(wm.addr, wm.size, true);
        }
        close(fd);
      }
    }
    memobj::bump_maps_gen();
    // Fresh writable pages not backed by the sealed relocated baseline still
    // carry on-disk encoded slide_info v2 pointers; decode only those.
    for (const auto& sm : g_slide_maps) {
      if (sm.slide_size == 0 || !sm.writable) continue;
      if (!wr_map_has_addr(sm.vm_addr, sm.vm_size)) continue;
      if (wr_map_has_baseline(sm.vm_addr, sm.vm_size)) continue;
      uint32_t rebased = 0;
      const int se = apply_slide_mapping(sm, g_cache_slide, &rebased);
      if (se != 0)
        fatal("slide rebase %#llx: errno %d", static_cast<unsigned long long>(sm.vm_addr), se);
      g_rebased_pointers += rebased;
    }
    ILOG(kLoad, "shared cache reused (%zu ro ranges kept, %zu/%zu wr maps from baseline)",
         g_ro_ranges.size(), baseline_hits, g_wr_maps.size());
    return;
  }
  vm::reset();
  vm::clear_ro_cache_dirty();
  map_shared_cache(guest_dir);
}

CacheDiagnostics cache_diagnostics() {
  CacheDiagnostics d;
  d.ready = g_cache_ready;
  d.base = g_cache.base;
  d.size = g_cache.size;
  d.dynamic_addr = g_dynamic_addr;
  d.dynamic_len = g_dynamic_len;
  d.ro_ranges = static_cast<uint32_t>(g_ro_ranges.size());
  d.wr_maps = static_cast<uint32_t>(g_wr_maps.size());
  d.baseline_fd = g_wr_baseline_fd;
  d.wr_files = static_cast<uint32_t>(g_wr_files.size());
  d.cache_entries = g_cache_entries;
  d.rebased_pointers = g_rebased_pointers;
  return d;
}

const char* mapped_cache_guest_path() { return g_cache_guest_file; }

// x86_64 共享缓存直接文件映射（不使用 ARM64 的 /memfd:ikernel-tsd 重写副本），
// 因此 VMA 路径本身即为原始文件路径，直接透传即可。
const char* cache_region_path(const char* name, uint64_t, uint64_t, uint64_t&) { return name; }

// ARM-only hooks: no-ops on x86_64.
void patch_pacga(uint64_t, uint32_t) {}
bool is_pacga_branch(uint64_t, uint32_t) { return false; }
void rewrite_tpidrro(uint64_t, uint64_t) {}

}  // namespace idroid::loader
