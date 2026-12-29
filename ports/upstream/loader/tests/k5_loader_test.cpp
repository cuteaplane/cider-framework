// SPDX-License-Identifier: GPL-3.0-or-later
//
// K5 (loader) standalone tests.
//
// Covers:
//   - shared cache mapping (main + .01 subcache) with wrong-slice/UUID
//     rejection, g_cache metadata (base/span/UUID/dev/ino/dyld/dynamic),
//     dyld_data v3 dynamic region, slide_info v2 rebase, permissions;
//   - executable mapping (thin and FAT x86_64 selection, arm64-only wrong
//     slice rejection, zero-fill, file identity/known_path);
//   - disk MH_DYLINKER mapping (slide, __all_image_info, idempotence);
//   - KernelArgs stack with [main_mh][argc] prefix, argv/envp/apple[],
//     16-byte alignment, guard page and red zone;
//   - re-exec cache reuse (kept RO ranges, fresh writable remap + slide
//     rebase, known-file reset) and full remap when ro_cache_dirty is set;
//   - codesign_parse.h x86_64 FAT slice selection consistency.

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "arch/x86_64/image/dyld_load.h"
#include "codesign_parse.h"
#include "dsmos/dsmos.h"
#include "image_fd.h"
#include "loader.h"
#include "loader_internal.h"
#include "log.h"
#include "path.h"
#include "trap.h"
#include "vm.h"

namespace k5_test {
void set_ro_cache_dirty(bool dirty);
}

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    ++g_checks;                                                              \
    if (!(cond)) {                                                           \
      ++g_failures;                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
    }                                                                        \
  } while (0)

#define CHECK_EQ(actual, expected)                                           \
  do {                                                                       \
    ++g_checks;                                                              \
    const uint64_t _a = static_cast<uint64_t>(actual);                       \
    const uint64_t _e = static_cast<uint64_t>(expected);                     \
    if (_a != _e) {                                                          \
      ++g_failures;                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s == %s (got %#llx, want %#llx)\n", \
                   __FILE__, __LINE__, #actual, #expected,                   \
                   static_cast<unsigned long long>(_a),                      \
                   static_cast<unsigned long long>(_e));                     \
    }                                                                        \
  } while (0)

#define CHECK_STR(actual, expected)                                          \
  do {                                                                       \
    ++g_checks;                                                              \
    const std::string _a = (actual);                                         \
    const std::string _e = (expected);                                       \
    if (_a != _e) {                                                          \
      ++g_failures;                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s == %s (got '%s', want '%s')\n",   \
                   __FILE__, __LINE__, #actual, #expected, _a.c_str(),       \
                   _e.c_str());                                              \
    }                                                                        \
  } while (0)

constexpr uint64_t kPage = 4096;
constexpr uint64_t kCacheBase = 0x200000000ull;
constexpr uint64_t kSubBase = 0x210000000ull;
constexpr uint64_t kDynamicOffset = 0x10006000ull;
constexpr uint64_t kDynamicSize = 0x2000ull;
constexpr uint64_t kExeBase = 0x100000000ull;
constexpr uint64_t kFatExeBase = 0x110000000ull;
constexpr uint64_t kProtExeBase = 0x120000000ull;
constexpr uint64_t kProtExeSize = 0x9000;
constexpr uint64_t kDyldBase = 0x700000000000ull;
constexpr uint64_t kStackTop = 0x170000000ull;
constexpr uint64_t kStackSize = 8ull << 20;
constexpr uint64_t kStackLo = kStackTop - kStackSize;

void put_u32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  std::memcpy(b.data() + off, &v, 4);
}
void put_u64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
  std::memcpy(b.data() + off, &v, 8);
}
void put_be32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  b[off + 0] = static_cast<uint8_t>(v >> 24);
  b[off + 1] = static_cast<uint8_t>(v >> 16);
  b[off + 2] = static_cast<uint8_t>(v >> 8);
  b[off + 3] = static_cast<uint8_t>(v);
}
void put_le32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  std::memcpy(b.data() + off, &v, 4);
}
void put_bytes(std::vector<uint8_t>& b, size_t off, const void* p, size_t n) {
  std::memcpy(b.data() + off, p, n);
}
uint64_t align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

std::vector<uint8_t> make_payload(uint8_t seed, size_t len) {
  std::vector<uint8_t> out(len);
  for (size_t i = 0; i < len; ++i)
    out[i] = static_cast<uint8_t>((seed + i * 29u) & 0xffu);
  return out;
}

struct TempDir {
  std::string path;
  TempDir() {
    char tmpl[] = "/tmp/cider_k5_XXXXXX";
    char* p = mkdtemp(tmpl);
    if (p) path = p;
  }
  ~TempDir() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  }
};

bool write_file(const std::string& path, const std::vector<uint8_t>& data) {
  std::error_code ec;
  std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) return false;
  if (!data.empty()) f.write(reinterpret_cast<const char*>(data.data()),
                             static_cast<std::streamsize>(data.size()));
  return static_cast<bool>(f);
}

std::string perms_of(uint64_t addr) {
  FILE* f = std::fopen("/proc/self/maps", "re");
  if (!f) return "";
  char line[512];
  std::string res;
  while (std::fgets(line, sizeof line, f)) {
    unsigned long long s = 0, e = 0;
    char perms[8] = {};
    if (std::sscanf(line, "%llx-%llx %4s", &s, &e, perms) == 3) {
      if (addr >= s && addr < e) {
        res = perms;
        break;
      }
    }
  }
  std::fclose(f);
  return res;
}

uint64_t read_u64(uint64_t addr) {
  uint64_t v = 0;
  std::memcpy(&v, reinterpret_cast<const void*>(addr), 8);
  return v;
}

std::string read_cstr(uint64_t addr) {
  std::string s;
  const char* p = reinterpret_cast<const char*>(addr);
  while (s.size() < 4096 && p[s.size()] != '\0') s.push_back(p[s.size()]);
  return s;
}

// --- Shared cache fixture -------------------------------------------------

struct CacheFixture {
  std::vector<uint8_t> main_bytes;
  std::vector<uint8_t> sub_bytes;
  std::vector<uint8_t> main_text;
  std::vector<uint8_t> main_data_const;
  std::vector<uint8_t> main_data;
  std::vector<uint8_t> sub_text;
  uint8_t main_uuid[16] = {};
  uint8_t sub_uuid[16] = {};
};

void make_uuid(uint8_t out[16], uint8_t seed) {
  for (int i = 0; i < 16; ++i) out[i] = static_cast<uint8_t>(seed + i * 7u);
}

std::vector<uint8_t> make_slide_v2(uint32_t pages, uint64_t value_add,
                                   const std::vector<uint16_t>& starts) {
  std::vector<uint8_t> blob(0x100, 0);
  put_u32(blob, 0, 2);
  put_u32(blob, 4, 0x1000);
  put_u32(blob, 8, 40);
  put_u32(blob, 12, pages);
  put_u32(blob, 16, 0);
  put_u32(blob, 20, 0);
  put_u64(blob, 24, 0xffff0000000000ull);
  put_u64(blob, 32, value_add);
  for (size_t i = 0; i < starts.size(); ++i) {
    uint16_t e = starts[i];
    std::memcpy(blob.data() + 40 + i * 2, &e, 2);
  }
  return blob;
}

// Slide info v2 with a page_extras (multi-chain) table.
std::vector<uint8_t> make_slide_v2_extras(uint32_t pages, uint64_t value_add,
                                          const std::vector<uint16_t>& starts,
                                          const std::vector<uint16_t>& extras) {
  std::vector<uint8_t> blob(0x100, 0);
  put_u32(blob, 0, 2);
  put_u32(blob, 4, 0x1000);
  put_u32(blob, 8, 40);
  put_u32(blob, 12, pages);
  const uint32_t extras_off = 40 + static_cast<uint32_t>(starts.size()) * 2u;
  put_u32(blob, 16, extras_off);
  put_u32(blob, 20, static_cast<uint32_t>(extras.size()));
  put_u64(blob, 24, 0xffff0000000000ull);
  put_u64(blob, 32, value_add);
  for (size_t i = 0; i < starts.size(); ++i) {
    uint16_t e = starts[i];
    std::memcpy(blob.data() + 40 + i * 2, &e, 2);
  }
  for (size_t i = 0; i < extras.size(); ++i) {
    uint16_t e = extras[i];
    std::memcpy(blob.data() + extras_off + i * 2, &e, 2);
  }
  return blob;
}

// FNV-1a over a file's bytes: proves a private mapping + rebase never mutates
// the on-disk shared-cache file.
uint64_t hash_file(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return 0;
  uint64_t h = 1469598103934665603ull;
  char buf[4096];
  while (f) {
    f.read(buf, sizeof buf);
    const std::streamsize n = f.gcount();
    for (std::streamsize i = 0; i < n; ++i) {
      h ^= static_cast<uint8_t>(buf[i]);
      h *= 1099511628211ull;
    }
  }
  return h;
}

CacheFixture build_cache_fixture(bool mismatch_sub_uuid, bool extras = false) {
  CacheFixture f;
  make_uuid(f.main_uuid, 0x11);
  make_uuid(f.sub_uuid, 0x22);

  f.main_text = make_payload(0x31, 0x2000);
  f.main_data_const = make_payload(0x42, 0x2000);
  f.main_data = make_payload(0x53, 0x1000);
  f.sub_text = make_payload(0x64, 0x2000);

  // Slide info v2 on __DATA_CONST (two-page mapping) and __DATA (one page).
  // In the extras variant page 0 carries two chains via page_extras; page 1 is
  // NO_REBASE. delta_mask is 0xffff0000000000 (bits 40..55): delta in 4-byte
  // units lives at bit 40.
  std::vector<uint8_t> slide1 =
      extras ? make_slide_v2_extras(2, kCacheBase, {0x8000, 0x4000}, {0x40, 0x8080})
             : make_slide_v2(2, kCacheBase, {0x40, 0x4000});
  auto slide2 = make_slide_v2(1, kCacheBase, {0x20});
  if (!extras) {
    // __DATA_CONST page 0: chain at +0x100 -> +0x108, terminated by delta 0.
    put_u64(f.main_data_const, 0x100, (2ull << 40) | 0x1234ull);
    put_u64(f.main_data_const, 0x108, (0ull << 40) | 0x5678ull);
    put_u64(f.main_data_const, 0x110, 0ull);
  } else {
    // Two chains on page 0: 0x100 -> 0x108 and a lone 0x200.
    put_u64(f.main_data_const, 0x100, (2ull << 40) | 0x1234ull);
    put_u64(f.main_data_const, 0x108, (0ull << 40) | 0x5678ull);
    put_u64(f.main_data_const, 0x200, (0ull << 40) | 0x9999ull);
  }
  // Page 1 is NO_REBASE: this raw value must stay untouched.
  put_u64(f.main_data_const, 0x1000, (5ull << 40) | 0x777ull);
  // __DATA single pointer at +0x80.
  put_u64(f.main_data, 0x80, (0ull << 40) | 0xabc0ull);

  const size_t kMappingTable = 0x228;
  const size_t kSlideTable = 0x2a8;
  const size_t kSubTable = 0x388;
  const size_t kSlide1Off = 0x400;
  const size_t kSlide2Off = 0x500;
  const size_t kMainSize = 0x7000;

  f.main_bytes.assign(kMainSize, 0);
  std::memcpy(f.main_bytes.data(), "dyld_v1  x86_64", 15);
  put_u32(f.main_bytes, 0x10, static_cast<uint32_t>(kMappingTable));
  put_u32(f.main_bytes, 0x14, 4);
  put_u64(f.main_bytes, 0x20, 0);  // dyldBaseAddress
  std::memcpy(f.main_bytes.data() + 0x58, f.main_uuid, 16);
  put_u64(f.main_bytes, 0x78, kCacheBase + 0x100);  // dyldInCacheMH
  put_u64(f.main_bytes, 0x80, kCacheBase + 0x200);  // dyldInCacheEntry
  put_u32(f.main_bytes, 0xD8, 1);                    // platform macOS
  put_u32(f.main_bytes, 0xDC, 0x1000);
  put_u64(f.main_bytes, 0xE0, kCacheBase);
  put_u64(f.main_bytes, 0xE8, 0x20000000);
  put_u32(f.main_bytes, 0x138, static_cast<uint32_t>(kSlideTable));
  put_u32(f.main_bytes, 0x13C, 4);
  put_u32(f.main_bytes, 0x188, static_cast<uint32_t>(kSubTable));
  put_u32(f.main_bytes, 0x18C, 1);
  put_u64(f.main_bytes, 0x1F0, kDynamicOffset);
  put_u64(f.main_bytes, 0x1F8, kDynamicSize);

  struct MapEntry {
    uint64_t addr, size, foff, soff, ssize;
    uint32_t maxprot, initprot;
  };
  const MapEntry maps[4] = {
      {kCacheBase + 0x0000, 0x2000, 0x1000, 0, 0, 5, 5},
      {kCacheBase + 0x2000, 0x2000, 0x3000, kSlide1Off, 0x100, 3, 1},
      {kCacheBase + 0x4000, 0x1000, 0x5000, kSlide2Off, 0x100, 3, 3},
      {kCacheBase + 0x6000, 0x1000, 0x6000, 0, 0, 1, 1},
  };
  for (int i = 0; i < 4; ++i) {
    const size_t moff = kMappingTable + static_cast<size_t>(i) * 32;
    put_u64(f.main_bytes, moff + 0, maps[i].addr);
    put_u64(f.main_bytes, moff + 8, maps[i].size);
    put_u64(f.main_bytes, moff + 16, maps[i].foff);
    put_u32(f.main_bytes, moff + 24, maps[i].maxprot);
    put_u32(f.main_bytes, moff + 28, maps[i].initprot);
    const size_t soff = kSlideTable + static_cast<size_t>(i) * 56;
    put_u64(f.main_bytes, soff + 0, maps[i].addr);
    put_u64(f.main_bytes, soff + 8, maps[i].size);
    put_u64(f.main_bytes, soff + 16, maps[i].foff);
    put_u64(f.main_bytes, soff + 24, maps[i].soff);
    put_u64(f.main_bytes, soff + 32, maps[i].ssize);
    put_u64(f.main_bytes, soff + 40, 0);
    put_u32(f.main_bytes, soff + 48, maps[i].maxprot);
    put_u32(f.main_bytes, soff + 52, maps[i].initprot);
  }
  // Subcache entry: uuid[16], vmOffset, fileSuffix[32].
  std::memcpy(f.main_bytes.data() + kSubTable, f.sub_uuid, 16);
  put_u64(f.main_bytes, kSubTable + 16, kSubBase - kCacheBase);
  std::memcpy(f.main_bytes.data() + kSubTable + 24, ".01", 4);

  put_bytes(f.main_bytes, kSlide1Off, slide1.data(), slide1.size());
  put_bytes(f.main_bytes, kSlide2Off, slide2.data(), slide2.size());
  put_bytes(f.main_bytes, 0x1000, f.main_text.data(), f.main_text.size());
  put_bytes(f.main_bytes, 0x3000, f.main_data_const.data(), f.main_data_const.size());
  put_bytes(f.main_bytes, 0x5000, f.main_data.data(), f.main_data.size());

  // Subcache .01: two read-only/exec mappings via the plain mapping table.
  f.sub_bytes.assign(0x4000, 0);
  std::memcpy(f.sub_bytes.data(), "dyld_v1  x86_64", 15);
  put_u32(f.sub_bytes, 0x10, static_cast<uint32_t>(kMappingTable));
  put_u32(f.sub_bytes, 0x14, 2);
  uint8_t sub_header_uuid[16];
  std::memcpy(sub_header_uuid, f.sub_uuid, 16);
  if (mismatch_sub_uuid) sub_header_uuid[0] ^= 0xff;
  std::memcpy(f.sub_bytes.data() + 0x58, sub_header_uuid, 16);
  put_u32(f.sub_bytes, 0xD8, 1);
  put_u32(f.sub_bytes, 0xDC, 0x1000);
  put_u64(f.sub_bytes, 0xE0, kSubBase);
  put_u64(f.sub_bytes, 0xE8, 0);
  struct SubMap {
    uint64_t addr, size, foff;
    uint32_t maxprot, initprot;
  };
  const SubMap smaps[2] = {
      {kSubBase + 0x0000, 0x2000, 0x1000, 5, 5},
      {kSubBase + 0x2000, 0x1000, 0x3000, 1, 1},
  };
  for (int i = 0; i < 2; ++i) {
    const size_t moff = kMappingTable + static_cast<size_t>(i) * 32;
    put_u64(f.sub_bytes, moff + 0, smaps[i].addr);
    put_u64(f.sub_bytes, moff + 8, smaps[i].size);
    put_u64(f.sub_bytes, moff + 16, smaps[i].foff);
    put_u32(f.sub_bytes, moff + 24, smaps[i].maxprot);
    put_u32(f.sub_bytes, moff + 28, smaps[i].initprot);
  }
  put_bytes(f.sub_bytes, 0x1000, f.sub_text.data(), f.sub_text.size());
  return f;
}

// --- Mach-O fixture builders ----------------------------------------------

std::vector<uint8_t> seg_cmd(const char* name, uint64_t vmaddr, uint64_t vmsize,
                             uint64_t fileoff, uint64_t filesize, uint32_t maxprot,
                             uint32_t initprot, uint32_t flags = 0) {
  std::vector<uint8_t> c(72, 0);
  put_u32(c, 0, 0x19);
  put_u32(c, 4, 72);
  std::memcpy(c.data() + 8, name, std::strlen(name));
  put_u64(c, 24, vmaddr);
  put_u64(c, 32, vmsize);
  put_u64(c, 40, fileoff);
  put_u64(c, 48, filesize);
  put_u32(c, 56, maxprot);
  put_u32(c, 60, initprot);
  put_u32(c, 64, 0);
  put_u32(c, 68, flags);
  return c;
}

std::vector<uint8_t> seg_cmd_with_all_image_info(const char* name, uint64_t vmaddr,
                                                 uint64_t vmsize, uint64_t fileoff,
                                                 uint64_t filesize, uint32_t maxprot,
                                                 uint32_t initprot, uint64_t sect_addr,
                                                 uint64_t sect_size) {
  std::vector<uint8_t> c(72 + 80, 0);
  put_u32(c, 0, 0x19);
  put_u32(c, 4, 72 + 80);
  std::memcpy(c.data() + 8, name, std::strlen(name));
  put_u64(c, 24, vmaddr);
  put_u64(c, 32, vmsize);
  put_u64(c, 40, fileoff);
  put_u64(c, 48, filesize);
  put_u32(c, 56, maxprot);
  put_u32(c, 60, initprot);
  put_u32(c, 64, 1);
  put_u32(c, 68, 0);
  uint8_t* s = c.data() + 72;
  std::memcpy(s, "__all_image_info", 16);
  std::memcpy(s + 16, name, std::strlen(name));
  put_u64(c, 72 + 32, sect_addr);
  put_u64(c, 72 + 40, sect_size);
  put_u32(c, 72 + 48, 0x100);
  put_u32(c, 72 + 52, 3);
  return c;
}

std::vector<uint8_t> lc_string(uint32_t cmd, const char* str) {
  const size_t n = std::strlen(str) + 1;
  const size_t cmdsize = static_cast<size_t>(align_up(12 + n, 8));
  std::vector<uint8_t> c(cmdsize, 0);
  put_u32(c, 0, cmd);
  put_u32(c, 4, static_cast<uint32_t>(cmdsize));
  put_u32(c, 8, 12);
  std::memcpy(c.data() + 12, str, n);
  return c;
}

std::vector<uint8_t> lc_build_version(uint32_t platform) {
  std::vector<uint8_t> c(24, 0);
  put_u32(c, 0, 0x32);
  put_u32(c, 4, 24);
  put_u32(c, 8, platform);
  put_u32(c, 12, 0x000f0000);
  put_u32(c, 16, 0x000f0000);
  put_u32(c, 20, 0);
  return c;
}

std::vector<uint8_t> lc_uuid(uint8_t seed) {
  std::vector<uint8_t> c(24, 0);
  put_u32(c, 0, 0x1b);
  put_u32(c, 4, 24);
  make_uuid(c.data() + 8, seed);
  return c;
}

std::vector<uint8_t> lc_main(uint64_t entryoff) {
  std::vector<uint8_t> c(24, 0);
  put_u32(c, 0, 0x80000028u);
  put_u32(c, 4, 24);
  put_u64(c, 8, entryoff);
  put_u64(c, 16, 0x800000);
  return c;
}

std::vector<uint8_t> lc_unix_thread(uint64_t rip) {
  std::vector<uint8_t> c(16 + 21 * 8, 0);
  put_u32(c, 0, 0x5);
  put_u32(c, 4, static_cast<uint32_t>(c.size()));
  put_u32(c, 8, 4);   // x86_THREAD_STATE64
  put_u32(c, 12, 42);
  put_u64(c, 16 + 16 * 8, rip);
  return c;
}

std::vector<uint8_t> build_executable(uint64_t base, uint32_t platform) {
  std::vector<uint8_t> cmds_bytes;
  auto add = [&](const std::vector<uint8_t>& c) {
    cmds_bytes.insert(cmds_bytes.end(), c.begin(), c.end());
  };
  add(seg_cmd("__TEXT", base, 0x1000, 0, 0x1000, 5, 5));
  add(seg_cmd("__DATA", base + 0x2000, 0x2000, 0x2000, 0x1000, 3, 3));
  add(lc_string(0xe, "/usr/lib/dyld"));
  add(lc_build_version(platform));
  add(lc_uuid(0x31));  // Metadata scanning must continue past LC_BUILD_VERSION.
  add(lc_main(0x400));
  std::vector<uint8_t> out(0x3000, 0);
  put_u32(out, 0, 0xFEEDFACFu);
  put_u32(out, 4, 0x01000007u);
  put_u32(out, 8, 3);
  put_u32(out, 12, 2);
  put_u32(out, 16, 6);
  put_u32(out, 20, static_cast<uint32_t>(cmds_bytes.size()));
  put_u32(out, 24, 0x200085u);
  put_u32(out, 28, 0);
  std::memcpy(out.data() + 32, cmds_bytes.data(), cmds_bytes.size());
  // Code marker at entryoff 0x400 and data payload in the second page.
  out[0x400] = 0xC3;
  for (size_t i = 0; i < 0x1000; ++i) out[0x2000 + i] = static_cast<uint8_t>(0x80 + (i & 0x3f));
  return out;
}

// 64-byte test key for CIDER_DSMOS_OSK (64 ASCII characters).
constexpr char kTestOsk[65] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// Thin x86_64 executable whose __TEXT carries SG_PROTECTED_VERSION_1 (0x8).
// The first 0x3000 bytes are plaintext; each 4 KiB page from 0x3000 to 0x9000
// is independently Blowfish-CBC encrypted with a zero IV under kTestOsk.
std::vector<uint8_t> build_protected_executable(std::vector<uint8_t>* plain_out) {
  std::vector<uint8_t> cmds_bytes;
  auto add = [&](const std::vector<uint8_t>& c) {
    cmds_bytes.insert(cmds_bytes.end(), c.begin(), c.end());
  };
  add(seg_cmd("__TEXT", kProtExeBase, kProtExeSize, 0, kProtExeSize, 5, 5, 0x8));
  add(lc_string(0xe, "/usr/lib/dyld"));
  add(lc_build_version(1));
  add(lc_main(0x4000));
  std::vector<uint8_t> plain(kProtExeSize, 0);
  put_u32(plain, 0, 0xFEEDFACFu);
  put_u32(plain, 4, 0x01000007u);
  put_u32(plain, 8, 3);
  put_u32(plain, 12, 2);
  put_u32(plain, 16, 4);
  put_u32(plain, 20, static_cast<uint32_t>(cmds_bytes.size()));
  put_u32(plain, 24, 0x200085u);
  std::memcpy(plain.data() + 32, cmds_bytes.data(), cmds_bytes.size());
  for (size_t i = 0x3000; i < kProtExeSize; ++i) {
    plain[i] = static_cast<uint8_t>(i * 37u + 11u);
  }
  plain[0x4000] = 0xC3;
  plain[0x4001] = 0x90;
  plain[0x5000] = 0xC3;

  std::vector<uint8_t> enc = plain;
  uint8_t key[64];
  std::memcpy(key, kTestOsk, sizeof key);
  const uint8_t zero8[8] = {};
  for (size_t off = 0x3000; off < kProtExeSize; off += 0x1000) {
    CHECK(cider::dsmos::blowfish_cbc_encrypt(key, sizeof key, zero8, plain.data() + off,
                                             enc.data() + off, 0x1000));
  }
  if (plain_out) *plain_out = std::move(plain);
  return enc;
}

std::vector<uint8_t> build_dyld() {
  std::vector<uint8_t> cmds_bytes;
  auto add = [&](const std::vector<uint8_t>& c) {
    cmds_bytes.insert(cmds_bytes.end(), c.begin(), c.end());
  };
  add(seg_cmd("__TEXT", 0, 0x2000, 0, 0x2000, 5, 5));
  add(seg_cmd_with_all_image_info("__DATA_DIRTY", 0x2000, 0x2000, 0x2000, 0x1000, 3, 3,
                                  0x2100, 0x80));
  add(seg_cmd("__LINKEDIT", 0x4000, 0x1000, 0x3000, 0x1000, 1, 1));
  add(lc_string(0xf, "/usr/lib/dyld"));
  add(lc_unix_thread(0x500));
  add(lc_uuid(0x42));
  add(lc_build_version(1));
  std::vector<uint8_t> out(0x4000, 0);
  put_u32(out, 0, 0xFEEDFACFu);
  put_u32(out, 4, 0x01000007u);
  put_u32(out, 8, 3);
  put_u32(out, 12, 7);
  put_u32(out, 16, 7);
  put_u32(out, 20, static_cast<uint32_t>(cmds_bytes.size()));
  put_u32(out, 24, 0x85u);
  put_u32(out, 28, 0);
  std::memcpy(out.data() + 32, cmds_bytes.data(), cmds_bytes.size());
  out[0x500] = 0xC3;
  for (size_t i = 0; i < 0x80; ++i) out[0x2100 + i] = static_cast<uint8_t>(0x40 + i);
  return out;
}

std::vector<uint8_t> build_fat(const std::vector<std::pair<uint32_t, std::vector<uint8_t>>>& slices) {
  const size_t header = 8 + slices.size() * 20;
  size_t off = static_cast<size_t>(align_up(header, 0x1000));
  std::vector<size_t> offsets;
  size_t total = off;
  for (const auto& s : slices) {
    offsets.push_back(total);
    total += static_cast<size_t>(align_up(s.second.size(), 0x1000));
  }
  std::vector<uint8_t> out(total, 0);
  put_be32(out, 0, 0xCAFEBABEu);
  put_be32(out, 4, static_cast<uint32_t>(slices.size()));
  for (size_t i = 0; i < slices.size(); ++i) {
    const size_t a = 8 + i * 20;
    put_be32(out, a + 0, slices[i].first);
    put_be32(out, a + 4, slices[i].first == 0x01000007u ? 3u : 0u);
    put_be32(out, a + 8, static_cast<uint32_t>(offsets[i]));
    put_be32(out, a + 12, static_cast<uint32_t>(slices[i].second.size()));
    put_be32(out, a + 16, 12);
    std::memcpy(out.data() + offsets[i], slices[i].second.data(), slices[i].second.size());
  }
  return out;
}

std::vector<uint8_t> build_arm64_macho(uint32_t filetype) {
  std::vector<uint8_t> out(0x1000, 0);
  put_u32(out, 0, 0xFEEDFACFu);
  put_u32(out, 4, 0x0100000Cu);
  put_u32(out, 8, 0);
  put_u32(out, 12, filetype);
  return out;
}

// --- codesign_parse fixture ----------------------------------------------

std::vector<uint8_t> build_signed_slice(const char* ident) {
  const size_t ilen = std::strlen(ident) + 1;
  std::vector<uint8_t> cd(56 + ilen, 0);
  put_be32(cd, 0, 0xfade0c02u);
  put_be32(cd, 4, static_cast<uint32_t>(cd.size()));
  put_be32(cd, 8, 0x20400u);
  cd[37] = 2;
  put_be32(cd, 20, 56);
  std::memcpy(cd.data() + 56, ident, ilen);
  std::vector<uint8_t> sb(20 + cd.size(), 0);
  put_be32(sb, 0, 0xfade0cc0u);
  put_be32(sb, 4, static_cast<uint32_t>(sb.size()));
  put_be32(sb, 8, 1);
  put_be32(sb, 12, 0);
  put_be32(sb, 16, 20);
  std::memcpy(sb.data() + 20, cd.data(), cd.size());
  const size_t sig_off = 256;
  std::vector<uint8_t> img(sig_off + sb.size(), 0);
  put_le32(img, 0, 0xFEEDFACFu);
  put_le32(img, 4, 0x01000007u);
  put_le32(img, 8, 3);
  put_le32(img, 12, 2);
  put_le32(img, 16, 1);
  put_le32(img, 20, 16);
  put_le32(img, 32, 0x1du);
  put_le32(img, 36, 16);
  put_le32(img, 40, static_cast<uint32_t>(sig_off));
  put_le32(img, 44, static_cast<uint32_t>(sb.size()));
  std::memcpy(img.data() + sig_off, sb.data(), sb.size());
  return img;
}

bool test_codesign_slice(const std::string& root) {
  auto x86 = build_signed_slice("com.example.x86");
  auto arm = build_signed_slice("com.example.arm");
  std::vector<uint8_t> fat(0x2000 + arm.size(), 0);
  put_be32(fat, 0, 0xCAFEBABEu);
  put_be32(fat, 4, 2);
  // x86_64 slice at 0x1000
  put_be32(fat, 8, 0x01000007u);
  put_be32(fat, 12, 3);
  put_be32(fat, 16, 0x1000);
  put_be32(fat, 20, static_cast<uint32_t>(x86.size()));
  put_be32(fat, 24, 12);
  // arm64 slice at 0x2000
  put_be32(fat, 28, 0x0100000Cu);
  put_be32(fat, 32, 0);
  put_be32(fat, 36, 0x2000);
  put_be32(fat, 40, static_cast<uint32_t>(arm.size()));
  put_be32(fat, 44, 12);
  std::memcpy(fat.data() + 0x1000, x86.data(), x86.size());
  std::memcpy(fat.data() + 0x2000, arm.data(), arm.size());
  const std::string p1 = root + "/fat_signed";
  if (!write_file(p1, fat)) return false;
  int fd = open(p1.c_str(), O_RDONLY);
  if (fd < 0) return false;
  idroid::trap::codesign_parse::ParsedSig sig{};
  const bool ok1 = idroid::trap::codesign_parse::parse_macho_signature(fd, &sig);
  close(fd);
  CHECK(ok1);
  CHECK_EQ(sig.slice_offset, 0x1000);
  CHECK_STR(sig.ident, "com.example.x86");
  idroid::trap::codesign_parse::free_parsed_sig(&sig);

  // arm64-only fat still reports the arm64e slice (legacy fallback).
  std::vector<uint8_t> arm_only(0x1000 + arm.size(), 0);
  put_be32(arm_only, 0, 0xCAFEBABEu);
  put_be32(arm_only, 4, 1);
  put_be32(arm_only, 8, 0x0100000Cu);
  put_be32(arm_only, 12, 2);
  put_be32(arm_only, 16, 0x1000);
  put_be32(arm_only, 20, static_cast<uint32_t>(arm.size()));
  put_be32(arm_only, 24, 12);
  std::memcpy(arm_only.data() + 0x1000, arm.data(), arm.size());
  const std::string p2 = root + "/arm_signed";
  if (!write_file(p2, arm_only)) return false;
  fd = open(p2.c_str(), O_RDONLY);
  if (fd < 0) return false;
  idroid::trap::codesign_parse::ParsedSig sig2{};
  const bool ok2 = idroid::trap::codesign_parse::parse_macho_signature(fd, &sig2);
  close(fd);
  CHECK(ok2);
  CHECK_EQ(sig2.slice_offset, 0x1000);
  CHECK_STR(sig2.ident, "com.example.arm");
  idroid::trap::codesign_parse::free_parsed_sig(&sig2);
  return true;
}

void check_stack_contents(const idroid::loader::Image& exe, uint64_t sp, uint64_t lo,
                          uint64_t hi) {
  CHECK(sp >= lo && sp < hi);
  CHECK((sp & 15u) == 0);
  CHECK(sp - lo >= 128);
  const uint64_t mh = read_u64(sp);
  CHECK_EQ(mh, exe.mh);
  CHECK_EQ(read_u64(sp + 8), 3);  // argc
  uint64_t slot = sp + 16;
  CHECK_STR(read_cstr(read_u64(slot)), "app");
  slot += 8;
  CHECK_STR(read_cstr(read_u64(slot)), "-x");
  slot += 8;
  CHECK_STR(read_cstr(read_u64(slot)), "arg2");
  slot += 8;
  CHECK_EQ(read_u64(slot), 0);
  slot += 8;
  CHECK_STR(read_cstr(read_u64(slot)), "A=B");
  slot += 8;
  CHECK_EQ(read_u64(slot), 0);
  slot += 8;
  bool saw_exec = false, saw_main_stack = false, saw_exe_file = false;
  bool saw_dyld_file = false, saw_th_port = false, saw_guard = false;
  for (int i = 0; i < 32; ++i) {
    const uint64_t p = read_u64(slot);
    slot += 8;
    if (p == 0) break;
    const std::string s = read_cstr(p);
    if (s.rfind("executable_path=", 0) == 0) {
      saw_exec = s == "executable_path=/usr/bin/app";
    } else if (s.rfind("main_stack=", 0) == 0) {
      saw_main_stack = s == "main_stack=0x170000000,0x800000,0x16f800000,0x0";
    } else if (s.rfind("executable_file=", 0) == 0) {
      char want[128];
      std::snprintf(want, sizeof want, "executable_file=0x%llx,0x%llx",
                    static_cast<unsigned long long>(exe.dev),
                    static_cast<unsigned long long>(exe.ino));
      saw_exe_file = s == want;
    } else if (s.rfind("dyld_file=", 0) == 0) {
      char want[128];
      std::snprintf(want, sizeof want, "dyld_file=0x%llx,0x%llx",
                    static_cast<unsigned long long>(idroid::loader::g_cache.dev),
                    static_cast<unsigned long long>(idroid::loader::g_cache.ino));
      saw_dyld_file = s == want;
    } else if (s.rfind("th_port=", 0) == 0) {
      saw_th_port = s == "th_port=0x1234";
    } else if (s.rfind("stack_guard=", 0) == 0) {
      saw_guard = s.rfind("stack_guard=0x", 0) == 0;
    }
  }
  CHECK(saw_exec);
  CHECK(saw_main_stack);
  CHECK(saw_exe_file);
  CHECK(saw_dyld_file);
  CHECK(saw_th_port);
  CHECK(saw_guard);
}

}  // namespace

int main() {
  idroid::log_init();
  // Exercise high descriptors even when the test shell starts at 1024.
  rlimit limit{};
  if (getrlimit(RLIMIT_NOFILE, &limit) == 0 &&
      limit.rlim_cur < idroid::fileport::kOpenFiles) {
    limit.rlim_cur = std::min(limit.rlim_max, idroid::fileport::kOpenFiles);
    (void)setrlimit(RLIMIT_NOFILE, &limit);
  }
  using idroid::loader::is_image_descriptor;
  CHECK(!is_image_descriptor(-1, -1));
  CHECK(is_image_descriptor(2011, 2011));
  CHECK(!is_image_descriptor(2012, 2011));
  if (std::getenv("K5_VERBOSE")) {
    idroid::g_log_mask = static_cast<uint32_t>(idroid::Log::kLoad);
  }
  TempDir dir;
  if (dir.path.empty()) {
    std::fprintf(stderr, "cannot create temp dir\n");
    return 1;
  }
  idroid::path::set_root(dir.path.c_str());

  // --- Filesystem fixtures ---
  const std::string cache_dir = dir.path + "/System/Library/dyld";
  const std::string cache_main = cache_dir + "/dyld_shared_cache_x86_64";
  const std::string cache_sub = cache_main + ".01";
  const std::string bad_cache_dir = dir.path + "/BadCache";
  const std::string bad_cache_main = bad_cache_dir + "/dyld_shared_cache_x86_64";
  const std::string bad_cache_sub = bad_cache_main + ".01";
  const std::string exe_path = dir.path + "/usr/bin/app";
  const std::string fat_exe_path = dir.path + "/usr/bin/fatapp";
  const std::string prot_exe_path = dir.path + "/usr/bin/protected";
  const std::string bad_exe_path = dir.path + "/usr/bin/armonly";
  const std::string dyld_path = dir.path + "/usr/lib/dyld";
  const std::string bad_dyld_path = dir.path + "/BadDyld";

  CacheFixture cache = build_cache_fixture(false);
  CacheFixture bad_cache = build_cache_fixture(true);
  if (!write_file(cache_main, cache.main_bytes) || !write_file(cache_sub, cache.sub_bytes) ||
      !write_file(bad_cache_main, bad_cache.main_bytes) ||
      !write_file(bad_cache_sub, bad_cache.sub_bytes)) {
    std::fprintf(stderr, "cannot write cache fixtures\n");
    return 1;
  }
  const uint64_t main_file_hash = hash_file(cache_main);
  auto exe_bytes = build_executable(kExeBase, 1);
  auto fat_exe_bytes = build_executable(kFatExeBase, 1);
  std::vector<uint8_t> prot_plain;
  auto prot_exe_bytes = build_protected_executable(&prot_plain);
  auto dyld_bytes = build_dyld();
  auto fat = build_fat({{0x0100000Cu, build_arm64_macho(2)},
                        {0x01000007u, fat_exe_bytes}});
  auto arm_only = build_fat({{0x0100000Cu, build_arm64_macho(2)}});
  auto bad_dyld = build_arm64_macho(7);
  if (!write_file(exe_path, exe_bytes) || !write_file(fat_exe_path, fat) ||
      !write_file(prot_exe_path, prot_exe_bytes) ||
      !write_file(bad_exe_path, arm_only) || !write_file(dyld_path, dyld_bytes) ||
      !write_file(bad_dyld_path, bad_dyld)) {
    std::fprintf(stderr, "cannot write image fixtures\n");
    return 1;
  }

  // --- shared_cache_dir ---
  CHECK_STR(idroid::loader::shared_cache_dir(), "/System/Library/dyld");

  // --- Wrong subcache UUID is rejected without leaving mappings ---
  CHECK(idroid::loader::map_shared_cache_checked("/BadCache") != 0);
  CHECK(!idroid::loader::cache_diagnostics().ready);
  CHECK(perms_of(kCacheBase).empty());
  CHECK(idroid::loader::g_cache.base == 0);

  // --- Good cache mapping ---
  idroid::loader::reset_and_map_shared_cache("/System/Library/dyld");
  idroid::loader::CacheDiagnostics diag = idroid::loader::cache_diagnostics();
  CHECK(diag.ready);
  const int baseline = diag.baseline_fd;
  if (baseline >= 0) {
    CHECK(baseline >= idroid::fileport::kPrivate);
    CHECK(is_image_descriptor(baseline, -1));
    CHECK(is_image_descriptor(baseline, baseline + 1));
    CHECK(!is_image_descriptor(baseline + 1, -1));
    constexpr int required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    const int seals = fcntl(baseline, F_GET_SEALS);
    CHECK(seals >= 0 && (seals & required) == required);
    CHECK_EQ(fcntl(baseline, F_GETFD), FD_CLOEXEC);
  }
  CHECK_EQ(idroid::loader::g_cache.base, kCacheBase);
  CHECK_EQ(idroid::loader::g_cache.size, 0x10003000ull);
  CHECK_EQ(idroid::loader::g_cache.dyld_mh, kCacheBase + 0x100);
  CHECK_EQ(idroid::loader::g_cache.dyld_entry, kCacheBase + 0x200);
  CHECK_EQ(idroid::loader::g_cache.dynamic_offset, kDynamicOffset);
  CHECK_EQ(idroid::loader::g_cache.dynamic_size, kDynamicSize);
  CHECK(std::memcmp(idroid::loader::g_cache.uuid, cache.main_uuid, 16) == 0);
  CHECK_EQ(diag.wr_maps, 2u);
  CHECK_EQ(diag.cache_entries, 6u);
  CHECK(diag.ro_ranges >= 4u);
  CHECK_EQ(diag.rebased_pointers, 3u);
  CHECK_EQ(idroid::loader::g_platform, 1u);

  struct stat cache_st;
  CHECK(stat(cache_main.c_str(), &cache_st) == 0);
  CHECK_EQ(idroid::loader::g_cache.ino, static_cast<uint64_t>(cache_st.st_ino));
  CHECK_EQ(idroid::loader::g_cache.dev,
           static_cast<uint32_t>(idroid::trap::volume_dev(cache_main.c_str())));
  CHECK_STR(idroid::loader::known_path(idroid::loader::g_cache.dev,
                                       idroid::loader::g_cache.ino),
            "/System/Library/dyld/dyld_shared_cache_x86_64");

  // Mapped bytes and permissions.
  CHECK(std::memcmp(reinterpret_cast<const void*>(kCacheBase), cache.main_text.data(),
                    0x100) == 0);
  CHECK(std::memcmp(reinterpret_cast<const void*>(kSubBase), cache.sub_text.data(),
                    0x100) == 0);
  CHECK(perms_of(kCacheBase).rfind("r-x", 0) == 0);
  CHECK(perms_of(kCacheBase + 0x2000).rfind("r--", 0) == 0);
  CHECK(perms_of(kCacheBase + 0x4000).rfind("rw", 0) == 0);
  CHECK(perms_of(kSubBase).rfind("r-x", 0) == 0);

  // Slide info v2 rebase results.
  CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x100), kCacheBase + 0x1234);
  CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x108), kCacheBase + 0x5678);
  CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x110), 0u);
  CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x1000), (5ull << 40) | 0x777ull);
  CHECK_EQ(read_u64(kCacheBase + 0x4000 + 0x80), kCacheBase + 0xabc0);

  // Dynamic region dyld_data v3.
  const uint64_t dyn = idroid::loader::g_cache.base + idroid::loader::g_cache.dynamic_offset;
  CHECK_EQ(dyn, diag.dynamic_addr);
  CHECK(std::memcmp(reinterpret_cast<const void*>(dyn), "dyld_data    v3", 16) == 0);
  uint32_t fsid_word[2] = {};
  uint32_t objid_word[2] = {};
  uint32_t cryptex_off = 0, cache_off = 0;
  std::memcpy(fsid_word, reinterpret_cast<const void*>(dyn + 16), 8);
  std::memcpy(objid_word, reinterpret_cast<const void*>(dyn + 24), 8);
  std::memcpy(&cryptex_off, reinterpret_cast<const void*>(dyn + 32), 4);
  std::memcpy(&cache_off, reinterpret_cast<const void*>(dyn + 36), 4);
  CHECK_EQ(fsid_word[0], static_cast<uint32_t>(idroid::loader::g_cache.dev));
  CHECK_EQ(objid_word[0], static_cast<uint32_t>(idroid::loader::g_cache.ino));
  CHECK_EQ(objid_word[1], static_cast<uint32_t>(idroid::loader::g_cache.ino >> 32));
  CHECK_EQ(cryptex_off, 80u);
  CHECK_EQ(cache_off, 256u);
  CHECK_STR(read_cstr(dyn + cryptex_off), "");
  CHECK_STR(read_cstr(dyn + cache_off), "/System/Library/dyld/dyld_shared_cache_x86_64");
  CHECK(perms_of(dyn).rfind("r--", 0) == 0);

  // --- Executable mapping: wrong slice rejected ---
  idroid::loader::Image img{};
  CHECK_EQ(idroid::loader::map_executable("/usr/bin/armonly", &img), 8);
  CHECK(perms_of(kExeBase).empty());

  // --- Thin x86_64 executable ---
  CHECK_EQ(idroid::loader::map_executable("/usr/bin/app", &img), 0);
  CHECK_EQ(img.mh, kExeBase);
  CHECK_EQ(img.entry, kExeBase + 0x400);
  CHECK_EQ(img.platform, 1u);
  uint8_t exe_uuid[16];
  make_uuid(exe_uuid, 0x31);
  CHECK(std::memcmp(img.uuid, exe_uuid, sizeof exe_uuid) == 0);
  CHECK_EQ(idroid::loader::g_platform, 1u);
  CHECK_STR(idroid::loader::known_path(img.dev, img.ino), "/usr/bin/app");
  CHECK(reinterpret_cast<const uint8_t*>(kExeBase)[0x400] == 0xC3);
  CHECK_EQ(reinterpret_cast<const uint8_t*>(kExeBase + 0x2000)[0x10], 0x90);
  for (int i = 0; i < 16; ++i) CHECK(reinterpret_cast<const uint8_t*>(kExeBase + 0x3000)[i] == 0);
  CHECK(perms_of(kExeBase).rfind("r-x", 0) == 0);
  CHECK(perms_of(kExeBase + 0x2000).rfind("rw", 0) == 0);

  // --- FAT executable: selects the x86_64 slice ---
  idroid::loader::Image fat_img{};
  CHECK_EQ(idroid::loader::map_executable("/usr/bin/fatapp", &fat_img), 0);
  CHECK_EQ(fat_img.mh, kFatExeBase);
  CHECK_EQ(fat_img.entry, kFatExeBase + 0x400);
  CHECK(std::memcmp(fat_img.uuid, exe_uuid, sizeof exe_uuid) == 0);
  CHECK_STR(idroid::loader::known_path(fat_img.dev, fat_img.ino), "/usr/bin/fatapp");

  // --- SG_PROTECTED_VERSION_1 executable: DSMOS decrypts pages after 0x3000 ---
  setenv("CIDER_DSMOS_OSK", kTestOsk, 1);
  idroid::loader::Image prot_img{};
  CHECK_EQ(idroid::loader::map_executable("/usr/bin/protected", &prot_img), 0);
  CHECK_EQ(prot_img.mh, kProtExeBase);
  CHECK_EQ(prot_img.entry, kProtExeBase + 0x4000);
  CHECK(std::memcmp(reinterpret_cast<const void*>(kProtExeBase), prot_plain.data(),
                    kProtExeSize) == 0);
  CHECK(perms_of(kProtExeBase).rfind("r-x", 0) == 0);
  // Page 1 (file offset 0x4000) was encrypted in the file and decrypts to code.
  CHECK(reinterpret_cast<const uint8_t*>(kProtExeBase + 0x4000)[0] == 0xC3);

  // --- KernelArgs stack ---
  const char* argv[3] = {"app", "-x", "arg2"};
  const char* envp[2] = {"A=B", nullptr};
  uint64_t lo = 0, hi = 0;
  const uint64_t sp = idroid::loader::build_stack(img, "/usr/bin/app", 3, argv, envp, &lo, &hi,
                                                  0x1234);
  CHECK_EQ(lo, kStackLo);
  CHECK_EQ(hi, kStackTop);
  CHECK(!idroid::vm::is_free(kStackLo - kPage, kStackSize + kPage));
  CHECK(perms_of(kStackLo - kPage).empty());
  CHECK(perms_of(sp).rfind("rw", 0) == 0);
  // Constructing a small argument frame must leave the bottom of the
  // anonymous stack untouched. Check residency before reading its zeros.
  unsigned char resident = 0;
  CHECK_EQ(mincore(reinterpret_cast<void*>(lo), kPage, &resident), 0);
  CHECK_EQ(resident & 1, 0);
  CHECK_EQ(read_u64(lo), 0);
  CHECK_EQ(read_u64(sp - 128), 0);
  check_stack_contents(img, sp, lo, hi);

  // --- Disk MH_DYLINKER: wrong slice rejected first ---
  idroid::loader::Image dyld{};
  CHECK_EQ(idroid::loader::map_dylinker("/BadDyld", &dyld), 8);
  CHECK_EQ(idroid::loader::map_dylinker("/usr/lib/dyld", &dyld), 0);
  CHECK_EQ(dyld.mh, kDyldBase);
  CHECK_EQ(dyld.entry, kDyldBase + 0x500);
  CHECK_EQ(dyld.all_image_info_addr, kDyldBase + 0x2100);
  CHECK_EQ(dyld.all_image_info_size, 0x80u);
  CHECK_EQ(dyld.platform, 1u);
  uint8_t dyld_uuid[16];
  make_uuid(dyld_uuid, 0x42);
  CHECK(std::memcmp(dyld.uuid, dyld_uuid, sizeof dyld_uuid) == 0);
  CHECK_STR(idroid::loader::known_path(dyld.dev, dyld.ino), "/usr/lib/dyld");
  CHECK(reinterpret_cast<const uint8_t*>(kDyldBase)[0x500] == 0xC3);
  CHECK_EQ(reinterpret_cast<const uint8_t*>(kDyldBase + 0x2100)[0], 0x40);
  for (int i = 0; i < 16; ++i) CHECK(reinterpret_cast<const uint8_t*>(kDyldBase + 0x3000)[i] == 0);
  CHECK(perms_of(kDyldBase).rfind("r-x", 0) == 0);

  // Idempotent second call returns the same image without remapping.
  idroid::loader::Image dyld2{};
  CHECK_EQ(idroid::loader::map_dylinker("/usr/lib/dyld", &dyld2), 0);
  CHECK_EQ(dyld2.mh, dyld.mh);
  CHECK_EQ(dyld2.entry, dyld.entry);
  CHECK_EQ(dyld2.all_image_info_addr, dyld.all_image_info_addr);
  CHECK(std::memcmp(dyld2.uuid, dyld_uuid, sizeof dyld_uuid) == 0);

  // --- Re-exec with pristine RO cache: keep RO ranges, reuse sealed baseline ---
  // Mutate a writable __DATA word first to prove parent edits never leak across exec.
  *reinterpret_cast<uint64_t*>(kCacheBase + 0x4000 + 0x80) = 0xdeadbeefcafebabeull;
  CHECK_EQ(read_u64(kCacheBase + 0x4000 + 0x80), 0xdeadbeefcafebabeull);
  idroid::loader::reset_and_map_shared_cache("/System/Library/dyld");
  diag = idroid::loader::cache_diagnostics();
  CHECK(diag.ready);
  CHECK_EQ(idroid::loader::g_cache.base, kCacheBase);
  CHECK_EQ(idroid::loader::g_cache.size, 0x10003000ull);
  CHECK_EQ(diag.baseline_fd, baseline);
  CHECK_EQ(diag.rebased_pointers, baseline >= 0 ? 3u : 6u);
  CHECK(std::memcmp(reinterpret_cast<const void*>(kCacheBase), cache.main_text.data(),
                    0x100) == 0);
  CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x100), kCacheBase + 0x1234);
  CHECK_EQ(read_u64(kCacheBase + 0x4000 + 0x80), kCacheBase + 0xabc0);
  CHECK(std::memcmp(reinterpret_cast<const void*>(dyn), "dyld_data    v3", 16) == 0);
  CHECK(perms_of(kCacheBase + 0x2000).rfind("r--", 0) == 0);
  CHECK(perms_of(kCacheBase + 0x4000).rfind("rw", 0) == 0);
  // Old image/stack mappings are gone; known files reset to the cache only.
  CHECK(perms_of(kExeBase).empty());
  CHECK(perms_of(kDyldBase).empty());
  CHECK(perms_of(kStackLo).empty());
  CHECK(idroid::loader::known_path(img.dev, img.ino) == nullptr);
  CHECK(idroid::loader::known_path(dyld.dev, dyld.ino) == nullptr);
  CHECK(idroid::loader::known_path(idroid::loader::g_cache.dev,
                                   idroid::loader::g_cache.ino) != nullptr);
  // Rebasing the private mapping must not touch the on-disk cache file.
  CHECK_EQ(hash_file(cache_main), main_file_hash);

  // Map images again after the second exec.
  idroid::loader::Image img2{};
  CHECK_EQ(idroid::loader::map_executable("/usr/bin/app", &img2), 0);
  CHECK_EQ(img2.mh, kExeBase);
  uint64_t lo2 = 0, hi2 = 0;
  const uint64_t sp2 = idroid::loader::build_stack(img2, "/usr/bin/app", 3, argv, envp, &lo2,
                                                   &hi2, 0x1234);
  check_stack_contents(img2, sp2, lo2, hi2);
  idroid::loader::Image dyld3{};
  CHECK_EQ(idroid::loader::map_dylinker("/usr/lib/dyld", &dyld3), 0);
  CHECK_EQ(dyld3.mh, kDyldBase);

  // --- ro_cache_dirty forces a full remap ---
  k5_test::set_ro_cache_dirty(true);
  idroid::loader::reset_and_map_shared_cache("/System/Library/dyld");
  diag = idroid::loader::cache_diagnostics();
  CHECK(diag.ready);
  CHECK_EQ(diag.rebased_pointers, 3u);
  CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x100), kCacheBase + 0x1234);
  CHECK(perms_of(kExeBase).empty());

  // --- Multi-chain (page_extras) slide_info v2 mapping ---
  {
    const std::string extras_dir = dir.path + "/ExtrasCache";
    const std::string extras_main = extras_dir + "/dyld_shared_cache_x86_64";
    CacheFixture extras = build_cache_fixture(false, /*extras=*/true);
    if (!write_file(extras_main, extras.main_bytes) ||
        !write_file(extras_main + ".01", extras.sub_bytes)) {
      std::fprintf(stderr, "cannot write extras cache fixture\n");
      return 1;
    }
    const uint64_t extras_hash = hash_file(extras_main);

    idroid::loader::reset_and_map_shared_cache("/ExtrasCache");
    diag = idroid::loader::cache_diagnostics();
    CHECK(diag.ready);
    CHECK_EQ(idroid::loader::g_cache.base, kCacheBase);
    CHECK_EQ(diag.rebased_pointers, 4u);  // page 0 two chains (3) + __DATA (1)
    CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x100), kCacheBase + 0x1234);
    CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x108), kCacheBase + 0x5678);
    CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x200), kCacheBase + 0x9999);
    // Page 1 is NO_REBASE: raw encoded value must be untouched.
    CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x1000), (5ull << 40) | 0x777ull);
    CHECK_EQ(read_u64(kCacheBase + 0x4000 + 0x80), kCacheBase + 0xabc0);
    CHECK(perms_of(kCacheBase + 0x2000).rfind("r--", 0) == 0);
    CHECK(perms_of(kCacheBase + 0x4000).rfind("rw", 0) == 0);
    CHECK_EQ(hash_file(extras_main), extras_hash);

    // Re-exec: sealed baseline skips second rebase while keeping pointers intact.
    *reinterpret_cast<uint64_t*>(kCacheBase + 0x4000 + 0x80) = 0x1122334455667788ull;
    idroid::loader::reset_and_map_shared_cache("/ExtrasCache");
    diag = idroid::loader::cache_diagnostics();
    CHECK(diag.ready);
    CHECK(diag.rebased_pointers == 4u || diag.rebased_pointers == 8u);
    CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x100), kCacheBase + 0x1234);
    CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x200), kCacheBase + 0x9999);
    CHECK_EQ(read_u64(kCacheBase + 0x2000 + 0x1000), (5ull << 40) | 0x777ull);
    CHECK_EQ(read_u64(kCacheBase + 0x4000 + 0x80), kCacheBase + 0xabc0);
    CHECK_EQ(hash_file(extras_main), extras_hash);
  }

  // --- codesign_parse FAT slice selection ---
  CHECK(test_codesign_slice(dir.path));

  // --- Optional real macOS rootfs check (K5_REAL_ROOT=/path/to/root) ---
  const char* real_root = std::getenv("K5_REAL_ROOT");
  if (real_root && real_root[0]) {
    idroid::vm::reset();
    idroid::path::set_root(real_root);
    // Drop the synthetic cache state so the real root is mapped from scratch.
    (void)idroid::loader::map_shared_cache_checked("/__k5_no_such_cache__");
    const char* cdir = idroid::loader::shared_cache_dir();
    idroid::loader::reset_and_map_shared_cache(cdir);
    idroid::loader::CacheDiagnostics real_diag = idroid::loader::cache_diagnostics();
    CHECK(real_diag.ready);
    CHECK_EQ(idroid::loader::g_cache.base, 0x7ff800000000ull);
    CHECK_EQ(idroid::loader::g_cache.size, 0x18324c000ull);
    CHECK_EQ(real_diag.cache_entries, 8u);
    CHECK(real_diag.rebased_pointers > 100000u);
    CHECK(perms_of(0x7ff800000000ull).rfind("r-x", 0) == 0);
    // First rebased pointer of the real cache's __DATA_CONST (mapping 1).
    CHECK_EQ(read_u64(0x7ff840000000ull + 0x120), 0x7ff81a593980ull);
    const uint64_t real_dyn =
        idroid::loader::g_cache.base + idroid::loader::g_cache.dynamic_offset;
    CHECK(std::memcmp(reinterpret_cast<const void*>(real_dyn), "dyld_data    v3", 16) == 0);
    CHECK_STR(read_cstr(real_dyn + 256), "/System/Library/dyld/dyld_shared_cache_x86_64");

    idroid::loader::Image real_exe{};
    CHECK_EQ(idroid::loader::map_executable("/usr/bin/uname", &real_exe), 0);
    CHECK_EQ(real_exe.mh, 0x100000000ull);
    CHECK_EQ(real_exe.entry, 0x1000005a8ull);
    CHECK_EQ(real_exe.platform, 1u);
    const char* real_argv[2] = {"/usr/bin/uname", "-m"};
    const char* real_envp[1] = {nullptr};
    uint64_t rlo = 0, rhi = 0;
    const uint64_t rsp =
        idroid::loader::build_stack(real_exe, "/usr/bin/uname", 2, real_argv, real_envp,
                                    &rlo, &rhi, 0x77);
    CHECK_EQ(rsp & 15u, 0u);
    CHECK_EQ(read_u64(rsp), real_exe.mh);
    CHECK_EQ(read_u64(rsp + 8), 2u);
    CHECK_STR(read_cstr(read_u64(rsp + 16)), "/usr/bin/uname");

    idroid::loader::Image real_dyld{};
    CHECK_EQ(idroid::loader::map_dylinker("/usr/lib/dyld", &real_dyld), 0);
    CHECK_EQ(real_dyld.mh, 0x700000000000ull);
    CHECK_EQ(real_dyld.entry, 0x700000004d90ull);
    CHECK_EQ(real_dyld.all_image_info_addr, 0x7000000c5000ull);
    CHECK_EQ(real_dyld.all_image_info_size, 0x170u);

    // Re-exec with the real cache keeps RO ranges and remaps writable data.
    const uint32_t before = idroid::loader::cache_diagnostics().rebased_pointers;
    idroid::loader::reset_and_map_shared_cache(cdir);
    CHECK(idroid::loader::cache_diagnostics().ready);
    CHECK(idroid::loader::cache_diagnostics().rebased_pointers >= before);
    CHECK_EQ(read_u64(0x7ff840000000ull + 0x120), 0x7ff81a593980ull);
  }

  std::printf("k5_loader_test: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
