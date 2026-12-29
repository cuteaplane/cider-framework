// SPDX-License-Identifier: GPL-3.0-or-later
#include "pretranslate.h"

#include "arch/arm64/exec/backend.h"

#include <dynarmic/frontend/A64/a64_location_descriptor.h>
#include <dynarmic/interface/A64/a64.h>
#include <openssl/sha.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cfenv>
#include <charconv>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string_view>

namespace cider::unrosetta2::aot {
namespace {
namespace a64 = Dynarmic::A64;
using Clock = std::chrono::steady_clock;
using Bytes = std::span<const uint8_t>;
using Uuid = std::array<uint8_t, 16>;
using Digest = std::array<uint8_t, SHA256_DIGEST_LENGTH>;
constexpr unsigned max_blocks = 256;
constexpr size_t max_bytes = 64 * 1024;

struct Entry {
  uint64_t pc, offset;
  uint32_t fpcr, image;
  Uuid uuid;
  Digest digest;
};

// One-based row indices. At most one insertion per row keeps each table
// at most half full. The hash only selects a probe start, never identity.
struct Index {
  static constexpr unsigned size = 2 * max_blocks;
  static_assert(std::has_single_bit(size));
  uint16_t rows[size]{};

  template <typename Match>
  uint16_t& find(uint64_t key, Match matches) {
    unsigned pos = (key * 0x9e3779b97f4a7c15ULL) >> (64 - std::countr_zero(size));
    while (rows[pos] && !matches(rows[pos] - 1)) pos = (pos + 1) % size;
    return rows[pos];
  }
};

struct Text {
  uint64_t begin, end;
};

struct List {
  char text[max_bytes + 1];
  Uuid uuid;
  uint64_t base;
  unsigned count;
  Entry entries[max_blocks];
  // Only indexed rows are read. No mapping identity or digest outlives warm().
  Index images, pages;
  Text sections[max_blocks];
  Digest actual[max_blocks];
  uint64_t epochs[max_blocks];
};

template <typename T>
bool number(std::string_view s, T& out, int base = 10) {
  if (s.empty()) return false;
  const auto result = std::from_chars(s.data(), s.data() + s.size(), out, base);
  return result.ec == std::errc{} && result.ptr == s.data() + s.size();
}

template <size_t N>
bool hex(std::string_view s, std::array<uint8_t, N>& out) {
  if (s.size() != 2 * N) return false;
  static constexpr auto digits = [] {
    std::array<uint8_t, 256> table;
    table.fill(0xff);
    for (unsigned i = 0; i < 10; ++i) table['0' + i] = i;
    for (unsigned i = 0; i < 6; ++i) table['a' + i] = table['A' + i] = 10 + i;
    return table;
  }();
  unsigned check = 0;
  for (size_t i = 0; i < N; ++i) {
    const auto hi = digits[uint8_t(s[2 * i])], lo = digits[uint8_t(s[2 * i + 1])];
    check |= hi | lo;
    out[i] = (hi << 4) | lo;
  }
  return check < 16;
}

std::string_view take(std::string_view& text, char delimiter = ' ') {
  const size_t end = text.find(delimiter);
  if (end == text.npos) return {};
  const auto token = text.substr(0, end);
  text.remove_prefix(end + 1);
  return token;
}

// Parse the whole file before issuing even one request. Only canonical
// PC/FPCR pairs are accepted. The file never supplies packed descriptors.
bool parse(std::string_view text, List& list) {
  if (take(text) != "ur2-aot-v1" || !hex(take(text), list.uuid) || list.uuid == Uuid{} ||
      !number(take(text), list.base, 16) || !number(take(text, '\n'), list.count) ||
      !list.count || list.count > max_blocks) return false;
  Index seen;
  for (unsigned i = 0; i < list.count; ++i) {
    auto& e = list.entries[i];
    if (!number(take(text), e.pc, 16) || !number(take(text), e.fpcr, 16) ||
        !number(take(text), e.image) || !number(take(text), e.offset, 16) ||
        !hex(take(text), e.uuid) || e.uuid == Uuid{} || !hex(take(text, '\n'), e.digest) ||
        e.pc >= arch::arm64::kGuestAddressLimit || e.pc < list.base || (e.pc & 3) ||
        (e.fpcr & ~a64::LocationDescriptor::fpcr_mask)) return false;
    auto& row = seen.find(e.pc ^ e.fpcr, [&](unsigned j) {
      return list.entries[j].pc == e.pc && list.entries[j].fpcr == e.fpcr;
    });
    if (row) return false;
    row = i + 1;
  }
  return text.empty();
}

size_t read_list(const char* path, List& list) {
  const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW | O_NOCTTY);
  if (fd < 0) return 0;
  struct stat st{};
  ssize_t n = 0;
  if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
      uint64_t(st.st_size) <= max_bytes)
    n = read(fd, list.text, sizeof list.text);
  close(fd);
  return n > 0 && n == st.st_size ? size_t(n) : 0;
}

// Callers check the enclosing record bounds before reading a field.
template <typename T>
T field(Bytes bytes, size_t offset) {
  T value;
  std::memcpy(&value, bytes.data() + offset, sizeof value);
  return value;
}

// Modern slide-zero arm64e caches only. Guest::install marks MAP_PRIVATE
// file mappings external. Exclude anonymous copies, writable maxima,
// shared backings, views and split/replaced portions of a subcache.
Bytes cache_file(const Guest& guest, uint64_t va, uint64_t& base, uint64_t* epoch = nullptr) {
  const auto& maps = guest.mappings;
  auto it = std::lower_bound(maps.begin(), maps.end(), va,
                             [](const Mapping& m, uint64_t a) { return m.end <= a; });
  if (it == maps.end() || va < it->begin || !it->external || it->shared || it->local_alias ||
      !it->epoch || it->object_id != it->epoch || it->object_offset ||
      it->protection != (Read | Execute) || it->maximum != it->protection ||
      it->begin < guest.cache_base || it->end > guest.cache_base + guest.cache_size ||
      it->end - it->begin < kPageSize) return {};
  base = it->begin;
  const size_t size = it->end - base;
  const auto* p = guest.translate(base, size, Read | Execute);
  if (!p || std::memcmp(p, "dyld_v1  arm64e", 16)) return {};
  const Bytes file{p, size};
  const uint64_t pos = field<uint32_t>(file, 0x138);  // mappingWithSlideOffset
  if (!field<uint32_t>(file, 0x13c) || pos + 56 > size ||
      field<uint64_t>(file, pos) != base || field<uint64_t>(file, pos + 8) != size ||
      field<uint64_t>(file, pos + 16) || field<uint32_t>(file, pos + 48) != it->maximum ||
      field<uint32_t>(file, pos + 52) != it->protection) return {};
  if (epoch) *epoch = it->epoch;
  return file;
}

bool subcache(Bytes main, Bytes file, uint64_t delta) {
  const uint32_t pos = field<uint32_t>(main, 0x188), n = field<uint32_t>(main, 0x18c);
  if (n > 256 || pos + uint64_t(n) * 56 > main.size()) return false;
  for (uint32_t i = 0; i < n; ++i) {
    const size_t off = pos + size_t(i) * 56;
    if (field<uint64_t>(main, off + 16) == delta)
      return field<Uuid>(main, off) == field<Uuid>(file, 0x58);
  }
  return false;
}

// An RX mapping alone also includes headers, literal pools and padding.
// Bind the main image table entry to LC_UUID and __TEXT,__text. Return the
// number of code bytes left in that section at the requested PC.
uint64_t text_remaining(Bytes main, Bytes file, uint64_t base, List& list, unsigned index) {
  const auto& e = list.entries[index];
  if (e.image >= field<uint32_t>(main, 0x1c4)) return 0;
  const uint64_t pos = field<uint32_t>(main, 0x1c0) + uint64_t(e.image) * 32;
  if (pos + 32 > main.size()) return 0;
  const uint64_t image = field<uint64_t>(main, pos);
  if (image < base || image > e.pc || e.pc - image != e.offset ||
      image - base > file.size() - 32) return 0;
  auto& row = list.images.find(e.image, [&](unsigned j) {
    return list.entries[j].image == e.image && list.epochs[j] == list.epochs[index];
  });
  if (row) {
    const Text text = list.sections[row - 1];
    return list.entries[row - 1].uuid == e.uuid && text.begin <= e.pc && e.pc < text.end
               ? text.end - e.pc : 0;
  }
  if (!subcache(main, file, base - list.base)) return 0;
  const auto header = file.subspan(image - base);
  if (field<uint32_t>(header, 0) != 0xfeedfacf || field<uint32_t>(header, 4) != 0x0100000c ||
      (field<uint32_t>(header, 8) & 0xffffff) != 2 || field<uint32_t>(header, 12) != 6) return 0;
  const uint32_t count = field<uint32_t>(header, 16), size = field<uint32_t>(header, 20);
  if (count > 512 || size > 65536 || size > header.size() - 32) return 0;
  auto cmds = header.subspan(32, size);
  uint64_t remaining = 0;
  unsigned text_count = 0;
  bool matched = false;
  for (uint32_t i = 0; i < count; ++i) {
    if (cmds.size() < 8) return 0;
    const auto cmd = field<uint32_t>(cmds, 0), len = field<uint32_t>(cmds, 4);
    if (len < 8 || len > cmds.size() || (len & 7)) return 0;
    if (cmd == 0x1b) {  // LC_UUID
      if (matched || len != 24 || field<Uuid>(cmds, 8) != e.uuid) return 0;
      matched = true;
    } else if (cmd == 0x19 && len >= 72 && !std::memcmp(cmds.data() + 8, "__TEXT", 7)) {
      const auto extent = field<uint64_t>(cmds, 32);
      const auto sections = field<uint32_t>(cmds, 64);
      if (field<uint64_t>(cmds, 24) != image || extent > header.size() ||
          sections > (len - 72) / 80) return 0;
      for (uint32_t j = 0; j < sections; ++j) {
        const auto section = cmds.subspan(72 + j * 80, 80);
        if (std::memcmp(section.data(), "__text", 7) ||
            std::memcmp(section.data() + 16, "__TEXT", 7)) continue;
        const auto addr = field<uint64_t>(section, 32), bytes = field<uint64_t>(section, 40);
        if (addr < image + 32 + size || bytes > extent || addr - image > extent - bytes ||
            !(field<uint32_t>(section, 64) & 0x80000000)) return 0;
        ++text_count;
        if (e.pc >= addr && e.pc - addr < bytes) {
          remaining = bytes - (e.pc - addr);
          list.sections[index] = {addr, addr + bytes};
        }
      }
    }
    cmds = cmds.subspan(len);
  }
  if (!matched || !cmds.empty()) return 0;
  // With multiple __text sections the last matching section wins. Keep
  // walking all commands for each PC in that case, even for overlaps.
  if (remaining && text_count == 1) row = index + 1;
  return remaining;
}

// Translate has no instruction cap. With cycle counting, no side exits,
// and no SVC lookahead, these instructions stop both the normal decoder
// and MergeInterpretBlocks' lookahead. Never fake a MemoryReadCode fault:
// the resulting truncated block would also be visible to normal Run().
bool bounded(Bytes code) {
  for (size_t i = 0; i < 64 && 4 * (i + 1) <= code.size(); ++i) {
    const auto op = field<uint32_t>(code, 4 * i);
    const auto reg = op & 0xfffffc1f;
    if ((op & 0x7c000000) == 0x14000000 ||  // B, BL
        (op & 0xff000010) == 0x54000000 ||  // B.cond
        (op & 0x7c000000) == 0x34000000 ||  // CBZ, CBNZ, TBZ, TBNZ
        reg == 0xd61f0000 || reg == 0xd63f0000 || reg == 0xd65f0000 ||  // BR, BLR, RET
        (op & 0xffe0001f) == 0xd4000001) return true;  // SVC
  }
  return false;
}

// Match the staged UserConfig ABI even in a standalone test target.
template <typename Config>
bool guarded(const Config& config, uint64_t page) {
  if constexpr (requires { config.bulk_loops; }) {
    for (const auto& site : config.bulk_loops)
      if (site.bypass && site.pc - page < kPageSize) return true;
  }
  return false;
}

// Cache the measured bytes' digest, never the list's claim. A bad first
// digest on this page must neither poison nor authorize subsequent rows.
bool verify_page(List& list, unsigned index, uint64_t page, const uint8_t* data) {
  auto& row = list.pages.find(page, [&](unsigned j) {
    return list.entries[j].pc - page < kPageSize && list.epochs[j] == list.epochs[index];
  });
  if (!row) {
    if (!SHA256(data, kPageSize, list.actual[index].data())) return false;
    row = index + 1;
  }
  return list.actual[row - 1] == list.entries[index].digest;
}

bool option(const char* key, unsigned& value, unsigned limit) {
  const auto* s = std::getenv(key);
  return !s || (number(s, value) && value && value <= limit);
}

Status warm(const Guest& guest, std::unique_ptr<a64::Jit>& jit, const a64::UserConfig& config,
            const char* path, Clock::time_point start, Result& result) {
  // During staged exec the active P5 recorder may still belong to the old image.
  const char* profile = std::getenv("UNROSETTA2_PROFILE");
  if ((profile && *profile) || !jit || jit->IsExecuting() || config.shared_translations ||
      !config.enable_cycle_counting || config.interpret_threshold || config.inline_objc_msgsend ||
      config.max_side_exits || config.fuse_svc_ret || config.link_import_stubs || !config.callbacks ||
      !guest.memory_consistent() || !guest.cache_base || guest.cache_base % kPageSize ||
      guest.cache_base >= arch::arm64::kGuestAddressLimit ||
      guest.cache_size > arch::arm64::kGuestAddressLimit - guest.cache_base)
    return Status::incompatible;

  unsigned cap = 64, us = 2000;
  uint64_t pid = 0;
  const char* target = std::getenv("CIDER_AOT_GUEST_PID");
  if (target && (!number(target, pid) || pid != guest.pid)) return Status::incompatible;
  if (!option("CIDER_AOT_MAX_BLOCKS", cap, max_blocks) ||
      !option("CIDER_AOT_BUDGET_US", us, 50000)) return Status::malformed;
  const auto deadline = start + std::chrono::microseconds(us);
  auto list = std::unique_ptr<List>(new (std::nothrow) List);
  if (!list) return Status::unreadable;
  const size_t n = read_list(path, *list);
  if (!n) return Status::unreadable;
  if (!parse({list->text, n}, *list)) return Status::malformed;
  result.listed = list->count;

  uint64_t base = 0;
  const auto main = cache_file(guest, guest.cache_base, base);
  if (main.empty() || list->base != base || field<Uuid>(main, 0x58) != list->uuid ||
      field<uint32_t>(main, 0x10) <= 0x1c8 || field<uint64_t>(main, 0xe0) != base ||
      field<uint64_t>(main, 0xe8) != guest.cache_size) return Status::mismatch;

  for (unsigned i = 0; i < list->count; ++i) {
    if (result.requested == cap || Clock::now() >= deadline) return Status::limited;
    const auto& e = list->entries[i];
    const uint64_t page = e.pc & ~(kPageSize - 1);
    if (guarded(config, page)) {
      ++result.guarded;
      continue;
    }
    uint64_t sub_base = 0;
    const auto file = cache_file(guest, page, sub_base, &list->epochs[i]);
    const uint64_t left = file.empty() ? 0 : text_remaining(main, file, sub_base, *list, i);
    if (!left || page - sub_base > file.size() - kPageSize ||
        !verify_page(*list, i, page, file.data() + (page - sub_base))) {
      ++result.rejected;
      continue;
    }
    if (!bounded(file.subspan(e.pc - sub_base, std::min(left, page + kPageSize - e.pc)))) {
      ++result.unbounded;
      continue;
    }
    if (Clock::now() >= deadline) return Status::limited;
    const a64::LocationDescriptor location{e.pc, Dynarmic::FP::FPCR{e.fpcr}};
    try {
      jit->Pretranslate(location.UniqueHash());
      ++result.requested;
    } catch (...) {
      // f976415e does not reset pretranslating on exception. Never use
      // possibly incomplete links or attempt to repair that JIT in place.
      jit.reset();
      jit = std::make_unique<a64::Jit>(config);
      return Status::rebuilt;
    }
  }
  return Status::complete;
}
}  // namespace

Result pretranslate_from_env(const Guest& guest, std::unique_ptr<a64::Jit>& jit,
                             const a64::UserConfig& config) {
  const char* path = std::getenv("CIDER_AOT_HOTLIST");
  if (!path || !*path || !guest.cache_size) return {};
  struct Restore {
    int error = errno;
    std::fenv_t env{};
    bool saved = std::feholdexcept(&env) == 0;
    ~Restore() {
      if (saved) std::fesetenv(&env);
      errno = error;
    }
  } restore;
  Result r;
  const auto start = Clock::now();
  r.status = warm(guest, jit, config, path, start, r);
  r.elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count();
  const char* stats = std::getenv("CIDER_AOT_STATS");
  if (stats && !std::strcmp(stats, "1")) {
    constexpr const char* names[]{"disabled", "incompatible", "unreadable", "malformed",
                                  "mismatch", "complete", "limited", "rebuilt"};
    std::fprintf(stderr, "[ur2-aot] host=%d guest=%" PRIu64 " status=%s listed=%u requested=%u"
                 " rejected=%u guarded=%u unbounded=%u elapsed_us=%" PRIu64 "\n",
                 getpid(), guest.pid, names[unsigned(r.status)], r.listed, r.requested,
                 r.rejected, r.guarded, r.unbounded, r.elapsed_us);
  }
  return r;
}
}  // namespace cider::unrosetta2::aot
