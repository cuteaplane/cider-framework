// SPDX-License-Identifier: GPL-3.0-or-later
#include "arm_loop_registry.h"

#include "arch/arm64/exec/backend.h"
#include "replacement_registry.h"

#include <cstring>
#include <string>

namespace cider::unrosetta2::native {
namespace {

// ARM64e 26B131 libsystem_platform. Bind once by page digest, then check
// the exact current loop on each hit (protect RW -> RX can keep the epoch).
constexpr Leaf platform{"libsystem_platform", 0, kPageSize,
    "bb3e86ce39ee8d9fc586d188bb493172861d607db6d2ffc02eac132341f98b7c"};
struct Site {
  uint32_t offset;
  LoopKind kind;
  size_t length;
};
constexpr Site sites[]{
    {0x1d60 + 0x58, LoopKind::move, 24}, {0x1d60 + 0xb4, LoopKind::move, 24},
    {0x1a90 + 0x48, LoopKind::fill, 20}, {0x1a90 + 0x8c, LoopKind::fill, 20},
};

uint64_t rx_epoch(const Guest& g, uint64_t page) {
  if (g.wait_identity(page, kPageSize, Write)) return 0;
  return g.wait_identity(page, kPageSize, Read | Execute);
}

}  // namespace

bool ArmLoopRegistry::bind_cache(const Guest& g) {
  // load_cache maps the main header at cache_base. Read its UUID from
  // this address space on every exec, including a staged replacement.
  epoch_ = 0;
  constexpr uint64_t offset = 0x05554000;  // 26B131 platform page relative to DSC
  if (!g.cache_base || g.cache_size < offset + kPageSize ||
      g.cache_base > arch::arm64::kGuestAddressLimit - offset - kPageSize)
    return false;
  const auto* header = g.translate(g.cache_base, 104, Read);
  if (!header || std::memcmp(header, "dyld_v1  arm64e", 16)) return false;
  constexpr char hex[] = "0123456789ABCDEF";
  std::string uuid;
  for (size_t i = 0; i < 16; ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) uuid += '-';
    uuid += hex[header[88 + i] >> 4];
    uuid += hex[header[88 + i] & 15];
  }
  return bind(g, g.cache_base + offset, uuid);
}

std::array<ArmLoopRegistry::Entry, 4> ArmLoopRegistry::entries() const {
  std::array<Entry, std::size(sites)> result{};
  if (epoch_)
    for (size_t i = 0; i < result.size(); ++i)
      result[i] = {page_ + sites[i].offset, sites[i].kind};
  return result;
}

bool ArmLoopRegistry::bind(const Guest& g, uint64_t page, std::string_view cache_uuid) {
  epoch_ = 0;
  if (cache_uuid != "C208F2EB-29B0-3D9E-BA56-45FD90E37B16" || page % kPageSize)
    return false;
  const auto epoch = rx_epoch(g, page);
  const auto* code = g.translate(page, kPageSize, Read | Execute);
  if (!epoch || !code || !verify_pages(platform, {code, kPageSize})) return false;
  for (size_t i = 0; i < std::size(sites); ++i)
    std::memcpy(instructions_[i].data(), code + sites[i].offset, sites[i].length);
  page_ = page;
  epoch_ = epoch;
  return true;
}

bool ArmLoopRegistry::match(const Guest& g, uint64_t pc, LoopKind& kind) const {
  if (!epoch_ || pc < page_ || pc - page_ >= kPageSize) return false;
  for (size_t i = 0; i < std::size(sites); ++i) {
    const auto& site = sites[i];
    if (pc - page_ != site.offset) continue;
    if (rx_epoch(g, page_) != epoch_) return false;
    const auto* code = g.translate(pc, site.length, Read | Execute);
    if (!code || std::memcmp(code, instructions_[i].data(), site.length)) return false;
    kind = site.kind;
    return true;
  }
  return false;
}

}  // namespace cider::unrosetta2::native
