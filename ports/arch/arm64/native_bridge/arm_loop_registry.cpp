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
constexpr Leaf platform{"libsystem_platform", 0, kPageSize, NativeRule::page_sha256};

uint64_t rx_epoch(const Guest& g, uint64_t page) {
  if (g.wait_identity(page, kPageSize, Write)) return 0;
  return g.wait_identity(page, kPageSize, Read | Execute);
}

}  // namespace

bool ArmLoopRegistry::bind_cache(const Guest& g) {
  // load_cache maps the main header at cache_base. Read its UUID from
  // this address space on every exec, including a staged replacement.
  epoch_ = 0;
  constexpr uint64_t offset = NativeRule::page_offset;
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

bool ArmLoopRegistry::bind(const Guest& g, uint64_t page, std::string_view cache_uuid) {
  epoch_ = 0;
  if (cache_uuid != NativeRule::uuid || page % kPageSize)
    return false;
  const auto epoch = rx_epoch(g, page);
  const auto* code = g.translate(page, kPageSize, Read | Execute);
  if (!epoch || !code || !verify_pages(platform, {code, kPageSize})) return false;
  for (size_t i = 0; i < kRules.size(); ++i)
    std::memcpy(instructions_[i].data(), code + kRules[i].offset, kRules[i].code_bytes);
  page_ = page;
  epoch_ = epoch;
  return true;
}

ArmLoopRegistry::Match ArmLoopRegistry::match(const Guest& g, uint64_t pc) const {
  if (!epoch_ || pc < page_ || pc - page_ >= kPageSize) return {};
  for (size_t i = 0; i < kRules.size(); ++i) {
    if (pc - page_ != kRules[i].offset) continue;
    if (rx_epoch(g, page_) != epoch_) return {i, false};
    const auto bytes = kRules[i].code_bytes;
    const auto* code = g.translate(pc, bytes, Read | Execute);
    return {i, code && !std::memcmp(code, instructions_[i].data(), bytes)};
  }
  return {};
}

}  // namespace cider::unrosetta2::native
