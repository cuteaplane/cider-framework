// SPDX-License-Identifier: GPL-3.0-or-later
#include "replacement_registry.h"

#include <openssl/sha.h>

namespace cider::unrosetta2::native {

const Profile* select_profile(const cache::DscSharedCache& dsc) {
  // Intel 24H241. Both SSE leaves are position independent. The fill loop
  // crosses a page boundary and reads a RIP-relative constant on page two.
  // Pin entry offsets as well as hashes: a modified trie must not select
  // another instruction inside the same verified page.
  static constexpr Profile profile{
      "/usr/lib/system/libsystem_platform.dylib",
      {"_memmove_sse_np", 0x3560, 4096,
       "e5878570b4249b0252606181d6e8b702cbaa8d73d4f77cf8b963161e5b36678d"},
      {"_memset_sse_np", 0x6fc0, 8192,
       "9d3b09f952128749d5b44fe79181b84baffe51c9dcd393830037f6d8b77371a9"}};
  if (!__builtin_cpu_supports("sse2") ||
      dsc.main.header.arch_slice != api::ArchSlice::x86_64 ||
      cache::format_uuid(dsc.main.header.uuid) != "20afcc6a-b2e9-3aa7-8560-0b12a8917037" ||
      dsc.subcaches.size() != 1 ||
      cache::format_uuid(dsc.subcaches[0].header.uuid) != "b465032f-5ebc-31e4-af0b-d46c7c7ede25")
    return nullptr;
  return &profile;
}

bool verify_pages(const Leaf& leaf, std::span<const uint8_t> pages) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  if (pages.size() != leaf.bytes || leaf.sha256.size() != 2 * sizeof(digest) ||
      !SHA256(pages.data(), pages.size(), digest)) return false;
  constexpr char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < sizeof(digest); ++i)
    if (leaf.sha256[i * 2] != hex[digest[i] >> 4] ||
        leaf.sha256[i * 2 + 1] != hex[digest[i] & 15]) return false;
  return true;
}

}  // namespace cider::unrosetta2::native
