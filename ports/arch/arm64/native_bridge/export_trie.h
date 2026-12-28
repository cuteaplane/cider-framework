// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace cider::unrosetta2::native {

struct Export {
  uint64_t value;  // Image-relative offset, or dependency ordinal for a re-export.
  bool reexport;
  std::string_view imported_name;  // Borrows the trie. Empty means the same name.
};

// Resolving a stub could require a Darwin commpage. Never run resolvers.
std::optional<Export> find_export(std::span<const uint8_t> trie, std::string_view name);

}  // namespace cider::unrosetta2::native
