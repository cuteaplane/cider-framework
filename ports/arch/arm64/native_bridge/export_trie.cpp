// SPDX-License-Identifier: GPL-3.0-or-later
#include "export_trie.h"

#include <cstring>

namespace cider::unrosetta2::native {
namespace {

using Bytes = std::span<const uint8_t>;

bool uleb(Bytes& bytes, uint64_t& value) {
  value = 0;
  for (unsigned shift = 0; shift < 64 && !bytes.empty(); shift += 7) {
    const uint8_t byte = bytes.front();
    bytes = bytes.subspan(1);
    if (shift == 63 && byte > 1) return false;
    value |= uint64_t(byte & 127) << shift;
    if (!(byte & 128)) return true;
  }
  return false;
}

bool string_field(Bytes& bytes, std::string_view& out) {
  if (bytes.empty()) return false;
  auto* end = static_cast<const uint8_t*>(std::memchr(bytes.data(), 0, bytes.size()));
  if (!end) return false;
  out = {reinterpret_cast<const char*>(bytes.data()), size_t(end - bytes.data())};
  bytes = bytes.subspan(out.size() + 1);
  return true;
}

}  // namespace

std::optional<Export> find_export(Bytes trie, std::string_view name) {
  if (name.empty() || name.size() > 1024) return {};
  Bytes node = trie;
  for (;;) {
    uint64_t size;
    if (!uleb(node, size) || size >= node.size()) return {};
    if (name.empty()) {
      Bytes terminal = node.first(size);
      uint64_t flags, value;
      if (!uleb(terminal, flags) || !uleb(terminal, value)) return {};
      std::string_view imported;
      if (flags == 8) {
        if (!value || !string_field(terminal, imported)) return {};
      } else if (flags != 0) {
        return {};  // Only regular direct exports can become leaf entries.
      }
      if (!terminal.empty()) return {};
      return Export{value, flags == 8, imported};
    }
    node = node.subspan(size);
    const unsigned count = node.front();
    node = node.subspan(1);
    bool found = false;
    for (unsigned i = 0; i < count; ++i) {
      std::string_view edge;
      uint64_t offset;
      if (!string_field(node, edge) || edge.empty() || !uleb(node, offset) ||
          offset >= trie.size()) return {};
      if (!name.starts_with(edge)) continue;
      name.remove_prefix(edge.size());  // Even cyclic offsets cannot spin.
      node = trie.subspan(offset);
      found = true;
      break;
    }
    if (!found) return {};
  }
}

}  // namespace cider::unrosetta2::native
