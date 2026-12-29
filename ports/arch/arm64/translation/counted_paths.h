// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <charconv>
#include <cstdint>
#include <memory>
#include <string_view>
#include <unordered_map>

namespace cider::unrosetta2::translation {

// A hint selects a possible fallthrough, never an instruction or a jump
// target. The translator still has to find that conditional in live code.
using CountedPaths = std::unordered_map<uint64_t, uint64_t>;

inline std::shared_ptr<const CountedPaths> parse_paths(std::string_view text) {
  if (text.empty() || text.size() > 8192 || text.back() == ',') return {};
  auto paths = std::make_shared<CountedPaths>();
  while (!text.empty()) {
    const auto end = text.find(',');
    const auto entry = text.substr(0, end);
    const auto plus = entry.find('+');
    if (plus == std::string_view::npos || paths->size() >= 256) return {};
    const char* sep = entry.data() + plus;
    const char* last = entry.data() + entry.size();
    uint64_t pc = 0;
    unsigned count = 0;
    const auto start = std::from_chars(entry.data(), sep, pc, 16);
    const auto length = std::from_chars(sep + 1, last, count);
    if (start.ec != std::errc{} || start.ptr != sep || length.ec != std::errc{} ||
        length.ptr != last || pc >= (1ULL << 39) || pc % 4 || !count || count > 12)
      return {};
    const auto next = pc + count * 4;
    if (pc / 4096 != next / 4096 || !paths->emplace(pc, next).second) return {};
    if (end == std::string_view::npos) break;
    text.remove_prefix(end + 1);
  }
  return paths;
}

}  // namespace cider::unrosetta2::translation
