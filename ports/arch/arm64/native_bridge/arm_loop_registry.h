// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace cider::unrosetta2 {
struct Guest;

namespace native {

enum class LoopKind { move, fill };

// One stopped Guest and one verified platform code page. No guest/host
// mapping pointer survives a call. Rebind after an image change.
class ArmLoopRegistry {
 public:
  bool bind(const Guest&, uint64_t page, std::string_view cache_uuid);
  bool bind_cache(const Guest&);
  struct Entry { uint64_t pc; LoopKind kind; };
  std::array<Entry, 4> entries() const;
  bool match(const Guest&, uint64_t pc, LoopKind& kind) const;

 private:
  uint64_t page_ = 0, epoch_ = 0;
  std::array<std::array<uint8_t, 24>, 4> instructions_{};
};

}  // namespace native
}  // namespace cider::unrosetta2
