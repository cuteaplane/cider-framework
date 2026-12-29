// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "native_rule.h"

namespace cider::unrosetta2 {
struct Guest;

namespace native {

// One stopped Guest and one verified platform code page. No guest/host
// mapping pointer survives a call. Rebind after an image change.
class ArmLoopRegistry {
 public:
  bool bind(const Guest&, uint64_t page, std::string_view cache_uuid);
  bool bind_cache(const Guest&);
  uint64_t pc(size_t i) const {
    return epoch_ && i < kRules.size() ? page_ + kRules[i].offset : 0;
  }

  // Keep the slot on invalidation so the guard can resume the original
  // block once and charge the decline to the correct rule.
  struct Match {
    size_t slot = kRules.size();
    bool valid = false;
  };
  Match match(const Guest&, uint64_t pc) const;

 private:
  static constexpr auto max_bytes = std::max(kMove.code_bytes(), kFill.code_bytes());
  uint64_t page_ = 0, epoch_ = 0;
  std::array<std::array<uint8_t, max_bytes>, kRules.size()> instructions_{};
};

}  // namespace native
}  // namespace cider::unrosetta2
