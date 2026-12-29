// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "bulk_loop.h"

#include <array>
#include <cstdint>
#include <string_view>

namespace cider::unrosetta2::native {

// ARM64e 26B131 __platform_memcmp. X2 is the residual after reserving
// the final 16 bytes. The two blocks have different exits and costs.
struct CompareRule {
  static constexpr auto uuid = NativeRule::uuid;
  static constexpr uint64_t page_offset = 0x05550000;
  static constexpr std::string_view page_sha256 =
      "f642dfd476364f2d7152b60871b965993fa96ff5f4142c7264f922f133d72aa2";
  static constexpr uint32_t offset = 0x3190, mismatch_offset = 0x31d8;
  static constexpr uint32_t stride = 16, compare_ticks = 6, iteration_ticks = 8;
  static constexpr uint32_t code_bytes = iteration_ticks * sizeof(uint32_t);
};

// Opt-in stopped-context experiment. Bind to the verified cache page on
// each exec. Only run with exclusive access to this Guest and its CPU.
// Deduct completed ticks once, then return the remaining budget to ARM
// at the updated PC. Bytes count both equal vectors and the first unequal
// vector, if any. A decline leaves the entire context untouched.
class CompareLoop {
 public:
  [[nodiscard]] bool bind(const Guest&, uint64_t page, std::string_view cache_uuid);
  uint64_t pc() const { return epoch_ ? page_ + CompareRule::offset : 0; }
  [[nodiscard]] LoopResult run(const Guest&, thread::CpuContext&, uint64_t budget) const;

 private:
  uint64_t page_ = 0, epoch_ = 0;
  std::array<uint8_t, CompareRule::code_bytes> instructions_{};
};

}  // namespace cider::unrosetta2::native
