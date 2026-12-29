// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/vm/layout.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace cider::unrosetta2::native {

enum class LoopKind { move, fill };
enum class LoopPath { libc, intel };

// Both shapes end in SUBS/B.HI. Replace only taken iterations, leaving PC
// unchanged and the last iteration to ARM. X0 bounds the original move.
// Only move consumes and replaces the Q pair and advances X1. Fill reads
// a splat in Q0. Both advance X3, decrease X2 and set NZCV to C alone.
struct BulkRegisters {
  static constexpr unsigned start = 0, next_src = 1, count = 2, dst = 3;
  static constexpr unsigned first = 0, second = 1;
  static constexpr uint32_t taken_nzcv = 0x20000000;
};
static_assert(BulkRegisters::count == 2);  // Staged Dynarmic guard reads X2.

struct BulkShape {
  LoopKind kind;
  uint32_t stride, ticks, tail_bytes;
  uint32_t libc_minimum, intel_minimum;

  constexpr uint32_t code_bytes() const { return ticks * sizeof(uint32_t); }
  constexpr uint32_t minimum(LoopPath path) const {
    return path == LoopPath::intel ? intel_minimum : libc_minimum;
  }
};

// Move checks both full non-overlapping spans, including the prefix,
// one live pair and the final preload. Fill checks X2 plus one full tail.
// Only aligned moves can opt into ordered shared replay in libc mode.
inline constexpr BulkShape kMove{LoopKind::move, 32, 6, 64, 3072, 6144};
inline constexpr BulkShape kFill{LoopKind::fill, 64, 5, 64, 7680, 12288};
static_assert(kMove.stride == 2 * 16 && kMove.tail_bytes == 2 * kMove.stride);
static_assert(kFill.stride == 4 * 16 && kFill.tail_bytes == kFill.stride);

// All four patterns are slices of the same verified ARM64e 26B131
// libsystem_platform page. Never identify a rule by opcode shape alone.
struct NativeRule {
  static constexpr std::string_view uuid = "C208F2EB-29B0-3D9E-BA56-45FD90E37B16";
  static constexpr uint64_t page_offset = 0x05554000;
  static constexpr std::string_view page_sha256 =
      "bb3e86ce39ee8d9fc586d188bb493172861d607db6d2ffc02eac132341f98b7c";

  const char* name;
  uint32_t offset;
  LoopKind kind;
  uint32_t code_bytes;

  consteval NativeRule(const char* name, uint32_t offset, BulkShape shape)
      : name(name), offset(offset), kind(shape.kind), code_bytes(shape.code_bytes()) {}
};

inline constexpr std::array kRules{
    NativeRule{"move_stnp", 0x1db8, kMove}, NativeRule{"move_stp", 0x1e14, kMove},
    NativeRule{"fill_stnp", 0x1ad8, kFill}, NativeRule{"fill_stp", 0x1b1c, kFill},
};
static_assert(kRules.size() == 4);  // First four Dynarmic bulk_loops slots.
static_assert([] {
  for (auto shape : {kMove, kFill})
    if (!shape.ticks || shape.libc_minimum % shape.stride || shape.intel_minimum % shape.stride)
      return false;
  for (size_t i = 0; i < kRules.size(); ++i) {
    const auto& r = kRules[i];
    if (r.offset % 4 || uint64_t(r.offset) + r.code_bytes > arch::arm64::kPageSize)
      return false;
    for (size_t j = 0; j < i; ++j)
      if (std::string_view(r.name) == kRules[j].name ||
          (r.offset < kRules[j].offset + kRules[j].code_bytes &&
           kRules[j].offset < r.offset + r.code_bytes))
        return false;
  }
  return true;
}());

// Guard compares the residual count. The executor checks actual covered
// bytes after the budget clamp. Tests can override thresholds independently.
struct LoopPolicy {
  LoopPath path = LoopPath::libc;
  // Preserve the stopped-context API's original independent RO/RW limits.
  uint64_t move_rw = 8192, move_ro = 2048, fill = 16384;
  bool shared_moves = false;

  // The integrated engine uses the measured thresholds for its path.
  static constexpr LoopPolicy automatic(LoopPath path) {
    const auto move = kMove.minimum(path);
    return {path, move, move, kFill.minimum(path)};
  }

  constexpr bool ordered_move(uint64_t dst, uint64_t src) const {
    return shared_moves && path == LoopPath::libc && !((src | dst) & 15);
  }

  constexpr uint32_t guard_minimum(LoopKind kind) const {
    return static_cast<uint32_t>(kind == LoopKind::move ? std::min(move_rw, move_ro) : fill);
  }
};

}  // namespace cider::unrosetta2::native
