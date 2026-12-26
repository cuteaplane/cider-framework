// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>

namespace cider::api {

// Geometry of a 64-bit Darwin entry stack shared by native and translated
// guests. Addresses are guest values only. The producer owns its string order,
// page size, stack reservation, guard policy, and backing storage.
struct ExecStack64 {
  uint64_t sp = 0;
  uint64_t table_bytes = 0;
  uint64_t strings_begin = 0;
};

enum class ExecStackStatus {
  ok, invalid_range, count_overflow, strings_do_not_fit, table_does_not_fit,
  alignment_does_not_fit, insufficient_headroom, payload_limit,
};

// The pointer table contains [optional main_mh], argc, and three
// NULL-terminated vectors: argv, envp, apple. string_bytes includes NULs.
// max_payload excludes alignment padding, as does the exec argument budget.
// On failure out is left unchanged. bottom is the lowest *usable* address.
[[nodiscard]] constexpr ExecStackStatus plan_exec_stack64(
    uint64_t bottom, uint64_t top, bool main_mh, std::array<uint64_t, 3> counts,
    uint64_t string_bytes, uint64_t headroom, uint64_t max_payload, ExecStack64& out) {
  if (top <= bottom) return ExecStackStatus::invalid_range;
  uint64_t words = main_mh ? 5 : 4;
  for (uint64_t n : counts) {
    if (n > UINT64_MAX / 8 - words) return ExecStackStatus::count_overflow;
    words += n;
  }
  const uint64_t table = words * 8;
  if (string_bytes > top - bottom) return ExecStackStatus::strings_do_not_fit;
  const uint64_t strings = top - string_bytes;
  if (table > strings - bottom) return ExecStackStatus::table_does_not_fit;
  // Subtractions above also establish that string_bytes + table cannot wrap.
  if (string_bytes + table > max_payload) return ExecStackStatus::payload_limit;
  const uint64_t sp = (strings - table) & ~uint64_t{15};
  if (sp < bottom) return ExecStackStatus::alignment_does_not_fit;
  if (sp - bottom < headroom) return ExecStackStatus::insufficient_headroom;
  out = {sp, table, strings};
  return ExecStackStatus::ok;
}

}  // namespace cider::api
