// SPDX-License-Identifier: GPL-3.0-or-later
#include "../signal/guest_signal_state.h"

namespace s = cider::upstream::signal_state;

// constexpr cases cannot silently disappear under NDEBUG/Release builds.
constexpr bool masks() {
  uint32_t next = 123;
  if (s::update_mask(0, 7, 0, next) || next != 123 ||
      s::update_mask(0x100000001ULL, 7, 1, next) || next != 123) return false;
  if (!s::update_mask(3, 0, UINT32_MAX, next) || next != (UINT32_MAX & ~s::kUnblockable))
    return false;
  if (!s::update_mask(2, next, s::bit(30), next) || (next & s::bit(30))) return false;
  if (!s::update_mask(1, next, s::bit(30) | s::kUnblockable, next) ||
      (next & s::kUnblockable) || !(next & s::bit(30))) return false;
  s::Action act{0x1234, 0x5678, s::bit(4) | s::kUnblockable, 0};
  const auto old = s::old_action(act);
  if (old.handler != act.handler || old.mask != act.mask || old.flags != act.flags ||
      s::handler_mask(s::bit(1), act, 31) != (s::bit(1) | s::bit(4) | s::bit(31))) return false;
  act.flags = s::kNodefer;
  return s::handler_mask(s::bit(1), act, 31) == (s::bit(1) | s::bit(4));
}
constexpr bool delivery() {
  s::Actions acts{};
  if (!s::ignored(acts, 20) || s::ignored(acts, 31) || s::ignored(acts, 32)) return false;
  acts[20].handler = 8;
  acts[31].handler = 1;
  if (s::ignored(acts, 20) || !s::ignored(acts, 31)) return false;
  uint32_t thread = s::bit(30), process = s::bit(30) | s::bit(9);
  if (s::deliverable(thread, process, UINT32_MAX) != s::bit(9)) return false;
  s::consume_one(thread, process, 30);
  if (thread || process != (s::bit(30) | s::bit(9))) return false;
  s::consume_one(thread, process, 30);
  s::consume_one(thread, process, 0);
  return process == s::bit(9) && !s::pending(1u << 31, 0);
}
static_assert(!s::bit(0) && !s::bit(32) && !s::bit(UINT64_MAX) && s::bit(31) == 0x40000000);
static_assert(masks() && delivery());
int main() {}
