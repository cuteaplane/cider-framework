// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace cider::upstream::signal_state {

// Darwin LP64 sigaction input and output are different wire layouts. Neither
// address is callable by the host. The consuming architecture checks both.
struct Action {
  uint64_t handler = 0;
  uint64_t trampoline = 0;
  uint32_t mask = 0;
  int32_t flags = 0;
};
struct OldAction {
  uint64_t handler;
  uint32_t mask;
  int32_t flags;
};
static_assert(sizeof(Action) == 24 && offsetof(Action, trampoline) == 8 &&
              offsetof(Action, mask) == 16 && offsetof(Action, flags) == 20);
static_assert(sizeof(OldAction) == 16 && offsetof(OldAction, mask) == 8 &&
              offsetof(OldAction, flags) == 12);
constexpr OldAction old_action(const Action& a) { return {a.handler, a.mask, a.flags}; }
using Actions = std::array<Action, 32>;

constexpr bool valid(uint64_t signo) { return signo >= 1 && signo <= 31; }
constexpr uint32_t bit(uint64_t signo) {
  return valid(signo) ? uint32_t{1} << (signo - 1) : 0;
}
constexpr uint32_t kSignals = 0x7fffffff;
constexpr uint32_t kUnblockable = bit(9) | bit(17);  // Darwin SIGKILL, SIGSTOP
constexpr uint32_t kNodefer = 0x10;

constexpr bool valid_mask_op(uint64_t how) { return how >= 1 && how <= 3; }
// Never synthesize delivery of the unused 32nd bit. Native K2 historically
// preserves that bit in the stored mask; callers with a 31-bit virtual mask
// pass a request restricted to kSignals. Invalid operations are atomic.
constexpr bool update_mask(uint64_t how, uint32_t old, uint32_t request, uint32_t& next) {
  const uint32_t bits = request & ~kUnblockable;
  switch (how) {
    case 1: next = old | bits; return true;   // SIG_BLOCK
    case 2: next = old & ~bits; return true;  // SIG_UNBLOCK
    case 3: next = bits; return true;         // SIG_SETMASK
    default: return false;
  }
}

constexpr uint32_t handler_mask(uint32_t old, const Action& act, uint32_t signo) {
  return (old | act.mask | ((act.flags & kNodefer) ? 0 : bit(signo))) & ~kUnblockable;
}

constexpr bool ignored(const Actions& actions, uint32_t signo) {
  if (!valid(signo)) return false;
  if (actions[signo].handler != 0) return actions[signo].handler == 1;
  switch (signo) {
    case 16: case 20: case 23: case 28: case 29: return true;
    default: return false;
  }
}

constexpr bool job_control(uint32_t sig) {
  return sig == 17 || sig == 18 || sig == 19 || sig == 21 || sig == 22;
}

constexpr uint32_t pending(uint32_t thread, uint32_t process) {
  return (thread | process) & kSignals;
}
constexpr uint32_t deliverable(uint32_t thread, uint32_t process, uint32_t blocked) {
  return pending(thread, process) & ~(blocked & ~kUnblockable);
}

// Caller serializes access (e.g. a virtual CPU boundary). Two ordinary
// signals to the same target coalesce; a thread-directed and a process-
// directed occurrence stay independent. Native K2 uses atomic claim instead.
constexpr void consume_one(uint32_t& thread, uint32_t& process, uint32_t signo) {
  const uint32_t event = bit(signo);
  if (thread & event) thread &= ~event;
  else process &= ~event;
}

}  // namespace cider::upstream::signal_state
