// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>

namespace cider::upstream::pthread_start {

inline constexpr uint32_t kCustom = 0x01000000;     // PTHREAD_START_CUSTOM
inline constexpr uint32_t kTsdBaseSet = 0x10000000; // TSD_BASE_SET
inline constexpr uint32_t kSuspended = 0x20000000;  // PTHREAD_START_SUSPENDED

// Pure flag interpretation and LP64 pthread entry ABI. This does not
// validate guest addresses, allocate a thread, set TLS or start a CPU.
// Native x86 historically consumes the low 32 bits; callers can explicitly
// reject wide arguments or restrict supported features before scheduling.
struct Flags {
  uint32_t raw = 0;

  constexpr bool custom() const { return raw & kCustom; }
  constexpr bool suspended() const { return raw & kSuspended; }
  constexpr bool within(uint32_t supported) const { return !(raw & ~supported); }
  constexpr uint32_t upcall() const { return (raw & ~kSuspended) | kTsdBaseSet; }
};

constexpr bool fits_32(uint64_t flags) { return flags <= UINT32_MAX; }

// Both Darwin LP64 pthread entry conventions take these six logical
// arguments in order. The architecture adapter supplies the actual
// argument registers and stack/TLS context. In particular, a virtual
// scheduler may initially retain a zero port and fill it on allocation.
using Arguments = std::array<uint64_t, 6>;
constexpr Arguments arguments(uint64_t pthread, uint32_t port, uint64_t func,
                              uint64_t arg, uint64_t stack, Flags flags) {
  return {pthread, port, func, arg, stack, flags.upcall()};
}

}  // namespace cider::upstream::pthread_start
