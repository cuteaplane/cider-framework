// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/contract/adapter.h"
#include "upstream/threads/ulock_completion_abi.h"
#include "upstream/machine/platform_clock.h"

#include <cerrno>
#include <limits>

namespace cider::unrosetta2::runtime_wait {

inline constexpr uint64_t kMachResultTag = 0x8000000000000000ull;

// Only the original stopped guest continuation is completed. Use the same
// normal BSD register encoder as dispatch, preserving x1 on error and
// unrelated NZCV bits. A success, including NO_ERRNO, sets x1 as before.
inline bool complete_wait(thread::CpuContext& cpu,
                          upstream::threads::UlockResult result) noexcept {
  // Mach return codes occupy only the low 32 bits. ULF_NO_ERRNO
  // returns a sign-extended negative BSD errno, also with bit 63 set.
  if (result.err == 0 && (result.v0 & ~uint64_t{0xffffffff}) == kMachResultTag) {
    cpu.x[0] = result.v0 & ~kMachResultTag;
    return true;
  }
  Trap trap{};
  trap.x[0] = cpu.x[0];
  trap.x[1] = cpu.x[1];
  trap.nzcv = cpu.nzcv;
  const auto completion = result.err ? api::TrapResult::fail(result.err) :
                                       api::TrapResult::ok(result.v0);
  if (contract::encode_bsd_return(trap, completion) != api::ExecStatus::ok) return false;
  cpu.x[0] = trap.x[0];
  cpu.x[1] = trap.x[1];
  cpu.nzcv = trap.nzcv;
  return true;
}

// All virtual CPUs are parked on finite private compare waits; there is
// no outside producer or host futex. Sleep until the nearest absolute
// guest counter deadline on that same monotonic epoch, never longer than
// the supported one-second wait. An unavailable clock fails explicitly.
inline bool idle_wait_until(uint64_t deadline) noexcept {
  namespace pc = upstream::platform_clock;
  namespace lc = host::linux_clock;
  if (!deadline || deadline == UINT64_MAX) return false;
  uint64_t now_ns = 0;
  if (!lc::read_ns(CLOCK_MONOTONIC, now_ns)) return false;
  const auto now_ticks = api::ns_to_ticks(now_ns, api::kArm64Clock);
  if (deadline <= now_ticks) return true;
  if (deadline - now_ticks > api::kArm64Clock.frequency_hz) return false;
  const uint64_t ns = pc::guest_deadline_ns(deadline, pc::arm64_provider);
  const auto sec = ns / api::kInternalFrequencyHz;
  if (sec > static_cast<uint64_t>(std::numeric_limits<time_t>::max())) return false;
  const timespec absolute{static_cast<time_t>(sec),
      static_cast<long>(ns % api::kInternalFrequencyHz)};
  for (;;) {
    const int err = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &absolute, nullptr);
    if (!lc::read_ns(CLOCK_MONOTONIC, now_ns)) return false;
    if (err == 0 || err == EINTR) {
      if (now_ns >= ns) return true;
      if (err == 0) return false;  // impossible early successful absolute wait
      continue;
    }
    return false;
  }
}

}  // namespace cider::unrosetta2::runtime_wait
