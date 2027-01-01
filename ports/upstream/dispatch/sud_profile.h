// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstdint>
#include <cstring>
#include <ctime>

#include "api/trap.h"
#include "gen/trap_names.inc"

namespace cider::upstream::sud_profile {

// Native desktop only. The boot process creates this shared mapping before
// fork. The SIGSYS handler never opens files, allocates or takes a lock.
// Layout read by scripts/intel-frame-report.py, in little-endian uint64s.
enum Bucket { Msg2, Kevent, Switch, Semaphore, UlockWait, UlockWake, Timebase, WaitUntil,
              OtherMach, OtherBsd, Other, Count };
struct Counter {
  std::atomic<uint64_t> entered{}, returned{}, cpu_ns{}, wall_ns{};
};
static_assert(std::atomic<uint64_t>::is_always_lock_free && sizeof(Counter) == 32);
struct Counters {
  Counter process[2][Count];
};
inline Counters* counters = nullptr;

inline Bucket bucket(uint32_t raw, uint32_t indirect) noexcept {
  using namespace idroid::gen;
  const auto n = api::trap_call_number(raw);
  switch (api::trap_call_class_code(raw)) {
    case api::kSyscallClassMach:
      switch (n) {
        case M_mach_msg2_trap: return Msg2;
        case M_thread_switch: return Switch;
        case M_semaphore_wait_trap: case M_semaphore_wait_signal_trap:
        case M_semaphore_timedwait_trap: case M_semaphore_timedwait_signal_trap: return Semaphore;
        case M_mach_timebase_info_trap: return Timebase;
        case M_mach_wait_until_trap: return WaitUntil;
        default: return OtherMach;
      }
    case api::kSyscallClassBsd:
      switch (n ? n : indirect) {
        case B_kevent: case B_kevent64: case B_kevent_qos: case B_kevent_id: return Kevent;
        case B_ulock_wait: case B_ulock_wait2: return UlockWait;
        case B_ulock_wake: return UlockWake;
        default: return OtherBsd;
      }
    default: return Other;
  }
}

inline Counter* select(const char* path, uint32_t raw, uint32_t indirect) noexcept {
  const char* slash = std::strrchr(path, '/');
  const char* name = slash ? slash + 1 : path;
  int index;
  if (std::strcmp(name, "WindowServer") == 0) index = 0;
  else if (std::strcmp(name, "Finder") == 0) index = 1;
  else return nullptr;
  return &counters->process[index][bucket(raw, indirect)];
}

inline uint64_t now(clockid_t clock) noexcept {
  timespec t{};
  if (clock_gettime(clock, &t) != 0) return 0;
  return uint64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
}

}  // namespace cider::upstream::sud_profile
