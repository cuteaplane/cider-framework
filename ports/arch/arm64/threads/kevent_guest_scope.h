// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "api/platform_clock.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "ipc.h"
#include "kevent.h"
#include "thread_scheduler.h"

namespace cider::unrosetta2::thread {

// Only change the staged input. The shared kqueue clock uses nanoseconds
// for both intervals and absolute deadlines. Returned data holds an event
// count or errno and must never be scaled.
inline void translate_kevent_timer(uint8_t* slot, size_t stride) {
  constexpr int16_t timer = -7;
  constexpr uint32_t note_machtime = 0x100;
  int16_t filter;
  std::memcpy(&filter, slot + 8, sizeof filter);
  if (filter != timer) return;
  // kevent and kevent64 share the prefix. QoS and kevent_id use 72 bytes.
  const bool qos = stride == 72;
  uint32_t flags;
  std::memcpy(&flags, slot + (qos ? 24 : 12), sizeof flags);
  if (!(flags & note_machtime)) return;
  auto* data = slot + (qos ? 32 : 16);
  int64_t ticks;
  std::memcpy(&ticks, data, sizeof ticks);
  if (ticks <= 0) return;
  const uint64_t ns = api::ticks_to_ns_ceil(static_cast<uint64_t>(ticks), api::kArm64Clock);
  const int64_t value = ns > INT64_MAX ? INT64_MAX : static_cast<int64_t>(ns);
  std::memcpy(data, &value, sizeof value);
}

inline idroid::kevent::WorkloopSync workloop_sync(Scheduler& scheduler) {
  return {&scheduler, [](void* context, uint64_t id, uint64_t ident, bool drop) {
    static_cast<Scheduler*>(context)->wake_workloop(id, ident, drop);
  }};
}

// Binds the translated guest provider while a host-marshalled kevent buffer is
// being received into. Inline message bytes use the caller's buffer, but
// out-of-line payloads are allocated in the guest VM.
class ScopedKeventGuestReceive {
 public:
  ScopedKeventGuestReceive(contract::ArmGuestMemoryProvider& provider,
                           uint64_t host_data_begin = 0, uint64_t host_data_end = 0) noexcept
      : context_{&provider, host_data_begin, host_data_end},
        previous_(idroid::ipc::set_translated_kevent_receive(&context_)) {}

  ~ScopedKeventGuestReceive() {
    idroid::ipc::set_translated_kevent_receive(previous_);
  }

  ScopedKeventGuestReceive(const ScopedKeventGuestReceive&) = delete;
  ScopedKeventGuestReceive& operator=(const ScopedKeventGuestReceive&) = delete;
  ScopedKeventGuestReceive(ScopedKeventGuestReceive&&) = delete;
  ScopedKeventGuestReceive& operator=(ScopedKeventGuestReceive&&) = delete;

 private:
  idroid::ipc::TranslatedKeventReceive context_;
  const idroid::ipc::TranslatedKeventReceive* previous_;
};

}  // namespace cider::unrosetta2::thread
