// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

#include "arch/arm64/contract/guest_memory_provider.h"
#include "ipc.h"
#include "kevent.h"
#include "thread_scheduler.h"

namespace cider::unrosetta2::thread {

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
