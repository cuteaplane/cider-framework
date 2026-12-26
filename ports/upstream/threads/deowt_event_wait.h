// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "upstream/threads/guest_thread_directory.h"

#include <cstdint>
#include <limits>
#include <map>
#include <new>
#include <optional>

namespace cider::upstream::threads::ordinary_event {

// A deliberately standalone, serialized, ordinary notification contract.
// The existing GuestThreadDirectory owns every thread state and continuation.
// Only the event lifecycle and one coalescing early-notification bit live here.
// No guest memory, host descriptor, platform service, or transport is used.
//
// One EventWaits owner per Directory lifetime. Construct after Directory::start.
// Event handles are opaque borrowed tokens; they do not outlive their owner.
// All calls (including Directory selection and completion consumption) happen
// at the same serialized scheduler-owner boundary. External producers must
// hand over notifications to that owner rather than call concurrently.
template<class Directory>
class EventWaits {
 public:
  using Identity = typename Directory::Identity;

  struct Event {
    const EventWaits* owner = nullptr;
    uint64_t id = 0;
    uint64_t epoch = 0;
  };

  enum class WaitResult { ready, parked, timed_out, invalid, clock_regressed };
  enum class PostResult { woken, latched, coalesced, invalid, clock_regressed };
  enum class CancelResult { cancelled, no_wait, invalid, clock_regressed };
  enum class CloseResult { closed, invalid, clock_regressed };

  explicit EventWaits(Directory& directory)
      : directory_(directory), generation_(current_generation()) {}

  ~EventWaits() {
    if (active())
      directory_.cancel_invalidated([&](const WaitAddress& a) {
        return !owns(a);
      });
  }

  EventWaits(const EventWaits&) = delete;
  EventWaits& operator=(const EventWaits&) = delete;
  EventWaits(EventWaits&&) = delete;
  EventWaits& operator=(EventWaits&&) = delete;

  // IDs may be reused after close, but the old handle remains invalid.
  std::optional<Event> open(uint64_t id) {
    if (!active() || !id || events_.contains(id) ||
        next_epoch_ == std::numeric_limits<uint64_t>::max()) return {};
    try {
      const auto epoch = next_epoch_++;
      events_.emplace(id, Record{epoch, false});
      return Event{this, id, epoch};
    } catch (const std::bad_alloc&) {
      return {};
    }
  }

  // All deadlines are absolute ticks of one caller-owned monotonic clock.
  // A timeout at tick T wins over a notification processed at T. Advancing
  // the owner clock uses the directory's existing expiry machinery for all
  // queued waits. Do not mix unrelated clocks in the same directory.
  bool advance(uint64_t now) {
    if (!active() || (last_tick_ && now < *last_tick_)) return false;
    last_tick_ = now;
    directory_.expire(now);
    return true;
  }

  // A ready/timeout result finishes synchronously without parking. A parked
  // result instead creates one pending directory continuation. The caller
  // must select another runnable record and later take_completion once.
  WaitResult wait_current(Event event, Identity thread, uint64_t now,
                          std::optional<uint64_t> deadline = {}) {
    Record* record = lookup(event);
    if (!record || !same_thread(thread) || directory_.current() != thread.port)
      return WaitResult::invalid;
    const auto& tr = directory_.at(thread.port);
    if (tr.state != ThreadState::runnable || tr.pending_wait || tr.completion)
      return WaitResult::invalid;
    if (!advance(now)) return WaitResult::clock_regressed;
    if (deadline && *deadline <= now) return WaitResult::timed_out;
    if (record->latched) {
      record->latched = false;
      return WaitResult::ready;
    }
    return directory_.park_current(thread, key(event), deadline)
        ? WaitResult::parked : WaitResult::invalid;
  }

  // One notification wakes the oldest existing waiter. Without a waiter,
  // remember one notification for a future wait; repeated posts coalesce.
  PostResult post(Event event, uint64_t now) {
    Record* record = lookup(event);
    if (!record) return PostResult::invalid;
    if (!advance(now)) return PostResult::clock_regressed;
    if (directory_.wake(key(event), 1)) return PostResult::woken;
    if (record->latched) return PostResult::coalesced;
    record->latched = true;
    return PostResult::latched;
  }

  CancelResult cancel(Event event, Identity thread, uint64_t now) {
    if (!lookup(event) || !same_thread(thread)) return CancelResult::invalid;
    if (!advance(now)) return CancelResult::clock_regressed;
    const auto& tr = directory_.at(thread.port);
    if (!tr.pending_wait || !(tr.pending_wait->address == address(event)))
      return CancelResult::no_wait;
    return directory_.cancel(thread) ? CancelResult::cancelled : CancelResult::no_wait;
  }

  // Close invalidates only this event's still-parked continuations; a
  // notification/timeout that already won remains the original completion.
  CloseResult close(Event event, uint64_t now) {
    if (!lookup(event)) return CloseResult::invalid;
    if (!advance(now)) return CloseResult::clock_regressed;
    const auto expected = address(event);
    directory_.cancel_invalidated([&](const WaitAddress& a) {
      return !(a == expected);
    });
    events_.erase(event.id);
    return CloseResult::closed;
  }

 private:
  // Private domain for this standalone contract, not a platform ABI.
  static constexpr uint32_t kEventDomain = 0x44455754u;
  struct Record {
    uint64_t epoch;
    bool latched;
  };

  uint64_t current_generation() const {
    return directory_.key_from_validated_address({1, 1, kEventDomain}).generation;
  }

  bool active() const {
    return !directory_.empty() && generation_ == current_generation();
  }

  Record* lookup(Event event) {
    if (!active() || event.owner != this || !event.id || !event.epoch) return nullptr;
    auto it = events_.find(event.id);
    return it != events_.end() && it->second.epoch == event.epoch ? &it->second : nullptr;
  }

  bool same_thread(Identity thread) const {
    const auto current = directory_.identity(thread.port);
    return thread.directory == &directory_ && current.directory == &directory_ &&
           thread.generation == current.generation && thread.tid == current.tid &&
           thread.port == current.port;
  }

  static WaitAddress address(Event event) {
    return {event.id, event.epoch, kEventDomain};
  }

  auto key(Event event) const {
    return directory_.key_from_validated_address(address(event));
  }

  bool owns(const WaitAddress& a) const {
    if (a.domain != kEventDomain) return false;
    const auto it = events_.find(a.address);
    return it != events_.end() && it->second.epoch == a.mapping_epoch;
  }

  Directory& directory_;
  const uint64_t generation_;
  std::map<uint64_t, Record> events_;
  uint64_t next_epoch_ = 1;
  std::optional<uint64_t> last_tick_;
};

}  // namespace cider::upstream::threads::ordinary_event
