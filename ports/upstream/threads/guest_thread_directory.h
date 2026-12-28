// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "darwin.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <new>
#include <optional>
#include <utility>

namespace cider::upstream::threads {

// Metadata for a serialized, cooperative *guest* CPU. No host thread,
// address translation, blocking operation or signal delivery is performed.
// One Directory belongs to one address-space instance. Its payload (CPU
// context, TLS, signal frames, etc.) is supplied by the execution adapter.
enum class ThreadState { runnable, parked, exiting };
enum class WaitCompletion { woken, timed_out, cancelled, invalidated };

struct WaitAddress {
  uint64_t address = 0;
  // Must identify the validated mapping's lifetime, not merely its VA;
  // unmap/remap at the same address may not wake an earlier object.
  uint64_t mapping_epoch = 0;
  uint32_t domain = 0;  // separates different kinds of waitable guest objects
  bool operator==(const WaitAddress&) const = default;
};

template<class Payload, size_t MaxThreads>
class GuestThreadDirectory {
 public:
  // Tokens are borrowed, host-only capabilities, never guest handles. They
  // must not outlive the Directory or cross move/reset. A guest port may be
  // reused; its thread identity includes the monotonically allocated tid.
  struct Identity {
    const GuestThreadDirectory* directory = nullptr;
    uint64_t generation = 0;
    uint32_t port = 0;
    uint64_t tid = 0;
  };
  struct WaitKey {
    const GuestThreadDirectory* directory = nullptr;
    uint64_t generation = 0;
    WaitAddress address{};
  };
  struct WaitRequest {
    WaitAddress address{};
    std::optional<uint64_t> deadline;  // in caller's one guest monotonic clock
    uint64_t sequence = 0;
  };
  struct Record {
    Payload payload;
    uint64_t tid = 0;
    bool owned = false;
    ThreadState state = ThreadState::runnable;
    std::optional<WaitRequest> pending_wait;
    // Ready continuation, not a completed guest syscall. The execution
    // adapter consumes this once, then completes the saved trap itself.
    std::optional<WaitCompletion> completion;
    // A wait can complete while suspended. Preserve the continuation and
    // completion; only scheduling is inhibited until the last resume.
    uint32_t suspend_count = 0;
  };

  GuestThreadDirectory() = default;
  GuestThreadDirectory(const GuestThreadDirectory&) = delete;
  GuestThreadDirectory& operator=(const GuestThreadDirectory&) = delete;

  using Iterator = typename std::map<uint32_t, Record>::iterator;
  using ConstIterator = typename std::map<uint32_t, Record>::const_iterator;
  Iterator begin() { return entries_.begin(); }
  Iterator end() { return entries_.end(); }
  ConstIterator begin() const { return entries_.begin(); }
  ConstIterator end() const { return entries_.end(); }
  Iterator find(uint32_t port) { return entries_.find(port); }
  ConstIterator find(uint32_t port) const { return entries_.find(port); }
  Record& at(uint32_t port) { return entries_.at(port); }
  const Record& at(uint32_t port) const { return entries_.at(port); }
  bool contains(uint32_t port) const { return entries_.contains(port); }
  size_t size() const { return entries_.size(); }
  bool empty() const { return entries_.empty(); }
  uint32_t current() const { return current_; }
  uint64_t next_tid() const { return next_tid_; }
  bool runnable(uint32_t port) const {
    const auto it = entries_.find(port);
    return it != entries_.end() && it->second.state == ThreadState::runnable &&
           !it->second.suspend_count;
  }
  bool can_create() const {
    return next_tid_ && next_tid_ != UINT64_MAX && size() < MaxThreads;
  }

  bool start(uint32_t port, uint64_t tid, Payload payload) {
    if (!empty() || !port || !tid || tid == UINT64_MAX || MaxThreads == 0) return false;
    try {
      entries_.emplace(port, Record{std::move(payload), tid, false,
                                    ThreadState::runnable, {}, {}});
    } catch (const std::bad_alloc&) {
      return false;
    }
    ++generation_;
    sequence_ = 0;
    current_ = port;
    next_tid_ = tid + 1;
    return true;
  }

  // Provider has reserved a NEW guest port (never a host thread); duplicate
  // live names are contract violations and must not retire the old right.
  // publish must be a nonthrowing, already-prepared guest memory commit.
  // retire is nonthrowing and drops only the provider's owned child right.
  template<class Publish, class Retire>
  int insert_owned(uint32_t port, Payload payload, Publish publish, Retire retire) {
    namespace d = idroid::darwin;
    if (!port) return d::EAGAIN_;
    if (contains(port)) return d::EIO_;
    if (!can_create()) {
      retire(port);
      return d::EAGAIN_;
    }
    try {
      entries_.emplace(port, Record{std::move(payload), next_tid_, true,
                                    ThreadState::runnable, {}, {}});
    } catch (const std::bad_alloc&) {
      retire(port);
      return d::ENOMEM_;
    }
    if (!publish()) {
      entries_.erase(port);
      retire(port);
      return d::EFAULT_;
    }
    ++next_tid_;
    return 0;
  }

  bool request_exit(uint32_t port) {
    if (!runnable(port) || port != current_) return false;
    auto& record = entries_.at(port);
    record.state = ThreadState::exiting;
    record.pending_wait.reset();
    record.completion.reset();
    return true;
  }
  template<class Retire>
  bool retire_exiting(uint32_t port, Retire retire) {
    auto it = entries_.find(port);
    if (it == end() || it->second.state != ThreadState::exiting) return false;
    const bool owned = it->second.owned;
    if (owned) retire(port);
    entries_.erase(it);
    if (current_ == port) current_ = 0;
    return true;
  }
  template<class Retire>
  void clear(Retire retire) {
    for (const auto& [port, record] : entries_)
      if (record.owned) retire(port);
    entries_.clear();
    current_ = 0;
    next_tid_ = 0;
    sequence_ = 0;
    ++generation_;
  }

  // The owner clears/retires this directory before transfer. Borrowed keys
  // and identities expire on both instances; outstanding waits/completions
  // remain in the records and can be observed using newly issued tokens.
  bool move_from(GuestThreadDirectory& other) noexcept {
    if (&other == this) return true;
    if (!empty()) return false;
    entries_.swap(other.entries_);
    current_ = std::exchange(other.current_, 0);
    next_tid_ = std::exchange(other.next_tid_, 0);
    sequence_ = std::exchange(other.sequence_, 0);
    ++generation_;
    ++other.generation_;
    return true;
  }

  // Round-robin by guest port over RUNNABLE records only. Zero means no
  // runnable CPU context; empty() distinguishes process exit from parked.
  uint32_t select_after(uint32_t previous) {
    auto it = entries_.upper_bound(previous);
    for (size_t i = 0; i < entries_.size(); ++i) {
      if (it == entries_.end()) it = entries_.begin();
      if (it->second.state == ThreadState::runnable && !it->second.suspend_count)
        return current_ = it->first;
      ++it;
    }
    current_ = 0;
    return 0;
  }

  Identity identity(uint32_t port) const {
    auto it = entries_.find(port);
    return it == entries_.end() ? Identity{} : Identity{this, generation_, port, it->second.tid};
  }
  // Only adapters which have validated read/write permissions, alignment,
  // mapped identity and atomic comparison may qualify this address.
  // The Directory never interprets address as a host pointer.
  WaitKey key_from_validated_address(WaitAddress address) const {
    if (!address.address || !address.mapping_epoch || !address.domain) return {};
    return {this, generation_, address};
  }

  bool park_indefinitely(Identity thread) {
    auto* record = resolve(thread);
    if (!record || thread.port != current_ ||
        record->state != ThreadState::runnable || record->completion ||
        record->pending_wait) return false;
    record->state = ThreadState::parked;
    record->pending_wait.reset();
    current_ = 0;
    return true;
  }

  bool park_current(Identity thread, WaitKey key, std::optional<uint64_t> deadline) {
    auto* record = resolve(thread);
    if (!record || thread.port != current_ || !valid(key) ||
        record->state != ThreadState::runnable || record->completion ||
        sequence_ == UINT64_MAX) return false;
    record->pending_wait = WaitRequest{key.address, deadline, ++sequence_};
    record->state = ThreadState::parked;
    current_ = 0;
    return true;
  }

  // FIFO for this virtual queue (not a guarantee of Darwin lock fairness).
  // A targeted wake only affects that exact live port/tid in this space.
  size_t wake(WaitKey key, size_t count, std::optional<Identity> target = {}) {
    if (!valid(key) || !count || (target && !resolve(*target))) return 0;
    size_t completed = 0;
    while (completed < count) {
      Record* first = nullptr;
      for (auto& [port, candidate] : entries_) {
        if (target && target->port != port) continue;
        if (!candidate.pending_wait || candidate.state != ThreadState::parked ||
            !(candidate.pending_wait->address == key.address)) continue;
        if (!first || candidate.pending_wait->sequence < first->pending_wait->sequence)
          first = &candidate;
      }
      if (!first) break;
      complete(*first, WaitCompletion::woken);
      ++completed;
    }
    return completed;
  }

  size_t expire(uint64_t now) {
    size_t count = 0;
    for (auto& [port, record] : entries_) {
      (void)port;
      if (record.state == ThreadState::parked && record.pending_wait &&
          record.pending_wait->deadline && *record.pending_wait->deadline <= now) {
        complete(record, WaitCompletion::timed_out);
        ++count;
      }
    }
    return count;
  }

  std::optional<uint64_t> next_deadline() const {
    std::optional<uint64_t> deadline;
    for (const auto& [port, record] : entries_) {
      (void)port;
      if (record.state != ThreadState::parked || !record.pending_wait ||
          !record.pending_wait->deadline) continue;
      if (!deadline || *record.pending_wait->deadline < *deadline)
        deadline = record.pending_wait->deadline;
    }
    return deadline;
  }

  // Called at a stopped guest safe point after the adapter changes the
  // address space. The adapter revalidates the exact mapping epoch and
  // required permissions; invalidation is not a successful wake.
  template<class StillMapped>
  size_t cancel_invalidated(StillMapped still_mapped) {
    size_t count = 0;
    for (auto& [port, record] : entries_) {
      (void)port;
      if (record.state == ThreadState::parked && record.pending_wait &&
          !still_mapped(record.pending_wait->address)) {
        complete(record, WaitCompletion::invalidated);
        ++count;
      }
    }
    return count;
  }

  bool cancel(Identity thread) {
    auto* record = resolve(thread);
    if (!record || record->state != ThreadState::parked || !record->pending_wait) return false;
    complete(*record, WaitCompletion::cancelled);
    return true;
  }

  std::optional<WaitCompletion> take_completion(Identity thread) {
    auto* record = resolve(thread);
    if (!record || thread.port != current_ || record->state != ThreadState::runnable) return {};
    return std::exchange(record->completion, {});
  }

 private:
  bool valid(const WaitKey& key) const {
    return key.directory == this && key.generation == generation_ && key.address.address &&
           key.address.mapping_epoch && key.address.domain;
  }
  Record* resolve(const Identity& identity) {
    if (identity.directory != this || identity.generation != generation_) return nullptr;
    auto it = entries_.find(identity.port);
    return it != entries_.end() && it->second.tid == identity.tid ? &it->second : nullptr;
  }
  static void complete(Record& record, WaitCompletion completion) {
    record.pending_wait.reset();
    record.state = ThreadState::runnable;
    record.completion = completion;
  }

  uint32_t current_ = 0;
  uint64_t next_tid_ = 0;
  uint64_t generation_ = 1;
  uint64_t sequence_ = 0;
  std::map<uint32_t, Record> entries_;
};

}  // namespace cider::upstream::threads
