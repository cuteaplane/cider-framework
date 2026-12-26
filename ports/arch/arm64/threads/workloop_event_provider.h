// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "workloop_return_state.h"
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace cider::unrosetta2::thread::workloop_events {
using workloop_return::Identity;
using workloop_return::Worker;
using workloop_return::Batch;

struct Descriptor {
  Identity source;        // trusted guest event source, not a port or pointer
  uint64_t occurrence{};  // fresh, strictly increasing for this producer
  bool error{};           // actual provider error-event metadata, never guessed
  bool operator==(const Descriptor&)const=default;
};
struct Notice {
  Identity owner,queue;
  // Producer serial is contiguous, starts at 1; retry an unsuccessful post
  // with the same serial. Consumer wake serial also advances on real requeue.
  uint64_t producer_sequence{};
};
struct Limits {
  uint32_t capacity=4096,batch_limit=256,worker_history=1024;
  uint64_t max_wake_sequence=UINT64_MAX;
};
enum class Action {
  post,attach_worker,offer_notice,ack_notice,collect,inspect_batch,
  consume,requeue,retire_worker,teardown,inspect_pending
};
struct Hooks {
  virtual ~Hooks()=default;
  // Trusted provider callbacks must authorize the exact virtual owner, queue
  // generation and (if present) worker. No host resource lookup/grant.
  virtual int authorize(Action,const Identity& owner,const Identity& queue,
                        const Worker&) noexcept=0;
  // Verify actual event occurrence/source/metadata for this owner's queue.
  virtual int authorize_event(const Notice&,const Descriptor&) noexcept=0;
};
struct PollRequest {
  Worker worker;
  Identity queue;
  uint64_t continuation_ticket{},wake_upper_bound{},wake_already_acknowledged{};
  uint32_t max_events{};
  // Only event collection. The caller separately stages genuine workloop
  // changes and validates/acquires its binding with the real guest engine.
};
struct Offered {int err{};uint64_t sequence{};};
struct Reservation {
  int err{};
  uint64_t transaction{};
  Batch batch{};
  uint64_t drained_through{};
};
struct Status {
  bool closed{},attached{},transaction_active{};
  uint32_t pending{},held{};
  uint64_t producer_sequence{},latest_wake{},offered_wake{},announced_wake{},drained_through{};
  uint64_t delivered{},discarded{};
  Batch held_batch{};
};

// One owning virtual task and one queue generation. At most one authorized
// worker observer, one in-flight transaction and one published, unactivated
// event batch. Bounded capacity includes *both* pending and held events.
// No actual event bytes: backing payload lifetime/changes/binding are owned
// by the authorized virtual event engine integrating these reservations.
class Provider {
 public:
  Provider(Identity owner,Identity queue,Limits,Hooks&);
  ~Provider();
  Provider(const Provider&)=delete;
  Provider& operator=(const Provider&)=delete;

  int attach_worker(const Worker&,const Identity& queue);
  // All-or-none posting. Can occur after reserve_collect and before publish:
  // newly appended events are not part of/overwritten by that reservation.
  int post(const Notice&,std::span<const Descriptor>);
  Offered offer_notice(const Worker&,const Identity& queue);
  // Call only after successful notification delivery to task9 Machine.
  int ack_notice(const Worker&,const Identity& queue,uint64_t wake_sequence);

  Reservation reserve_collect(const PollRequest&);
  // Access only a matching reserved or held provider batch, all-or-none copy.
  // No guest memory or payload bytes are accessed here.
  int copy_batch(const Worker&,const Identity& queue,Batch,std::span<Descriptor>);
  int copy_pending(const Identity& owner,const Identity& queue,std::span<Descriptor>);

  Reservation reserve_consume(const Worker&,const Identity& queue,Batch);
  Reservation reserve_requeue(const Worker&,const Identity& queue,Batch);
  // Atomic cancellation: requeue any held batch once and detach observer.
  // Abort another active reservation first. Old worker generation cannot act
  // on the queue after retirement. Pending events persist for next worker.
  Reservation reserve_retire(const Worker&,const Identity& queue);
  // Explicit owner lifecycle; all pending/held events become discarded. No
  // post is accepted during a staged teardown. Inspect IDs before teardown
  // when staging release of corresponding external payloads.
  Reservation reserve_teardown(const Identity& owner,const Identity& queue);

  // Only an exact currently reserved ticket can commit/abort. Once successfully
  // reserved, matching publish is infallible: no allocations or fallible hooks.
  // Pair publish/abort with the caller's enclosing virtual transaction.
  int publish(uint64_t transaction) noexcept;
  int abort(uint64_t transaction) noexcept;
  Status status()const noexcept; // trusted internal diagnostics, not guest API
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace cider::unrosetta2::thread::workloop_events
