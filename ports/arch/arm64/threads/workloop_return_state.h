// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>

namespace cider::unrosetta2::thread::workloop_return {
inline constexpr uint32_t workloop_return_opcode=0x100;

// All identities are virtual, generation-qualified and supplied by a trusted
// guest scheduler. A numeric Mach name alone cannot identify a thread.
struct Identity {
  uint64_t space{},object{},generation{};
  bool operator==(const Identity&)const=default;
};
struct Worker {
  Identity process,thread;
  uint32_t port{};
  bool operator==(const Worker&)const=default;
};
struct Binding {
  Identity loop;
  // Opaque, generation-qualified lease from the trusted provider. Ownership
  // epoch is checked, never grants thread/port authority by itself.
  uint64_t servicer_token{},ownership_epoch{};
  bool operator==(const Binding&)const=default;
};
enum class Phase { uninitialized,running,returning,parked,restart_ready,retiring,invalidated };
enum class Action {
  admit,begin_return,abandon_return,collect_return,collect_parked,bind,release_binding,
  park,wake,prepare_restart,activate_restart,requeue_batch,cancel_park,retire,invalidate
};
enum class CancelReason { cancelled,process_exit,worker_exit,workloop_destroyed };

// Batch ID references an actual, reserved event delivery in the virtual
// event provider. No guest or host pointers, and no fabricated event bytes.
struct Batch {
  uint64_t id{};
  uint32_t count{},error_count{};
  bool operator==(const Batch&)const=default;
};
struct Snapshot {
  Worker worker;
  Identity affinity; // queue generation remembered even when idle/unbound
  Binding binding;   // empty while parked or retiring; no sticky ownership
  Phase phase{Phase::uninitialized};
  uint64_t ticket{},latest_wake{},acknowledged_wake{};
  uint32_t changes{},running_events{};
  Batch batch;
  bool poll_queued{};
};
struct CollectionRequest {
  Worker worker;
  Identity affinity;
  Binding binding;
  uint64_t ticket{},wake_upper_bound{},wake_already_acknowledged{};
  uint32_t changes{};
  bool parked{};
};
struct Collection {
  Batch batch;
  Binding binding; // exact original binding for direct restart; new valid
                   // lease for parked restart; empty iff no events.
  uint64_t drained_through{}; // trustworthy sequence watermark, NOT event count
};
struct Effect {
  Action action;
  Snapshot before,after;
  CancelReason cancellation{CancelReason::cancelled};
};
struct Hooks {
  virtual ~Hooks()=default;
  // Trusted current guest identity for guest return calls.
  virtual Worker current()const noexcept=0;
  // Validate actual live worker/queue/lease and requested operation. For
  // retirement completion allow the specifically recorded dying identity.
  // Must validate generation/rights against the real guest namespace.
  virtual int authorize(Action,const Worker&,const Identity& affinity,
                        const Binding&) noexcept=0;
  // Reserve actual virtual changes/event batch without publishing or
  // consuming them yet. When parked, changes MUST be zero. ESTALE may be
  // returned as a semantic error (or in genuine error events). No owner
  // mutations or binding acquisitions visible before transaction publish.
  // prepare_restart must retain batch bytes until activate_restart; if
  // cancelled before activation, requeue_batch returns them exactly once.
  virtual int collect(const CollectionRequest&,Collection&) noexcept=0;
  // Every reservation, even a failed one, is covered by abort. Publish is
  // infallible. No real host scheduler operation or blocking in this model.
  // Hooks belong to one serialized/nonreentrant virtual scheduler boundary.
  virtual int reserve(const Effect&) noexcept=0;
  virtual void publish() noexcept=0;
  virtual void abort() noexcept=0;
};
struct Result {
  int err{};
  Phase phase{Phase::uninitialized};
  uint64_t ticket{};
  uint32_t events{};
  bool poll_queued{};
};

class Machine {
 public:
  static constexpr uint32_t max_records=65536;
  Machine(Worker,Identity affinity,Hooks&);
  ~Machine(); // integration must retire/invalidate any live admitted worker
  Machine(const Machine&)=delete;
  Machine& operator=(const Machine&)=delete;

  // Trusted admission of an already existing virtual worker (not creation).
  Result admit(const Worker&,const Binding&,uint32_t running_events=0);
  Result begin_return(uint64_t changes); // current, running worker only
  Result finish_return(uint64_t return_ticket);
  // After infrastructure/collector failure, explicitly abandon uncommitted
  // return changes and resume the same running worker. ESTALE collector
  // failure already rejects the return and restores running automatically.
  Result abandon_return(uint64_t return_ticket);

  // Trusted queue/scheduler callbacks, not exposed to guest syscall dispatch.
  Result notify(const Worker&,const Identity& affinity,uint64_t wake_sequence);
  // On hook/collector error retry the same ticket; a queued poll obligation
  // remains outstanding until a successful collection covers it.
  Result poll_parked(const Worker&,uint64_t park_ticket);
  Result activate_restart(const Worker&,uint64_t restart_ticket);
  Result cancel(const Worker&,CancelReason);
  Result finish_retirement(const Worker&,uint64_t retire_ticket);
  Snapshot status() const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace cider::unrosetta2::thread::workloop_return
