// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "workloop_return_state.h"
#include <cstddef>
#include <cstdint>
#include <memory>

namespace cider::unrosetta2::thread::workloop_pool {
using workloop_return::Identity;
using workloop_return::Worker;
using workloop_return::Batch;

inline constexpr uint32_t max_threads=128, event_record_bytes=72;
struct Area {
  Identity token; // opaque owned virtual metadata, NOT an address, port or fd
  uint64_t capacity{};
  bool operator==(const Area&)const=default;
};
struct Layout {
  Area stack_low,pthread,tsb; // independent opaque synthetic allocation IDs
  bool operator==(const Layout&)const=default;
};
struct Work {
  Identity affinity;
  Batch batch;
  Area event_list,data;
  uint64_t data_bytes{};
  bool operator==(const Work&)const=default;
};
struct Context {
  Work work;
  uint64_t dispatch_ticket{},event_bytes{};
  bool reuse{}; // abstract REUSE property, no machine-register/real upcall context
};
enum class Phase { ready,running,returning,parked,retiring };
struct Record {
  Worker worker;
  Identity affinity;
  Layout layout;
  Context context;
  Phase phase{Phase::ready};
  uint32_t suspend_count{};
  bool started{};
  uint64_t park_order{};
};
struct Limits {
  uint32_t workers=max_threads,history=4096,affinities=1024,max_events=65536,
           max_suspend_count=65535;
  uint64_t stack_granule=16384,max_layout_bytes=16ull<<20,
           max_total_layout_bytes=512ull<<20,max_buffer_bytes=16ull<<20;
};
enum class Action {
  acquire,allocate,prepare_work,activate,begin_return,restart,park,
  suspend,retire,requeue_batch,release_layout,teardown,query
};
struct Effect {
  Action action;
  Record before,after;
};
struct Hooks {
  virtual ~Hooks()=default;
  // Every worker/affinity/operation is verified by the trusted virtual owner;
  // no synthesized rights or host thread/port access.
  virtual int authorize(Action,const Identity& owner,const Worker&,
                        const Identity& affinity) noexcept=0;
  // Validate a real provider batch reservation, and owner-local opaque buffer
  // identities/capacities. No private memory mapping/access in the pool.
  virtual int authorize_work(const Identity& owner,const Work&) noexcept=0;
  // Reserve opaque virtual identity/layout ONLY, zero external live resources
  // until publish. abort must release even a partially failed reservation.
  virtual int reserve_fresh(const Identity& owner,const Identity& affinity,
                            Worker&,Layout&) noexcept=0;
  // Reserve lifecycle effects on existing metadata. No machine code,
  // real context, thread creation or host blocking. The enclosing coordinator
  // separately stages genuine task9/task27 binding/batch operations.
  virtual int reserve(const Effect&) noexcept=0;
  virtual void publish() noexcept=0;
  virtual void abort() noexcept=0;
};
struct Reservation {
  int err{};
  uint64_t transaction{};
  Record record{};
};
struct Status {
  bool closed{},transaction_active{};
  uint32_t live{},ready{},running{},returning{},parked{},retiring{};
  uint64_t layout_bytes{},retired{};
};

class Pool {
 public:
  Pool(Identity owner,Limits,Hooks&);
  ~Pool(); // owner must finish retirement/teardown before destruction
  Pool(const Pool&)=delete;
  Pool& operator=(const Pool&)=delete;

  // Prefer most recently parked, unsuspended worker in the same affinity.
  // Cross-workloop-generation reassignment is deliberately unsupported by
  // this model (task9 Machine has immutable affinity).
  Reservation reserve_acquire(const Work&);
  Reservation reserve_activate(const Worker&,uint64_t dispatch_ticket);
  Reservation reserve_begin_return(const Worker&); // existing running boundary
  Reservation reserve_restart(const Worker&,const Work&); // returning only
  Reservation reserve_park(const Worker&); // returning only, keeps layout
  Reservation reserve_suspend_count(const Worker&,uint32_t); // parked/ready
  Reservation reserve_retire(const Worker&); // explicit trusted stopped owner
  Reservation reserve_finish_retirement(const Worker&); // actual idle/retired confirmation
  Reservation reserve_teardown(const Identity& owner); // parked/ready/retiring; requeue ready
  // Exact transaction ticket. Matching publish/abort cannot allocate/fail.
  int publish(uint64_t transaction) noexcept;
  int abort(uint64_t transaction) noexcept;
  int query(const Worker&,Record&) const noexcept;
  Status status() const noexcept; // trusted internal diagnostics
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace cider::unrosetta2::thread::workloop_pool
