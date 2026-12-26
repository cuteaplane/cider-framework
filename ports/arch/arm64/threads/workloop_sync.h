// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace cider::unrosetta2::thread::workloop {

// Little-endian Darwin kevent_qos_s. udata and lane are opaque guest cookies,
// never host pointers. Source: XNU bsd/sys/event{,_private}.h.
struct Event {
  uint64_t ident{};
  int16_t filter{-17};
  uint16_t flags{};
  int32_t qos{};
  uint64_t udata{};
  uint32_t fflags{}, xflags{};
  int64_t data{};
  uint64_t ext[4]{};
};
static_assert(sizeof(Event) == 72 && offsetof(Event, ext) == 40 &&
              offsetof(Event, udata) == 16 && offsetof(Event, fflags) == 24);

inline constexpr uint16_t add=1, del=2, enable=4, disable=8;
inline constexpr uint32_t request=1, wait=4, wake=8, update_qos=16, end_owner=32,
                          discover_owner=128, ignore_stale=256, intermediate=512;
using Thread = uint64_t;  // trusted, generation-qualified, namespace-local thread ID (0: none)
enum class Action { attach, detach, park, resume, cancel_park, request_worker, cancel_worker, bind_worker, end_service, set_override };
struct Effect {
  Action action;
  uint64_t workloop, ident;
  Thread thread;
  uint64_t ticket;            // wait generation, or worker-request generation
  uint32_t qos;               // normalized class: 1..6; 0 drops boost
};

// One Hooks binding per guest process. All operations run at one serialized,
// non-reentrant guest scheduler boundary (no concurrent guest memory writes).
// read must copy the whole span across readable mappings or fail; caller never
// uses a failed read. resolve_owner recognizes only live threads in this task,
// translating the masked libdispatch name through the actual guest port table.
struct Hooks {
  virtual ~Hooks() = default;
  virtual Thread current() const noexcept = 0;
  virtual Thread resolve_owner(uint32_t masked_name) const noexcept = 0;
  virtual bool assigned_worker(uint64_t workloop, uint64_t ticket, Thread) const noexcept = 0;
  virtual int read(uint64_t guest_address, std::span<std::byte>) noexcept = 0;
  // From first reserve/stage_write until publish/abort all effects are private
  // reservations. A failing hook may have reserved resources; abort must free
  // them too. No guest store, runnable worker or scheduler notification visible
  // before publish. stage_write must validate & pin the ENTIRE writable range
  // and copy supplied bytes, not save a borrowed span. publish is infallible.
  // set_override addresses one (workloop, thread) contribution, not the
  // global thread priority; combine independent sources in the scheduler.
  virtual int reserve(const Effect&) noexcept = 0;
  virtual int stage_write(uint64_t guest_address, std::span<const std::byte>) noexcept = 0;
  virtual void publish() noexcept = 0;
  virtual void abort() noexcept = 0;
};

struct Result { int err{}; uint64_t pending{}; unsigned events{}; };
struct Status {
  Thread owner{}, servicer{};
  uint64_t worker_ticket{};
  unsigned owner_flags{}, qos{}, inherited_qos{};
  size_t sync_notes{}, continuations{};
  bool registered{}, active{};
};

class Machine {
 public:
  static constexpr size_t max_changes=128, max_waiters=1024;
  // One machine per live workloop; hooks must outlive it. Serialize lifecycle
  // disposal with guest teardown; call shutdown while reservations are live.
  Machine(uint64_t wl_id, Hooks&);
  ~Machine();
  Machine(const Machine&)=delete;
  Machine& operator=(const Machine&)=delete;
  Result apply(uint64_t guest_changes, size_t count);
  Result resume(uint64_t ticket);                 // spurious -> same pending token
  Result claim(uint64_t worker_ticket);           // current must be the assigned worker
  Result drain(uint64_t guest_event);             // current servicer, at most one request
  Result relinquish();                            // current servicer only
  Result retire(Thread);                          // trusted scheduler thread-exit callback only
  Result shutdown();                              // cancel every outstanding reservation
  Status status() const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}  // namespace cider::unrosetta2::thread::workloop
