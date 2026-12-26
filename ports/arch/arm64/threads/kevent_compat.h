// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace cider::unrosetta2::thread::kevent_compat {
enum class Format { legacy32, kevent64, qos72 }; // legacy32 is 32 bytes, not ILP32
constexpr size_t stride(Format f) {
  switch(f) { case Format::legacy32:return 32; case Format::kevent64:return 48; case Format::qos72:return 72; }
  return 0;
}
struct Event {
  uint64_t ident{};
  int16_t filter{};
  uint16_t flags{};
  int32_t qos{};
  uint64_t udata{};
  uint32_t fflags{}, xflags{};
  int64_t data{};
  uint64_t ext[4]{};
};
inline constexpr int16_t read_filter=-1,write_filter=-2,proc_filter=-5,
                         signal_filter=-6,timer_filter=-7,user_filter=-10;
inline constexpr uint16_t add=1,del=2,enable=4,disable=8,oneshot=16,clear=32,
    receipt=64,dispatch=128,error=0x4000,eof=0x8000;
inline constexpr uint32_t note_exit=0x80000000,note_fork=0x40000000,
    note_exec=0x20000000,note_exitstatus=0x04000000,note_lowat=1,
    trigger=0x01000000,ffand=0x40000000,ffor=0x80000000,ffcopy=0xc0000000;
inline constexpr uint32_t timer_seconds=1,timer_usec=2,timer_nsec=4,timer_absolute=8;

// Public codec, useful for adapters/tests. Never reads beyond one wire record.
int decode(Format,std::span<const std::byte>,Event&) noexcept;
int encode(Format,const Event&,std::span<std::byte>) noexcept;

struct Identity {
  uint64_t space{}, object{}, generation{};
  bool operator==(const Identity&) const=default;
};
struct Caller {
  Identity process;
  uint64_t thread{}; // trusted, generation-qualified scheduler identity
  bool operator==(const Caller&) const=default;
};
struct Clock { uint64_t mono_ns{}, wall_ns{}; };
enum class TimeoutKind { forever, relative, absolute_mono };
struct Timeout { TimeoutKind kind{TimeoutKind::forever}; uint64_t ns{}; };
struct Submission {
  Format format{Format::legacy32};
  uint64_t changes{}, nchanges{}, events{}, nevents{};
  Timeout timeout{};
  bool error_events_only{};
};

struct Readiness {
  bool ready{}, eof{};
  int64_t data{};
  uint32_t fflags{};     // trusted Darwin output flags/error, never host errno
  uint64_t generation{}; // increments when readiness changes (incl. data changes)
};
enum class Action { attach, update, detach };
struct Effect {
  Action action;
  Identity queue, source;
  uint64_t ticket{};
  Event event; // guest-space identifiers only
};
struct Notice {
  // Trusted scheduler observation only; never decoded from guest memory.
  Identity source;
  uint64_t ticket{};
  uint32_t flags{}; // PROC exactly one EXIT/FORK/EXEC; SIGNAL zero
  uint64_t count{}; // signal occurrences
  bool has_exit_status{};
  uint32_t exit_status{}; // genuine guest wait status (not Linux process data)
};

struct Hooks {
  virtual ~Hooks()=default;
  virtual Caller caller() const noexcept=0;
  virtual int authorize_queue(const Caller&,const Identity& queue) noexcept=0;
  // Must enforce fd kind/access, guest pid observation (including separate
  // exit-status permission), and self-only signal source. Outputs an identity
  // in caller's virtual namespace containing no host fd/pid/pointer.
  virtual int authorize_source(const Caller&,const Event&,Identity& source) noexcept=0;
  // Side-effect-free readiness of the already authorized virtual object;
  // interest includes NOTE_LOWAT/data. The provider knows fd kind, native
  // virtual low/high watermarks and datagram/EOF semantics (no host I/O).
  virtual int sample(const Identity& source,const Event& interest,Readiness&) noexcept=0;
  virtual int clock(Clock&) noexcept=0;
  // Full-range checked operations over all guest mappings.
  virtual int read(uint64_t,std::span<std::byte>) noexcept=0;
  virtual int validate_write(uint64_t,size_t) noexcept=0;
  // Reservations private and abortable; stage_write copies bytes and pins ALL
  // ranges. No externally visible registration/writes until infallible publish.
  // Serialized and nonreentrant guest boundary, positive Darwin errno only.
  virtual int reserve(const Effect&) noexcept=0;
  virtual int stage_write(uint64_t,std::span<const std::byte>) noexcept=0;
  virtual void publish() noexcept=0;
  virtual void abort() noexcept=0;
};
struct Result {
  int err{};
  size_t events{};
  uint64_t pending{}; // resume/cancel this opaque ticket, do not replay changes
  uint64_t next_wake_ns{};
  bool has_wake_deadline{};
};

class Queue {
 public:
  static constexpr size_t max_entries=4096, max_pending=1024;
  // Bind to one owning virtual process on the first authorized submit.
  // Sharing/inheritance into other processes is deliberately unsupported.
  Queue(Identity,Hooks&);
  ~Queue();
  Queue(const Queue&)=delete;
  Queue& operator=(const Queue&)=delete;
  Result submit(const Submission&);
  // Scheduler retries on guest event notices/readiness changes or returned
  // wake deadline; no host block or guest change replay.
  Result resume(uint64_t pending);
  int cancel_wait(uint64_t pending);
  // Trusted provider lifecycle operations; not syscall entry points.
  int notify(const Notice&);
  int retire_source(const Identity&);
  int retire_caller(const Caller&);
  int shutdown(); // before destroying a live queue
  size_t registrations() const noexcept;
  size_t continuations() const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace cider::unrosetta2::thread::kevent_compat
