// SPDX-License-Identifier: GPL-3.0-or-later

// Opt-in display request ledger. CLOCK_MONOTONIC stamps; zero means an absent stage.
// Construct only with --trace-frames: no clocks, allocations or logging otherwise.
#pragma once
#include <cstdint>

class FrameTrace {
 public:
  enum Stage { Start, Ready, Locked, Posted, Notified, Returned, End, Count };
  using Now = uint64_t (*)();
  using Say = void (*)(const char*, ...);

  FrameTrace(Say say, Now now, const char* op, uint32_t surface, uint64_t swap_ns,
             uint64_t wait_name = 0, uint64_t wait_value = 0,
             uint64_t release_name = 0, uint64_t release_value = 0)
      : say_(say), now_(now), op_(op), surface_(surface), swap_ns_(swap_ns),
        wait_name_(wait_name), wait_value_(wait_value),
        release_name_(release_name), release_value_(release_value) {
    mark(Start);
  }

  void mark(Stage stage) { stamps_[stage] = now_(); }

  // SurfaceWrites registration order, not GPU submission or completion. Retain the
  // last registration even after retirement. Unchanged counters do not prove equal pixels.
  struct Writer {
    uint64_t registrations = 0, queue = 0, seq = 0, registered_ns = 0;
    void record(uint64_t id, uint64_t buffer, uint64_t ns) {
      ++registrations;
      queue = id;
      seq = buffer;
      registered_ns = ns;
    }
  };

  void source(uint64_t serial, uint64_t cpu_gen, const Writer& writer) {
    serial_ = serial;
    cpu_gen_ = cpu_gen;
    writer_ = writer;
  }

  void finish(uint64_t result) {
    mark(End);
    say_("frame: op=%s surface=%u swap_ns=%llu wait=%llu:%llu release=%llu:%llu "
         "seq=%llu state=%s result=%#llx ns=%llu,%llu,%llu,%llu,%llu,%llu,%llu swap_id=%u",
         op_, surface_, number(swap_ns_), number(wait_name_), number(wait_value_),
         number(release_name_), number(release_value_), number(seqno), state, number(result),
         number(stamps_[Start]), number(stamps_[Ready]), number(stamps_[Locked]),
         number(stamps_[Posted]), number(stamps_[Notified]), number(stamps_[Returned]), number(stamps_[End]),
         swap_id);
    // Only cached surfaces have a block identity. Emit outside the surface and
    // present locks, keeping the original frame line and timestamps unchanged.
    if (serial_ && seqno)
      say_("frame-source: seq=%llu serial=%llu cpu_gen=%llu registrations=%llu "
           "writer_queue=%llu writer_seq=%llu registered_ns=%llu",
           number(seqno), number(serial_), number(cpu_gen_), number(writer_.registrations),
           number(writer_.queue), number(writer_.seq), number(writer_.registered_ns));
  }

  uint64_t seqno = 0;  // control-ring present sequence; surface IDs can be reused
  uint32_t swap_id = 0;  // guest swap when known, even if it supplied no SwapEnd time
  const char* state = "none";  // none, pending (timed out), drawn, shown (COMPLETE only), refused

 private:
  static unsigned long long number(uint64_t n) { return static_cast<unsigned long long>(n); }
  Say say_;
  Now now_;
  const char* op_;
  uint32_t surface_;
  uint64_t swap_ns_, wait_name_, wait_value_, release_name_, release_value_;
  uint64_t stamps_[Count]{};
  uint64_t serial_ = 0, cpu_gen_ = 0;
  Writer writer_;
};

// Service-thread side of --trace-frames. The request may be gone by the
// time IDCP or COMPLETE arrives. Keep no pointer into the waiting thread.
// Match the two logs by control-ring sequence, independent of write order.
class FrameReplyTrace {
 public:
  FrameReplyTrace(FrameTrace::Say say, FrameTrace::Now now) : say_(say), now_(now) {}

  void seen() {  // under present_lock_, before changing the wait predicate
    seen_ns_ = now_();
    notify_ns_ = 0;
  }

  void notifying() { notify_ns_ = now_(); }  // just before notify_all, if a waiter was found

  void finish(uint64_t seqno, const char* kind) const {
    say_("frame-reply: seq=%llu kind=%s seen_ns=%llu notify_ns=%llu",
         static_cast<unsigned long long>(seqno), kind, static_cast<unsigned long long>(seen_ns_),
         static_cast<unsigned long long>(notify_ns_));
  }

 private:
  FrameTrace::Say say_;
  FrameTrace::Now now_;
  uint64_t seen_ns_ = 0, notify_ns_ = 0;
};

// The two stages a present request shares with the display's clear (surface 0):
// the present mutex is taken, then the present is posted to the control ring.
// Host::present and Host::present_none record them here, so both paths stamp the
// same stages in the same order.
class PresentStage {
 public:
  explicit PresentStage(FrameTrace* frame) : frame_(frame) {}

  void locked() {
    if (frame_) frame_->mark(FrameTrace::Locked);
  }

  uint64_t posted(uint64_t seqno) {
    if (frame_) {
      frame_->seqno = seqno;
      frame_->mark(FrameTrace::Posted);
    }
    return seqno;
  }

 private:
  FrameTrace* frame_;
};
