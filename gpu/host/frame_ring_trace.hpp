// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "frame_trace.hpp"

// One vector serves control replies and unrelated queue activity. A wake
// alone says nothing about a particular frame. Only report a callback whose
// producer snapshot already covered the entire record, including wrap padding.
class FrameRingTrace {
 public:
  struct Batch {
    uint64_t through = 0, irq_ns = 0, service_ns = 0;

    // Called only for a present, after notification and outside both locks.
    void log(FrameTrace::Say say, uint64_t seq, const char* kind, uint64_t end,
             uint64_t read_ns, uint64_t dispatch_ns) const {
      const bool covered = irq_ns && end <= through;
      say("frame-ring: seq=%llu kind=%s irq_ns=%llu service_ns=%llu read_ns=%llu dispatch_ns=%llu",
          static_cast<unsigned long long>(seq), kind,
          static_cast<unsigned long long>(covered ? irq_ns : 0),
          static_cast<unsigned long long>(covered ? service_ns : 0),
          static_cast<unsigned long long>(read_ns), static_cast<unsigned long long>(dispatch_ns));
    }
  };

  // Both methods run under the existing IRQ mutex. Keep the first snapshot
  // showing new control records. Later records drained in this pass may have
  // no covering IRQ, in particular while the completion ring is disarmed.
  void raised(uint64_t produced, FrameTrace::Now now) {
    if (!pending_.irq_ns && produced > pending_.through) {
      pending_.through = produced;
      pending_.irq_ns = now();
    }
  }

  Batch servicing(uint64_t consumed, FrameTrace::Now now) {
    Batch batch = pending_;
    pending_ = {consumed, 0, 0};
    if (batch.through <= consumed) return {};
    batch.service_ns = now();
    return batch;
  }

 private:
  Batch pending_;
};
