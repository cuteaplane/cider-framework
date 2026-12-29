// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "bulk_loop.h"

#include <memory>

namespace cider::unrosetta2::native {

// Stable, per-engine storage. The private JIT borrows only the bypass
// counters. Its lifetime must end before this object is destroyed.
class LoopRuntime {
 public:
  static std::unique_ptr<LoopRuntime> create(const Guest&);
  ~LoopRuntime();
  LoopRuntime(const LoopRuntime&) = delete;

  struct Guard {
    uint64_t pc, bypass;
    uint32_t minimum, stride;
  };
  std::array<Guard, 4> guards{};
  LoopResult run(Guest&, thread::CpuContext&, uint64_t budget);
  bool tracing() const { return trace_; }
  static uint64_t thread_ns();
  void record_jit(const Guest&, uint64_t elapsed);

 private:
  LoopRuntime(ArmLoopRegistry, std::shared_ptr<const IntelImage>, LoopPath, bool);
  void check_process(const Guest&);
  void report() const;
  ArmLoopRegistry registry_;
  NativeBridge bridge_;
  LoopPolicy policy_;
  bool trace_;
  struct {
    int host = 0;
    uint64_t pid = 0, requests = 0, bytes = 0, ticks = 0;
    uint64_t jit_calls = 0, jit_ns = 0, bridge_ns = 0;
    uint64_t shared_moves = 0, shared_bytes = 0;
    std::array<std::array<uint64_t, 4>, 2> sizes{};
    std::array<uint64_t, 4> hits{};
    std::array<uint64_t, 8> outcomes{};
  } stats_;
};

}  // namespace cider::unrosetta2::native
