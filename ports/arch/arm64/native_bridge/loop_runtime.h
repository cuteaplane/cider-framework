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
    uint32_t minimum;
  };
  std::array<Guard, kRules.size()> guards{};
  LoopResult run(Guest&, thread::CpuContext&, uint64_t budget);
  bool tracing() const { return stats_ != nullptr; }
  static uint64_t thread_ns();
  void record_jit(const Guest&, uint64_t elapsed);

 private:
  LoopRuntime(ArmLoopRegistry, std::shared_ptr<const IntelImage>, LoopPath, bool);
  void check_process(const Guest&);
  void report() const;
  ArmLoopRegistry registry_;
  NativeBridge bridge_;
  LoopPolicy policy_;
  struct Stats;
  std::unique_ptr<Stats> stats_;
};

}  // namespace cider::unrosetta2::native
