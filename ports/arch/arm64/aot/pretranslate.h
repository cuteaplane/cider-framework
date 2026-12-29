// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <memory>

namespace Dynarmic::A64 {
class Jit;
struct UserConfig;
}  // namespace Dynarmic::A64

namespace cider::unrosetta2 {
struct Guest;

namespace aot {

enum class Status { disabled, incompatible, unreadable, malformed, mismatch, complete, limited, rebuilt };

struct Result {
  Status status = Status::disabled;
  unsigned listed = 0, requested = 0, rejected = 0, guarded = 0, unbounded = 0;
  uint64_t elapsed_us = 0;
};

// Once per newly constructed private JIT, before publishing ANY pointer to
// it or loading CPU state. Pass its exact config, with MemoryReadCode bound
// to this stopped Guest. A throwing compiler requires replacing the JIT.
// requested counts Pretranslate calls, not subsequent execution or cache hits.
//
// CIDER_AOT_HOTLIST points to hotlist.py's text output (unset disables).
// CIDER_AOT_GUEST_PID optionally selects one decimal guest PID. A staged
// exec keeps its old PID. Deselect UNROSETTA2_PROFILE before replay.
// CIDER_AOT_MAX_BLOCKS defaults to 64 (1..256), CIDER_AOT_BUDGET_US to
// 2000 (1..50000). Time includes validation and is checked before each
// synchronous call, so a slow read or compilation can exceed the budget.
// CIDER_AOT_STATS=1 prints per-engine counts. No state is retained outside
// the private JIT. The existing VM observer handles future invalidations.
Result pretranslate_from_env(const Guest&, std::unique_ptr<Dynarmic::A64::Jit>&,
                             const Dynarmic::A64::UserConfig&);

}  // namespace aot
}  // namespace cider::unrosetta2
