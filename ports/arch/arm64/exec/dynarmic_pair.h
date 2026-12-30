// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "backend.h"
#include <array>

namespace cider::unrosetta2 {

// Two private Dynarmic CPUs in one address space. Run each on at most one
// host thread. Both must be stopped before dispatching traps, changing the
// VM, replacing contexts, forking or destroying either CPU. A failed request
// returns two empty handles and leaves an existing VM observer untouched.
std::array<std::unique_ptr<Engine>, 2> create_engine_pair(Guest& guest);

}  // namespace cider::unrosetta2
