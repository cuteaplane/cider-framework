// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: declarations for the verified A6 TSD module.
//
// A6 owns ports/arch/x86_64/tsd/{features,gs}.cpp and exposes this API
// without an additional header in its own directory. Declarations are
// token-identical to gs.cpp and the A6 test.

#pragma once

#include <cstdint>

#include "api/exec.h"

namespace cider::arch::x86_64::tsd {

enum class GsBackend : uint8_t {
  auto_select = 0,
  fsgsbase = 1,
  arch_prctl = 2,
};

struct GsBinding {
  uint64_t saved_gs_base = 0;
  uint64_t guest_gs_base = 0;
  uint64_t saved_fs_base = 0;
  GsBackend backend = GsBackend::auto_select;
  bool active = false;
};

api::ExecStatus bind_guest_tsd(
    GsBinding& binding, uint64_t guest_tsd_base, api::ExecError& error,
    GsBackend requested = GsBackend::auto_select) noexcept;

api::ExecStatus unbind_guest_tsd(GsBinding& binding,
                                 api::ExecError& error) noexcept;

api::ExecStatus set_tsd(api::GuestContext& context, uint64_t tsd_base,
                        api::ExecError& error,
                        GsBackend requested = GsBackend::auto_select) noexcept;

}  // namespace cider::arch::x86_64::tsd
