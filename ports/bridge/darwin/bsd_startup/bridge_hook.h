// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup): adapter matching the D1
// DarwinBridge ExtensionDispatchHook contract.
//
// Integrators wire BsdStartup by adding a BridgeExtensionHook whose context is
// the BsdStartup instance and whose dispatch is &bsd_startup_extension_hook.
// The hook mirrors LaunchFacts cache readiness into shared_region_check_np(294)
// on every dispatch, so D2's cache-ready state is authoritative.

#pragma once

#include "api/trap.h"
#include "bridge/darwin/bsd_startup/bsd_startup.h"
#include "bridge/darwin/darwin_bridge.h"

namespace cider::bridge::darwin::startup {

inline bool bsd_startup_extension_hook(void* context,
                                       const api::TrapRequest& request,
                                       api::TrapResult& result,
                                       const LaunchFacts& launch_facts) noexcept {
  auto* startup = static_cast<BsdStartup*>(context);
  if (startup == nullptr) {
    return false;
  }
  startup->configure_shared_region(launch_facts.cache_ready(),
                                   launch_facts.cache_base);
  const StartupDispatchResult out = startup->dispatch(request);
  if (!out.handled) {
    return false;
  }
  result = out.trap;
  return true;
}

}  // namespace cider::bridge::darwin::startup
