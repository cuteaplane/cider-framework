// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (shell): adapter matching the D1 DarwinBridge
// ExtensionDispatchHook contract.
//
// Register a BridgeExtensionHook with context = ShellSupport instance and
// dispatch = &shell_extension_hook (a second hook entry alongside bsd_startup).

#pragma once

#include "api/trap.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/shell/shell_support.h"

namespace cider::bridge::darwin::shell {

inline bool shell_extension_hook(void* context, const api::TrapRequest& request,
                                 api::TrapResult& result,
                                 const LaunchFacts& launch_facts) noexcept {
  (void)launch_facts;
  auto* shell = static_cast<ShellSupport*>(context);
  if (shell == nullptr) {
    return false;
  }
  const startup::StartupDispatchResult out = shell->dispatch(request);
  if (!out.handled) {
    return false;
  }
  result = out.trap;
  return true;
}

}  // namespace cider::bridge::darwin::shell
