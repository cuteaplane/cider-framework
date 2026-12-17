// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (shell): Darwin /bin/sh builtin syscall layer.
//
// Owns sigaction(46), sigprocmask(48), __pthread_sigmask(329), getpgrp(81),
// getrlimit(194) and chdir(12). Signal state is a private guest table in this
// object; no host sigaction / pthread_sigmask / sigaltstack / SUD state is
// touched. chdir resolves paths strictly through the B5-bound
// NarrowPathCallbacks and FileCallbacks.stat.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "api/trap.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/bsd_startup/startup_abi.h"
#include "bridge/darwin/bsd_startup/startup_common.h"
#include "bridge/darwin/bsd_startup/startup_services.h"

namespace cider::bridge::darwin::shell {

struct ShellServices {
  startup::NarrowPathCallbacks path{};
  FileCallbacks file{};
  ProcessCallbacks process{};
  void* context = nullptr;
  int32_t (*getpgrp)(void* context) = nullptr;
  // Returns 0 on success or a positive Darwin errno.
  int32_t (*getrlimit)(void* context, int32_t darwin_resource,
                       startup::DarwinRlimit* out) = nullptr;
  void (*on_cwd_changed)(void* context, const char* guest_cwd) = nullptr;
};

class ShellSupport {
 public:
  explicit ShellSupport(GuestMemoryView memory,
                        ShellServices services = {}) noexcept;

  ShellSupport(const ShellSupport&) = delete;
  ShellSupport& operator=(const ShellSupport&) = delete;

  startup::StartupDispatchResult dispatch(
      const api::TrapRequest& request) noexcept;

  bool set_guest_cwd(const char* guest_cwd) noexcept;
  const char* guest_cwd() const noexcept { return guest_cwd_; }
  uint32_t guest_sigmask() const noexcept { return guest_sigmask_; }

 private:
  startup::StartupDispatchResult bsd_sigaction(
      const api::TrapRequest& request) noexcept;
  startup::StartupDispatchResult bsd_sigprocmask(
      const api::TrapRequest& request) noexcept;
  startup::StartupDispatchResult bsd_getpgrp(
      const api::TrapRequest& request) noexcept;
  startup::StartupDispatchResult bsd_getrlimit(
      const api::TrapRequest& request) noexcept;
  startup::StartupDispatchResult bsd_chdir(
      const api::TrapRequest& request) noexcept;

  GuestMemoryView memory_{};
  ShellServices services_{};
  char guest_cwd_[kDarwinPathMax] = "/";
  uint32_t guest_sigmask_ = 0;
  std::array<startup::DarwinSigActionKernel, 32> guest_actions_{};
};

}  // namespace cider::bridge::darwin::shell
