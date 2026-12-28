// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace idroid {
struct ThreadHost;

// A translated Mach thread port names a cooperative continuation, not a
// Linux TID. Only the guest executor may change its scheduling eligibility.
class ScopedThreadControl {
 public:
  using Control = int (*)(uint32_t port, bool suspend);
  explicit ScopedThreadControl(Control control) : previous_(current_) { current_ = control; }
  ~ScopedThreadControl() { current_ = previous_; }
  ScopedThreadControl(const ScopedThreadControl&) = delete;
  ScopedThreadControl& operator=(const ScopedThreadControl&) = delete;
  static Control current() { return current_; }

 private:
  inline static thread_local Control current_ = nullptr;
  Control previous_;
};

// Cooperative threads share a Linux TID. During fork and kevent changes
// current_thread() must identify the calling guest thread. Keep
// the native signal stack and thread registration completely separate.
class ScopedTranslatedThread {
 public:
  explicit ScopedTranslatedThread(ThreadHost* thread) noexcept : previous_(active_) {
    active_ = thread;
  }
  ~ScopedTranslatedThread() { active_ = previous_; }
  ScopedTranslatedThread(const ScopedTranslatedThread&) = delete;
  ScopedTranslatedThread& operator=(const ScopedTranslatedThread&) = delete;
  static ThreadHost* current() noexcept { return active_; }

 private:
  inline static thread_local ThreadHost* active_ = nullptr;
  ThreadHost* previous_;
};
}  // namespace idroid
