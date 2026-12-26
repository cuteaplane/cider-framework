// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace idroid {
struct ThreadHost;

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
