// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "darwin.h"

#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>

namespace cider::upstream::bsd_abi {

// Darwin bsd/sys/guarded.h. The ID is copied from guest memory, never a
// retained guest pointer. A guard belongs to one descriptor, not its aliases.
struct FdGuard {
  static constexpr uint32_t Close = 1, Dup = 2, SocketIpc = 4, Fileport = 8, Write = 16;
  uint64_t id = 0;
  uint32_t attrs = 0;

  static bool valid_attrs(uint32_t value) {
    return (value & Dup) && !(value & ~(Close | Dup | SocketIpc | Fileport | Write));
  }
  int check(uint32_t operation, const uint64_t* supplied = nullptr) const {
    namespace d = idroid::darwin;
    // The translated BSD service reports the syscall errno; it does not
    // deliver XNU's additional fatal EXC_GUARD on an unguarded operation.
    if (!supplied) return (attrs & operation) ? d::EPERM_ : 0;
    if (!attrs) return d::EINVAL_;
    return *supplied == id ? 0 : d::EPERM_;
  }
};

// Guest-visible descriptor metadata, not a host fd or permission grant.
// CLOEXEC and CLOFORK belong to the descriptor, not the open file description.
// Linux retains the shared open-file description when the VFS duplicates the
// host resource. F_SETFL is intentionally outside this current adapter.
struct DescriptorState {
  uint32_t flags = 0;
  bool cloexec = false;
  bool clofork = false;
  FdGuard guard{};

  void opened(uint32_t open_flags) {
    namespace d = idroid::darwin;
    flags = open_flags & (d::O_ACCMODE_ | d::O_SEARCH_ | d::O_NONBLOCK_ | d::O_APPEND_);
    cloexec = (open_flags & d::O_CLOEXEC_) != 0;
    clofork = (open_flags & d::O_CLOFORK_) != 0;
    guard = {};
  }
  void duplicated_from(const DescriptorState& source) {
    flags = source.flags;
    cloexec = clofork = false;
    guard = {};
  }
  uint64_t getfd() const { return (cloexec ? 1u : 0u) | (clofork ? 2u : 0u); }
  void setfd(int arg) {
    cloexec = (arg & 1) != 0;
    clofork = (arg & 2) != 0;
  }
};

// Shared guest number/lifecycle allocator. A backend-provided Slot owns its
// resource and authority (root path, access capability, host handle etc.).
// Slot must provide occupied(), clear(), and descriptor flags. Only the
// filesystem adapter can actually construct or duplicate a resource. This
// table never opens a pathname, and never interprets a guest number as a host
// handle. Like the resource adapter, it is used under the caller's VM/process
// synchronization. There is no process-global table.
template<class Slot, size_t Capacity>
class DescriptorTable {
  static_assert(Capacity > 0 && Capacity <= INT_MAX);
 public:
  bool in_range(int fd) const { return fd >= 0 && static_cast<size_t>(fd) < Capacity; }
  Slot* lookup(int fd) {
    return in_range(fd) && slots_[fd].occupied() ? &slots_[fd] : nullptr;
  }
  const Slot* lookup(int fd) const {
    return in_range(fd) && slots_[fd].occupied() ? &slots_[fd] : nullptr;
  }
  int free_from(int minimum) const {
    if (!in_range(minimum)) return -1;
    for (int i = minimum; static_cast<size_t>(i) < Capacity; ++i)
      if (!slots_[i].occupied()) return i;
    return -1;
  }
  // Select a dup/dup2/F_DUPFD destination without changing any descriptors.
  // Resource duplication must succeed *before* replacing an occupied target.
  int duplicate_target(int source, int minimum, bool exact, int& target) const {
    namespace d = idroid::darwin;
    const auto* from = lookup(source);
    if (!from) return d::EBADF_;
    if (int e = from->guard.check(FdGuard::Dup)) return e;
    if (!in_range(minimum)) return exact ? d::EBADF_ : d::EINVAL_;
    if (exact && source != minimum) {
      if (const auto* to = lookup(minimum)) {
        if (int e = to->guard.check(FdGuard::Close)) return e;
      }
    }
    int next = exact ? minimum : free_from(minimum);
    if (next < 0) return d::EMFILE_;
    target = next;
    return 0;
  }
  bool close(int fd) {
    auto* slot = lookup(fd);
    if (!slot) return false;
    slot->clear();
    return true;
  }
  void close_on_fork() {
    for (auto& slot : slots_)
      if (slot.occupied() && slot.clofork) slot.clear();
  }
  void close_on_exec() {
    for (auto& slot : slots_)
      if (slot.occupied() && slot.cloexec) slot.clear();
  }
  // Internal resource-adapter initialization/commit, only for validated
  // indexes selected above (or explicitly known stdio slots). Not lookup.
  Slot& operator[](size_t index) { return slots_[index]; }
  const Slot& operator[](size_t index) const { return slots_[index]; }
 private:
  std::array<Slot, Capacity> slots_{};
};

}  // namespace cider::upstream::bsd_abi
