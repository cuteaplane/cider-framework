// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A minimal Darwin x86_64 BSD adapter.
//
// Implements the minimum BSD-class surface required by the Phase 1A static
// fixtures:
//   - SYS_write (0x2000004): checked A4 copy_in + host stdout/stderr write
//   - SYS_exit  (0x2000001): TrapAction::Exit with recorded guest exit code
//   - SYS_mmap  (0x20000c5): minimal anonymous private mapping via A4
//     (needed by the A7 six-register fixture)
// All other BSD calls return ENOSYS with CF=1. Mach/machdep traps are rejected
// explicitly (BridgeStatus::unsupported_trap_class) rather than answered with
// fake BSD semantics.

#pragma once

#include <cstdint>

#include "api/trap.h"
#include "host/linux/vm/layout.h"

namespace cider::bridge::minimal {

inline constexpr uint32_t kBsdSyscallWrite = 0x2000004u;
inline constexpr uint32_t kBsdSyscallExit = 0x2000001u;
inline constexpr uint32_t kBsdSyscallMmap = 0x20000C5u;

// Darwin errno values used by the minimal adapter.
inline constexpr int32_t kDarwinEBADF = 9;
inline constexpr int32_t kDarwinENOMEM = 12;
inline constexpr int32_t kDarwinEFAULT = 14;
inline constexpr int32_t kDarwinEINVAL = 22;
inline constexpr int32_t kDarwinENOSYS = 78;

// Darwin mmap flags/protection bits used by the minimal anon mapper.
inline constexpr uint64_t kDarwinProtRead = 1u;
inline constexpr uint64_t kDarwinProtWrite = 2u;
inline constexpr uint64_t kDarwinProtExec = 4u;
inline constexpr uint64_t kDarwinMapPrivate = 0x002u;
inline constexpr uint64_t kDarwinMapAnon = 0x1000u;

enum class BridgeStatus : int32_t {
  ok = 0,
  unsupported_trap_class = 1,  // Mach/machdep rejected by minimal adapter
  invalid_request = 2,
  vm_error = 3,
};

struct BridgeResult {
  api::TrapResult trap{};
  BridgeStatus status = BridgeStatus::ok;
  uint64_t detail = 0;
};

class MinimalBridge {
 public:
  static constexpr uint64_t kDefaultMmapHint = 0x200000000ull;  // 8 GiB

  explicit MinimalBridge(host::linuxvm::GuestMemory& memory) noexcept;

  // Dispatch one decoded TrapRequest. Safe to call from the SUD SIGSYS
  // callback: no dynamic allocation occurs for write/exit in the common path,
  // and mmap only touches A4's sparse region table.
  BridgeResult dispatch(const api::TrapRequest& request) noexcept;

  uint64_t mmap_hint() const noexcept { return mmap_hint_; }
  void set_mmap_hint(uint64_t hint) noexcept { mmap_hint_ = hint; }

 private:
  BridgeResult dispatch_bsd(const api::TrapRequest& request) noexcept;
  BridgeResult handle_write(const api::TrapRequest& request) noexcept;
  BridgeResult handle_exit(const api::TrapRequest& request) noexcept;
  BridgeResult handle_mmap(const api::TrapRequest& request) noexcept;
  bool range_readable(uint64_t address, uint64_t length) const noexcept;

  host::linuxvm::GuestMemory& memory_;
  uint64_t mmap_hint_ = kDefaultMmapHint;
};

}  // namespace cider::bridge::minimal
