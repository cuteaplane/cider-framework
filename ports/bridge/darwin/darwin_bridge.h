// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: Darwin x86_64 BSD/Mach/Machdep syscall bridge.
//
// The bridge is modular and runner-independent: it consumes a type-erased
// GuestMemoryView (modeling cider::api::GuestMemory) and callback tables for
// host services. The dispatcher translates a decoded cider::api::TrapRequest
// into a cider::api::TrapResult with Darwin ABI semantics:
//   - BSD syscalls return TrapResult::ok(value) or TrapResult::fail(errno)
//     (CF=1, rax=positive Darwin errno).
//   - Mach traps return kern_return_t values in v0 (never CF error).
//   - Machdep thread_fast_set_cthread_self (0x3000003) updates TSD via the
//     ThreadCallbacks::set_tsd callback and returns 0 on success.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "api/trap.h"
#include "api/vm.h"
#include "bridge/darwin/darwin_abi.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/host_services.h"
#include "bridge/darwin/launch_facts.h"
#include "bridge/darwin/rootfs.h"

namespace cider::bridge::darwin {

enum class BridgeDispatchStatus : int32_t {
  ok = 0,
  invalid_request = 1,
  unknown_trap_class = 2,
};

struct BridgeDispatchResult {
  api::TrapResult trap{};
  BridgeDispatchStatus status = BridgeDispatchStatus::ok;
  uint64_t detail = 0;
};

// Extension dispatch hook consulted before the built-in BSD/Mach/machdep
// switches. A hook inspects request.trap_class/call_number and returns true
// only when it claims the call, filling `result` (including contract_version
// and BSD CF/errno or Mach kern_return_t conventions). Returning false falls
// through to the next hook and then to the built-in B5 table.
using ExtensionDispatchFn = bool (*)(void* context,
                                     const api::TrapRequest& request,
                                     api::TrapResult& result,
                                     const LaunchFacts& launch_facts) noexcept;

struct BridgeExtensionHook {
  void* context = nullptr;
  ExtensionDispatchFn dispatch = nullptr;
};

inline constexpr uint32_t kMaxBridgeExtensionHooks = 8;

struct BridgeConfig {
  // Host directory corresponding to guest "/". Must be absolute.
  const char* host_root = "/";
  // Guest cwd used to resolve relative paths (no chdir syscall yet).
  const char* guest_cwd = "/";
  // Highest exclusive guest address covered by mmap/munmap/mprotect.
  uint64_t guest_address_space_end = uint64_t{1} << 47;
  // First address hint for anonymous mmap placement.
  uint64_t mmap_hint = 0x200000000ull;  // 8 GiB

  ProcessCallbacks process{};
  FileCallbacks file{};
  ThreadCallbacks thread{};
  MachCallbacks mach{};
  ClockCallbacks clock{};
  SysctlCallbacks sysctl{};

  // Read-only launch facts (including cache readiness for D3/D4 extensions).
  LaunchFacts launch_facts{};
  // Optional extension dispatchers (D3 BSD/startup, D4 Mach/thread, ...).
  std::array<BridgeExtensionHook, kMaxBridgeExtensionHooks> extension_hooks{};
  uint32_t extension_hook_count = 0;
};

class DarwinBridge {
 public:
  explicit DarwinBridge(GuestMemoryView memory,
                        BridgeConfig config = {}) noexcept;

  DarwinBridge(const DarwinBridge&) = delete;
  DarwinBridge& operator=(const DarwinBridge&) = delete;

  // Dispatch one normalized TrapRequest. Never throws. Guest-visible errors
  // are returned in result.trap; status only distinguishes malformed requests.
  BridgeDispatchResult dispatch(const api::TrapRequest& request) noexcept;

  // Mach time helpers (usable by commpage/runner stubs).
  uint64_t mach_absolute_time() const noexcept;
  uint64_t mach_continuous_time() const noexcept {
    return mach_absolute_time();
  }
  uint32_t timebase_numer() const noexcept { return timebase_numer_; }
  uint32_t timebase_denom() const noexcept { return timebase_denom_; }

  // bsdthread_register(366) registration state.
  uint64_t bsdthread_thread_start() const noexcept {
    return reg_thread_start_;
  }
  uint64_t bsdthread_wqthread() const noexcept { return reg_wqthread_; }
  uint64_t bsdthread_pthread_size() const noexcept {
    return reg_pthread_size_;
  }
  uint64_t bsdthread_dispatchqueue_offset() const noexcept {
    return reg_dispatchqueue_offset_;
  }
  uint32_t bsdthread_tsd_offset() const noexcept { return reg_tsd_offset_; }
  uint32_t bsdthread_mach_thread_self_offset() const noexcept {
    return reg_mach_thread_self_offset_;
  }

  uint64_t mmap_hint() const noexcept { return mmap_hint_; }
  void set_mmap_hint(uint64_t hint) noexcept { mmap_hint_ = hint; }
  const Rootfs& rootfs() const noexcept { return rootfs_; }
  const BridgeConfig& config() const noexcept { return config_; }
  const LaunchFacts& launch_facts() const noexcept { return launch_facts_; }
  void set_launch_facts(const LaunchFacts& facts) noexcept { launch_facts_ = facts; }

  // Updates the guest cwd used for relative path resolution (AT_FDCWD) after
  // a D3 chdir succeeds. Returns false for relative/invalid guest paths.
  bool set_guest_cwd(const char* guest_cwd) noexcept;
  const char* guest_cwd() const noexcept {
    return cwd_overridden_ ? guest_cwd_storage_.c_str() : rootfs_.guest_cwd();
  }

  // Returns the Mach thread-self port for this process (allocating the first
  // internal port 0x100 when no MachCallbacks::thread_self_port is supplied).
  uint32_t main_thread_port() noexcept { return handle_thread_self_port(); }

 private:
  bool try_extensions(const api::TrapRequest& request,
                      api::TrapResult& result) const noexcept;
  BridgeDispatchResult dispatch_bsd(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult dispatch_mach(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult dispatch_machdep(const api::TrapRequest& request) noexcept;

  BridgeDispatchResult bsd_exit(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_read(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_write(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_open(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_openat(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_close(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_pread(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_writev(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_lseek(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_fcntl(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_ioctl(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_mmap(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_munmap(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_mprotect(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_sysctl(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_csops(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_bsdthread_register(
      const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_stat(const api::TrapRequest& request,
                                bool follow) noexcept;
  BridgeDispatchResult bsd_fstat64(const api::TrapRequest& request) noexcept;
  BridgeDispatchResult bsd_get_pid_like(const api::TrapRequest& request,
                                        uint32_t call_number) noexcept;

  BridgeDispatchResult open_common(int64_t dirfd, uint64_t path_guest,
                                   int32_t darwin_flags, int32_t mode) noexcept;

  int32_t read_guest_cstring(uint64_t guest_addr, char* out,
                             size_t cap) const noexcept;
  bool range_has_protection(uint64_t address, uint64_t length,
                            api::MemoryProtection required) const noexcept;
  int32_t resolve_guest_path(int64_t dirfd, uint64_t path_guest,
                             char* host_out, size_t host_cap,
                             char* guest_out = nullptr,
                             size_t guest_cap = 0) noexcept;
  int32_t confine_host_path(char* host_path, size_t cap,
                            bool follow_final) noexcept;

  uint32_t allocate_internal_port() noexcept;
  uint32_t handle_reply_port() noexcept;
  uint32_t handle_thread_self_port() noexcept;
  uint32_t handle_task_self_port() noexcept;
  uint32_t handle_host_self_port() noexcept;
  int32_t current_pid() const noexcept;

  GuestMemoryView memory_{};
  BridgeConfig config_{};
  std::string host_root_storage_;
  std::string guest_cwd_storage_;
  std::string canonical_root_;
  Rootfs rootfs_{};
  bool rootfs_ok_ = false;
  uint64_t guest_space_end_ = uint64_t{1} << 47;
  uint64_t mmap_hint_ = 0x200000000ull;
  uint32_t timebase_numer_ = kDefaultTimebaseNumer;
  uint32_t timebase_denom_ = kDefaultTimebaseDenom;

  uint32_t next_internal_port_ = 0x100;
  uint32_t default_thread_port_ = 0;
  uint32_t default_task_port_ = 0;
  uint32_t default_host_port_ = 0;

  uint64_t reg_thread_start_ = 0;
  uint64_t reg_wqthread_ = 0;
  uint64_t reg_pthread_size_ = 0;
  uint64_t reg_dispatchqueue_offset_ = 0;
  uint32_t reg_tsd_offset_ = 0;
  uint32_t reg_mach_thread_self_offset_ = 0;

  LaunchFacts launch_facts_{};
  std::array<BridgeExtensionHook, kMaxBridgeExtensionHooks> extension_hooks_{};
  uint32_t extension_hook_count_ = 0;
  bool cwd_overridden_ = false;
};

}  // namespace cider::bridge::darwin
