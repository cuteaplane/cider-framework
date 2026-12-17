// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B4 (threads):
// Per-thread lifecycle helper coordinating:
//   - independent Linux SUD selector + alternate signal stack (A2),
//   - dedicated per-thread %gs guest TSD storage (A6),
//   - automatic fork-child reset / re-registration via pthread_atfork,
//   - orderly teardown (SUD -> %gs unbind -> TSD unmap).
//
// Ownership: ThreadLifecycle owns one anonymous TSD mapping and a hidden A6
// GsBinding. It is non-copyable/non-movable so the thread-local active pointer
// installed at prepare() remains valid until teardown(). The destructor calls
// teardown() if still prepared.

#pragma once

#include <cstddef>
#include <cstdint>
#include <sys/types.h>

#include "api/exec.h"
#include "host/linux/sud/selector.h"

namespace cider::arch::x86_64::tsd {

// A6 (ports/arch/x86_64/tsd/gs.cpp) %gs TSD backend interface. A6 has no
// standalone public header in Phase 1A, so the fixed contract is declared here
// identically to tests/ports/A6/tsd_test.cpp.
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

bool read_gs_base(uint64_t& out, int* host_errno = nullptr,
                  GsBackend requested = GsBackend::auto_select) noexcept;
bool write_gs_base(uint64_t base, int* host_errno = nullptr,
                   GsBackend requested = GsBackend::auto_select) noexcept;
bool read_fs_base(uint64_t& out, int* host_errno = nullptr) noexcept;

cider::api::ExecStatus bind_guest_tsd(
    GsBinding& binding, uint64_t guest_tsd_base, cider::api::ExecError& error,
    GsBackend requested = GsBackend::auto_select) noexcept;
cider::api::ExecStatus unbind_guest_tsd(GsBinding& binding,
                                        cider::api::ExecError& error) noexcept;

}  // namespace cider::arch::x86_64::tsd

namespace cider::arch::x86_64::threads {

inline constexpr uint32_t kThreadLifecycleContractVersion = 1;
inline constexpr uint32_t kTsdPageSize = 4096;

// Layout of the guest %gs TSD block placed at the base of the dedicated page.
struct alignas(64) GuestTsdBlock {
  uint64_t self;         // offset 0: points back to TSD base (%gs:0)
  uint64_t slot8;        // offset 8
  uint64_t slot16;       // offset 16
  uint64_t magic;        // offset 24: generation/tid signature
  uint64_t guards[4];    // offset 32..63
};
static_assert(sizeof(GuestTsdBlock) == 64, "GuestTsdBlock must be 64 bytes");
static_assert(alignof(GuestTsdBlock) == 64);
static_assert(offsetof(GuestTsdBlock, self) == 0);
static_assert(offsetof(GuestTsdBlock, slot8) == 8);
static_assert(offsetof(GuestTsdBlock, slot16) == 16);
static_assert(offsetof(GuestTsdBlock, magic) == 24);
static_assert(offsetof(GuestTsdBlock, guards) == 32);

enum class LifecycleStatus : int32_t {
  ok = 0,
  invalid_argument = 1,
  already_prepared = 2,
  not_prepared = 3,
  atfork_failed = 4,
  tsd_alloc_failed = 5,
  tsd_bind_failed = 6,
  sud_prepare_failed = 7,
  atfork_reset_failed = 8,
  sud_teardown_failed = 9,
  tsd_unbind_failed = 10,
  tsd_unmap_failed = 11,
  tsd_access_failed = 12,
};

const char* lifecycle_status_name(LifecycleStatus status) noexcept;

struct LifecycleError {
  uint32_t contract_version = kThreadLifecycleContractVersion;
  LifecycleStatus status = LifecycleStatus::ok;
  uint32_t stage = 0;
  int32_t sud_status = 0;    // raw cider::sud::SudStatus when relevant
  int32_t sud_errno = 0;     // SudError::host_errno
  int32_t exec_status = 0;   // raw cider::api::ExecStatus when relevant
  int32_t host_errno = 0;    // A6 ExecError::host_errno or mmap errno
  uint64_t detail = 0;
};

struct ThreadLifecycleOptions {
  cider::sud::SyscallHandler sud_handler = nullptr;
  void* sud_user_data = nullptr;
  uint64_t initial_tsd_slot8 = 0;
  uint64_t initial_tsd_slot16 = 0;
  bool register_atfork = true;
};

struct ThreadLifecycleSnapshot {
  bool prepared = false;
  bool tsd_bound = false;
  bool sud_prepared = false;
  pid_t pid = 0;
  long tid = 0;
  uint32_t generation = 0;
  uint32_t fork_reset_count = 0;
  uint64_t teardown_count = 0;
  uint64_t tsd_base = 0;
  uint64_t tsd_size = 0;
  uint64_t tsd_slot8 = 0;
  uint64_t tsd_slot16 = 0;
  uint64_t tsd_magic = 0;
  uint64_t saved_host_gs_base = 0;
  uint64_t current_gs_base = 0;
  uint64_t current_fs_base = 0;
  const void* sud_selector_address = nullptr;
  const void* sud_alt_stack_base = nullptr;
  size_t sud_alt_stack_size = 0;
  cider::sud::Selector sud_selector = cider::sud::Selector::allow;
};

class ThreadLifecycle {
 public:
  ThreadLifecycle() noexcept = default;
  ~ThreadLifecycle() noexcept;

  ThreadLifecycle(const ThreadLifecycle&) = delete;
  ThreadLifecycle& operator=(const ThreadLifecycle&) = delete;
  ThreadLifecycle(ThreadLifecycle&&) = delete;
  ThreadLifecycle& operator=(ThreadLifecycle&&) = delete;

  // Registers the process-wide pthread_atfork child handler once.
  static bool ensure_atfork_registered() noexcept;

  // Prepare the current thread: allocate a dedicated TSD page, bind %gs via
  // A6, and register an independent SUD selector + alternate signal stack via
  // A2. On failure, all partially acquired resources are rolled back.
  LifecycleStatus prepare(const ThreadLifecycleOptions& options,
                          LifecycleError& error) noexcept;
  LifecycleStatus prepare(const ThreadLifecycleOptions& options) noexcept;

  // Automatically invoked via pthread_atfork in a fork child (idempotent if
  // called again for the same pid/tid). Re-registers SUD for the child TID,
  // unbinds the inherited %gs binding, allocates a fresh independent TSD page
  // (reset to initial option slots), and re-binds %gs.
  LifecycleStatus reset_after_fork(LifecycleError& error) noexcept;
  LifecycleStatus reset_after_fork() noexcept;

  // Ordered teardown: (1) A2 SUD teardown + altstack restore, (2) A6 %gs TSD
  // unbind restoring the saved host GS base, (3) unmap the TSD page and clear
  // the thread-local lifecycle link.
  LifecycleStatus teardown(LifecycleError& error) noexcept;
  LifecycleStatus teardown() noexcept;

  // Guest-visible TSD slot access through the active %gs segment.
  LifecycleStatus write_tsd_slots(uint64_t slot8, uint64_t slot16) noexcept;
  LifecycleStatus read_tsd_slots(uint64_t& slot8, uint64_t& slot16) noexcept;

  ThreadLifecycleSnapshot snapshot() const noexcept;
  const GuestTsdBlock* tsd_block() const noexcept { return tsd_block_; }
  GuestTsdBlock* mutable_tsd_block() noexcept { return tsd_block_; }

  bool prepared() const noexcept { return prepared_; }
  bool tsd_bound() const noexcept { return tsd_bound_; }
  pid_t pid() const noexcept { return pid_; }
  long tid() const noexcept { return tid_; }
  uint32_t generation() const noexcept { return generation_; }
  uint32_t fork_reset_count() const noexcept { return fork_reset_count_; }
  uint64_t teardown_count() const noexcept { return teardown_count_; }
  uint64_t tsd_base() const noexcept { return tsd_base_; }

 private:
  void reset_runtime_fields() noexcept;
  static void initialize_tsd_block(GuestTsdBlock* block, uint64_t base,
                                   long tid, uint32_t generation, pid_t pid,
                                   const ThreadLifecycleOptions& options) noexcept;

  bool prepared_ = false;
  bool tsd_bound_ = false;
  bool sud_prepared_ = false;
  bool register_atfork_ = true;

  pid_t pid_ = 0;
  long tid_ = 0;
  uint32_t generation_ = 0;
  uint32_t fork_reset_count_ = 0;
  uint64_t teardown_count_ = 0;
  uint64_t saved_host_gs_base_ = 0;

  uint8_t* tsd_page_ = nullptr;
  uint64_t tsd_page_size_ = 0;
  uint64_t tsd_base_ = 0;
  GuestTsdBlock* tsd_block_ = nullptr;

  ThreadLifecycleOptions options_{};
  cider::sud::SyscallHandler sud_handler_ = nullptr;
  void* sud_user_data_ = nullptr;
  tsd::GsBinding binding_{};
};

}  // namespace cider::arch::x86_64::threads
