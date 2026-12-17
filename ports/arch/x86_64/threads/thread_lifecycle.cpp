// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B4 (threads):
// Per-thread lifecycle helper for independent SUD + altstack + %gs TSD,
// automatic fork-child reset, and orderly teardown.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "arch/x86_64/threads/thread_lifecycle.h"

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cider::arch::x86_64::threads {

namespace {

namespace sud = cider::sud;
namespace tsd = cider::arch::x86_64::tsd;
namespace api = cider::api;

thread_local ThreadLifecycle* g_active_lifecycle = nullptr;
std::atomic<int> g_atfork_state{0};  // 0=unregistered, 1=registering, 2=registered

class ErrnoGuard {
 public:
  ErrnoGuard() noexcept : saved_errno_(errno) {}
  ~ErrnoGuard() noexcept { errno = saved_errno_; }
  ErrnoGuard(const ErrnoGuard&) = delete;
  ErrnoGuard& operator=(const ErrnoGuard&) = delete;

 private:
  int saved_errno_;
};

inline long raw_getpid() noexcept {
  long ret = 0;
  __asm__ __volatile__("syscall"
                       : "=a"(ret)
                       : "a"(static_cast<long>(SYS_getpid))
                       : "rcx", "r11", "memory");
  return ret;
}

inline long raw_gettid() noexcept {
  long ret = 0;
  __asm__ __volatile__("syscall"
                       : "=a"(ret)
                       : "a"(static_cast<long>(SYS_gettid))
                       : "rcx", "r11", "memory");
  return ret;
}

// Guest-side %gs segment accesses used to verify the active TSD binding.
inline uint64_t gs_read_0() noexcept {
  uint64_t value = 0;
  __asm__ __volatile__("movq %%gs:0, %0" : "=r"(value) :: "memory");
  return value;
}

inline uint64_t gs_read_8() noexcept {
  uint64_t value = 0;
  __asm__ __volatile__("movq %%gs:8, %0" : "=r"(value) :: "memory");
  return value;
}

inline uint64_t gs_read_16() noexcept {
  uint64_t value = 0;
  __asm__ __volatile__("movq %%gs:16, %0" : "=r"(value) :: "memory");
  return value;
}

inline void gs_write_8(uint64_t value) noexcept {
  __asm__ __volatile__("movq %0, %%gs:8" : : "r"(value) : "memory");
}

inline void gs_write_16(uint64_t value) noexcept {
  __asm__ __volatile__("movq %0, %%gs:16" : : "r"(value) : "memory");
}

void clear_error(LifecycleError* error) noexcept {
  if (error != nullptr) {
    *error = LifecycleError{};
  }
}

void set_error(LifecycleError* error, LifecycleStatus status, uint32_t stage,
               uint64_t detail = 0) noexcept {
  if (error == nullptr) {
    return;
  }
  error->contract_version = kThreadLifecycleContractVersion;
  error->status = status;
  error->stage = stage;
  error->detail = detail;
}

void lifecycle_atfork_child_handler() noexcept {
  ThreadLifecycle* lc = g_active_lifecycle;
  if (lc != nullptr) {
    LifecycleError ignored{};
    (void)lc->reset_after_fork(ignored);
  }
}

}  // namespace

const char* lifecycle_status_name(LifecycleStatus status) noexcept {
  switch (status) {
    case LifecycleStatus::ok:
      return "ok";
    case LifecycleStatus::invalid_argument:
      return "invalid_argument";
    case LifecycleStatus::already_prepared:
      return "already_prepared";
    case LifecycleStatus::not_prepared:
      return "not_prepared";
    case LifecycleStatus::atfork_failed:
      return "atfork_failed";
    case LifecycleStatus::tsd_alloc_failed:
      return "tsd_alloc_failed";
    case LifecycleStatus::tsd_bind_failed:
      return "tsd_bind_failed";
    case LifecycleStatus::sud_prepare_failed:
      return "sud_prepare_failed";
    case LifecycleStatus::atfork_reset_failed:
      return "atfork_reset_failed";
    case LifecycleStatus::sud_teardown_failed:
      return "sud_teardown_failed";
    case LifecycleStatus::tsd_unbind_failed:
      return "tsd_unbind_failed";
    case LifecycleStatus::tsd_unmap_failed:
      return "tsd_unmap_failed";
    case LifecycleStatus::tsd_access_failed:
      return "tsd_access_failed";
  }
  return "unknown";
}

ThreadLifecycle::~ThreadLifecycle() noexcept {
  if (prepared_) {
    LifecycleError ignored{};
    (void)teardown(ignored);
  }
}

bool ThreadLifecycle::ensure_atfork_registered() noexcept {
  int state = g_atfork_state.load(std::memory_order_acquire);
  if (state == 2) {
    return true;
  }
  for (;;) {
    int expected = 0;
    if (g_atfork_state.compare_exchange_weak(
            expected, 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
      if (::pthread_atfork(nullptr, nullptr, &lifecycle_atfork_child_handler) != 0) {
        g_atfork_state.store(0, std::memory_order_release);
        return false;
      }
      g_atfork_state.store(2, std::memory_order_release);
      return true;
    }
    if (expected == 2) {
      return true;
    }
    __asm__ __volatile__("pause" ::: "memory");
  }
}

void ThreadLifecycle::reset_runtime_fields() noexcept {
  prepared_ = false;
  tsd_bound_ = false;
  sud_prepared_ = false;
  pid_ = 0;
  tid_ = 0;
  generation_ = 0;
  fork_reset_count_ = 0;
  teardown_count_ = 0;
  saved_host_gs_base_ = 0;
  tsd_page_ = nullptr;
  tsd_page_size_ = 0;
  tsd_base_ = 0;
  tsd_block_ = nullptr;
  options_ = ThreadLifecycleOptions{};
  sud_handler_ = nullptr;
  sud_user_data_ = nullptr;
  binding_ = tsd::GsBinding{};
}

void ThreadLifecycle::initialize_tsd_block(
    GuestTsdBlock* block, uint64_t base, long tid, uint32_t generation, pid_t pid,
    const ThreadLifecycleOptions& options) noexcept {
  if (block == nullptr) {
    return;
  }
  std::memset(block, 0, sizeof(GuestTsdBlock));
  block->self = base;
  block->slot8 = options.initial_tsd_slot8;
  block->slot16 = options.initial_tsd_slot16;
  const uint64_t tid_bits = static_cast<uint64_t>(tid) & 0xFFFFull;
  const uint64_t pid_bits =
      static_cast<uint64_t>(static_cast<uint32_t>(pid)) & 0xFFFFull;
  block->magic = 0xC1D3B40000000000ull ^
                 (static_cast<uint64_t>(generation) << 32) ^
                 (pid_bits << 16) ^ tid_bits;
  for (uint32_t i = 0; i < 4; ++i) {
    block->guards[i] = 0x5EEDC1D300000000ull |
                       (static_cast<uint64_t>(i) << 8) |
                       (static_cast<uint64_t>(generation) & 0xFFull);
  }
}

LifecycleStatus ThreadLifecycle::prepare(const ThreadLifecycleOptions& options,
                                         LifecycleError& error) noexcept {
  clear_error(&error);
  ErrnoGuard errno_guard;

  if (prepared_) {
    set_error(&error, LifecycleStatus::already_prepared, 0);
    return error.status;
  }
  if (options.sud_handler == nullptr) {
    set_error(&error, LifecycleStatus::invalid_argument, 0, 1);
    return error.status;
  }

  // Ensure host syscalls issued during setup are never intercepted.
  sud::set_selector(sud::Selector::allow);

  const pid_t cur_pid = static_cast<pid_t>(raw_getpid());
  const long cur_tid = raw_gettid();
  if (cur_pid <= 0 || cur_tid <= 0) {
    set_error(&error, LifecycleStatus::invalid_argument, 0, 2);
    return error.status;
  }

  if (options.register_atfork && !ensure_atfork_registered()) {
    set_error(&error, LifecycleStatus::atfork_failed, 0);
    return error.status;
  }

  reset_runtime_fields();
  options_ = options;
  sud_handler_ = options.sud_handler;
  sud_user_data_ = options.sud_user_data;
  register_atfork_ = options.register_atfork;

  // Stage 1: allocate this thread's dedicated TSD page.
  void* page = ::mmap(nullptr, kTsdPageSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (page == MAP_FAILED) {
    set_error(&error, LifecycleStatus::tsd_alloc_failed, 1,
              static_cast<uint64_t>(static_cast<uint32_t>(errno)));
    error.host_errno = errno;
    return error.status;
  }
  tsd_page_ = static_cast<uint8_t*>(page);
  tsd_page_size_ = kTsdPageSize;
  const uint64_t base =
      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(page));
  GuestTsdBlock* block = reinterpret_cast<GuestTsdBlock*>(page);
  initialize_tsd_block(block, base, cur_tid, 1, cur_pid, options_);
  tsd_base_ = base;
  tsd_block_ = block;

  // Stage 2: bind %gs TSD via A6 (saves the host GS base).
  tsd::GsBinding fresh_binding{};
  api::ExecError exec_error{};
  const api::ExecStatus bind_status =
      tsd::bind_guest_tsd(fresh_binding, base, exec_error);
  if (bind_status != api::ExecStatus::ok) {
    set_error(&error, LifecycleStatus::tsd_bind_failed, 2, exec_error.detail);
    error.exec_status = static_cast<int32_t>(bind_status);
    error.host_errno = exec_error.host_errno;
    (void)::munmap(tsd_page_, kTsdPageSize);
    reset_runtime_fields();
    return error.status;
  }
  binding_ = fresh_binding;
  tsd_bound_ = true;
  saved_host_gs_base_ = binding_.saved_gs_base;

  if (gs_read_0() != base) {
    set_error(&error, LifecycleStatus::tsd_bind_failed, 3, gs_read_0());
    api::ExecError ignored{};
    (void)tsd::unbind_guest_tsd(binding_, ignored);
    (void)::munmap(tsd_page_, kTsdPageSize);
    reset_runtime_fields();
    return error.status;
  }

  // Stage 3: register per-thread SUD selector + alternate signal stack (A2).
  sud::SudError sud_error{};
  const sud::SudStatus sud_status =
      sud::prepare_thread({sud_handler_, sud_user_data_}, sud_error);
  if (sud_status != sud::SudStatus::ok) {
    set_error(&error, LifecycleStatus::sud_prepare_failed, 4, sud_error.detail);
    error.sud_status = static_cast<int32_t>(sud_status);
    error.sud_errno = sud_error.host_errno;
    api::ExecError ignored{};
    (void)tsd::unbind_guest_tsd(binding_, ignored);
    (void)::munmap(tsd_page_, kTsdPageSize);
    reset_runtime_fields();
    return error.status;
  }
  sud_prepared_ = true;

  pid_ = cur_pid;
  tid_ = cur_tid;
  generation_ = 1;
  prepared_ = true;
  g_active_lifecycle = this;
  return LifecycleStatus::ok;
}

LifecycleStatus ThreadLifecycle::prepare(const ThreadLifecycleOptions& options) noexcept {
  LifecycleError error{};
  return prepare(options, error);
}

LifecycleStatus ThreadLifecycle::reset_after_fork(LifecycleError& error) noexcept {
  clear_error(&error);
  ErrnoGuard errno_guard;

  if (!prepared_) {
    return LifecycleStatus::ok;
  }

  // Never let an inherited BLOCK selector intercept host syscalls in the child.
  sud::set_selector(sud::Selector::allow);

  const pid_t cur_pid = static_cast<pid_t>(raw_getpid());
  const long cur_tid = raw_gettid();
  if (cur_pid <= 0 || cur_tid <= 0) {
    set_error(&error, LifecycleStatus::invalid_argument, 0, 1);
    return error.status;
  }

  // Already reset for this process/thread (idempotent manual call).
  if (pid_ == cur_pid && tid_ == cur_tid) {
    return LifecycleStatus::ok;
  }

  // Stage 1: re-register SUD for this child (A2 detects owner TID mismatch).
  sud::SudError sud_error{};
  const sud::SudStatus sud_status =
      sud::prepare_thread({sud_handler_, sud_user_data_}, sud_error);
  if (sud_status != sud::SudStatus::ok) {
    set_error(&error, LifecycleStatus::atfork_reset_failed, 1, sud_error.detail);
    error.sud_status = static_cast<int32_t>(sud_status);
    error.sud_errno = sud_error.host_errno;
    return error.status;
  }
  sud_prepared_ = true;

  // Stage 2: allocate the child's fresh TSD page while the inherited mapping
  // is still present so the new mapping has a distinct virtual address.
  void* new_page = ::mmap(nullptr, kTsdPageSize, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (new_page == MAP_FAILED) {
    set_error(&error, LifecycleStatus::atfork_reset_failed, 2,
              static_cast<uint64_t>(static_cast<uint32_t>(errno)));
    error.host_errno = errno;
    return error.status;
  }

  // Stage 3: unbind inherited %gs binding (restores host GS baseline).
  api::ExecError exec_error{};
  if (binding_.active || tsd_bound_) {
    const api::ExecStatus unbind_status =
        tsd::unbind_guest_tsd(binding_, exec_error);
    if (unbind_status != api::ExecStatus::ok) {
      (void)::munmap(new_page, kTsdPageSize);
      set_error(&error, LifecycleStatus::atfork_reset_failed, 3,
                exec_error.detail);
      error.exec_status = static_cast<int32_t>(unbind_status);
      error.host_errno = exec_error.host_errno;
      return error.status;
    }
  }
  binding_ = tsd::GsBinding{};
  tsd_bound_ = false;

  if (tsd_page_ != nullptr) {
    const uint64_t old_size = tsd_page_size_ ? tsd_page_size_ : kTsdPageSize;
    (void)::munmap(tsd_page_, static_cast<size_t>(old_size));
    tsd_page_ = nullptr;
    tsd_page_size_ = 0;
    tsd_base_ = 0;
    tsd_block_ = nullptr;
  }

  // Stage 4: initialize and bind the child's independent TSD page. Slot
  // values reset to the configured initial options, not the parent's mutated
  // state.
  const uint32_t new_generation = generation_ + 1;
  const uint64_t new_base =
      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(new_page));
  GuestTsdBlock* new_block = reinterpret_cast<GuestTsdBlock*>(new_page);
  initialize_tsd_block(new_block, new_base, cur_tid, new_generation, cur_pid,
                       options_);
  tsd_page_ = static_cast<uint8_t*>(new_page);
  tsd_page_size_ = kTsdPageSize;
  tsd_base_ = new_base;
  tsd_block_ = new_block;

  tsd::GsBinding child_binding{};
  const api::ExecStatus bind_status =
      tsd::bind_guest_tsd(child_binding, new_base, exec_error);
  if (bind_status != api::ExecStatus::ok) {
    (void)::munmap(tsd_page_, kTsdPageSize);
    tsd_page_ = nullptr;
    tsd_page_size_ = 0;
    tsd_base_ = 0;
    tsd_block_ = nullptr;
    set_error(&error, LifecycleStatus::atfork_reset_failed, 4,
              exec_error.detail);
    error.exec_status = static_cast<int32_t>(bind_status);
    error.host_errno = exec_error.host_errno;
    return error.status;
  }
  binding_ = child_binding;
  tsd_bound_ = true;
  saved_host_gs_base_ = binding_.saved_gs_base;

  if (gs_read_0() != new_base) {
    set_error(&error, LifecycleStatus::atfork_reset_failed, 5, gs_read_0());
    return error.status;
  }

  pid_ = cur_pid;
  tid_ = cur_tid;
  generation_ = new_generation;
  fork_reset_count_ += 1;
  g_active_lifecycle = this;
  return LifecycleStatus::ok;
}

LifecycleStatus ThreadLifecycle::reset_after_fork() noexcept {
  LifecycleError error{};
  return reset_after_fork(error);
}

LifecycleStatus ThreadLifecycle::teardown(LifecycleError& error) noexcept {
  clear_error(&error);
  ErrnoGuard errno_guard;

  if (!prepared_) {
    set_error(&error, LifecycleStatus::not_prepared, 0);
    return error.status;
  }

  LifecycleStatus first_error = LifecycleStatus::ok;

  // Stage 1: SUD teardown (selector ALLOW, disable SUD, restore alt stack).
  if (sud_prepared_) {
    sud::SudError sud_error{};
    const sud::SudStatus sud_status = sud::teardown_thread(sud_error);
    if (sud_status != sud::SudStatus::ok &&
        first_error == LifecycleStatus::ok) {
      first_error = LifecycleStatus::sud_teardown_failed;
      set_error(&error, first_error, 1, sud_error.detail);
      error.sud_status = static_cast<int32_t>(sud_status);
      error.sud_errno = sud_error.host_errno;
    }
    sud_prepared_ = false;
  }

  // Stage 2: unbind %gs TSD, restoring the saved host GS base.
  if (tsd_bound_ || binding_.active) {
    api::ExecError exec_error{};
    const api::ExecStatus exec_status =
        tsd::unbind_guest_tsd(binding_, exec_error);
    if (exec_status != api::ExecStatus::ok &&
        first_error == LifecycleStatus::ok) {
      first_error = LifecycleStatus::tsd_unbind_failed;
      set_error(&error, first_error, 2, exec_error.detail);
      error.exec_status = static_cast<int32_t>(exec_status);
      error.host_errno = exec_error.host_errno;
    }
    binding_ = tsd::GsBinding{};
    tsd_bound_ = false;
  }

  // Stage 3: release the dedicated TSD mapping.
  if (tsd_page_ != nullptr) {
    const uint64_t page_size = tsd_page_size_ ? tsd_page_size_ : kTsdPageSize;
    if (::munmap(tsd_page_, static_cast<size_t>(page_size)) != 0 &&
        first_error == LifecycleStatus::ok) {
      first_error = LifecycleStatus::tsd_unmap_failed;
      set_error(&error, first_error, 3,
                static_cast<uint64_t>(static_cast<uint32_t>(errno)));
      error.host_errno = errno;
    }
    tsd_page_ = nullptr;
    tsd_page_size_ = 0;
    tsd_base_ = 0;
    tsd_block_ = nullptr;
  }

  if (g_active_lifecycle == this) {
    g_active_lifecycle = nullptr;
  }
  prepared_ = false;
  ++teardown_count_;
  return first_error;
}

LifecycleStatus ThreadLifecycle::teardown() noexcept {
  LifecycleError error{};
  return teardown(error);
}

LifecycleStatus ThreadLifecycle::write_tsd_slots(uint64_t slot8,
                                                 uint64_t slot16) noexcept {
  if (!prepared_ || !tsd_bound_ || tsd_block_ == nullptr) {
    return LifecycleStatus::not_prepared;
  }
  gs_write_8(slot8);
  gs_write_16(slot16);
  if (gs_read_8() != slot8 || gs_read_16() != slot16 ||
      gs_read_0() != tsd_base_) {
    return LifecycleStatus::tsd_access_failed;
  }
  return LifecycleStatus::ok;
}

LifecycleStatus ThreadLifecycle::read_tsd_slots(uint64_t& slot8,
                                                uint64_t& slot16) noexcept {
  if (!prepared_ || !tsd_bound_) {
    return LifecycleStatus::not_prepared;
  }
  slot8 = gs_read_8();
  slot16 = gs_read_16();
  return LifecycleStatus::ok;
}

ThreadLifecycleSnapshot ThreadLifecycle::snapshot() const noexcept {
  ThreadLifecycleSnapshot snap{};
  snap.prepared = prepared_;
  snap.tsd_bound = tsd_bound_;
  snap.pid = pid_;
  snap.tid = tid_;
  snap.generation = generation_;
  snap.fork_reset_count = fork_reset_count_;
  snap.teardown_count = teardown_count_;
  snap.tsd_base = tsd_base_;
  snap.tsd_size = tsd_page_size_;
  snap.saved_host_gs_base = saved_host_gs_base_;
  if (tsd_block_ != nullptr) {
    snap.tsd_slot8 = tsd_block_->slot8;
    snap.tsd_slot16 = tsd_block_->slot16;
    snap.tsd_magic = tsd_block_->magic;
  }

  const sud::ThreadInfo sud_info = sud::thread_info();
  snap.sud_prepared = sud_info.prepared;
  snap.sud_selector = sud_info.selector;
  snap.sud_selector_address = sud_info.selector_address;
  if (sud_info.prepared) {
    snap.sud_alt_stack_base = sud_info.alt_stack_base;
    snap.sud_alt_stack_size = sud_info.alt_stack_size;
  }

  {
    // Read-only diagnostics; temporarily allow host syscalls in case the
    // caller samples the snapshot while selector == BLOCK.
    sud::ScopedAllow scoped_allow;
    (void)tsd::read_gs_base(snap.current_gs_base, nullptr,
                            tsd::GsBackend::auto_select);
    (void)tsd::read_fs_base(snap.current_fs_base, nullptr);
  }
  return snap;
}

}  // namespace cider::arch::x86_64::threads
