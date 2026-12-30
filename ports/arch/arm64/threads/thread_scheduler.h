// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"
#include "upstream/signal/guest_signal_state.h"
#include "upstream/threads/guest_thread_directory.h"
#include "upstream/threads/ulock_completion_abi.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <vector>

namespace cider::unrosetta2::thread {

using SignalAction = upstream::signal_state::Action;
struct SignalStack {
  uint64_t sp = 0;
  uint64_t size = 0;
  int32_t flags = 4;  // Darwin SS_DISABLE
  uint32_t pad = 0;
};

// Current-thread state that the syscall implementation sees. The scheduler
// saves/restores it on a switch; signal dispositions live in process State.
struct LocalState {
  uint32_t thread_port = 0;
  uint32_t qos_priority = 0x8ff;
  uint32_t signal_mask = 0, pending_signals = 0;
  SignalStack altstack;
  bool on_altstack = false;
  uint64_t tid = 0;
};

// Complete *guest* user-mode state, not a Linux ucontext or host-thread ID.
// A backend must stop at a serialized instruction boundary and capture all
// these fields (not merely the syscall argument registers).
struct CpuContext {
  std::array<uint64_t, 31> x{};
  std::array<std::array<uint64_t, 2>, 32> q{};
  uint64_t pc = 0, sp = 0, tsd = 0, tpidr_el0 = 0, tpidrro_el0 = 0;
  uint32_t nzcv = 0, fpcr = 0, fpsr = 0;
};

// Private compare-word and unfair-lock waits share the deferred queue.
// The address-space token comes from Guest::wait_identity at a serialized
// trap boundary. Zero means indefinite, otherwise a guest counter deadline.
inline constexpr uint32_t kPrivateCompare32Domain = 1;
inline constexpr uint32_t kSemaphoreDomain = 3;
// Process-local (workloop id, sync ident), independent of VM lifetime.
inline constexpr uint32_t kWorkloopSyncDomain = 4;
inline constexpr uint32_t kOrdinaryQueueDomain = 5;
// Upstream kevent's knote table ceiling (kMaxKnotes); bounds sticky workloop
// woken state per process.
inline constexpr size_t kMaxPendingWorkloopWakes = 16384;
// Cooperative relative sleep (__semwait_signal timeout); completion returns
// the BSD errno to the parked syscall frame instead of a Mach status.
inline constexpr uint32_t kSleepDomain = 6;
inline constexpr uint32_t kMutexDomain = 7;
inline constexpr uint32_t kCondDomain = 8;
// mach_wait_until uses absolute guest ticks and a Mach status, unlike BSD sleep.
inline constexpr uint32_t kMachWaitUntilDomain = 9;
constexpr bool private_word_domain(uint32_t domain) {
  return domain == 1 || domain == 2 || domain == kMutexDomain || domain == kCondDomain;
}
// The ordinary app adapter supplies only a bounded, nonblocking poll at a
// stopped guest boundary. No host thread, host wait or raw guest pointer
// survives the syscall. The result is consumed once by the original caller.
struct OrdinaryQueuePoll {
  std::function<std::optional<upstream::threads::UlockResult>(Guest&)> poll;
  std::optional<upstream::threads::UlockResult> result;
  // Nonzero when a deadline completion is a tagged Mach status (mach_msg
  // receive timeout) rather than an ordinary queue event count.
  uint64_t timeout_result = 0;
  std::function<upstream::threads::UlockResult(Guest&)> on_timeout{};
};
struct DeferredWait {
  upstream::threads::WaitAddress address{};
  uint64_t deadline = 0;
  upstream::threads::DeferredUlock completion{};
  std::shared_ptr<OrdinaryQueuePoll> ordinary_poll{};
};
using CompleteWait = bool (*)(CpuContext&, upstream::threads::UlockResult) noexcept;

struct ThreadStart {
  CpuContext cpu;
  uint64_t pthread = 0;
  uint64_t port_slot = 0;  // address of the 32-bit guest Mach thread-self slot
  uint32_t qos_priority = 0x8ff;
};

// These nonthrowing hooks must create and retire *guest* Mach thread rights,
// never host threads; they must remain valid until shutdown/destruction.
// On enable, main_port remains borrowed; retirement callback owns only child
// ports. The integrating runtime owns the process/initial thread's lifetime.
struct PortHooks {
  std::function<uint32_t()> allocate_thread;
  std::function<void(uint32_t)> retire_thread;
};

enum class BoundaryKind {
  Resume,        // load returned CpuContext and current-thread metadata
  GuestExit,     // every emulated thread terminated normally
  GuestSignal,  // default fatal signal; terminate only the guest execution
  Error,         // unimplemented delivery or invalid guest memory/context
  Idle,          // live threads are all parked; CPU/LocalState must not be resumed
};

struct Boundary {
  BoundaryKind kind = BoundaryKind::Resume;
  int err = 0;
  uint32_t signal = 0;
  bool switched = false;
  bool delivered = false;
};

using SignalActions = upstream::signal_state::Actions;

// Cooperative single-CPU scheduler. Disabled by default; no new syscalls
// succeed until a runtime supplies correct context and Mach-port hooks and
// calls boundary at every completed syscall (and optionally a bounded tick
// quantum). Only one backend context may execute at any time.
class Scheduler {
 public:
  static constexpr size_t kMaxThreads = 64;
  static constexpr size_t kMaxSignalDepth = 8;
  Scheduler() = default;
  ~Scheduler() { shutdown(); }
  Scheduler(const Scheduler&) = delete;
  Scheduler& operator=(const Scheduler&) = delete;
  Scheduler(Scheduler&& other) noexcept;
  Scheduler& operator=(Scheduler&& other) noexcept;

  bool enable(Guest& guest, LocalState& main, const CpuContext& cpu,
              uint64_t main_tid, PortHooks hooks, CompleteWait complete = nullptr);
  // Invoke before destroying an enabled runtime; returns borrowed main
  // port ownership unchanged and releases outstanding child rights.
  void shutdown();
  bool enabled() const { return enabled_; }
  bool deferred_waits_enabled() const { return enabled_ && complete_wait_; }
  size_t live_count() const { return directory_.size(); }
  // Executor only, during a trap. Snapshot without polling, waking or rotating.
  int trace_runnable_peers() const noexcept {
    const uint32_t current = directory_.current();
    if (!deferred_waits_enabled() || !directory_.runnable(current)) return -1;
    int peers = 0;
    for (const auto& [port, record] : directory_)
      if (port != current && !record.suspend_count &&
          record.state == upstream::threads::ThreadState::runnable)
        ++peers;
    return peers;
  }
  std::optional<uint64_t> next_deadline() const {
    return waits_.deadline_floor ? directory_.next_deadline() : std::nullopt;
  }
  // Wake/cancel may leave the floor too early, never too late. Scan
  // only if a deadline could shorten this idle interval.
  uint64_t idle_until(uint64_t poll_at) const {
    if (!waits_.deadline_floor || waits_.deadline_floor >= poll_at) return poll_at;
    return std::min(poll_at, directory_.next_deadline().value_or(poll_at));
  }
  size_t wake_semaphore(uint32_t name, bool all) {
    expire_waits();
    const auto key = directory_.key_from_validated_address({name, 1, kSemaphoreDomain});
    return directory_.wake(key, all ? SIZE_MAX : 1);
  }
  // SYNC_WAKE without EV_DELETE is a sticky per-(workloop, ident) woken bit
  // in the upstream kevent knote; SYNC_WAKE with EV_DELETE deletes that knote
  // instead (wake-and-drop). Match both aspects without touching dead ports.
  size_t wake_workloop(uint64_t id, uint64_t ident, bool drop = false);
  void trace_parked(Guest& guest, int pid) const;
  void debug_thread(uint32_t port, int* state, int* domain, uint64_t* tid,
                    uint64_t* wait_addr, uint64_t* wait_epoch) const {
    *state = -1; *domain = -1; *tid = 0; *wait_addr = 0; *wait_epoch = 0;
    const auto it = directory_.find(port);
    if (it == directory_.end()) return;
    *state = static_cast<int>(it->second.state);
    *tid = it->second.tid;
    if (it->second.pending_wait) {
      *domain = static_cast<int>(it->second.pending_wait->address.domain);
      *wait_addr = it->second.pending_wait->address.address;
      *wait_epoch = it->second.pending_wait->address.mapping_epoch;
    }
  }
  // Validate the exact current mapping epoch again before claiming a wake.
  size_t wake_private(Guest& guest, upstream::threads::WaitAddress address,
                      size_t count = 1, uint32_t target = 0);
  bool has_thread(uint32_t port) const { return directory_.contains(port); }
  int change_suspend_count(uint32_t port, bool suspend);
  int create(Guest& guest, const LocalState& current, const ThreadStart& start,
             uint32_t& port);
  // Launch a new runnable guest thread while the scheduler is idle (no
  // runnable current thread), e.g. when an external kqueue/workloop event
  // wakes a parked process.
  int create_idle(Guest& guest, const LocalState& current, const ThreadStart& start,
                  uint32_t& port);
  int request_exit(const LocalState& local, uint32_t port);

  // target == 0 selects process-directed pending; another value is a
  // registered guest Mach thread port. Ordinary signals coalesce in bitsets.
  int send(LocalState& current, const SignalActions& actions, uint32_t target,
           uint32_t sig);
  void discard(LocalState& current, uint32_t sig);
  uint32_t pending(const LocalState& current) const;
  static bool ignored(const SignalActions& actions, uint32_t sig);

  // A successful sigreturn requests restoration at the next boundary.
  // Only the matching, intact, most recent delivery frame is supported.
  int signal_return(Guest& guest, const LocalState& local,
                    uint64_t ucontext, uint64_t style, uint64_t token);

  // Call after writing normally returned syscall registers into 'cpu' and
  // before executing any next guest instruction. The caller updates guest
  // PC/SP/TSD, ThreadHost virtual identity and Mach current-thread port,
  // restores x/q/NZCV/FPCR/FPSR/TLS and clears the exclusive monitor on
  // switch. On non-Resume the caller must stop guest execution.
  Boundary boundary(Guest& guest, LocalState& current, SignalActions& actions,
                    CpuContext& cpu, int guest_pid, bool rotate);
  // Rebind the single inherited main-thread entry after host fork/spawn to
  // the child's kernel-assigned thread port and tid. Does not retire rights
  // belonging to the parent's task.
  bool rebind_main_thread(Guest& guest, LocalState& local, const CpuContext& cpu,
                          uint32_t new_port, uint64_t new_tid);
  // Park the calling thread until an external event (Mach/kevent) wakes it.
  // No guest-address deadline or completion is attached.
  Boundary park_indefinite(Guest& guest, LocalState& current, SignalActions& actions,
                           CpuContext& cpu, int guest_pid, bool worker = false);
  uint32_t idle_worker(uint64_t& pthread) const;
  int restart_worker(Guest& guest, uint32_t port, const ThreadStart& start);
  // park_boundary consumes a validated, *not yet returned* deferred trap.
  // The supplied CPU must still carry the original x0/x1/NZCV. A Resume
  // applies the waiting syscall result exactly once, before signal delivery;
  // Idle carries no runnable CPU and must not be passed to the backend.
  Boundary park_boundary(Guest& guest, LocalState& current, SignalActions& actions,
                         CpuContext& cpu, int guest_pid, const DeferredWait& wait);
  Boundary resume_idle(Guest& guest, LocalState& current, SignalActions& actions,
                       CpuContext& cpu, int guest_pid);

 private:
  struct Delivery {
    CpuContext saved;
    uint64_t ucontext = 0;
    uint64_t frame = 0;
    uint32_t style = 0;
    uint32_t mask = 0;
    bool on_altstack = false;
    // Expected ucontext and mcontext bytes; deliberately no mutable arbitrary
    // register restoration or unsupported signal-cookie semantics.
    std::array<uint8_t, 56> uc{};
    std::array<uint8_t, 816> mc{};
  };
  struct Entry {
    CpuContext cpu;
    LocalState local;
    uint64_t pthread = 0;
    bool restoring = false;
    bool reusable_worker = false;
    std::optional<DeferredWait> deferred{};
    std::vector<Delivery> active_frames;
  };
  // Conservative hints for the three scans at a stopped guest boundary.
  // Only park_wait can add a wait. Wake/cancel may leave stale positives,
  // so only the directory can supply a precise deadline.
  struct WaitHints {
    uint64_t deadline_floor = 0;  // zero rules out any pending deadline
    bool private_words = false;
    bool ordinary_queues = false;
  };

  bool take_pending_workloop_wake(const upstream::threads::WaitAddress& address);
  void drop_workloop_wakes_for_thread(uint32_t port);
  Boundary deliver(Guest& guest, Entry& entry, LocalState& local,
                   SignalActions& actions, CpuContext& cpu, int guest_pid);
  bool park_wait(uint32_t port, Entry& entry, const DeferredWait& wait);
  void expire_waits();
  void poll_waits(Guest& guest);
  Boundary resume_selected(Guest& guest, LocalState& local, SignalActions& actions,
                           CpuContext& cpu, int guest_pid, uint32_t previous);
  bool enabled_ = false;
  CompleteWait complete_wait_ = nullptr;
  uint32_t process_pending_ = 0;
  PortHooks hooks_;
  upstream::threads::GuestThreadDirectory<Entry, kMaxThreads> directory_;
  WaitHints waits_;
  std::vector<upstream::threads::WaitAddress> pending_workloop_wakes_;
};

}  // namespace cider::unrosetta2::thread
