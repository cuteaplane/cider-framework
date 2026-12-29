// SPDX-License-Identifier: GPL-3.0-or-later
// Guest ARM64 signal layouts follow kernel/signals.cpp and kernel/signals.h;
// no Linux signal ABI or host context is used by this implementation.
#include "thread_scheduler.h"
#include "thread_guest_access.h"
#include "darwin.h"
#include "signals.h"

#include <algorithm>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <utility>

namespace cider::unrosetta2::thread {
namespace {
namespace d = idroid::darwin;
namespace ss = upstream::signal_state;
namespace threads = upstream::threads;
using ss::bit;
constexpr uint32_t kOnstack = 1, kResethand = 4, kSiginfo = 64;
constexpr int32_t kStackOn = 1, kStackDisabled = 4;
constexpr uint32_t kTrad = 1, kFlavor = 30;
constexpr uint64_t kRedZone = 128;

bool valid_cpu(const Guest& guest, const CpuContext& cpu) {
  return memory::instruction(guest, cpu.pc) && cpu.sp >= 16 && !(cpu.sp & 15) &&
         memory::accessible(guest, cpu.sp - 16, 16, Write);
}

using SigInfo = idroid::DarwinSigInfo;
struct UContext {
  int32_t onstack;
  uint32_t mask;
  SignalStack stack;
  uint64_t link, mcsize, mcontext;
};
struct ExceptionState {
  uint64_t far;
  uint32_t esr, exception;
};
struct ThreadState {
  uint64_t x[31], sp, pc;
  uint32_t cpsr, pad;
};
struct NeonState {
  uint64_t q[64];
  uint32_t fpsr, fpcr;
  uint64_t pad;
};
struct MContext {
  ExceptionState exception;
  ThreadState thread;
  NeonState neon;
};
struct alignas(16) Frame {
  SigInfo si;
  uint64_t pad0;
  UContext uc;
  uint64_t pad1;
  MContext mc;
};
static_assert(sizeof(SigInfo) == 104 && sizeof(UContext) == 56 &&
              sizeof(SignalStack) == 24 && sizeof(ThreadState) == 272 &&
              sizeof(NeonState) == 528 && sizeof(MContext) == 816);
static_assert(offsetof(Frame, uc) == 112 && offsetof(Frame, mc) == 176 &&
              sizeof(Frame) == 992);
}  // namespace

Scheduler::Scheduler(Scheduler&& other) noexcept {
  *this = std::move(other);
}

Scheduler& Scheduler::operator=(Scheduler&& other) noexcept {
  if (this == &other) return *this;
  shutdown();
  enabled_ = std::exchange(other.enabled_, false);
  complete_wait_ = std::exchange(other.complete_wait_, nullptr);
  process_pending_ = std::exchange(other.process_pending_, 0);
  hooks_ = std::move(other.hooks_);
  directory_.move_from(other.directory_);  // empty after shutdown
  waits_ = std::exchange(other.waits_, {});
  for (size_t i = 0; i < other.pending_workloop_wakes_.size(); ++i) {
    try {
      pending_workloop_wakes_.push_back(other.pending_workloop_wakes_[i]);
    } catch (const std::bad_alloc&) {
    }
  }
  other.pending_workloop_wakes_.clear();
  return *this;
}

size_t Scheduler::wake_workloop(uint64_t id, uint64_t ident, bool drop) {
  if (!id || !ident || ident > UINT32_MAX) return 0;
  const auto thread = directory_.find(static_cast<uint32_t>(ident));
  if (drop) {
    for (size_t i = 0; i < pending_workloop_wakes_.size();) {
      const auto& pending = pending_workloop_wakes_[i];
      if (pending.address == id && pending.mapping_epoch == ident &&
          pending.domain == kWorkloopSyncDomain)
        pending_workloop_wakes_.erase(pending_workloop_wakes_.begin() + i);
      else
        ++i;
    }
    if (thread == directory_.end() ||
        thread->second.state == upstream::threads::ThreadState::exiting)
      return 0;
    const auto key = directory_.key_from_validated_address(
        {id, ident, kWorkloopSyncDomain});
    return key.address.address ? directory_.wake(key, 1) : 0;
  }
  if (thread == directory_.end() ||
      thread->second.state == upstream::threads::ThreadState::exiting)
    return 0;
  const upstream::threads::WaitAddress address{id, ident, kWorkloopSyncDomain};
  const auto key = directory_.key_from_validated_address(address);
  if (!key.address.address) return 0;
  const size_t woken = directory_.wake(key, 1);
  if (woken) return woken;
  for (const auto& pending : pending_workloop_wakes_)
    if (pending == address) return 0;
  if (pending_workloop_wakes_.size() >= kMaxPendingWorkloopWakes) return 0;
  try {
    pending_workloop_wakes_.push_back(address);
  } catch (const std::bad_alloc&) {
  }
  return 0;
}

bool Scheduler::take_pending_workloop_wake(const upstream::threads::WaitAddress& address) {
  for (size_t i = 0; i < pending_workloop_wakes_.size(); ++i) {
    if (!(pending_workloop_wakes_[i] == address)) continue;
    pending_workloop_wakes_.erase(pending_workloop_wakes_.begin() + i);
    return true;
  }
  return false;
}

void Scheduler::drop_workloop_wakes_for_thread(uint32_t port) {
  if (!port) return;
  const uint64_t ident = port;
  for (size_t i = 0; i < pending_workloop_wakes_.size();) {
    const auto& pending = pending_workloop_wakes_[i];
    if (pending.mapping_epoch == ident && pending.domain == kWorkloopSyncDomain)
      pending_workloop_wakes_.erase(pending_workloop_wakes_.begin() + i);
    else
      ++i;
  }
}

bool Scheduler::enable(Guest& guest, LocalState& main, const CpuContext& cpu,
                       uint64_t main_tid, PortHooks hooks, CompleteWait complete) {
  if (enabled_ || !directory_.empty() || !main.thread_port || !main_tid ||
      main_tid == UINT64_MAX || !hooks.allocate_thread || !hooks.retire_thread ||
      !valid_cpu(guest, cpu)) return false;
  LocalState local = main;
  local.signal_mask &= ss::kSignals & ~ss::kUnblockable;
  local.pending_signals &= ss::kSignals;
  local.tid = main_tid;
  if (!directory_.start(local.thread_port, main_tid, Entry{
      .cpu = cpu, .local = local, .active_frames = {}})) return false;
  main = local;
  hooks_ = std::move(hooks);
  complete_wait_ = complete;
  pending_workloop_wakes_.clear();
  enabled_ = true;
  return true;
}

void Scheduler::shutdown() {
  directory_.clear([&](uint32_t port) { hooks_.retire_thread(port); });
  waits_ = {};
  pending_workloop_wakes_.clear();
  enabled_ = false;
  complete_wait_ = nullptr;
  process_pending_ = 0;
  hooks_ = {};
}

int Scheduler::create(Guest& guest, const LocalState& current,
                      const ThreadStart& start, uint32_t& port) {
  port = 0;
  if (!enabled_) return d::ENOTSUP_;
  if (current.thread_port != directory_.current() ||
      !directory_.runnable(directory_.current())) return d::EINVAL_;
  if (!directory_.can_create()) return d::EAGAIN_;
  if (!start.pthread || !valid_cpu(guest, start.cpu)) return d::EFAULT_;
  api::GuestCopyRange slot;
  if (int e = memory::prepare(slot, guest, start.port_slot, sizeof(uint32_t), memory::Mode::write))
    return e;
  if (start.port_slot & 3) return d::EINVAL_;
  // Never recycle a still-live pthread or TLS identity. The running
  // thread's TSD may have changed since the preceding boundary.
  if (start.cpu.tsd && start.cpu.tsd == guest.tsd) return d::EBUSY_;
  for (auto& [name, entry] : directory_) {
    (void)name;
    if (entry.payload.pthread == start.pthread ||
        (start.cpu.tsd && start.cpu.tsd == entry.payload.cpu.tsd)) return d::EBUSY_;
  }
  const uint32_t allocated = hooks_.allocate_thread();
  if (!allocated) return d::EAGAIN_;
  Entry thread{.cpu = start.cpu, .local = {}, .pthread = start.pthread,
               .active_frames = {}};
  thread.cpu.x[1] = allocated;
  thread.local.thread_port = allocated;
  thread.local.tid = directory_.next_tid();
  thread.local.qos_priority = start.qos_priority;
  thread.local.signal_mask = current.signal_mask & ss::kSignals & ~ss::kUnblockable;
  if (int e = directory_.insert_owned(allocated, std::move(thread),
         [&] { return slot.copy_out(&allocated, sizeof(allocated)); },
         [&](uint32_t child) { hooks_.retire_thread(child); })) return e;
  drop_workloop_wakes_for_thread(allocated);
  port = allocated;
  return 0;
}

int Scheduler::create_idle(Guest& guest, const LocalState& current,
                           const ThreadStart& start, uint32_t& port) {
  port = 0;
  if (!enabled_) return d::ENOTSUP_;
  if (!directory_.can_create()) return d::EAGAIN_;
  if (!start.pthread || !valid_cpu(guest, start.cpu)) return d::EFAULT_;
  api::GuestCopyRange slot;
  if (int e = memory::prepare(slot, guest, start.port_slot, sizeof(uint32_t),
                              memory::Mode::write))
    return e;
  if (start.port_slot & 3) return d::EINVAL_;
  if (start.cpu.tsd && start.cpu.tsd == guest.tsd) return d::EBUSY_;
  for (auto& [name, entry] : directory_) {
    (void)name;
    if (entry.payload.pthread == start.pthread ||
        (start.cpu.tsd && start.cpu.tsd == entry.payload.cpu.tsd))
      return d::EBUSY_;
  }
  const uint32_t allocated = hooks_.allocate_thread();
  if (!allocated) return d::EAGAIN_;
  Entry thread{.cpu = start.cpu, .local = {}, .pthread = start.pthread,
               .active_frames = {}};
  thread.cpu.x[1] = allocated;
  thread.local.thread_port = allocated;
  thread.local.tid = directory_.next_tid();
  thread.local.qos_priority = start.qos_priority;
  thread.local.signal_mask = current.signal_mask & ss::kSignals & ~ss::kUnblockable;
  if (int e = directory_.insert_owned(allocated, std::move(thread),
         [&] { return slot.copy_out(&allocated, sizeof(allocated)); },
         [&](uint32_t child) { hooks_.retire_thread(child); }))
    return e;
  drop_workloop_wakes_for_thread(allocated);
  port = allocated;
  return 0;
}

int Scheduler::request_exit(const LocalState& local, uint32_t port) {
  if (!enabled_) return d::ENOTSUP_;
  const uint32_t current = directory_.current();
  if (current != local.thread_port || (port && port != current)) return d::EINVAL_;
  if (!directory_.request_exit(current)) return d::ESRCH_;
  drop_workloop_wakes_for_thread(current);
  return 0;
}

bool Scheduler::ignored(const SignalActions& actions, uint32_t sig) {
  return ss::ignored(actions, sig);
}

int Scheduler::send(LocalState& current, const SignalActions& actions,
                    uint32_t target, uint32_t sig) {
  if (!enabled_) return d::ENOTSUP_;
  if (current.thread_port != directory_.current() ||
      !directory_.runnable(directory_.current())) return d::EINVAL_;
  if (sig > 31) return d::EINVAL_;
  if (target) {
    auto it = directory_.find(target);
    if (it == directory_.end() || it->second.state == upstream::threads::ThreadState::exiting)
      return d::ESRCH_;
  }
  if (!sig || ignored(actions, sig)) return 0;
  // No virtual process suspend/resume semantics yet. Do not successfully
  // queue default job-control actions that cannot be honored.
  if (actions[sig].handler == 0 && ss::job_control(sig)) return d::ENOTSUP_;
  if (actions[sig].handler > 1 && !actions[sig].trampoline) return d::ENOTSUP_;
  if (!target) {
    process_pending_ |= bit(sig);
    // A process-directed signal can resume an unblocked waiter only if
    // none of the runnable virtual threads can receive it.
    bool runnable_receiver = false;
    for (const auto& [name, record] : directory_) {
      const auto mask = name == directory_.current() ? current.signal_mask
                                                    : record.payload.local.signal_mask;
      if (record.state == threads::ThreadState::runnable && !record.suspend_count &&
          !(mask & bit(sig) & ~ss::kUnblockable)) runnable_receiver = true;
    }
    if (!runnable_receiver) for (auto& [name, record] : directory_) {
      if (record.state == threads::ThreadState::parked &&
          !(record.payload.local.signal_mask & bit(sig) & ~ss::kUnblockable)) {
        directory_.cancel(directory_.identity(name));
        break;
      }
    }
  } else if (target == directory_.current()) {
    current.pending_signals |= bit(sig);
  } else {
    auto& record = directory_.at(target);
    record.payload.local.pending_signals |= bit(sig);
    if (record.state == threads::ThreadState::parked &&
        !(record.payload.local.signal_mask & bit(sig) & ~ss::kUnblockable))
      directory_.cancel(directory_.identity(target));
  }
  return 0;
}

void Scheduler::discard(LocalState& current, uint32_t sig) {
  if (!sig || sig > 31) return;
  const uint32_t keep = ~bit(sig);
  current.pending_signals &= keep;
  process_pending_ &= keep;
  for (auto& [port, entry] : directory_) {
    (void)port;
    entry.payload.local.pending_signals &= keep;
  }
}

uint32_t Scheduler::pending(const LocalState& current) const {
  return ss::pending(current.pending_signals, process_pending_);
}

Boundary Scheduler::deliver(Guest& guest, Entry& entry, LocalState& local,
                             SignalActions& actions, CpuContext& cpu, int guest_pid) {
  const uint32_t available = ss::deliverable(local.pending_signals, process_pending_, local.signal_mask);
  if (available && std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
    std::fprintf(stderr, "unrosetta2: deliver signals=%#x thread=%u port=%u\n", available,
                 static_cast<unsigned>(entry.local.tid), entry.local.thread_port);
  for (uint32_t sig = 1; sig <= 31; ++sig) {
    const uint32_t mask = bit(sig);
    if (!(available & mask)) continue;
    // One thread-directed occurrence takes priority over the coalesced
    // process-directed occurrence of the same signal.
    auto consume = [&] {
      ss::consume_one(local.pending_signals, process_pending_, sig);
    };
    if (ignored(actions, sig)) {
      consume();
      continue;
    }
    const SignalAction act = actions[sig];
    if (!act.handler) {
      if (ss::job_control(sig)) return {BoundaryKind::Error, d::ENOTSUP_, sig};
      consume();
      return {BoundaryKind::GuestSignal, 0, sig};
    }
    if (!act.trampoline) return {BoundaryKind::Error, d::ENOTSUP_, sig};
    if (!memory::instruction(guest, act.handler) || !memory::instruction(guest, act.trampoline))
      return {BoundaryKind::Error, d::EFAULT_, sig};
    if (entry.active_frames.size() == kMaxSignalDepth)
      return {BoundaryKind::Error, d::EAGAIN_, sig};

    bool use_alt = (act.flags & kOnstack) && !(local.altstack.flags & kStackDisabled) &&
                   !local.on_altstack;
    uint64_t top = cpu.sp;
    if (use_alt) {
      if (!local.altstack.sp || local.altstack.size > UINT64_MAX - local.altstack.sp)
        return {BoundaryKind::Error, d::EFAULT_, sig};
      top = local.altstack.sp + local.altstack.size;
    } else {
      if (top < kRedZone) return {BoundaryKind::Error, d::EFAULT_, sig};
      top -= kRedZone;
    }
    if (top < sizeof(Frame)) return {BoundaryKind::Error, d::EFAULT_, sig};
    const uint64_t frame_sp = (top - sizeof(Frame)) & ~uint64_t{15};
    if (use_alt || local.on_altstack) {
      if (!local.altstack.sp || local.altstack.size > UINT64_MAX - local.altstack.sp ||
          frame_sp < local.altstack.sp ||
          frame_sp + sizeof(Frame) > local.altstack.sp + local.altstack.size)
        return {BoundaryKind::Error, d::EFAULT_, sig};
    }
    if (!memory::accessible(guest, frame_sp, sizeof(Frame), Read))
      return {BoundaryKind::Error, d::EFAULT_, sig};
    api::GuestCopyRange frame_out;
    if (int e = memory::prepare(frame_out, guest, frame_sp, sizeof(Frame), memory::Mode::write))
      return {BoundaryKind::Error, e, sig};

    Frame frame{};
    frame.si.signo = static_cast<int32_t>(sig);
    // Only self-originated virtual signals are queued. No host PID, address
    // or host siginfo enters this frame. Unsupported si_code provenance is 0.
    frame.si.pid = guest_pid;
    frame.uc.onstack = local.on_altstack;
    frame.uc.mask = local.signal_mask;
    frame.uc.stack = local.altstack;
    if (local.on_altstack) frame.uc.stack.flags |= kStackOn;
    frame.uc.mcsize = sizeof(MContext);
    frame.uc.mcontext = frame_sp + offsetof(Frame, mc);
    std::copy(cpu.x.begin(), cpu.x.end(), frame.mc.thread.x);
    frame.mc.thread.sp = cpu.sp;
    frame.mc.thread.pc = cpu.pc;
    frame.mc.thread.cpsr = cpu.nzcv & 0xf0000000;
    std::memcpy(frame.mc.neon.q, cpu.q.data(), sizeof frame.mc.neon.q);
    frame.mc.neon.fpsr = cpu.fpsr;
    frame.mc.neon.fpcr = cpu.fpcr;

    Delivery delivery{};
    delivery.saved = cpu;
    delivery.ucontext = frame_sp + offsetof(Frame, uc);
    delivery.frame = frame_sp;
    delivery.mask = local.signal_mask;
    delivery.on_altstack = local.on_altstack;
    delivery.style = (act.flags & kSiginfo) ? kFlavor : kTrad;
    std::memcpy(delivery.uc.data(), &frame.uc, delivery.uc.size());
    std::memcpy(delivery.mc.data(), &frame.mc, delivery.mc.size());
    try {
      entry.active_frames.push_back(std::move(delivery));
    } catch (const std::bad_alloc&) {
      return {BoundaryKind::Error, d::ENOMEM_, sig};
    }

    if (!frame_out.copy_out(&frame, sizeof(frame))) {
      entry.active_frames.pop_back();
      return {BoundaryKind::Error, d::EFAULT_, sig};
    }
    consume();
    if (act.flags & kResethand) actions[sig] = {};
    local.signal_mask = ss::handler_mask(local.signal_mask, act, sig) & ss::kSignals;
    local.on_altstack |= use_alt;
    cpu.x[0] = act.handler;
    cpu.x[1] = entry.active_frames.back().style;
    cpu.x[2] = sig;
    cpu.x[3] = frame_sp + offsetof(Frame, si);
    cpu.x[4] = frame_sp + offsetof(Frame, uc);
    cpu.x[5] = 0;  // no signal-cookie scheme implemented; strict active-frame restore
    cpu.x[30] = cpu.pc;
    cpu.sp = frame_sp;
    cpu.pc = act.trampoline;
    cpu.nzcv &= ~0xf0000000;
    return {BoundaryKind::Resume, 0, 0, false, true};
  }
  return {};
}

int Scheduler::signal_return(Guest& guest, const LocalState& local,
                              uint64_t context, uint64_t style, uint64_t token) {
  if (!enabled_) return d::ENOTSUP_;
  if (local.thread_port != directory_.current()) return d::EINVAL_;
  auto it = directory_.find(directory_.current());
  if (it == directory_.end() || it->second.state != upstream::threads::ThreadState::runnable)
    return d::ESRCH_;
  Entry& entry = it->second.payload;
  if (entry.active_frames.empty() || entry.restoring || !context)
    return d::EINVAL_;
  const Delivery& saved = entry.active_frames.back();
  if (context != saved.ucontext || style != saved.style) return d::EINVAL_;
  if (token) return d::ENOTSUP_;
  UContext uc{};
  MContext mc{};
  const uint64_t mc_addr = saved.frame + offsetof(Frame, mc);
  if (int e = memory::read(guest, context, &uc, sizeof(uc))) return e;
  if (int e = memory::read(guest, mc_addr, &mc, sizeof(mc))) return e;
  // A plain return to the interrupted guest is supported, not signal
  // context editing, arbitrary sigreturn, or arm64e token/state signing.
  if (std::memcmp(&uc, saved.uc.data(), sizeof(uc)) ||
      std::memcmp(&mc, saved.mc.data(), sizeof(mc))) return d::ENOTSUP_;
  if (!valid_cpu(guest, saved.saved)) return d::EFAULT_;
  entry.restoring = true;
  return 0;
}

int Scheduler::change_suspend_count(uint32_t port, bool suspend) {
  auto it = directory_.find(port);
  if (it == directory_.end() || it->second.state == threads::ThreadState::exiting)
    return 4;  // KERN_INVALID_ARGUMENT
  auto& count = it->second.suspend_count;
  if (suspend) {
    if (count == UINT32_MAX) return 5;
    ++count;
  } else {
    if (!count) return 5;  // KERN_FAILURE
    --count;
  }
  return 0;
}

Boundary Scheduler::boundary(Guest& guest, LocalState& local, SignalActions& actions,
                              CpuContext& cpu, int guest_pid, bool rotate) {
  if (!enabled_) return {};
  const uint32_t previous = directory_.current();
  auto current = directory_.find(previous);
  if (current == directory_.end() || local.thread_port != previous)
    return {BoundaryKind::Error, d::EINVAL_};
  const bool leaving = current->second.state == upstream::threads::ThreadState::exiting;
  if (leaving) {
    drop_workloop_wakes_for_thread(previous);
    if (!directory_.retire_exiting(previous, [&](uint32_t port) { hooks_.retire_thread(port); }))
      return {BoundaryKind::Error, d::EINVAL_};
    if (directory_.empty()) return {BoundaryKind::GuestExit};
  } else {
    Entry& entry = current->second.payload;
    if (entry.restoring) {
      const Delivery& saved = entry.active_frames.back();
      cpu = saved.saved;
      local.signal_mask = saved.mask;
      local.on_altstack = saved.on_altstack;
      entry.active_frames.pop_back();
      entry.restoring = false;
    }
    entry.cpu = cpu;
    entry.local = local;
  }
  poll_waits(guest);
  if (leaving || rotate || current->second.suspend_count) directory_.select_after(previous);
  return resume_selected(guest, local, actions, cpu, guest_pid, previous);
}

bool Scheduler::rebind_main_thread(Guest& guest, LocalState& local, const CpuContext& cpu,
                                   uint32_t new_port, uint64_t new_tid) {
  if (!enabled_ || !new_port || !new_tid) return false;
  // Drop inherited records without retiring rights: they belong to the
  // parent's task, not the freshly created child task.
  directory_.clear([](uint32_t) {});
  waits_ = {};
  pending_workloop_wakes_.clear();
  Entry entry{};
  entry.cpu = cpu;
  entry.local = local;
  entry.local.thread_port = new_port;
  entry.local.tid = new_tid;
  if (!directory_.start(new_port, new_tid, std::move(entry))) return false;
  local.thread_port = new_port;
  local.tid = new_tid;
  poll_waits(guest);
  return true;
}

// Only a completed workqueue upcall can donate its pthread and stack.
// An ordinary indefinite park (e.g. sigsuspend) retains its continuation.
uint32_t Scheduler::idle_worker(uint64_t& pthread) const {
  for (const auto& [port, record] : directory_) {
    if (record.payload.reusable_worker && !record.suspend_count &&
        record.state == upstream::threads::ThreadState::parked) {
      pthread = record.payload.pthread;
      return port;
    }
  }
  return 0;
}

int Scheduler::restart_worker(Guest& guest, uint32_t port, const ThreadStart& start) {
  auto it = directory_.find(port);
  if (it == directory_.end()) return d::ESRCH_;
  auto& record = it->second;
  auto& entry = record.payload;
  if (!entry.reusable_worker || record.suspend_count ||
      record.state != upstream::threads::ThreadState::parked ||
      record.pending_wait || record.completion || entry.deferred || !entry.pthread ||
      entry.pthread != start.pthread || entry.cpu.tsd != start.cpu.tsd ||
      !valid_cpu(guest, start.cpu)) return d::EINVAL_;
  if (int e = memory::write(guest, start.port_slot, &port, sizeof port)) return e;
  entry.cpu = start.cpu;
  entry.cpu.x[1] = port;
  entry.local.qos_priority = start.qos_priority;
  entry.reusable_worker = false;
  record.state = upstream::threads::ThreadState::runnable;
  return 0;
}

Boundary Scheduler::park_indefinite(Guest& guest, LocalState& local,
                                    SignalActions& actions, CpuContext& cpu,
                                    int guest_pid, bool worker) {
  if (!enabled_) return {BoundaryKind::Error, d::ENOTSUP_};
  const uint32_t previous = directory_.current();
  if (local.thread_port != previous || !directory_.runnable(previous))
    return {BoundaryKind::Error, d::EINVAL_};
  auto& entry = directory_.at(previous).payload;
  if (entry.deferred) return {BoundaryKind::Error, d::EINVAL_};
  entry.cpu = cpu;
  entry.local = local;
  if (!directory_.park_indefinitely(directory_.identity(previous)))
    return {BoundaryKind::Error, d::EINVAL_};
  entry.reusable_worker = worker && entry.pthread && entry.active_frames.empty();
  directory_.select_after(previous);
  return resume_selected(guest, local, actions, cpu, guest_pid, previous);
}

void Scheduler::trace_parked(Guest& guest, int pid) const {
  for (const auto& [port, record] : directory_) {
    if (record.state != threads::ThreadState::parked || record.payload.reusable_worker)
      continue;
    const auto& cpu = record.payload.cpu;
    char line[512];
    int n = std::snprintf(line, sizeof line,
        "parked pid=%d port=%#x trap=%ld domain=%u addr=%#lx pc=%#lx lr=%#lx",
        pid, port, static_cast<int64_t>(cpu.x[16]),
        record.pending_wait ? record.pending_wait->address.domain : 0,
        record.pending_wait ? record.pending_wait->address.address : 0, cpu.pc, cpu.x[30]);
    uint64_t fp = cpu.x[29];
    for (int i = 0; fp && i < 14 && n > 0 && n < 480; ++i) {
      uint64_t frame[2];
      if (memory::read(guest, fp, frame, sizeof frame)) break;
      n += std::snprintf(line + n, sizeof line - n, " %#lx", frame[1]);
      if (frame[0] <= fp) break;
      fp = frame[0];
    }
    std::fprintf(stderr, "%s\n", line);
  }
}

bool Scheduler::park_wait(uint32_t port, Entry& entry, const DeferredWait& wait) {
  const auto deadline = wait.deadline ? std::optional<uint64_t>(wait.deadline) : std::nullopt;
  if (!directory_.park_current(directory_.identity(port),
                               directory_.key_from_validated_address(wait.address), deadline))
    return false;
  entry.deferred = wait;
  if (private_word_domain(wait.address.domain)) waits_.private_words = true;
  if (wait.address.domain == kOrdinaryQueueDomain) waits_.ordinary_queues = true;
  if (wait.deadline && (!waits_.deadline_floor || wait.deadline < waits_.deadline_floor))
    waits_.deadline_floor = wait.deadline;
  return true;
}

void Scheduler::expire_waits() {
  if (!waits_.deadline_floor) return;
  const uint64_t now = counter_ticks();
  if (now < waits_.deadline_floor) return;
  directory_.expire(now);
  waits_.deadline_floor = directory_.next_deadline().value_or(0);
}

void Scheduler::poll_waits(Guest& guest) {
  if (!deferred_waits_enabled()) return;
  if (waits_.private_words) {
    waits_.private_words = false;
    directory_.cancel_invalidated([&](const threads::WaitAddress& address) {
      if (address.domain == kSemaphoreDomain || address.domain == kWorkloopSyncDomain ||
          address.domain == kOrdinaryQueueDomain || address.domain == kSleepDomain ||
          address.domain == kMachWaitUntilDomain) return true;
      if (!private_word_domain(address.domain) ||
          guest.wait_identity(address.address, sizeof(uint32_t), Read) != address.mapping_epoch)
        return false;
      waits_.private_words = true;
      return true;
    });
  }
  expire_waits();
  if (!waits_.ordinary_queues) return;
  waits_.ordinary_queues = false;
  for (auto& [port, record] : directory_) {
    if (record.state != threads::ThreadState::parked || !record.pending_wait ||
        record.pending_wait->address.domain != kOrdinaryQueueDomain ||
        !record.payload.deferred) continue;
    waits_.ordinary_queues = true;
    const auto& pending = *record.payload.deferred;
    auto& poll = *pending.ordinary_poll;
    if (auto result = poll.poll(guest)) {
      poll.result = *result;
      directory_.wake(directory_.key_from_validated_address(pending.address),
                      1, directory_.identity(port));
    }
  }
}

size_t Scheduler::wake_private(Guest& guest, threads::WaitAddress address,
                               size_t count, uint32_t target) {
  if (!deferred_waits_enabled()) return 0;
  poll_waits(guest);
  if (!private_word_domain(address.domain) || !address.mapping_epoch ||
      guest.wait_identity(address.address, sizeof(uint32_t), Read) != address.mapping_epoch)
    return 0;
  const auto key = directory_.key_from_validated_address(address);
  return target ? directory_.wake(key, count, directory_.identity(target))
                : directory_.wake(key, count);
}

Boundary Scheduler::park_boundary(Guest& guest, LocalState& local, SignalActions& actions,
                                  CpuContext& cpu, int guest_pid, const DeferredWait& wait) {
  if (!deferred_waits_enabled()) return {BoundaryKind::Error, d::ENOTSUP_};
  const uint32_t previous = directory_.current();
  if (local.thread_port != previous || !directory_.runnable(previous))
    return {BoundaryKind::Error, d::EINVAL_};
  auto& entry = directory_.at(previous).payload;
  if (entry.deferred) return {BoundaryKind::Error, d::EINVAL_};

  if (wait.address.domain == kOrdinaryQueueDomain) {
    if (!wait.ordinary_poll || !wait.ordinary_poll->poll || wait.ordinary_poll->result ||
        wait.address.address != previous || wait.address.mapping_epoch != local.tid ||
        !local.tid) return {BoundaryKind::Error, d::EINVAL_};
    if (ss::deliverable(local.pending_signals, process_pending_, local.signal_mask)) {
      if (!complete_wait_(cpu, {d::EINTR_, 0})) return {BoundaryKind::Error, d::EINVAL_};
      return boundary(guest, local, actions, cpu, guest_pid, true);
    }
    entry.cpu = cpu;
    entry.local = local;
    if (!park_wait(previous, entry, wait)) return {BoundaryKind::Error, d::EINVAL_};
    poll_waits(guest);
    directory_.select_after(previous);
    return resume_selected(guest, local, actions, cpu, guest_pid, previous);
  }

  // Semaphore, workloop and sleep waits use process-local keys, never guest
  // pointers. A zero deadline means indefinite for the first two. Absolute
  // Mach waits and relative BSD sleeps have different return conventions.
  const bool mach_sleep = wait.address.domain == kMachWaitUntilDomain;
  const bool sleep = mach_sleep || wait.address.domain == kSleepDomain;
  if (wait.address.domain == kSemaphoreDomain || wait.address.domain == kWorkloopSyncDomain ||
      sleep) {
    if (!wait.address.address || !wait.address.mapping_epoch ||
        ((wait.address.domain == kSemaphoreDomain || sleep) &&
         wait.address.mapping_epoch != 1) ||
        (sleep && !wait.deadline) || (mach_sleep && wait.address.address != previous))
      return {BoundaryKind::Error, d::EINVAL_};
    if (mach_sleep && ss::deliverable(local.pending_signals, process_pending_, local.signal_mask)) {
      cpu.x[0] = 14;  // KERN_ABORTED before parking
      return boundary(guest, local, actions, cpu, guest_pid, true);
    }
    // A SYNC_WAKE already received for this (workloop, thread) is retained
    // in the knote's sticky woken bit upstream. Consume it and keep the
    // caller runnable rather than parking until a wake that cannot be replayed.
    if (wait.address.domain == kWorkloopSyncDomain &&
        take_pending_workloop_wake(wait.address))
      return boundary(guest, local, actions, cpu, guest_pid, true);
    entry.cpu = cpu;
    entry.local = local;
    if (!park_wait(previous, entry, wait)) return {BoundaryKind::Error, d::EINVAL_};
    poll_waits(guest);
    directory_.select_after(previous);
    return resume_selected(guest, local, actions, cpu, guest_pid, previous);
  }
  auto finish_now = [&](int error) {
    if (!complete_wait_(cpu, threads::ulock_result(wait.completion.op, error)))
      return Boundary{BoundaryKind::Error, d::EINVAL_};
    return boundary(guest, local, actions, cpu, guest_pid, true);
  };
  // Do not trust a stale or fabricated continuation from an adapter.
  const uint32_t wait_type = wait.completion.op & 0xffu;
  if (!private_word_domain(wait_type) ||
      wait.address.domain != wait_type || !wait.address.address ||
      ((wait.address.address & 3) && wait_type != kMutexDomain) || !wait.address.mapping_epoch)
    return finish_now(d::EINVAL_);
  if (guest.wait_identity(wait.address.address, sizeof(uint32_t), Read) !=
      wait.address.mapping_epoch) return finish_now(d::EFAULT_);
  poll_waits(guest);
  const uint64_t now = counter_ticks();
  if (wait.deadline && wait.deadline <= now) return finish_now(d::ETIMEDOUT_);
  if (ss::deliverable(local.pending_signals, process_pending_, local.signal_mask))
    return finish_now(d::EINTR_);

  entry.cpu = cpu;
  entry.local = local;
  if (!park_wait(previous, entry, wait)) return finish_now(d::EINVAL_);
  directory_.select_after(previous);
  return resume_selected(guest, local, actions, cpu, guest_pid, previous);
}

Boundary Scheduler::resume_idle(Guest& guest, LocalState& local, SignalActions& actions,
                                CpuContext& cpu, int guest_pid) {
  if (!deferred_waits_enabled() || directory_.current() || directory_.empty())
    return {BoundaryKind::Error, d::EINVAL_};
  poll_waits(guest);
  directory_.select_after(0);
  return resume_selected(guest, local, actions, cpu, guest_pid, 0);
}

Boundary Scheduler::resume_selected(Guest& guest, LocalState& local, SignalActions& actions,
                                    CpuContext& cpu, int guest_pid, uint32_t previous) {
  const uint32_t port = directory_.current();
  if (!port) {
    if (directory_.empty()) return {BoundaryKind::GuestExit};
    // Parked threads with or without a deadline leave no runnable CPU. The
    // caller idles until an external event or timer resumes one.
    return {BoundaryKind::Idle};
  }
  Entry& next = directory_.at(port).payload;
  cpu = next.cpu;
  local = next.local;
  if (!valid_cpu(guest, cpu)) return {BoundaryKind::Error, d::EFAULT_};
  // The selected entry already holds this exact context. Only a wait
  // completion or signal delivery can change it before guest execution.
  if (!next.deferred &&
      !ss::deliverable(local.pending_signals, process_pending_, local.signal_mask))
    return {BoundaryKind::Resume, 0, 0, previous != port};
  if (next.deferred) {
    auto completion = directory_.take_completion(directory_.identity(port));
    if (!completion || !complete_wait_)
      return {BoundaryKind::Error, d::EINVAL_};
    // A waiter can become runnable and then lose its original mapping
    // before its CPU context is selected. Fail closed even after wake.
    const auto& address = next.deferred->address;
    if (address.domain == kOrdinaryQueueDomain) {
      threads::UlockResult result{};
      if (*completion == threads::WaitCompletion::woken) {
        if (!next.deferred->ordinary_poll || !next.deferred->ordinary_poll->result)
          return {BoundaryKind::Error, d::EINVAL_};
        result = *next.deferred->ordinary_poll->result;
      } else if (*completion == threads::WaitCompletion::cancelled) {
        result.err = d::EINTR_;
      } else if (*completion == threads::WaitCompletion::invalidated) {
        result.err = d::EFAULT_;
      } else if (*completion == threads::WaitCompletion::timed_out &&
                 next.deferred->ordinary_poll &&
                 next.deferred->ordinary_poll) {
        auto& poll = *next.deferred->ordinary_poll;
        if (poll.on_timeout) result = poll.on_timeout(guest);
        else result.v0 = poll.timeout_result;
      }
      // A normal queue deadline returns zero events, never ETIMEDOUT.
      if (!complete_wait_(cpu, result)) return {BoundaryKind::Error, d::EINVAL_};
    } else if (address.domain == kWorkloopSyncDomain) {
      // The saved BSD frame already contains the completed changelist result.
      if (*completion != threads::WaitCompletion::woken)
        return {BoundaryKind::Error, d::EINVAL_};
    } else if (address.domain == kSemaphoreDomain) {
      cpu.x[0] = *completion == threads::WaitCompletion::woken ? 0 :
                 *completion == threads::WaitCompletion::timed_out ? 49 : 14;
    } else if (address.domain == kMachWaitUntilDomain) {
      // No BSD carry or x1 writeback. A cancelled wait is KERN_ABORTED.
      cpu.x[0] = *completion == threads::WaitCompletion::timed_out ? 0 : 14;
    } else if (address.domain == kSleepDomain) {
      const int err = *completion == threads::WaitCompletion::timed_out ? d::ETIMEDOUT_ :
                      *completion == threads::WaitCompletion::cancelled ? d::EINTR_ :
                      *completion == threads::WaitCompletion::invalidated ? d::EFAULT_ :
                      d::ETIMEDOUT_;
      if (!complete_wait_(cpu, {err, 0})) return {BoundaryKind::Error, d::EINVAL_};
    } else {
      if (guest.wait_identity(address.address, sizeof(uint32_t), Read) != address.mapping_epoch)
        completion = threads::WaitCompletion::invalidated;
      auto result = next.deferred->completion.finish(*completion);
      // libpthread settles the condvar S sequence itself on EINTR.
      if (address.domain == kCondDomain && *completion == threads::WaitCompletion::woken)
        result.err = d::EINTR_;
      // Like ikernel do_ulock_wait, report remaining private unfair-lock
      // waiters so the new owner preserves the contended bit on acquisition.
      if (address.domain == 2 && *completion == threads::WaitCompletion::woken) {
        for (const auto& entry : directory_) {
          const auto& pending = entry.second.pending_wait;
          if (pending && pending->address == address) ++result.v0;
        }
      }
      if (std::getenv("UNROSETTA2_TRACE_SYSCALLS") || std::getenv("UNROSETTA2_TRACE_WAITS"))
        std::fprintf(stderr, "ulock resume pid=%d port=%#x op=%#x addr=%#lx deadline=%lu err=%d v0=%#lx\n",
                     guest_pid, port, next.deferred->completion.op, address.address,
                     next.deferred->deadline, result.err, result.v0);
      if (!complete_wait_(cpu, result))
        return {BoundaryKind::Error, d::EINVAL_};
    }
    next.deferred.reset();
  }
  Boundary result = deliver(guest, next, local, actions, cpu, guest_pid);
  result.switched = previous != port;
  next.cpu = cpu;
  next.local = local;
  return result;
}

}  // namespace cider::unrosetta2::thread
