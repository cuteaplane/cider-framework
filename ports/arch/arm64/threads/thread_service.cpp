// SPDX-License-Identifier: GPL-3.0-or-later
#include "thread_service.h"
#include "upstream/signal/translated_thread.h"
#include "thread_guest_access.h"
#include "upstream/threads/pthread_start_abi.h"
#include "upstream/threads/ulock_completion_abi.h"
#include "darwin.h"
#include "gen/trap_names.inc"
#include "ipc.h"
#include "kevent.h"
#include "qos_nice.h"
#include "signals.h"
#include "kevent_guest_scope.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <limits>
#include <memory>
#include <mutex>
#include <time.h>
#include <unordered_map>

namespace cider::unrosetta2::thread {
namespace {
namespace d = idroid::darwin;
namespace q = idroid::qos_nice;
using namespace idroid::gen;

namespace ss = upstream::signal_state;
// FINEPRIO | BSDTHREADCTL | SETSELF | QOS_MAINTENANCE | DISPATCHFUNC |
// KEVENT | WORKLOOP | QOS_DEFAULT. libdispatch only installs
// __libdispatch_workloopfunction in pthread_workqueue_setup when WORKLOOP is
// advertised; our kevent_id worker bridge invokes that callback.
constexpr uint64_t kDefaultFeatures = 0x400000df;
constexpr uint64_t kSecond = 1'000'000'000;
constexpr uint64_t kLongestWait = kSecond;  // no scheduler to resume longer waits
constexpr uint32_t kSequence = ~0xffu;
constexpr uint32_t kNoErrno = upstream::threads::kUlockNoErrno;
constexpr uint32_t kDeadline = 0x02000000;

Result fail(int err) { return {.err = err}; }

std::unordered_map<uint64_t, std::unique_ptr<uint64_t>> g_workloop_mirrors;
void sync_workloop_mirrors_impl(Guest& guest) {
  for (auto& [guest_addr, host_word] : g_workloop_mirrors) {
    uint64_t value = 0;
    if (memory::read(guest, guest_addr, &value, sizeof value) == 0) *host_word = value;
  }
}
uint64_t* mirror_workloop_word_impl(Guest& guest, uint64_t guest_addr) {
  auto it = g_workloop_mirrors.find(guest_addr);
  if (it == g_workloop_mirrors.end()) {
    auto word = std::make_unique<uint64_t>(0);
    it = g_workloop_mirrors.emplace(guest_addr, std::move(word)).first;
  }
  uint64_t value = 0;
  if (memory::read(guest, guest_addr, &value, sizeof value) != 0) return nullptr;
  *it->second = value;
  return it->second.get();
}

template<class T> T read_field(const uint8_t* data, size_t offset) {
  T out{};
  std::memcpy(&out, data + offset, sizeof(T));
  return out;
}
template<class T> void write_field(uint8_t* data, size_t offset, T value) {
  std::memcpy(data + offset, &value, sizeof(T));
}

Result register_thread(Guest& guest, State& s, const uint64_t* a) {
  if (s.registered || a[2] > 64 * 1024) return fail(d::EINVAL_);
  if ((a[0] && !memory::instruction(guest, a[0])) ||
      (a[1] && !memory::instruction(guest, a[1]))) return fail(d::EFAULT_);
  if (!a[0]) return fail(d::EINVAL_);
  // Public libpthread _pthread_registration_data is packed (56 bytes in the
  // current ABI, 52 before the quantum-expiry field). Only copy its known
  // prefix; never write an unknown extension or beyond the caller's buffer.
  constexpr size_t kRegistrationSize = 56;
  std::array<uint8_t, kRegistrationSize> data{};
  uint32_t tsd = 0, mach_self = 0;
  uint64_t dispatch_off = a[5];
  size_t consumed = 0;
  if (a[3]) {
    if (a[4] < sizeof(uint64_t) || a[4] > 4096) return fail(d::EINVAL_);
    consumed = std::min<uint64_t>(a[4], data.size());
    if (!memory::accessible(guest, a[3], a[4], Read | Write)) return fail(d::EFAULT_);
    if (int e = memory::read(guest, a[3], data.data(), consumed)) return fail(e);
    if (read_field<uint64_t>(data.data(), 0) != a[4]) return fail(d::EINVAL_);
    if (consumed >= 16) dispatch_off = read_field<uint64_t>(data.data(), 8);
    if (consumed >= 28) tsd = read_field<uint32_t>(data.data(), 24);
    if (consumed >= 36) mach_self = read_field<uint32_t>(data.data(), 32);
    // Accept the kernel-consumed ABI prefix, not invented extension fields.
    write_field<uint64_t>(data.data(), 0, consumed);
    if (consumed >= 24) write_field<uint64_t>(data.data(), 16, s.qos_priority);
    if (consumed >= 44) write_field<uint64_t>(data.data(), 36, 0); // no secondary stack hint
    if (consumed >= 48) write_field<uint32_t>(data.data(), 44, 0x100); // ulock, first-fit
  }
  const uint32_t pthread_size = static_cast<uint32_t>(a[2]);
  const bool has_tsd = pthread_size >= 8 && tsd <= pthread_size - 8 && !(tsd & 7);
  const bool has_mach_self = has_tsd && mach_self <= pthread_size - tsd - 8 &&
      !(mach_self & 3);
  if (pthread_size < 8 || tsd > pthread_size - 8) tsd = 0;
  const uint64_t max_offset = pthread_size >= tsd + 8 ? pthread_size - tsd - 8 : 0;
  if (dispatch_off > max_offset) dispatch_off = 0;
  if (mach_self > max_offset) mach_self = 0;
  if (consumed) {
    if (int e = memory::write(guest, a[3], data.data(), consumed)) return fail(e);
  }
  s.thread_self = a[0];
  s.wqthread = a[1];
  s.pthread_size = pthread_size;
  s.tsd_offset = tsd;
  s.mach_thread_self_offset = mach_self;
  s.dispatchqueue_offset = dispatch_off;
  s.bsdthread_register_flags = kDefaultFeatures;
  s.registered = true;
  s.has_thread_offsets = consumed >= 36 && has_mach_self;
  return {.v0 = s.bsdthread_register_flags};
}

// XNU workqueue upcall flags and layout (bsd/pthread/workqueue_syscalls.h).
constexpr uint32_t kWqFlagPrioQos = 0x00004000;
constexpr uint32_t kWqFlagOvercommit = 0x00010000;
constexpr uint32_t kWqFlagReuse = 0x00020000;
constexpr uint32_t kWqFlagNewsPI = 0x00040000;
constexpr uint32_t kWqFlagTsdBaseSet = 0x00200000;
constexpr uint32_t kWqFlagCooperative = 0x01000000;
constexpr uint64_t kWqStackSize = 512 * 1024;
constexpr uint64_t kWqPthreadOffset = 12 * 1024;
constexpr uint64_t kWqGuardPage = 4096;

Result spawn_workq_thread(Guest& guest, State& s, uint64_t priority) {
  if (!s.scheduler.enabled() || !s.registered || !s.has_thread_offsets) return fail(d::EINVAL_);
  if (!s.wqthread || !memory::instruction(guest, s.wqthread) || !s.pthread_size ||
      !s.mach_thread_self_offset || s.mach_thread_self_offset > s.pthread_size - 4)
    return fail(d::EINVAL_);
  uint64_t self = 0;
  uint32_t port = s.scheduler.idle_worker(self);
  if (!port) {
    const uint64_t map_size = kWqStackSize + kWqGuardPage + kWqPthreadOffset + s.pthread_size;
    uint64_t base = 0;
    if (guest.map_anonymous(0, map_size, Read | Write, false, &base) != 0)
      return fail(d::ENOMEM_);
    self = base + kWqStackSize + kWqGuardPage + kWqPthreadOffset;
  }
  const uint64_t stacklow = self - kWqPthreadOffset - kWqStackSize;
  const uint64_t tsd = self + s.tsd_offset;
  const uint64_t port_slot = tsd + s.mach_thread_self_offset;
  if (!memory::accessible(guest, tsd, s.pthread_size - s.tsd_offset, Read | Write) ||
      !memory::accessible(guest, port_slot, sizeof(uint32_t), Read | Write))
    return fail(d::EFAULT_);
  const uint32_t pp = static_cast<uint32_t>(priority);
  const uint32_t qos_bits = (pp >> 8) & 0x3fff;
  const uint32_t qos = qos_bits ? static_cast<uint32_t>(__builtin_ctz(qos_bits)) + 1 : 4;
  uint32_t flags = kWqFlagNewsPI | kWqFlagPrioQos | (qos & 0xfff) | kWqFlagTsdBaseSet;
  if (pp & 0x80000000u) flags |= kWqFlagOvercommit;
  if (pp & 0x08000000u) flags |= kWqFlagCooperative;
  ThreadStart start{};
  start.cpu.pc = s.wqthread;
  start.cpu.sp = self & ~uint64_t{15};
  start.cpu.x[0] = self;
  start.cpu.x[1] = 0;  // scheduler fills the allocated thread port
  start.cpu.x[2] = stacklow;
  start.cpu.x[3] = 0;
  start.cpu.x[4] = flags | (port ? kWqFlagReuse : 0);
  start.cpu.x[5] = 0;
  start.cpu.tsd = tsd;
  start.cpu.tpidr_el0 = 0;  // guest CPU number / cluster id (single vCPU)
  start.cpu.tpidrro_el0 = tsd;
  start.cpu.x[18] = tsd;
  start.pthread = self;
  start.port_slot = port_slot;
  start.qos_priority = static_cast<uint32_t>(priority);
  if (int e = port ? s.scheduler.restart_worker(guest, port, start)
                   : s.scheduler.create(guest, s, start, port)) return fail(e);
  s.workqueue_threads.insert(port);
  s.bound_workqueue_threads.insert(port);
  return {};
}

Result spawn_workloop_worker_impl(Guest& guest, State& s, uint64_t id, uint64_t qos,
                                  const uint8_t* events, size_t nevents,
                                  const uint8_t* host_data, size_t data_size,
                                  size_t data_left, bool from_idle,
                                  uint64_t service_token, bool workloop,
                                  bool manager) {
  constexpr uint64_t kWqEventListLen = 16;
  constexpr uint64_t kWqEventSize = 72;
  constexpr uint64_t kWqDataSize = 32 * 1024;
  if (!s.scheduler.enabled() || !s.registered || !s.has_thread_offsets ||
      !s.wqthread || !memory::instruction(guest, s.wqthread) || !s.pthread_size ||
      !s.mach_thread_self_offset || s.mach_thread_self_offset > s.pthread_size - 4)
    return fail(d::EINVAL_);
  if (!events || !nevents || nevents > kWqEventListLen || !host_data ||
      data_size != kWqDataSize || data_left > data_size)
    return fail(d::EINVAL_);
  uint64_t self = 0;
  uint32_t port = s.scheduler.idle_worker(self);
  if (!port) {
    const uint64_t map_size = kWqStackSize + kWqGuardPage + kWqPthreadOffset + s.pthread_size;
    uint64_t base = 0;
    if (guest.map_anonymous(0, map_size, Read | Write, false, &base) != 0)
      return fail(d::ENOMEM_);
    self = base + kWqStackSize + kWqGuardPage + kWqPthreadOffset;
  }
  const uint64_t stacklow = self - kWqPthreadOffset - kWqStackSize;
  const uint64_t list = self - kWqEventListLen * kWqEventSize;
  // WSM keeps the workloop data buffer 16 bytes below the event list, while
  // an ordinary KEVENT worker has no workloop-id slot and no 16-byte gap.
  const uint64_t data = workloop ? (list - kWqDataSize - 16)
                                 : (list - kWqDataSize);
  const uint64_t tsd = self + s.tsd_offset;
  const uint64_t port_slot = tsd + s.mach_thread_self_offset;
  if (!memory::accessible(guest, tsd, s.pthread_size - s.tsd_offset, Read | Write) ||
      !memory::accessible(guest, port_slot, sizeof(uint32_t), Read | Write))
    return fail(d::EFAULT_);
  std::vector<uint8_t> ev(static_cast<size_t>(nevents) * kWqEventSize);
  std::memcpy(ev.data(), events, ev.size());
  const uint64_t host_lo = reinterpret_cast<uint64_t>(host_data);
  const uint64_t host_hi = host_lo + data_size;
  for (size_t i = 0; i < nevents; ++i) {
    uint8_t* slot = ev.data() + i * kWqEventSize;
    for (size_t e = 0; e < 4; ++e) {
      uint64_t value = 0;
      std::memcpy(&value, slot + 40 + e * 8, 8);
      if (value >= host_lo && value < host_hi) {
        value = data + (value - host_lo);
        std::memcpy(slot + 40 + e * 8, &value, 8);
      }
    }
  }
  if (int e = memory::write(guest, list, ev.data(), ev.size())) return fail(e);
  if (int e = memory::write(guest, list - 8, &id, sizeof id)) return fail(e);
  const size_t used = data_size - data_left;
  if (used) {
    if (int e = memory::write(guest, data + (data_size - used),
                              host_data + (data_size - used), used))
      return fail(e);
  }
  const uint32_t q = static_cast<uint32_t>((qos >> 8) & 0x3fff);
  const uint32_t qos_class = q ? static_cast<uint32_t>(__builtin_ctz(q)) + 1 : 4;
  uint32_t flags = kWqFlagNewsPI | kWqFlagTsdBaseSet |
                   0x00080000 /*WQ_FLAG_THREAD_KEVENT*/;
  if (workloop) {
    flags |= kWqFlagPrioQos | (qos_class & 0xfff) |
             0x00400000 /*WQ_FLAG_THREAD_WORKLOOP*/;
  } else if (manager) {
    flags |= 0x00100000 /*WQ_FLAG_THREAD_EVENT_MANAGER*/;
  } else {
    flags |= kWqFlagPrioQos | (qos_class & 0xfff);
  }
  if (qos & 0x80000000ull) flags |= kWqFlagOvercommit;
  if (qos & 0x08000000ull) flags |= kWqFlagCooperative;
  ThreadStart start{};
  start.cpu.pc = s.wqthread;
  // WSM worker_context: sp is the bottom of the 32 KiB data buffer; the
  // stack grows downward below it and must not overlap event data.
  start.cpu.sp = workloop ? (data & ~uint64_t{15})
                          : ((data + data_left) & ~uint64_t{15});
  start.cpu.x[0] = self;
  start.cpu.x[1] = 0;
  start.cpu.x[2] = stacklow;
  start.cpu.x[3] = list;
  start.cpu.x[4] = flags | (port ? kWqFlagReuse : 0);
  start.cpu.x[5] = nevents;
  start.cpu.tsd = tsd;
  start.cpu.tpidr_el0 = 0;  // guest CPU number / cluster id (single vCPU)
  start.cpu.tpidrro_el0 = tsd;
  start.cpu.x[18] = tsd;
  start.pthread = self;
  start.port_slot = port_slot;
  // WSM dispatch_workq_event: a workloop request with no QoS still carries
  // the workqueue default priority 0x800 (QOS_CLASS_DEFAULT).
  start.qos_priority = manager ? 0x02000000u : (qos ? static_cast<uint32_t>(qos) : 0x800u);
  const bool reuse = port != 0;
  const int create_err = reuse ? s.scheduler.restart_worker(guest, port, start) : from_idle
      ? s.scheduler.create_idle(guest, s, start, port)
      : s.scheduler.create(guest, s, start, port);
  if (create_err) return fail(create_err);
  s.workqueue_threads.insert(port);
  if (workloop && id) {
    if (service_token)
      idroid::kevent::workloop_rebind_thread(
          id, static_cast<uint32_t>(service_token), port);
    s.workloop_threads[port] = {id, qos};
  } else if (!workloop) {
    // Legacy kevent workqueue workers start bound to their thread request.
    s.bound_workqueue_threads.insert(port);
  }
  if (std::getenv("UNROSETTA2_TRACE_SYSCALLS") || std::getenv("UNROSETTA2_TRACE_WORKLOOP"))
    std::fprintf(stderr, "unrosetta2: %s workloop worker port=%#x id=%#llx qos=%#llx pc=%#llx\n",
                 reuse ? "reused" : "spawned", port, static_cast<unsigned long long>(id),
                 static_cast<unsigned long long>(qos),
                 static_cast<unsigned long long>(s.wqthread));
  return {};
}

Result create_thread(Guest& guest, State& s, const uint64_t* a) {
  if (!s.scheduler.enabled()) return fail(d::ENOTSUP_);
  if (!s.registered || !s.has_thread_offsets) return fail(d::EINVAL_);
  namespace ps = upstream::pthread_start;
  const ps::Flags start_flags{static_cast<uint32_t>(a[4])};
  if (!ps::fits_32(a[4]) || !start_flags.custom()) return fail(d::EINVAL_);
  const uint32_t flags = start_flags.raw;
  // SETSCHED encodes policy/priority instead of a QoS class. As in
  // kernel/threads.cpp, preserve the upcall flags and use default QoS.
  // Never apply a guest realtime policy to the Linux execution thread.
  if (!start_flags.within(ps::kCustom | q::kPthreadStartSetSched |
                          q::kPthreadStartQosClass | q::kPthreadStartQosMask))
    return fail(d::ENOTSUP_);
  uint32_t priority = 0x8ff;
  if (flags & q::kPthreadStartSetSched) {
    if (flags & q::kPthreadStartQosClass) return fail(d::EINVAL_);
  } else if (flags & q::kPthreadStartQosClass) {
    priority = flags & q::kPthreadStartQosMask;
    const auto decoded = q::decode_pthread_priority(priority);
    const uint32_t qos = (priority & q::kPrioValidQosClassMask) >> q::kPrioQosClassShift;
    if (!qos || (qos & (qos - 1)) || !decoded.relpri_valid ||
        decoded.has_override_bits ||
        (priority & ~(q::kPrioValidQosClassMask | q::kPrioRelpriMask)))
      return fail(d::EINVAL_);
  } else if (flags & q::kPthreadStartQosMask) {
    return fail(d::ENOTSUP_);
  }
  if (!memory::instruction(guest, s.thread_self) || !memory::instruction(guest, a[0]) ||
      !a[2] || (a[2] & 15) || !a[3] || (a[3] & 7) ||
      !memory::accessible(guest, a[3], s.pthread_size, Read | Write)) return fail(d::EFAULT_);
  ThreadStart start{};
  start.cpu.pc = s.thread_self;
  start.cpu.sp = a[2];
  start.cpu.tsd = a[3] + s.tsd_offset;
  start.cpu.tpidr_el0 = 0;  // guest CPU number / cluster id (single vCPU)
  start.cpu.tpidrro_el0 = start.cpu.tsd;
  start.cpu.x[18] = start.cpu.tsd;
  const auto entry = ps::arguments(a[3], 0, a[0], a[1], a[2], start_flags);
  std::copy(entry.begin(), entry.end(), start.cpu.x.begin());
  start.pthread = a[3];
  start.port_slot = start.cpu.tsd + s.mach_thread_self_offset;
  start.qos_priority = priority;
  uint32_t port = 0;
  const int err = s.scheduler.create(guest, s, start, port);
  return err ? fail(err) : Result{.v0 = a[3]};
}

Result terminate_thread(State& s, const uint64_t* a) {
  if (!s.scheduler.enabled()) return fail(d::ENOTSUP_);
  if (a[2] > UINT32_MAX) return fail(d::EINVAL_);
  // The caller is exiting. Stack unmapping and semaphore handoff are
  // intentionally not performed by the cooperative scheduler; the thread's
  // guest stack is reclaimed with the process/exec image. request_exit(0)
  // always targets the calling thread, which is XNU's bsdthread_terminate.
  const int err = s.scheduler.request_exit(s, 0);
  return err ? fail(err) : Result{};
}

// Use the selected virtual thread's generation-tagged key. The host CPU
// services multiple pthreads and a port name alone can be recycled.
bool set_voucher(const Guest& guest, const State& s, uint32_t name) {
  const auto* host = guest.thread;
  if (!host || !s.thread_port || host->thread_port != s.thread_port) return false;
  const auto key = __atomic_load_n(&host->thread_port_key, __ATOMIC_ACQUIRE);
  return key && idroid::ipc::thread_set_voucher_by_key(key, name) == 0;
}

Result thread_ctl(const Guest& guest, State& s, const uint64_t* a) {
  constexpr uint64_t kWqKeventUnbindFlag = 0x10;
  switch (a[0]) {
    case q::kCtlQosMaxParallelism:
      if (a[3] != 0 || a[1] >= q::kQosLast) return fail(d::EINVAL_);
      if (a[2]) return fail(d::ENOTSUP_);
      return {.v0 = 1};  // one virtual CPU (regardless of runnable thread count)
    case q::kCtlSetSelf: {
      const uint64_t flags = a[3];
      if (flags & ~(q::kSetSelfQosFlag | q::kSetSelfVoucherFlag |
                    q::kSetSelfFixedPriorityFlag | q::kSetSelfTimeshareFlag |
                    q::kSetSelfQosOverrideFlag | kWqKeventUnbindFlag))
        return fail(d::EINVAL_);
      if (flags & q::kSetSelfQosOverrideFlag) return fail(d::ENOTSUP_);
      if ((flags & q::kSetSelfVoucherFlag) && !guest.thread) return fail(d::ENOTSUP_);
      int unbind_err = 0;
      if (flags & kWqKeventUnbindFlag) {
        // Mirror XNU bsdthread_set_self(): only a workqueue thread may
        // unbind, a workloop-bound thread or non-workqueue thread rejects
        // the request with EINVAL, and an already-unbound worker gets
        // EALREADY. Successful unbind releases the kevent-thread request.
        if (s.workloop_threads.count(s.thread_port) ||
            !s.workqueue_threads.count(s.thread_port)) {
          unbind_err = d::EINVAL_;
        } else if (!s.bound_workqueue_threads.erase(s.thread_port)) {
          unbind_err = d::EALREADY_;
        }
      }
      auto act = q::decode_bsdthread_set_self(a[1], flags);
      // As in ikernel's SET_SELF, the two operations commit independently.
      const bool voucher_error = (flags & q::kSetSelfVoucherFlag) &&
          !set_voucher(guest, s, static_cast<uint32_t>(a[2]));
      if (act.update_qos) {
        // QoS affects only the metadata of the sole virtual thread, not host scheduling.
        const uint32_t qos = (static_cast<uint32_t>(a[1]) >> 8) & 0x3f;
        if (!qos || (qos & (qos - 1))) act.err = d::EINVAL_;
        else s.qos_priority = static_cast<uint32_t>(a[1]);
      }
      if (unbind_err) return fail(unbind_err);
      if (act.err && voucher_error) return fail(d::EBADMSG_);
      if (act.err) return fail(act.err);
      if (voucher_error) return fail(d::ENOENT_);
      return {};
    }
    default: return fail(d::ENOTSUP_);
  }
}

// No other guest CPU can change a private word while its owner is in this
// syscall. A finite timeout consumes real elapsed time within an explicit
// bound; a longer or unbounded blocking operation must not park the runner.
int timeout_wait(uint64_t ns, bool indefinite) {
  if (indefinite) return d::EDEADLK_;
  if (ns > kLongestWait) return d::ENOTSUP_;
  if (!ns) return d::ETIMEDOUT_;
  const timespec requested{static_cast<time_t>(ns / kSecond),
                           static_cast<long>(ns % kSecond)};
  const int rc = clock_nanosleep(CLOCK_MONOTONIC, 0, &requested, nullptr);
  return rc ? d::err(rc) : d::ETIMEDOUT_;
}
int duration(uint64_t sec, uint64_t nsec, uint64_t& ns) {
  if (sec > uint64_t(INT64_MAX) || nsec >= kSecond) return d::EINVAL_;
  if (sec > (UINT64_MAX - nsec) / kSecond) return d::EOVERFLOW_;
  ns = sec * kSecond + nsec;
  return 0;
}
Result ulock_error(uint32_t op, int err) {
  const auto result = upstream::threads::ulock_result(op, err);
  return {.err = result.err, .v0 = result.v0};
}
Result ulock(Guest& guest, uint64_t number, const uint64_t* a) {
  const uint32_t op = static_cast<uint32_t>(a[0]), type = op & 0xffu;
  const bool wake = number == B_ulock_wake;
  auto ret = [&](int err) { return ulock_error(op, err); };
  constexpr uint32_t kWakeAll = 0x100, kWakeThread = 0x200, kNonOwner = 0x400;
  const uint32_t allowed = wake ? (kWakeAll | kWakeThread | kNonOwner | kNoErrno)
      : (0x10000 | 0x20000 | 0x40000 | kNoErrno | kDeadline);
  if (op & ~(0xffu | allowed)) return ret(d::EINVAL_);
  if (type < 1 || type > 6) return ret(d::EINVAL_);
  if (type == 3 || type == 4 || type == 6) return ret(d::ENOTSUP_);  // shared queues
  if (wake && ((op & kWakeThread && (op & kWakeAll || type == 2)) ||
               (op & kNonOwner && type != 2))) return ret(d::EINVAL_);
  const uint64_t size = type == 5 ? 8 : 4;
  if (!a[1] || (a[1] & (size - 1))) return ret(d::EINVAL_);
  const auto* p = guest.translate(a[1], size, Read);
  if (!p || (reinterpret_cast<uintptr_t>(p) & (size - 1))) return ret(d::EFAULT_);
  if (wake) return ret(d::ENOENT_);  // no queued private waiter
  const uint64_t value = size == 8
      ? __atomic_load_n(reinterpret_cast<const uint64_t*>(p), __ATOMIC_ACQUIRE)
      : __atomic_load_n(reinterpret_cast<const uint32_t*>(p), __ATOMIC_ACQUIRE);
  if (value != a[2]) return {};
  // An unfair-lock owner must be another live guest thread. There is none.
  if (type == 2) {
    if (std::getenv("UNROSETTA2_TRACE_SPECIAL_REPLY"))
      std::fprintf(stderr, "unrosetta2: ulock-fallback EOWNERDEAD pid=%lu op=%#x\n",
                   static_cast<unsigned long>(guest.pid), op);
    return ret(d::EOWNERDEAD_);
  }
  uint64_t ns = a[3];
  if (number == B_ulock_wait) {
    if ((op & kDeadline) || ns > UINT32_MAX) return ret(d::EINVAL_);
    ns *= 1000;
  } else if (op & kDeadline) {
    // Absolute guest counter ticks, matching counter_ticks and mach_timebase.
    if (!ns) return ret(d::EINVAL_);
    const uint64_t now = counter_ticks();
    if (ns <= now) return ret(d::ETIMEDOUT_);
    const uint64_t ticks = ns - now;
    if (ticks > kCounterHz) return ret(d::ENOTSUP_);
    ns = (ticks * kSecond + kCounterHz - 1) / kCounterHz;
  }
  return ret(timeout_wait(ns, !ns));
}

// Private 32-bit compare-and-wait (type 1) and unfair lock (type 2) waits
// use the cooperative scheduler's address-keyed wait queue. Shared queues
// and owner-death handoff still need contracts this virtual CPU does not have.
bool deferred_compare_supported(uint64_t number, uint64_t op) {
  if (number != B_ulock_wait && number != B_ulock_wait2 &&
      number != B_ulock_wake)
    return false;
  const uint32_t type = op & 0xffu;
  if (type != 1 && type != 2) return false;
  const uint32_t allowed = number == B_ulock_wake
      ? (0x100u | 0x200u | 0x400u | kNoErrno)
      : (0x10000u | 0x20000u | 0x40000u | kNoErrno | kDeadline);
  return !(static_cast<uint32_t>(op) & ~(0xffu | allowed));
}
Result deferred_compare(Guest& guest, State& state, uint64_t number, const uint64_t* a) {
  const auto op = static_cast<uint32_t>(a[0]);
  const uint32_t type = op & 0xffu;
  auto ret = [&](int error) { return ulock_error(op, error); };
  if (!a[1] || (a[1] & 3)) return ret(d::EINVAL_);
  const uint64_t epoch = guest.wait_identity(a[1], sizeof(uint32_t), Read);
  const auto* word = guest.translate(a[1], sizeof(uint32_t), Read);
  if (!epoch || !word || (reinterpret_cast<uintptr_t>(word) & 3)) return ret(d::EFAULT_);
  const upstream::threads::WaitAddress key{a[1], epoch, type};
  if (number == B_ulock_wake) {
    const bool all = op & 0x100u;
    const bool targeted = op & 0x200u;
    if ((targeted && (all || type == 2 || !a[2] || a[2] > UINT32_MAX)) ||
        ((op & 0x400u) && type != 2)) return ret(d::EINVAL_);
    const auto target = targeted ? static_cast<uint32_t>(a[2]) : 0u;
    return state.scheduler.wake_private(guest, key, all ? Scheduler::kMaxThreads : 1, target)
        ? Result{} : ret(d::ENOENT_);
  }
  if (__atomic_load_n(reinterpret_cast<const uint32_t*>(word), __ATOMIC_ACQUIRE) !=
      static_cast<uint32_t>(a[2])) return {};
  // Zero means no timeout. Legacy wait takes microseconds, wait2 takes
  // nanoseconds or an absolute guest counter value with ULF_DEADLINE.
  uint64_t deadline = 0;
  const uint64_t now = counter_ticks();
  if (number == B_ulock_wait && ((op & kDeadline) || a[3] > UINT32_MAX))
    return ret(d::EINVAL_);
  if (a[3] && (op & kDeadline)) {
    if (a[3] <= now) return ret(d::ETIMEDOUT_);
    deadline = a[3];
  } else if (a[3]) {
    const uint64_t ns = number == B_ulock_wait ? a[3] * 1000 : a[3];
    const auto ticks = (static_cast<__uint128_t>(ns) * kCounterHz + kSecond - 1) / kSecond;
    if (ticks > UINT64_MAX - now) return ret(d::EOVERFLOW_);
    deadline = now + static_cast<uint64_t>(ticks);
  }
  return {.deferred = DeferredWait{key, deadline, {op}}};
}

// psynch uses a userspace object address as the queue key. Darwin permits
// unaligned outer pthread objects; the internal sequence words are aligned.
bool sync_object(const Guest& guest, uint64_t addr, uint64_t n) {
  return memory::accessible(guest, addr, n, Read | Write);
}
Result mutex_call(Guest& guest, uint64_t number, const uint64_t* a) {
  if (!sync_object(guest, a[0], 8)) return fail(d::EFAULT_);
  const uint32_t delta = (uint32_t(a[1]) & kSequence) - (uint32_t(a[2]) & kSequence);
  if (number == B_psynch_mutexdrop)
    return delta ? fail(d::ENOTSUP_) : Result{};
  // Uncontended acquisition happens inside libpthread. No handoff by a peer
  // is possible in this mode. In particular do not report acquired on wait.
  return fail(delta ? d::EDEADLK_ : d::EAGAIN_);
}
int cv_word(Guest& guest, uint64_t cv, uint32_t& value) {
  // libpthread's 64-bit condvar records its alignment adjustment at byte 12,
  // with U-sequence at byte 24 or 32 (see kernel/bsd.cpp).
  if (!sync_object(guest, cv, 48)) return d::EFAULT_;
  uint32_t bits = 0;
  if (int e = memory::read(guest, cv + 12, &bits, sizeof(bits))) return e;
  const uint64_t addr = cv + ((bits >> 29 & 1) ? 24 : 32);
  if (addr & 3) return d::EINVAL_;
  return memory::read(guest, addr, &value, sizeof(value));
}
// Same counted handoff as ikernel psynch_mutexdrop, but a blocked guest
// yields its virtual CPU. Mapping epochs keep grants out of replacement VM.
Result mutex_handoff(Guest& guest, State& s, uint64_t addr, bool drop) {
  if (!sync_object(guest, addr, 8)) return fail(d::EFAULT_);
  const auto epoch = guest.wait_identity(addr, 4, Read);
  if (!epoch) return fail(d::EFAULT_);
  const upstream::threads::WaitAddress key{addr, epoch, kMutexDomain};
  auto& grants = s.mutex_grants;
  auto it = grants.find(addr);
  if (it != grants.end() && it->second.epoch != epoch) {
    grants.erase(it);
    it = grants.end();
  }
  if (drop) {
    if (s.scheduler.wake_private(guest, key, 1, 0)) return {};
    if (it == grants.end()) {
      if (grants.size() >= 4096) return fail(d::ENOMEM_);
      grants.emplace(addr, State::Grant{epoch, 1});
    } else {
      if (it->second.count == UINT32_MAX) return fail(d::EOVERFLOW_);
      ++it->second.count;
    }
    return {};
  }
  if (it == grants.end()) return {.deferred = DeferredWait{key, 0, {kMutexDomain}}};
  if (!--it->second.count) grants.erase(it);
  return {};
}

Result cooperative_cv(Guest& guest, State& s, uint64_t number, const uint64_t* a) {
  uint32_t value = 0;
  if (int e = cv_word(guest, a[0], value)) return fail(e);
  if (number == B_psynch_cvclrprepost) return {};
  uint32_t bits = 0;
  if (int e = memory::read(guest, a[0] + 12, &bits, 4)) return fail(e);
  const auto addr = a[0] + ((bits >> 29 & 1) ? 24 : 32);
  const auto epoch = guest.wait_identity(addr, 4, Read);
  if (!epoch) return fail(d::EFAULT_);
  const upstream::threads::WaitAddress key{addr, epoch, kCondDomain};
  if (number != B_psynch_cvwait) {
    const auto count = number == B_psynch_cvbroad ? Scheduler::kMaxThreads : 1;
    const uint32_t target = number == B_psynch_cvsignal ? a[3] : 0;
    if (!s.scheduler.wake_private(guest, key, count, target) && target)
      return fail(d::ENOENT_);
    return {};
  }
  uint64_t ns = 0;
  if (int e = duration(a[6], a[7], ns)) return fail(e);
  const auto ticks = (static_cast<__uint128_t>(ns) * kCounterHz + kSecond - 1) / kSecond;
  const auto now = counter_ticks();
  if (ticks > UINT64_MAX - now) return fail(d::EOVERFLOW_);
  if (a[3]) {
    auto result = mutex_handoff(guest, s, a[3], true);
    if (result.err) return result;
  }
  if (value != uint32_t(a[2])) return fail(d::EINTR_);
  return {.deferred = DeferredWait{key, ns ? now + uint64_t(ticks) : 0, {kCondDomain}}};
}

Result cv_call(Guest& guest, const State& s, uint64_t number, const uint64_t* a) {
  uint32_t value = 0;
  if (int e = cv_word(guest, a[0], value)) return fail(e);
  const uint64_t mutex = number == B_psynch_cvwait ? a[3]
      : number == B_psynch_cvsignal || number == B_psynch_cvbroad ? a[4] : 0;
  if (mutex && !sync_object(guest, mutex, 8)) return fail(d::EFAULT_);
  if (number == B_psynch_cvwait) {
    uint64_t ns = 0;
    if (int e = duration(a[6], a[7], ns)) return fail(e);
    // A mutex with outstanding handoffs would require another guest thread.
    if (mutex && ((uint32_t(a[4]) & kSequence) != (uint32_t(a[4] >> 32) & kSequence)))
      return fail(d::ENOTSUP_);
    if (value != uint32_t(a[2])) return fail(d::EINTR_);
    return fail(timeout_wait(ns, !ns));
  }
  if (number == B_psynch_cvsignal && a[3]) {
    if (uint32_t(a[3]) != s.thread_port || !s.thread_port) return fail(d::ESRCH_);
    return fail(d::ENOENT_);  // even the current thread is not queued
  }
  // Normal signal/broadcast have already advanced userspace's U sequence;
  // an empty local wait queue has no kernel wakeups. No preposts are retained.
  return {};
}
// Cooperative port of XNU's psynch rwlock state machine (kernel/bsd.cpp has
// the blocking reference implementation used by the native ikernel). Lockers
// that must wait park through an ordinary deferred poll; the unlock syscall
// marks the waiter granted with XNU's returned sequence bits, and the next
// scheduler boundary wakes the parked guest thread.
constexpr uint32_t kRwInc = 0x100, kRwCount = ~0xffu;
constexpr uint32_t kRwlK = 0x01, kRwlE = 0x02, kRwlW = 0x04, kRwlM = 0x40, kRwlI = 0x80;
constexpr uint32_t kRwsS = 0x01, kRwsSave = 0x04;
bool rw_lower(uint32_t x, uint32_t y) {
  x &= kRwCount, y &= kRwCount;
  return x < y ? (y - x) < (kRwCount / 2) : (x - y) > (kRwCount / 2);
}
bool rw_higher(uint32_t x, uint32_t y) {
  x &= kRwCount, y &= kRwCount;
  return x > y ? (x - y) < (kRwCount / 2) : (y - x) > (kRwCount / 2);
}
bool rw_same(uint32_t x, uint32_t y) { return (x & kRwCount) == (y & kRwCount); }
uint32_t rw_diff(uint32_t upto, uint32_t lowest) {
  upto &= kRwCount, lowest &= kRwCount;
  if (upto == lowest) return 0;
  if (rw_lower(upto, lowest)) std::swap(upto, lowest);
  uint32_t d = upto > lowest ? upto - lowest : (kRwCount - lowest) + upto + kRwInc;
  return d >> 8;
}
struct RwWaiter {
  uint32_t seq = 0;
  uint32_t bits = 0;
  std::atomic<bool> granted{false};
};
struct RwQueue {
  uint64_t addr = 0;
  std::array<std::vector<std::weak_ptr<RwWaiter>>, 2> waiters{};
  uint32_t count[2] = {0, 0};
  bool init_cleared = false;
  bool overlap_guard = false;
  uint32_t next_seq = kRwsS, last_seq = kRwsS, last_unlock_seq = kRwlI;
  uint32_t prepost_count = 0, prepost_lseq = 0, prepost_sseq = kRwsS;
  bool in_use() const { return count[0] || count[1] || prepost_count; }
  void clear() {
    waiters[0].clear();
    waiters[1].clear();
    count[0] = count[1] = 0;
    next_seq = kRwsS, overlap_guard = false;
    prepost_count = 0, prepost_lseq = 0, prepost_sseq = kRwsS;
    last_unlock_seq = kRwlI, last_seq = kRwsS;
  }
};
constexpr int kRwQueues = 512;
std::array<RwQueue, kRwQueues> g_rw_queues{};
std::mutex g_rw_mutex;
void rw_clean(RwQueue& q) {
  for (int k = 0; k < 2; ++k) {
    auto& v = q.waiters[k];
    for (auto it = v.begin(); it != v.end();) {
      if (it->expired()) it = v.erase(it);
      else ++it;
    }
    q.count[k] = static_cast<uint32_t>(v.size());
  }
}
RwQueue* rw_queue_locked(uint64_t addr) {
  RwQueue* spare = nullptr;
  for (auto& q : g_rw_queues) {
    rw_clean(q);
    if (q.addr == addr) return &q;
    if (!q.in_use() && !spare) spare = &q;
  }
  if (!spare) return nullptr;
  spare->clear();
  spare->addr = addr;
  spare->init_cleared = false;
  return spare;
}
uint32_t rw_first_seq(RwQueue& q, int kind) {
  rw_clean(q);
  if (q.waiters[kind].empty()) return 0;
  auto w = q.waiters[kind].front().lock();
  return w ? w->seq : 0;
}
void rw_enqueue(RwQueue& q, int kind, const std::shared_ptr<RwWaiter>& w) {
  auto& v = q.waiters[kind];
  auto it = v.begin();
  for (; it != v.end();) {
    auto p = it->lock();
    if (!p) {
      it = v.erase(it);
      continue;
    }
    if (rw_higher(p->seq, w->seq)) break;
    ++it;
  }
  v.insert(it, w);
  ++q.count[kind];
}
void rw_wake_first(RwQueue& q, int kind, uint32_t bits) {
  auto& v = q.waiters[kind];
  while (!v.empty()) {
    auto w = v.front().lock();
    v.erase(v.begin());
    if (!w) continue;
    --q.count[kind];
    w->bits = bits;
    w->granted.store(true, std::memory_order_release);
    return;
  }
  q.count[kind] = 0;
}
uint32_t rw_count_to(RwQueue& q, int kind, uint32_t upto) {
  rw_clean(q);
  if (!q.count[kind]) return 0;
  auto first = q.waiters[kind].front().lock();
  if (!first || rw_higher(first->seq, upto)) return 0;
  uint32_t n = 0;
  for (const auto& weak : q.waiters[kind]) {
    auto w = weak.lock();
    if (!w) continue;
    if (rw_higher(w->seq, upto)) break;
    ++n;
    if (rw_same(w->seq, upto)) break;
  }
  return n;
}
bool rw_check_init(RwQueue& q, uint32_t lgen) {
  if (!(lgen & kRwlI)) return false;
  if (!q.init_cleared) {
    q.clear();
    q.init_cleared = true;
  }
  return true;
}
uint32_t rw_grant(RwQueue& q, uint32_t rw_wc, int self, uint32_t self_seq,
                  bool* self_granted) {
  rw_clean(q);
  q.last_seq = rw_wc;
  q.last_unlock_seq = rw_wc & kRwCount;
  q.overlap_guard = false;
  if (self_granted) *self_granted = false;
  bool present[2];
  uint32_t low[2] = {0, 0};
  for (int k = 0; k < 2; ++k) {
    present[k] = q.count[k] || self == k;
    if (!present[k]) continue;
    low[k] = q.count[k] ? rw_first_seq(q, k) : self_seq;
    if (q.count[k] && self == k && rw_lower(self_seq, low[k])) low[k] = self_seq;
  }
  if (!present[0] && !present[1]) return 0;
  uint32_t bits = 0;
  if (present[0] && !(present[1] && rw_lower(low[1], low[0]))) {
    uint32_t n;
    bool mine = false;
    if (present[1]) {
      bits |= kRwlW | kRwlK;
      n = rw_count_to(q, 0, low[1]);
      mine = self == 0 && rw_lower(self_seq, low[1]);
    } else {
      q.overlap_guard = true;
      n = q.count[0];
      mine = self == 0;
    }
    if (mine) ++n;
    bits += n << 8;
    q.next_seq = (rw_wc & kRwCount) + bits;
    if (mine && self_granted) *self_granted = true;
    while (q.count[0] && (!present[1] || rw_lower(rw_first_seq(q, 0), low[1])))
      rw_wake_first(q, 0, bits);
  } else {
    bits = kRwInc | kRwlK | kRwlE;
    if (self == 1 && low[1] == (self_seq & kRwCount)) {
      if (q.count[1]) bits |= kRwlW;
      if (self_granted) *self_granted = true;
    } else {
      if (q.count[1] > 1 || self == 1) bits |= kRwlW;
      rw_wake_first(q, 1, bits);
    }
    q.next_seq = (rw_wc & kRwCount) + bits;
  }
  return bits;
}
Result rw_lock(Guest& guest, State& s, int kind, const uint64_t* a) {
  if (!sync_object(guest, a[0], 8)) return fail(d::EFAULT_);
  const uint32_t lgen = static_cast<uint32_t>(a[1]);
  const uint32_t rw_wc = static_cast<uint32_t>(a[3]);
  const uint32_t seq = lgen & kRwCount;
  std::shared_ptr<RwWaiter> self;
  {
    std::lock_guard lock(g_rw_mutex);
    RwQueue* q = rw_queue_locked(a[0]);
    if (!q) return fail(d::ENOMEM_);
    rw_check_init(*q, lgen);
    if (kind == 0 && q->overlap_guard && !(rw_wc & kRwsSave) && !(lgen & kRwlW) &&
        (rw_lower(rw_wc, q->next_seq) || rw_same(rw_wc, q->next_seq) ||
         rw_higher(q->last_seq, rw_wc) || rw_same(q->last_seq, rw_wc))) {
      q->next_seq += kRwInc;
      return {.v0 = kRwInc | (q->next_seq & 0xff) | kRwlM};
    }
    if (q->prepost_count && (rw_lower(seq, q->prepost_lseq) || rw_same(seq, q->prepost_lseq))) {
      if (--q->prepost_count == 0) {
        uint32_t sseq = q->prepost_sseq;
        q->prepost_lseq = 0, q->prepost_sseq = kRwsS;
        q->init_cleared = false;
        bool mine = false;
        uint32_t bits = rw_grant(*q, sseq, kind, seq, &mine);
        if (mine) return {.v0 = bits};
      }
    }
    if (!s.scheduler.deferred_waits_enabled()) return fail(d::ENOTSUP_);
    self = std::make_shared<RwWaiter>();
    self->seq = seq;
    rw_enqueue(*q, kind, self);
  }
  auto poll = std::make_shared<OrdinaryQueuePoll>();
  poll->poll = [self](Guest&) -> std::optional<upstream::threads::UlockResult> {
    if (!self->granted.load(std::memory_order_acquire)) return std::nullopt;
    return upstream::threads::UlockResult{0, self->bits};
  };
  Result r;
  r.deferred = DeferredWait{{s.thread_port, s.tid, kOrdinaryQueueDomain}, 0, {}, poll};
  return r;
}
Result rw_unlock(Guest& guest, const uint64_t* a) {
  if (!sync_object(guest, a[0], 8)) return fail(d::EFAULT_);
  const uint32_t lgen = static_cast<uint32_t>(a[1]);
  const uint32_t ugen = static_cast<uint32_t>(a[2]);
  const uint32_t rw_wc = static_cast<uint32_t>(a[3]);
  const uint32_t seq = lgen & kRwCount;
  std::lock_guard lock(g_rw_mutex);
  RwQueue* q = rw_queue_locked(a[0]);
  if (!q) return fail(d::ENOMEM_);
  bool init = rw_check_init(*q, lgen);
  uint32_t bits = 0;
  if (q->last_unlock_seq == kRwlI || !rw_lower(ugen, q->last_unlock_seq)) {
    uint32_t want = rw_diff(lgen, ugen);
    uint32_t have = rw_count_to(*q, 0, seq);
    if (have < want) have += rw_count_to(*q, 1, seq);
    if (have == 0 || have < want) {
      if ((q->prepost_sseq & kRwsS) || rw_higher(rw_wc, q->prepost_sseq) ||
          rw_same(rw_wc, q->prepost_sseq)) {
        q->prepost_count = want - have;
        q->prepost_lseq = seq;
        q->prepost_sseq = rw_wc;
        bits = lgen;
      }
    } else {
      if (init) q->init_cleared = false;
      q->prepost_count = 0, q->prepost_lseq = 0, q->prepost_sseq = kRwsS;
      bits = rw_grant(*q, rw_wc, -1, 0, nullptr);
    }
  }
  return {.v0 = bits};
}
Result rw_call(Guest& guest, State& s, uint64_t number, const uint64_t* a) {
  switch (number) {
    case B_psynch_rw_rdlock: return rw_lock(guest, s, 0, a);
    case B_psynch_rw_wrlock: return rw_lock(guest, s, 1, a);
    case B_psynch_rw_unlock: return rw_unlock(guest, a);
    case B_psynch_rw_longrdlock: case B_psynch_rw_yieldwrlock:
      return fail(d::ESRCH_);  // deprecated interfaces
    default: return fail(d::ENOTSUP_);
  }
}
Result semwait(const State& s, const uint64_t* a) {
  if (a[1]) return fail(d::ENOTSUP_);  // no bridge to Mach semaphore service
  if (a[2] > 1 || a[3] > 1) return fail(d::EINVAL_);
  if (!a[2]) return fail(d::EDEADLK_);
  if (!a[3]) return fail(d::ENOTSUP_);  // absolute semaphore timeout
  uint64_t ns = 0;
  if (int e = duration(a[4], a[5], ns)) return fail(e);
  if (!ns) return fail(d::ETIMEDOUT_);
  if (s.scheduler.deferred_waits_enabled()) {
    // Park the calling guest thread until its deadline instead of blocking
    // the single host CPU or returning ENOTSUP (which turns real sleep(3)
    // retry loops into a busy spin). cond_sem is intentionally not bridged:
    // the finite relative timeout is the sleep semantics needed here.
    const uint64_t now = counter_ticks();
    const __uint128_t ticks = (static_cast<__uint128_t>(ns) * kCounterHz +
                               kSecond - 1) / kSecond;
    const uint64_t delta = ticks > UINT64_MAX - now ? UINT64_MAX - now :
                           static_cast<uint64_t>(ticks ? ticks : 1);
    DeferredWait wait{};
    wait.address = upstream::threads::WaitAddress{
        static_cast<uint64_t>(s.thread_port), 1, kSleepDomain};
    wait.deadline = now + delta;
    return {.deferred = wait};
  }
  return fail(timeout_wait(ns, false));
}

static_assert(sizeof(SignalAction) == 24 && sizeof(SignalStack) == 24);
using ss::OldAction;
Result sigaction(Guest& guest, State& s, const uint64_t* a) {
  if (!ss::valid(a[0])) return fail(d::EINVAL_);
  const auto sig = static_cast<uint32_t>(a[0]), bit = ss::bit(sig);
  if (a[1] && (bit & ss::kUnblockable)) return fail(d::EINVAL_);
  if ((a[1] && !memory::accessible(guest, a[1], sizeof(SignalAction), Read)) ||
      (a[2] && !memory::accessible(guest, a[2], sizeof(OldAction), Write))) return fail(d::EFAULT_);
  SignalAction next = s.actions[sig];
  if (a[1]) {
    if (int e = memory::read(guest, a[1], &next, sizeof(next))) return fail(e);
    if (next.flags & ~(0x7f | 0x100 | 0x200 | 0x400)) {
      if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
        std::fprintf(stderr, "unrosetta2: sigaction sig=%u flags=%#x handler=%#llx tramp=%#llx mask=%#x\n",
                     sig, next.flags, static_cast<unsigned long long>(next.handler),
                     static_cast<unsigned long long>(next.trampoline), next.mask);
      return fail(d::EINVAL_);
    }
    if (s.scheduler.enabled() && next.handler > 1 && !next.trampoline)
      return fail(d::ENOTSUP_);
    if ((next.handler > 1 && !memory::instruction(guest, next.handler)) ||
        (next.trampoline && !memory::instruction(guest, next.trampoline))) return fail(d::EFAULT_);
    next.mask &= ss::kSignals & ~ss::kUnblockable;
  }
  const auto& old = s.actions[sig];
  const OldAction result = ss::old_action(old);
  if (a[2]) {
    if (int e = memory::write(guest, a[2], &result, sizeof(result))) return fail(e);
  }
  if (a[1]) {
    s.actions[sig] = next;
    if (s.scheduler.enabled()) {
      if (Scheduler::ignored(s.actions, sig)) s.scheduler.discard(s, sig);
    } else if (next.handler == 1) s.pending_signals &= ~bit;
  }
  return {};
}
Result sigmask(Guest& guest, State& s, const uint64_t* a) {
  if (a[1] && !ss::valid_mask_op(a[0])) return fail(d::EINVAL_);
  if ((a[1] && !memory::accessible(guest, a[1], 4, Read)) ||
      (a[2] && !memory::accessible(guest, a[2], 4, Write))) return fail(d::EFAULT_);
  const uint32_t old = s.signal_mask;
  uint32_t next = old;
  if (a[1]) {
    uint32_t mask = 0;
    if (int e = memory::read(guest, a[1], &mask, sizeof(mask))) return fail(e);
    ss::update_mask(a[0], old, mask & ss::kSignals, next);  // how validated before copyin
    // Without the optional scheduler there is no delivery frame for a
    // newly unblocked pending signal.
    if (!s.scheduler.enabled() && (s.pending_signals & ~next))
      return fail(d::ENOTSUP_);
  }
  if (a[2]) {
    if (int e = memory::write(guest, a[2], &old, sizeof(old))) return fail(e);
  }
  s.signal_mask = next;
  return {};
}
Result sigaltstack(Guest& guest, State& s, const uint64_t* a) {
  if ((a[0] && !memory::accessible(guest, a[0], sizeof(SignalStack), Read)) ||
      (a[1] && !memory::accessible(guest, a[1], sizeof(SignalStack), Write))) return fail(d::EFAULT_);
  SignalStack next = s.altstack;
  if (a[0]) {
    if (s.on_altstack) return fail(d::EPERM_);
    if (int e = memory::read(guest, a[0], &next, sizeof(next))) return fail(e);
    if (next.flags & ~4) return fail(d::EINVAL_);
    if (next.flags == 4) next = SignalStack{};
    else {
      if (next.size < 32768) return fail(d::ENOMEM_);
      if (!memory::accessible(guest, next.sp, next.size, Write)) return fail(d::EFAULT_);
      next.pad = 0;
    }
  }
  if (a[1]) {
    SignalStack old = s.altstack;
    if (s.on_altstack) old.flags |= 1;
    if (int e = memory::write(guest, a[1], &old, sizeof(old))) return fail(e);
  }
  s.altstack = next;
  return {};
}
Result signal_send(State& s, uint64_t number, const uint64_t* a) {
  if (a[1] > 31) return fail(d::EINVAL_);
  if (s.scheduler.enabled()) {
    uint32_t target = 0;  // process-directed by default
    if (number == B___pthread_kill) {
      if (!a[0] || a[0] > UINT32_MAX) return fail(d::ESRCH_);
      target = static_cast<uint32_t>(a[0]);
    } else if (static_cast<int32_t>(a[0]) != s.pid) {
      return fail(d::ESRCH_);
    }
    const int err = s.scheduler.send(s, s.actions, target, static_cast<uint32_t>(a[1]));
    return err ? fail(err) : Result{};
  }
  if (number == B___pthread_kill) {
    if (!s.thread_port || static_cast<uint32_t>(a[0]) != s.thread_port) return fail(d::ESRCH_);
  } else if (static_cast<int32_t>(a[0]) != s.pid) {
    // There are no other virtual processes or process groups in this runner.
    return fail(d::ESRCH_);
  }
  if (!a[1]) return {};  // existence query only
  const uint32_t sig = static_cast<uint32_t>(a[1]), bit = ss::bit(sig);
  // Explicitly ignored signals are discarded. Blocked signals remain in this
  // guest's virtual pending set. Unblocked delivery (including termination)
  // needs runner integration; never substitute host kill/pthread_kill.
  if (s.actions[sig].handler == 1) return {};
  if (s.signal_mask & bit) { s.pending_signals |= bit; return {}; }
  return fail(d::ENOTSUP_);
}

}  // namespace

Result spawn_workloop_worker(Guest& guest, State& state, uint64_t id, uint64_t qos,
                             const uint8_t* events, size_t nevents,
                             const uint8_t* host_data, size_t data_size,
                             size_t data_left, bool from_idle,
                             uint64_t service_token, bool workloop,
                             bool manager) {
  return spawn_workloop_worker_impl(guest, state, id, qos, events, nevents,
                                    host_data, data_size, data_left, from_idle,
                                    service_token, workloop, manager);
}

void sync_workloop_mirrors(Guest& guest) { sync_workloop_mirrors_impl(guest); }
uint64_t* workloop_mirror_word(Guest& guest, uint64_t guest_addr) {
  return mirror_workloop_word_impl(guest, guest_addr);
}

bool init(State& state, int guest_pid) {
  if (guest_pid <= 0) return false;
  state.scheduler.shutdown();
  state = State{};
  state.pid = guest_pid;
  return true;
}

bool handles(uint64_t n) {
  switch (n) {
    case B_bsdthread_register: case B_bsdthread_ctl: case B_bsdthread_terminate:
    case B_bsdthread_create: case B_ulock_wait: case B_ulock_wait2: case B_ulock_wake:
    case B_psynch_cvwait: case B_psynch_cvsignal: case B_psynch_cvbroad:
    case B_psynch_cvclrprepost: case B_psynch_mutexwait: case B_psynch_mutexdrop:
    case B_psynch_rw_longrdlock: case B_psynch_rw_yieldwrlock: case B_psynch_rw_downgrade:
    case B_psynch_rw_upgrade: case B_psynch_rw_rdlock: case B_psynch_rw_wrlock:
    case B_psynch_rw_unlock: case B_psynch_rw_unlock2:
    case B___semwait_signal: case B___semwait_signal_nocancel:
    case B___pthread_canceled: case B___pthread_markcancel:
    case B_sigaction: case B_sigprocmask: case B___pthread_sigmask:
    case B_sigpending: case B_sigaltstack: case B_kill: case B___pthread_kill:
    case B_sigreturn:
    case B_identitysvc:
    case B_workq_open: case B_workq_kernreturn:
    case B_sigsuspend_nocancel:
      return true;
    default: return false;
  }
}

Result dispatch(Guest& guest, State& s, uint64_t number, const uint64_t* a) {
  if (!handles(number)) return fail(d::ENOSYS_);
  if (s.pid <= 0) return fail(d::EINVAL_);
  if (!a) return fail(d::EFAULT_);
  if (s.scheduler.deferred_waits_enabled() &&
      (number == B_ulock_wait || number == B_ulock_wait2 || number == B_ulock_wake)) {
    if (deferred_compare_supported(number, a[0]))
      return deferred_compare(guest, s, number, a);
    return ulock_error(static_cast<uint32_t>(a[0]), d::ENOTSUP_);
  }
  if (s.scheduler.deferred_waits_enabled()) {
    switch (number) {
      case B_psynch_mutexwait: case B_psynch_mutexdrop:
        return mutex_handoff(guest, s, a[0], number == B_psynch_mutexdrop);
      case B_psynch_cvwait: case B_psynch_cvsignal: case B_psynch_cvbroad:
      case B_psynch_cvclrprepost:
        return cooperative_cv(guest, s, number, a);
    }
  }
  // Other synchronization queues are not implemented. The legacy single-
  // thread timeout path must not hold the backend CPU while a peer can run.
  if (s.scheduler.enabled() && s.scheduler.live_count() > 1) {
    switch (number) {
      case B_ulock_wait: case B_ulock_wait2: case B_ulock_wake:
        return ulock_error(static_cast<uint32_t>(a[0]), d::ENOTSUP_);
      case B_psynch_cvwait: case B_psynch_cvsignal: case B_psynch_cvbroad:
      case B_psynch_cvclrprepost: case B_psynch_mutexwait: case B_psynch_mutexdrop:
        return fail(d::ENOTSUP_);
    }
  }
  switch (number) {
    case B_bsdthread_register: return register_thread(guest, s, a);
    case B_bsdthread_ctl: return thread_ctl(guest, s, a);
    case B_bsdthread_create: return create_thread(guest, s, a);
    case B_bsdthread_terminate: return terminate_thread(s, a);
    case B_sigreturn: {
      if (!s.scheduler.enabled()) return fail(d::ENOSYS_);
      const int err = s.scheduler.signal_return(guest, s, a[0], a[1], a[2]);
      return err ? fail(err) : Result{};
    }
    case B_ulock_wait: case B_ulock_wait2: case B_ulock_wake:
      return ulock(guest, number, a);
    case B_psynch_cvwait: case B_psynch_cvsignal: case B_psynch_cvbroad:
    case B_psynch_cvclrprepost:
      return cv_call(guest, s, number, a);
    case B_psynch_mutexwait: case B_psynch_mutexdrop:
      return mutex_call(guest, number, a);
    case B_psynch_rw_longrdlock: case B_psynch_rw_yieldwrlock: case B_psynch_rw_downgrade:
    case B_psynch_rw_upgrade: case B_psynch_rw_rdlock: case B_psynch_rw_wrlock:
    case B_psynch_rw_unlock: case B_psynch_rw_unlock2:
      return rw_call(guest, s, number, a);
    case B___semwait_signal: case B___semwait_signal_nocancel:
      return semwait(s, a);
    case B___pthread_canceled:
    case B___pthread_markcancel:
      return {};
    case B_sigaction: return sigaction(guest, s, a);
    case B_sigprocmask: case B___pthread_sigmask: return sigmask(guest, s, a);
    case B_sigpending: {
      if (!memory::accessible(guest, a[0], 4, Write)) return fail(d::EFAULT_);
      const uint32_t pending = (s.scheduler.enabled() ? s.scheduler.pending(s)
                                                       : s.pending_signals) & s.signal_mask;
      if (int e = memory::write(guest, a[0], &pending, sizeof(pending))) return fail(e);
      return {};
    }
    case B_sigaltstack: return sigaltstack(guest, s, a);
    case B_kill: case B___pthread_kill: return signal_send(s, number, a);
    case B_identitysvc:
      // No kernel-originated external identity lookups yet. Keep the
      // resolver asleep without blocking unrelated virtual threads.
      switch (static_cast<uint32_t>(a[0])) {
        case 0: s.identity_registered = true; return {};
        case 4: s.identity_registered = false; return {};
        case 2:
          if (!s.identity_registered) return fail(d::EPERM_);
          if (!s.scheduler.enabled()) return fail(d::ENOTSUP_);
          s.park_after_syscall = true;
          return {};
        default: return fail(d::ENOTSUP_);
      }
    case B_workq_open:
      if (!s.registered) return fail(d::EINVAL_);
      s.workq_opened = true;  // empty per-process bookkeeping only
      return {};
    case B_workq_kernreturn: {
      const uint32_t op = static_cast<uint32_t>(a[0]);
      auto park_worker = [&]() -> Result {
        if (!s.workqueue_threads.count(s.thread_port)) return fail(d::EINVAL_);
        // A reused worker must not inherit the previous request's voucher.
        if (!set_voucher(guest, s, 0)) return fail(d::ENOENT_);
        s.bound_workqueue_threads.erase(s.thread_port);
        s.park_after_syscall = true;
        s.returning_worker = true;
        return {};
      };
      switch (op) {
        case 0x010:  // WQOPS_QUEUE_NEWSPISUPP
        case 0x080:  // WQOPS_SET_EVENT_MANAGER_PRIORITY
        case 0x400:  // WQOPS_SETUP_DISPATCH
          return {};
        case 0x020:  // WQOPS_QUEUE_REQTHREADS
        case 0x030:  // WQOPS_QUEUE_REQTHREADS2
        {
          if (!s.scheduler.enabled()) return fail(d::ENOTSUP_);
          const uint64_t requested = std::min<uint64_t>(a[2], 8);
          for (uint64_t i = 0; i < requested; ++i) {
            Result spawned = spawn_workq_thread(guest, s, a[3]);
            if (spawned.err) break;
          }
          return {};
        }
        case 0x004:  // WQOPS_THREAD_RETURN
          return park_worker();
        case 0x040: {  // WQOPS_THREAD_KEVENT_RETURN
          constexpr size_t stride = 72;
          if (a[2] > 32) return fail(d::EINVAL_);
          std::vector<uint8_t> changes(a[2] * stride);
          if (!changes.empty()) {
            if (memory::read(guest, a[1], changes.data(), changes.size()))
              return fail(d::EFAULT_);
            // NOTE_MACHTIME uses guest counter ticks. The host kqueue uses ns.
            for (size_t off = 0; off < changes.size(); off += stride) {
              auto* slot = changes.data() + off;
              int16_t filter;
              uint32_t flags;
              int64_t ticks;
              std::memcpy(&filter, slot + 8, 2);
              std::memcpy(&flags, slot + 24, 4);
              std::memcpy(&ticks, slot + 32, 8);
              if (filter != -7 || !(flags & 0x100) || ticks <= 0) continue;
              const auto ns = (static_cast<__uint128_t>(ticks) * kSecond +
                               kCounterHz - 1) / kCounterHz;
              const int64_t value = ns > INT64_MAX ? INT64_MAX : static_cast<int64_t>(ns);
              std::memcpy(slot + 32, &value, 8);
            }
            idroid::kevent::workq_apply(reinterpret_cast<uint64_t>(changes.data()),
                                         static_cast<int>(a[2]));
          }
          return park_worker();
        }
        case 0x100: {  // WQOPS_THREAD_WORKLOOP_RETURN
          const auto it = s.workloop_threads.find(s.thread_port);
          if (it != s.workloop_threads.end()) {
            const uint64_t id = it->second.first;
            const uint64_t qos = it->second.second;
            s.workloop_threads.erase(it);
            constexpr size_t kDataSize = 32 * 1024;
            const size_t nchanges = std::min<size_t>(a[2], 16);
            std::vector<uint8_t> changes(nchanges * 72);
            if (nchanges && a[1]) {
              if (memory::read(guest, a[1], changes.data(), changes.size()) != 0)
                changes.clear();
            }
            if (!changes.empty() && std::getenv("UNROSETTA2_TRACE_SYSCALLS")) {
              for (size_t i = 0; i < nchanges; ++i) {
                const uint8_t* s = changes.data() + i * 72;
                uint64_t ident = 0, udata = 0, ext[4]{};
                int16_t filter = 0;
                uint16_t cflags = 0;
                int32_t qos = 0;
                uint32_t fflags = 0;
                std::memcpy(&ident, s, 8);
                std::memcpy(&filter, s + 8, 2);
                std::memcpy(&cflags, s + 10, 2);
                std::memcpy(&qos, s + 12, 4);
                std::memcpy(&udata, s + 16, 8);
                std::memcpy(&fflags, s + 24, 4);
                std::memcpy(ext, s + 40, 32);
                std::fprintf(stderr,
                    "unrosetta2: wl_return id=%#llx change[%zu] ident=%#llx filter=%d "
                    "flags=%#x fflags=%#x qos=%#x ext=%#llx/%#llx/%#llx/%#llx\n",
                    static_cast<unsigned long long>(id), i,
                    static_cast<unsigned long long>(ident), filter, cflags, fflags, qos,
                    static_cast<unsigned long long>(ext[0]),
                    static_cast<unsigned long long>(ext[1]),
                    static_cast<unsigned long long>(ext[2]),
                    static_cast<unsigned long long>(ext[3]));
              }
            }
            if (!changes.empty()) {
              sync_workloop_mirrors_impl(guest);
              for (size_t i = 0; i < nchanges; ++i) {
                uint8_t* slot = changes.data() + i * 72;
                int16_t filter = 0;
                std::memcpy(&filter, slot + 8, sizeof filter);
                if (filter != -17) continue;
                uint64_t ext1 = 0;
                std::memcpy(&ext1, slot + 48, sizeof ext1);
                if (!ext1) continue;
                uint64_t* host = mirror_workloop_word_impl(guest, ext1);
                if (!host) continue;
                const uint64_t host_addr = reinterpret_cast<uint64_t>(host);
                std::memcpy(slot + 48, &host_addr, sizeof host_addr);
              }
            }
            std::vector<uint8_t> events(16 * 72 + 8);
            uint8_t* list = events.data() + 8;
            std::vector<uint8_t> data(kDataSize);
            uint64_t left = 0;
            int n = 0;
            {
              contract::ArmGuestMemoryProvider arm_memory(guest);
              ScopedKeventGuestReceive kevent_scope(
                  arm_memory, reinterpret_cast<uint64_t>(data.data()),
                  reinterpret_cast<uint64_t>(data.data() + data.size()));
              const idroid::ScopedTranslatedThread binding(guest.thread);
              auto sync = workloop_sync(s.scheduler);
              n = idroid::kevent::workloop_collect(
                  id, changes.empty() ? 0 : reinterpret_cast<uint64_t>(changes.data()),
                  static_cast<int>(changes.empty() ? 0 : nchanges),
                  reinterpret_cast<uint64_t>(list),
                  reinterpret_cast<uint64_t>(data.data()), kDataSize, &left, true,
                  s.thread_port, &sync);
            }
            if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
              std::fprintf(stderr, "unrosetta2: wl_return collect id=%#llx n=%d left=%llu\n",
                           static_cast<unsigned long long>(id), n,
                           static_cast<unsigned long long>(left));
            if (n > 0)
              (void)spawn_workloop_worker_impl(guest, s, id, qos, list,
                                               static_cast<size_t>(n), data.data(),
                                               kDataSize, static_cast<size_t>(left), false,
                                               s.thread_port, true, false);
          }
          return park_worker();
        }
        case 0x200:  // WQOPS_SHOULD_NARROW
          return {.v0 = 0};
        default:
          return fail(d::ENOTSUP_);
      }
    }
    case B_sigsuspend_nocancel:
      // libdispatch's signal thread waits in sigsuspend until a signal. Park
      // the virtual thread so the cooperative scheduler runs other threads.
      s.park_after_syscall = true;
      return {};
    default: return fail(d::ENOSYS_);
  }
}

}  // namespace cider::unrosetta2::thread
