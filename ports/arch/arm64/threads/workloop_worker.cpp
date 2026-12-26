// SPDX-License-Identifier: GPL-3.0-or-later
//
// Integration steps for the parent runtime (no existing file is edited here):
//
//  1. Add `thread::WorkloopBridge workloop;` to RuntimeServices and include
//     "arch/arm64/threads/workloop_worker.h".  Construct it per process and
//     call `workloop.reset()` on exec after Cider's kevent reset (and on fork
//     child if Cider's knotes were reset); otherwise mirror pointers retained
//     by live Cider knotes would dangle.
//
//  2. Configure hooks in run_machine() once the ThreadHosts port allocator and
//     VFS exist:
//       - reserve_port/release_port: reserve a guest Mach thread port and push
//         it onto a one-entry-per-port queue that PortHooks::allocate_thread
//         pops before allocating a fresh port.  release_port is idempotent
//         (if the scheduler already retired the port, do nothing).
//       - optional create_thread: create the thread for the reserved port; it
//         may use a Scheduler extension to launch while no guest thread is
//         current (Scheduler::create requires a runnable current thread).
//       - ident_to_host/ident_to_guest: translate EVFILT_READ/WRITE/VNODE/
//         SOCK/EXCEPT idents through the exec VFS (same fd filters as the
//         runtime's existing kevent path).
//
//  3. In runtime.cpp kqueue_call():
//       - route B_kqueue_workloop_ctl through bridge.workloop_ctl(guest, a);
//       - route B_kevent_id through bridge.kevent_id(guest, *thread_state, a)
//         and return its err/v0/v1.  This replaces the inline
//         sync_workloop_mirrors/mirror_workloop_word code in runtime.cpp and
//         thread_service.cpp (they are two separate maps today; keep only the
//         bridge's) and the inline fd translation/post-spawn block for
//         kevent_id.  Note: kernel/kevent.cpp defines NOTE_WL_THREAD_REQUEST
//         as 0x1 (0x100 is NOTE_WL_IGNORE_ESTALE, 0x80 DISCOVER_OWNER); the
//         bridge uses Cider's constants.
//
//  4. In runtime dispatch (before thread::dispatch), intercept
//     B_workq_kernreturn with args[0] == 0x100:
//       auto r = bridge.workloop_return(guest, *thread_state, args);
//       if r.err -> syscall error;
//       if r.restart -> save r.next in RuntimeServices and skip applying
//                      trap.x return registers to cpu in run_machine; assign
//                      cpu = r.next (and guest->tsd = r.next.tpidrro_el0);
//       if r.exit_thread -> scheduler.request_exit(*thread_state, 0), success.
//     Remove the old 0x100 request_exit branch in thread_service.cpp (or leave
//     it unreachable after the runtime interception).
//
//  5. For asynchronous workloop knotes (timers, Mach ports, fds, signals,
//     proc), call bridge.poll(guest, state) at a stopped boundary with a
//     runnable current guest thread (or provide create_thread for idle
//     wakeups).  Cider's workloop_request() is suspended, so without polling
//     those activations are only serviced on the next kevent_id or return.
//     The runtime's unbounded Idle ::pause() also needs a bounded poll/wake
//     path for workloop timers/ports.
//
//  6. NOTE_WL_SYNC_WAIT (0x4) changes are passed to Cider and block the host
//     thread in its futex wait; cooperative parking/wakeup needs Scheduler
//     park/wake support and is not implemented here.  EVFILT_MACHPORT explicit
//     receive buffers (ext[0] nonzero) are not mirrored; stack-data Mach port
//     delivery (data buffer) is translated.
#include "workloop_worker.h"

#include "arch/arm64/vm/guest_memory_view.h"
#include "darwin.h"
#include "kevent.h"
#include "kevent_guest_scope.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <new>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cider::unrosetta2::thread {
namespace {

namespace d = idroid::darwin;

using GuestMode = api::MemoryProtection;

bool guest_accessible(const Guest& guest, uint64_t addr, uint64_t size, uint32_t access) {
  if (access == 0 || (access & ~(Read | Write)) || (size && !addr) ||
      size > UINT64_MAX - addr)
    return false;
  const auto view = guest_memory_view(guest);
  for (GuestMode mode : {GuestMode::read, GuestMode::write}) {
    if (!(access & static_cast<uint32_t>(mode))) continue;
    auto pos = addr;
    auto left = size;
    while (left) {
      auto span = api::checked_guest_span(view, pos, left, mode);
      if (!span.size) return false;
      pos += span.size;
      left -= span.size;
    }
  }
  return true;
}

int guest_prepare(api::GuestCopyRange& out, const Guest& guest, uint64_t addr,
                  uint64_t size, GuestMode mode) {
  if (size && !addr) {
    out = {};
    return d::EFAULT_;
  }
  if (!out.prepare(guest_memory_view(guest), addr, size, mode)) return d::EFAULT_;
  return 0;
}

int guest_read(const Guest& guest, uint64_t addr, void* dst, size_t size) {
  api::GuestCopyRange range;
  if (int err = guest_prepare(range, guest, addr, size, GuestMode::read)) return err;
  return range.copy_in(dst, size) ? 0 : d::EFAULT_;
}

int guest_write(const Guest& guest, uint64_t addr, const void* src, size_t size) {
  api::GuestCopyRange range;
  if (int err = guest_prepare(range, guest, addr, size, GuestMode::write)) return err;
  return range.copy_out(src, size) ? 0 : d::EFAULT_;
}

bool guest_instruction(const Guest& guest, uint64_t addr) {
  if (!addr || (addr & 3) || addr > UINT64_MAX - 4) return false;
  if (guest.translate(addr, 4, Execute)) return true;
  for (unsigned i = 0; i < 4; ++i)
    if (!guest.translate(addr + i, 1, Execute)) return false;
  return true;
}

// Cider's kernel/kevent.cpp Kev layout (kevent_qos_s, 72 bytes).
constexpr uint64_t kKevSize = 72;
constexpr size_t kOffIdent = 0;
constexpr size_t kOffFilter = 8;
constexpr size_t kOffFlags = 10;
constexpr size_t kOffQos = 12;
constexpr size_t kOffFflags = 24;
constexpr size_t kOffExt0 = 40;
constexpr size_t kOffExt1 = 48;
constexpr size_t kOffExt2 = 56;
constexpr size_t kOffExt3 = 64;

constexpr int16_t kEvfiltWorkloop = -17;
constexpr int16_t kEvfiltRead = -1;
constexpr int16_t kEvfiltWrite = -2;
constexpr int16_t kEvfiltVnode = -4;
constexpr int16_t kEvfiltProc = -5;
constexpr int16_t kEvfiltSignal = -6;
constexpr int16_t kEvfiltTimer = -7;
constexpr int16_t kEvfiltMachport = -8;
constexpr int16_t kEvfiltUser = -10;
constexpr int16_t kEvfiltSock = -13;
constexpr int16_t kEvfiltMemorystatus = -14;
constexpr int16_t kEvfiltExcept = -15;

constexpr uint16_t kEvAdd = 0x1;
constexpr uint16_t kEvDelete = 0x2;
constexpr uint16_t kEvEnable = 0x4;

// Values from kernel/kevent.cpp (XNU bsd/sys/event.h).  The macOS 27
// libdispatch intermediate-owner hint is 0x388 = DISCOVER_INTERMEDIATE |
// IGNORE_ESTALE | DISCOVER_OWNER | SYNC_WAKE.
constexpr uint32_t kNoteWlThreadRequest = 0x00000001;
constexpr uint32_t kNoteWlSyncWait = 0x00000004;
constexpr uint32_t kNoteWlSyncWake = 0x00000008;
constexpr uint32_t kNoteWlEndOwnership = 0x00000020;
constexpr uint32_t kNoteWlDiscoverOwner = 0x00000080;
constexpr uint32_t kNoteWlIgnoreEstale = 0x00000100;
constexpr uint32_t kNoteWlDiscoverIntermediate = 0x00000200;
constexpr uint32_t kNoteTrigger = 0x01000000;

// XNU workqueue upcall flags/layout (ports/upstream/threads/threads_adapter.cpp
// and kernel/threads.cpp).
constexpr uint32_t kWqFlagPrioQos = 0x00004000;
constexpr uint32_t kWqFlagOvercommit = 0x00010000;
constexpr uint32_t kWqFlagReuse = 0x00020000;
constexpr uint32_t kWqFlagNewsPI = 0x00040000;
constexpr uint32_t kWqFlagKevent = 0x00080000;
constexpr uint32_t kWqFlagTsdBaseSet = 0x00200000;
constexpr uint32_t kWqFlagWorkloop = 0x00400000;
constexpr uint32_t kWqFlagCooperative = 0x01000000;

constexpr uint64_t kWqStackSize = 512 * 1024;
constexpr uint64_t kWqGuardPage = 4096;
constexpr uint64_t kWqPthreadOffset = 12 * 1024;
constexpr uint64_t kWqEventListLen = 16;
constexpr uint64_t kWqEventSize = 72;
constexpr uint64_t kWqDataSize = 32 * 1024;
constexpr uint64_t kGuestPageSize = 4096;

// Default guest priority word (LocalState::qos_priority): QoS class default
// (4) and a valid relpri byte, matching kernel/threads.cpp's default.
constexpr uint64_t kDefaultWorkerQos = 0x000008ff;

template<class T>
T load_field(const uint8_t* p, size_t offset) {
  T value{};
  std::memcpy(&value, p + offset, sizeof value);
  return value;
}

template<class T>
void store_field(uint8_t* p, size_t offset, T value) {
  std::memcpy(p + offset, &value, sizeof value);
}

bool fd_filter(int16_t filter) {
  return filter == kEvfiltRead || filter == kEvfiltWrite || filter == kEvfiltVnode ||
         filter == kEvfiltSock || filter == kEvfiltExcept;
}

bool async_filter(int16_t filter) {
  return filter == kEvfiltRead || filter == kEvfiltWrite || filter == kEvfiltVnode ||
         filter == kEvfiltProc || filter == kEvfiltSignal || filter == kEvfiltTimer ||
         filter == kEvfiltMachport || filter == kEvfiltSock ||
         filter == kEvfiltMemorystatus || filter == kEvfiltExcept;
}

uint32_t worker_flags(uint64_t qos) {
  const uint32_t q = static_cast<uint32_t>(qos);
  // Cider's decode_pthread_priority reads the base QoS class from bits 8..13;
  // override bits above it only affect host nice, not the guest upcall flags.
  const uint32_t bits = (q >> 8) & 0x3f;
  const uint32_t qos_class = bits ? static_cast<uint32_t>(__builtin_ctz(bits)) + 1u : 4u;
  uint32_t flags = kWqFlagNewsPI | kWqFlagPrioQos | (qos_class & 0xfff) |
                   kWqFlagTsdBaseSet | kWqFlagKevent | kWqFlagWorkloop;
  if (q & 0x80000000u) flags |= kWqFlagOvercommit;
  if (q & 0x08000000u) flags |= kWqFlagCooperative;
  return flags;
}

struct Layout {
  uint64_t base = 0;
  uint64_t map_size = 0;
  uint64_t stacklow = 0;
  uint64_t self = 0;
  uint64_t list = 0;
  uint64_t data = 0;
  uint64_t tsd = 0;
  uint64_t port_slot = 0;
  uint64_t pthread = 0;
};

struct ChangeNote {
  int16_t filter = 0;
  uint16_t flags = 0;
  uint32_t qos = 0;
  uint32_t fflags = 0;
  uint64_t ext1_host = 0;
  uint64_t ext1_guest = 0;
  uint64_t mask = 0;
  uint64_t expected = 0;
  bool workloop = false;
  bool intermediate = false;
  bool discover_owner = false;
  bool end_ownership = false;
  bool thread_request = false;
  bool user_trigger = false;
  bool async_add = false;
  bool dirty_hint = false;
};

}  // namespace

struct WorkloopBridge::Impl {
  WorkloopHooks hooks;

  // Stable host words for guest workloop queue-state addresses.  std::map
  // nodes keep their address across insertions; host_to_guest maps that
  // address back so events returned by Cider can be translated to guest VAs.
  struct MirrorSlot {
    uint64_t value = 0;
  };
  std::map<uint64_t, MirrorSlot> mirrors;
  std::unordered_map<uint64_t, uint64_t> host_to_guest;

  struct WorkloopInfo {
    uint64_t id = 0;
    uint32_t qos = 0;
    uint64_t state_addr = 0;  // primary guest dq_state address from THREAD_REQUEST
    uint32_t owner_hint = 0;  // owner port | 3 from DISCOVER_OWNER / END_OWNERSHIP
    bool thread_request = false;
    bool async_possible = false;
    bool dirty = false;
    uint32_t worker_port = 0;
    // Cider servicer token of an in-progress collection whose worker launch
    // failed; reusing it lets a later retry collect without wedging servicing.
    uint32_t service_token = 0;
  };
  std::unordered_map<uint64_t, WorkloopInfo> workloops;

  struct Worker {
    uint32_t port = 0;
    uint64_t workloop_id = 0;
    uint64_t qos = 0;
    Layout layout;
    uint32_t flags = 0;
  };
  std::unordered_map<uint32_t, Worker> workers;

  struct ReleasedStack {
    uint64_t base = 0;
    uint64_t size = 0;
  };
  std::vector<ReleasedStack> releases;

  uint32_t synthetic_seq = 0;

  uint32_t synthetic_token() {
    // Real ARM64 Mach names are (index << 8) | 3 with index < 65536
    // (kernel/ipc.cpp name_of).  Stay outside that range and keep low bits 3.
    ++synthetic_seq;
    return 0xFF000003u | ((synthetic_seq & 0xFFu) << 8);
  }

  uint64_t* mirror(Guest& guest, uint64_t guest_addr, int& err) {
    err = 0;
    auto it = mirrors.find(guest_addr);
    uint64_t value = 0;
    if (const uint8_t* p = guest.translate(guest_addr, sizeof value, Read)) {
      std::memcpy(&value, p, sizeof value);
    } else if (guest_read(guest, guest_addr, &value, sizeof value) != 0) {
      err = d::EFAULT_;
      return nullptr;
    }
    if (it == mirrors.end()) {
      auto [pos, inserted] = mirrors.emplace(guest_addr, MirrorSlot{value});
      if (!inserted) {
        err = d::ENOMEM_;
        return nullptr;
      }
      host_to_guest.emplace(reinterpret_cast<uint64_t>(&pos->second.value), guest_addr);
      return &pos->second.value;
    }
    it->second.value = value;
    return &it->second.value;
  }

  void refresh_mirrors(Guest& guest) {
    for (auto& [addr, slot] : mirrors) {
      uint64_t value = 0;
      if (const uint8_t* p = guest.translate(addr, sizeof value, Read)) {
        std::memcpy(&value, p, sizeof value);
        slot.value = value;
      } else if (guest_read(guest, addr, &value, sizeof value) == 0) {
        slot.value = value;
      }
    }
  }

  WorkloopInfo& ensure_workloop(uint64_t id) {
    auto [it, inserted] = workloops.try_emplace(id, WorkloopInfo{});
    it->second.id = id;
    return it->second;
  }

  void translate_events(uint8_t* events, size_t n, uint64_t data_host_lo,
                        uint64_t data_host_hi, uint64_t data_guest) const {
    for (size_t i = 0; i < n; ++i) {
      uint8_t* ev = events + i * kKevSize;
      const int16_t filter = load_field<int16_t>(ev, kOffFilter);
      for (size_t k = 0; k < 4; ++k) {
        uint64_t value = load_field<uint64_t>(ev, kOffExt0 + k * 8);
        if (!value) continue;
        auto hit = host_to_guest.find(value);
        if (hit != host_to_guest.end()) {
          store_field<uint64_t>(ev, kOffExt0 + k * 8, hit->second);
          continue;
        }
        if (data_host_lo && value >= data_host_lo && value < data_host_hi) {
          store_field<uint64_t>(ev, kOffExt0 + k * 8,
                                data_guest + (value - data_host_lo));
        }
      }
      if (hooks.ident_to_guest && fd_filter(filter)) {
        uint64_t ident = load_field<uint64_t>(ev, kOffIdent);
        if (hooks.ident_to_guest(hooks.context, filter, &ident) == 0)
          store_field<uint64_t>(ev, kOffIdent, ident);
      }
    }
  }

  int translate_changes(Guest& guest, uint8_t* changes, size_t nchanges,
                        bool lenient_ident, std::vector<ChangeNote>& notes) {
    notes.clear();
    notes.reserve(nchanges);
    for (size_t i = 0; i < nchanges; ++i) {
      uint8_t* c = changes + i * kKevSize;
      ChangeNote note{};
      note.filter = load_field<int16_t>(c, kOffFilter);
      note.flags = load_field<uint16_t>(c, kOffFlags);
      note.qos = static_cast<uint32_t>(load_field<int32_t>(c, kOffQos));
      note.fflags = load_field<uint32_t>(c, kOffFflags);
      note.mask = load_field<uint64_t>(c, kOffExt2);
      note.expected = load_field<uint64_t>(c, kOffExt3);
      if (note.filter == kEvfiltWorkloop) {
        note.workloop = true;
        note.intermediate = (note.fflags & kNoteWlDiscoverIntermediate) != 0;
        note.discover_owner = (note.fflags & kNoteWlDiscoverOwner) != 0;
        note.end_ownership = (note.fflags & kNoteWlEndOwnership) != 0;
        note.thread_request = (note.fflags & kNoteWlThreadRequest) != 0;
        note.ext1_guest = load_field<uint64_t>(c, kOffExt1);
        if (note.ext1_guest) {
          int err = 0;
          uint64_t* host = mirror(guest, note.ext1_guest, err);
          if (!host) return err ? err : d::EFAULT_;
          note.ext1_host = reinterpret_cast<uint64_t>(host);
          store_field<uint64_t>(c, kOffExt1, note.ext1_host);
        }
      } else {
        if (fd_filter(note.filter) && hooks.ident_to_host) {
          uint64_t ident = load_field<uint64_t>(c, kOffIdent);
          const int err = hooks.ident_to_host(hooks.context, note.filter, &ident);
          if (err) {
            if (!lenient_ident) return err;
            // Let Cider turn the invalid descriptor into an EV_ERROR event.
            ident = static_cast<uint64_t>(-1);
          }
          store_field<uint64_t>(c, kOffIdent, ident);
        }
        note.user_trigger = note.filter == kEvfiltUser && (note.fflags & kNoteTrigger);
        note.async_add = async_filter(note.filter) &&
                         ((note.flags & kEvAdd) || (note.flags & kEvEnable));
        note.dirty_hint = (note.flags & kEvAdd) || (note.flags & kEvEnable) ||
                          note.user_trigger;
      }
      notes.push_back(note);
    }
    return 0;
  }

  void apply_notes(uint64_t id, const std::vector<ChangeNote>& notes,
                   uint32_t current_port) {
    if (!id) return;
    WorkloopInfo& info = ensure_workloop(id);
    for (const ChangeNote& n : notes) {
      if (n.workloop) {
        // Cider returns before any owner/request work for the intermediate hint.
        if (n.intermediate) continue;
        bool stale = false;
        if (n.ext1_host) {
          const uint64_t cur = *reinterpret_cast<const uint64_t*>(n.ext1_host);
          stale = n.mask && ((cur & n.mask) != (n.expected & n.mask));
        }
        if (!stale && n.discover_owner && n.ext1_host) {
          const uint64_t cur = *reinterpret_cast<const uint64_t*>(n.ext1_host);
          const uint32_t name = static_cast<uint32_t>(cur) & ~3u;
          if (name) {
            const uint32_t owner = name | 3u;
            info.owner_hint = (info.worker_port && info.worker_port == owner) ? 0 : owner;
          }
          if (n.ext1_guest && !info.state_addr) info.state_addr = n.ext1_guest;
        }
        if (n.end_ownership && info.owner_hint && info.owner_hint == current_port)
          info.owner_hint = 0;
        // Cider's active-work request check runs here, before the stale return.
        if (!info.owner_hint && !info.worker_port) info.dirty = true;
        if (stale) continue;
        if (n.thread_request) {
          if (n.flags & kEvDelete) {
            info.thread_request = false;
            if (info.state_addr && info.state_addr == n.ext1_guest) info.state_addr = 0;
          } else {
            info.thread_request = true;
            // The workloop's thread-request knote is the one wl_lock_owner
            // scans; track its state word address (0 if the change has none).
            info.state_addr = n.ext1_guest;
            const uint32_t qbits = (n.qos >> 8) & 0x3fff;
            if (qbits) {
              info.qos = n.qos;
              info.dirty = true;
            }
          }
        }
        (void)kNoteWlSyncWait;
        (void)kNoteWlSyncWake;
        (void)kNoteWlIgnoreEstale;
      } else {
        if (n.async_add) info.async_possible = true;
        if (n.dirty_hint) info.dirty = true;
      }
    }
    // A foreign owner suppresses Cider's thread request until END_OWNERSHIP.
    if (info.owner_hint && !info.worker_port) info.dirty = false;
  }

  uint32_t lock_owner(const WorkloopInfo& info) const {
    if (!info.thread_request || !info.state_addr) return 0;
    auto it = mirrors.find(info.state_addr);
    if (it == mirrors.end()) return 0;
    const uint32_t name = static_cast<uint32_t>(it->second.value) & ~3u;
    return name ? (name | 3u) : 0;
  }

  int validate_environment(const Guest& guest, const State& state) const {
    if (!state.scheduler.enabled() || !state.registered || !state.has_thread_offsets ||
        !state.wqthread || !state.pthread_size || !state.mach_thread_self_offset ||
        state.tsd_offset > state.pthread_size ||
        state.mach_thread_self_offset > state.pthread_size - state.tsd_offset ||
        state.pthread_size - state.tsd_offset < state.mach_thread_self_offset + 4)
      return d::EINVAL_;
    if (!guest_instruction(guest, state.wqthread)) return d::EFAULT_;
    return 0;
  }

  int make_layout(Guest& guest, const State& state, Layout& out) {
    if (int err = validate_environment(guest, state)) return err;
    const uint64_t requested =
        kWqStackSize + kWqGuardPage + kWqPthreadOffset + state.pthread_size;
    const uint64_t map_size =
        (requested + kGuestPageSize - 1) & ~(kGuestPageSize - 1);
    uint64_t base = 0;
    if (guest.map_anonymous(0, map_size, Read | Write, false, &base) != 0)
      return d::ENOMEM_;
    if (guest.protect(base, kWqGuardPage, 0) != 0) {
      guest.deallocate(base, map_size);
      return d::ENOMEM_;
    }
    Layout layout;
    layout.base = base;
    layout.map_size = map_size;
    layout.stacklow = base + kWqGuardPage;
    layout.self = base + kWqStackSize + kWqGuardPage + kWqPthreadOffset;
    layout.list = layout.self - kWqEventListLen * kWqEventSize;
    layout.data = layout.list - kWqDataSize - 16;
    layout.tsd = layout.self + state.tsd_offset;
    layout.port_slot = layout.tsd + state.mach_thread_self_offset;
    layout.pthread = layout.self;
    if (!guest_accessible(guest, layout.tsd,
                          state.pthread_size - state.tsd_offset, Read | Write) ||
        !guest_accessible(guest, layout.port_slot, sizeof(uint32_t), Read | Write) ||
        (layout.port_slot & 3) ||
        !guest.translate(layout.data, layout.self - layout.data, Write)) {
      guest.deallocate(base, map_size);
      return d::EFAULT_;
    }
    out = layout;
    return 0;
  }

  void release_layout(Guest& guest, const Layout& layout) {
    if (layout.base && layout.map_size) guest.deallocate(layout.base, layout.map_size);
  }

  ThreadStart make_start(const State& state, const Layout& layout, uint32_t port,
                         size_t nevents, size_t data_left, uint64_t qos) const {
    ThreadStart start{};
    start.cpu.pc = state.wqthread;
    start.cpu.sp = (layout.data + data_left) & ~uint64_t{15};
    start.cpu.x[0] = layout.self;
    start.cpu.x[1] = port;
    start.cpu.x[2] = layout.stacklow;
    start.cpu.x[3] = layout.list;
    start.cpu.x[4] = worker_flags(qos);
    start.cpu.x[5] = nevents;
    start.cpu.tsd = layout.tsd;
    start.cpu.tpidr_el0 = 0;  // guest CPU number / cluster id (single vCPU)
    start.cpu.tpidrro_el0 = layout.tsd;
    start.cpu.x[18] = layout.tsd;
    start.pthread = layout.pthread;
    start.port_slot = layout.port_slot;
    start.qos_priority = static_cast<uint32_t>(qos);
    return start;
  }

  CpuContext make_restart_context(const State& state, const Worker& worker,
                                  size_t nevents, size_t data_left) const {
    CpuContext cpu{};
    cpu.pc = state.wqthread;
    cpu.sp = (worker.layout.data + data_left) & ~uint64_t{15};
    cpu.x[0] = worker.layout.self;
    cpu.x[1] = worker.port;
    cpu.x[2] = worker.layout.stacklow;
    cpu.x[3] = worker.layout.list;
    cpu.x[4] = worker.flags | kWqFlagReuse;
    cpu.x[5] = nevents;
    cpu.tsd = worker.layout.tsd;
    cpu.tpidr_el0 = 0;  // guest CPU number / cluster id (single vCPU)
    cpu.tpidrro_el0 = worker.layout.tsd;
    cpu.x[18] = worker.layout.tsd;
    return cpu;
  }

  int write_events_to_guest(Guest& guest, const Layout& layout, uint64_t id,
                            const uint8_t* events, size_t nevents,
                            const uint8_t* host_data, size_t data_size,
                            size_t data_left) {
    if (!events || !nevents || nevents > kWqEventListLen || data_size != kWqDataSize ||
        !host_data || data_left > data_size)
      return d::EINVAL_;
    std::vector<uint8_t> ev(nevents * kWqEventSize);
    std::memcpy(ev.data(), events, ev.size());
    const uint64_t data_host_lo = reinterpret_cast<uint64_t>(host_data);
    translate_events(ev.data(), nevents, data_host_lo, data_host_lo + data_size,
                     layout.data);
    if (int err = guest_write(guest, layout.list, ev.data(), ev.size())) return err;
    if (int err = guest_write(guest, layout.list - 8, &id, sizeof id)) return err;
    const size_t used = data_size - data_left;
    if (used) {
      if (int err = guest_write(guest, layout.data + data_left,
                                host_data + data_left, used))
        return err;
    }
    return 0;
  }

  void queue_release(const Layout& layout) {
    if (layout.base && layout.map_size)
      releases.push_back(ReleasedStack{layout.base, layout.map_size});
  }
};

WorkloopBridge::WorkloopBridge() : impl_(std::make_unique<Impl>()) {}
WorkloopBridge::WorkloopBridge(WorkloopHooks hooks)
    : impl_(std::make_unique<Impl>()) {
  impl_->hooks = hooks;
}
WorkloopBridge::~WorkloopBridge() = default;
WorkloopBridge::WorkloopBridge(WorkloopBridge&&) noexcept = default;
WorkloopBridge& WorkloopBridge::operator=(WorkloopBridge&&) noexcept = default;

void WorkloopBridge::set_hooks(WorkloopHooks hooks) { impl_->hooks = hooks; }
WorkloopHooks WorkloopBridge::hooks() const { return impl_->hooks; }

void WorkloopBridge::reset() {
  impl_->mirrors.clear();
  impl_->host_to_guest.clear();
  impl_->workloops.clear();
  impl_->workers.clear();
  impl_->releases.clear();
  impl_->synthetic_seq = 0;
}

WorkloopSysResult WorkloopBridge::workloop_ctl(Guest& guest, const uint64_t* a) {
  WorkloopSysResult res{};
  if (!a) {
    res.err = d::EFAULT_;
    return res;
  }
  if (a[3] < 16 || !a[2] || a[3] > 4096) {
    res.err = d::EINVAL_;
    return res;
  }
  std::vector<uint8_t> params(static_cast<size_t>(a[3]));
  if (guest_read(guest, a[2], params.data(), params.size()) != 0) {
    res.err = d::EFAULT_;
    return res;
  }
  uint64_t id = 0;
  std::memcpy(&id, params.data() + 8, sizeof id);
  uint64_t hargs[4] = {a[0], a[1], reinterpret_cast<uint64_t>(params.data()), a[3]};
  const idroid::trap::Sys result = idroid::kevent::workloop_ctl(hargs);
  res.err = result.err;
  res.v0 = result.v0;
  res.v1 = result.v1;
  if (!res.err) {
    if (a[0] == 1 && id) {
      impl_->ensure_workloop(id);
    } else if (a[0] == 2) {
      forget_workloop(id);
    }
  }
  return res;
}

WorkloopKeventResult WorkloopBridge::kevent_id(Guest& guest, State& state,
                                               const uint64_t* a) {
  WorkloopKeventResult res{};
  if (!a) {
    res.err = d::EFAULT_;
    return res;
  }
  reap_stacks(guest);
  const uint64_t id = a[0];
  const int64_t nchanges_i = static_cast<int64_t>(a[2]);
  const int64_t nevents_i = static_cast<int64_t>(a[4]);
  if (nchanges_i < 0 || nchanges_i > 65536 || nevents_i < 0 || nevents_i > 65536) {
    res.err = d::EINVAL_;
    return res;
  }
  if (nchanges_i && !a[1]) {
    res.err = d::EFAULT_;
    return res;
  }
  if (nevents_i && !a[3]) {
    res.err = d::EFAULT_;
    return res;
  }
  const size_t nchanges = static_cast<size_t>(nchanges_i);
  const size_t nevents = static_cast<size_t>(nevents_i);
  std::vector<uint8_t> changes(nchanges * kKevSize);
  std::vector<ChangeNote> notes;
  impl_->refresh_mirrors(guest);
  if (nchanges) {
    if (guest_read(guest, a[1], changes.data(), changes.size()) != 0) {
      res.err = d::EFAULT_;
      return res;
    }
    if (int err = impl_->translate_changes(guest, changes.data(), nchanges, false, notes)) {
      res.err = err;
      return res;
    }
  }
  std::vector<uint8_t> events(nevents * kKevSize);
  uint64_t hargs[8] = {
      a[0],
      nchanges ? reinterpret_cast<uint64_t>(changes.data()) : 0,
      a[2],
      nevents ? reinterpret_cast<uint64_t>(events.data()) : 0,
      a[4],
      a[5],
      a[6],
      a[7],
  };
  idroid::trap::Ctx dummy{};
  contract::ArmGuestMemoryProvider arm_memory(guest);
  ScopedKeventGuestReceive kevent_scope(arm_memory);
  const idroid::trap::Sys sys = idroid::kevent::kevent(dummy, 375, hargs);
  res.err = sys.err;
  res.v0 = sys.v0;
  res.v1 = sys.v1;
  if (sys.err) return res;
  size_t nout = static_cast<size_t>(sys.v0);
  if (nout > nevents) nout = nevents;
  if (nout) {
    impl_->translate_events(events.data(), nout, 0, 0, 0);
    if (guest_write(guest, a[3], events.data(), nout * kKevSize) != 0) {
      res.err = d::EFAULT_;
      return res;
    }
  }
  if (nchanges) impl_->apply_notes(id, notes, state.thread_port);
  if (id && state.scheduler.enabled()) {
    auto it = impl_->workloops.find(id);
    if (it != impl_->workloops.end()) {
      auto& info = it->second;
      if (info.dirty && !info.worker_port && !info.owner_hint) {
        const uint64_t qos = info.qos ? static_cast<uint64_t>(info.qos)
                                      : kDefaultWorkerQos;
        const int err = service_workloop(guest, state, id, qos);
        if (err == 0) {
          res.worker_spawned = true;
        } else if (err != d::EAGAIN_) {
          res.request_pending = true;
          res.workloop_id = id;
          res.workloop_qos = qos;
        }
      }
    }
  } else if (id) {
    auto it = impl_->workloops.find(id);
    if (it != impl_->workloops.end() && it->second.dirty) {
      res.request_pending = true;
      res.workloop_id = id;
      res.workloop_qos = it->second.qos ? static_cast<uint64_t>(it->second.qos)
                                        : kDefaultWorkerQos;
    }
  }
  return res;
}

WorkloopReturnResult WorkloopBridge::workloop_return(Guest& guest, State& state,
                                                     const uint64_t* a) {
  WorkloopReturnResult res{};
  if (!a) {
    res.err = d::EFAULT_;
    return res;
  }
  reap_stacks(guest);
  const uint32_t port = state.thread_port;
  auto wit = impl_->workers.find(port);
  if (!port || wit == impl_->workers.end()) {
    res.err = d::EINVAL_;
    return res;
  }
  Impl::Worker& worker = wit->second;
  const uint64_t id = worker.workloop_id;
  res.workloop_id = id;
  const int64_t nchanges_i = static_cast<int64_t>(a[2]);
  if (nchanges_i < 0 || nchanges_i > 65536) {
    res.err = d::EINVAL_;
    return res;
  }
  if (nchanges_i && !a[1]) {
    res.err = d::EFAULT_;
    return res;
  }
  const size_t nchanges = static_cast<size_t>(nchanges_i);
  std::vector<uint8_t> changes(nchanges * kKevSize);
  std::vector<ChangeNote> notes;
  impl_->refresh_mirrors(guest);
  if (nchanges) {
    if (guest_read(guest, a[1], changes.data(), changes.size()) != 0) {
      res.err = d::EFAULT_;
      return res;
    }
    if (int err = impl_->translate_changes(guest, changes.data(), nchanges, true, notes)) {
      res.err = err;
      return res;
    }
  }
  const uint64_t changes_ptr =
      nchanges ? reinterpret_cast<uint64_t>(changes.data()) : 0;
  uint64_t left = 0;
  int n = 0;
  const uint8_t* host_region =
      guest.translate(worker.layout.data, worker.layout.self - worker.layout.data, Write);
  if (host_region) {
    const uint64_t data_host = reinterpret_cast<uint64_t>(host_region);
    const uint64_t list_host = data_host + (worker.layout.list - worker.layout.data);
    {
      contract::ArmGuestMemoryProvider arm_memory(guest);
      ScopedKeventGuestReceive kevent_scope(arm_memory, data_host, data_host + kWqDataSize);
      n = idroid::kevent::workloop_collect(
          id, changes_ptr, static_cast<int>(nchanges), list_host, data_host, kWqDataSize,
          &left, true, port);
    }
    if (n > 0) {
      impl_->translate_events(reinterpret_cast<uint8_t*>(list_host), static_cast<size_t>(n),
                              data_host, data_host + kWqDataSize, worker.layout.data);
    }
  } else {
    std::vector<uint8_t> evbuf(8 + kWqEventListLen * kWqEventSize);
    std::vector<uint8_t> databuf(kWqDataSize);
    uint8_t* list = evbuf.data() + 8;
    {
      contract::ArmGuestMemoryProvider arm_memory(guest);
      ScopedKeventGuestReceive kevent_scope(
          arm_memory, reinterpret_cast<uint64_t>(databuf.data()),
          reinterpret_cast<uint64_t>(databuf.data() + databuf.size()));
      n = idroid::kevent::workloop_collect(
          id, changes_ptr, static_cast<int>(nchanges),
          reinterpret_cast<uint64_t>(list), reinterpret_cast<uint64_t>(databuf.data()),
          kWqDataSize, &left, true, port);
    }
    if (n > 0) {
      if (int err = impl_->write_events_to_guest(guest, worker.layout, id, list,
                                                 static_cast<size_t>(n), databuf.data(),
                                                 kWqDataSize, static_cast<size_t>(left))) {
        res.err = err;
        return res;
      }
    }
  }
  if (n < 0) {
    res.err = d::EINVAL_;
    return res;
  }
  if (nchanges) impl_->apply_notes(id, notes, port);
  auto& info = impl_->ensure_workloop(id);
  if (n > 0) {
    res.restart = true;
    res.next = impl_->make_restart_context(state, worker, static_cast<size_t>(n),
                                           static_cast<size_t>(left));
    info.worker_port = port;
    info.service_token = 0;
    info.dirty = false;
    return res;
  }
  res.exit_thread = true;
  info.worker_port = 0;
  info.service_token = 0;
  impl_->queue_release(worker.layout);
  impl_->workers.erase(wit);
  if (!info.owner_hint && (info.thread_request || info.async_possible))
    info.dirty = true;
  return res;
}

int WorkloopBridge::service_workloop(Guest& guest, State& state, uint64_t id,
                                     uint64_t qos) {
  if (!id) return d::EINVAL_;
  if (int err = impl_->validate_environment(guest, state)) return err;
  reap_stacks(guest);
  auto& info = impl_->ensure_workloop(id);
  if (info.worker_port) return d::EAGAIN_;
  impl_->refresh_mirrors(guest);
  if (info.owner_hint || impl_->lock_owner(info)) return d::EAGAIN_;
  if (state.scheduler.live_count() >= Scheduler::kMaxThreads) return d::EAGAIN_;
  if (!qos) qos = info.qos ? static_cast<uint64_t>(info.qos) : kDefaultWorkerQos;

  const uint32_t token = info.service_token ? info.service_token : impl_->synthetic_token();
  std::vector<uint8_t> evbuf(8 + kWqEventListLen * kWqEventSize);
  std::vector<uint8_t> databuf(kWqDataSize);
  uint8_t* list = evbuf.data() + 8;
  uint64_t left = 0;
  int n = 0;
  {
    contract::ArmGuestMemoryProvider arm_memory(guest);
    ScopedKeventGuestReceive kevent_scope(
        arm_memory, reinterpret_cast<uint64_t>(databuf.data()),
        reinterpret_cast<uint64_t>(databuf.data() + databuf.size()));
    n = idroid::kevent::workloop_collect(
        id, 0, 0, reinterpret_cast<uint64_t>(list),
        reinterpret_cast<uint64_t>(databuf.data()), kWqDataSize, &left, false, token);
  }
  if (n <= 0) {
    info.service_token = 0;
    info.dirty = false;
    return n == 0 ? d::EAGAIN_ : d::EINVAL_;
  }
  // Cider now records `token` as the servicer; keep it across a failed launch
  // so the next retry collects with the same token instead of being rejected.
  info.service_token = token;

  Layout layout;
  int err = impl_->make_layout(guest, state, layout);
  if (err) return err;
  err = impl_->write_events_to_guest(guest, layout, id, list, static_cast<size_t>(n),
                                     databuf.data(), kWqDataSize,
                                     static_cast<size_t>(left));
  if (err) {
    impl_->release_layout(guest, layout);
    return err;
  }

  uint32_t reserved = 0;
  if (impl_->hooks.reserve_port) {
    reserved = impl_->hooks.reserve_port(impl_->hooks.context);
    if (!reserved) {
      impl_->release_layout(guest, layout);
      return d::EAGAIN_;
    }
  }
  ThreadStart start = impl_->make_start(state, layout, reserved,
                                        static_cast<size_t>(n),
                                        static_cast<size_t>(left), qos);
  uint32_t created = 0;
  if (impl_->hooks.create_thread && reserved) {
    err = impl_->hooks.create_thread(impl_->hooks.context, guest, state, start, reserved);
    if (err) {
      // The callback owns the reserved port on failure.
      impl_->release_layout(guest, layout);
      return err;
    }
    created = reserved;
  } else {
    err = state.scheduler.create(guest, state, start, created);
    if (err) {
      if (reserved && impl_->hooks.release_port)
        impl_->hooks.release_port(impl_->hooks.context, reserved);
      impl_->release_layout(guest, layout);
      return err;
    }
    if (reserved && created != reserved && impl_->hooks.release_port)
      impl_->hooks.release_port(impl_->hooks.context, reserved);
  }
  if (created != token)
    idroid::kevent::workloop_rebind_thread(id, token, created);

  Impl::Worker worker;
  worker.port = created;
  worker.workloop_id = id;
  worker.qos = qos;
  worker.layout = layout;
  worker.flags = start.cpu.x[4];
  impl_->workers[created] = worker;
  info.worker_port = created;
  info.service_token = 0;
  info.qos = static_cast<uint32_t>(qos);
  info.dirty = false;
  return 0;
}

int WorkloopBridge::poll(Guest& guest, State& state) {
  reap_stacks(guest);
  if (!state.scheduler.enabled()) return 0;
  std::vector<uint64_t> ids;
  for (const auto& [id, info] : impl_->workloops) {
    if (!id || info.worker_port || info.owner_hint) continue;
    if (info.dirty || info.async_possible || info.service_token) ids.push_back(id);
  }
  int spawned = 0;
  for (uint64_t id : ids) {
    if (service_workloop(guest, state, id, 0) == 0) ++spawned;
  }
  return spawned;
}

std::vector<WorkloopWorkItem> WorkloopBridge::pending_work() const {
  std::vector<WorkloopWorkItem> out;
  for (const auto& [id, info] : impl_->workloops) {
    if (!id || info.worker_port || info.owner_hint) continue;
    if (!info.dirty && !info.async_possible && !info.service_token) continue;
    out.push_back(WorkloopWorkItem{
        id, info.qos ? static_cast<uint64_t>(info.qos) : kDefaultWorkerQos,
        info.async_possible});
  }
  return out;
}

Result WorkloopBridge::spawn_worker(Guest& guest, State& state, uint64_t id,
                                    uint64_t qos, const uint8_t* events,
                                    size_t nevents, const uint8_t* host_data,
                                    size_t data_size, size_t data_left,
                                    uint32_t service_token) {
  if (!id || !events || !nevents || nevents > kWqEventListLen || !host_data ||
      data_size != kWqDataSize || data_left > data_size)
    return {.err = d::EINVAL_};
  if (int err = impl_->validate_environment(guest, state)) return {.err = err};
  reap_stacks(guest);
  if (state.scheduler.live_count() >= Scheduler::kMaxThreads)
    return {.err = d::EAGAIN_};
  if (!qos) qos = kDefaultWorkerQos;
  Layout layout;
  if (int err = impl_->make_layout(guest, state, layout)) return {.err = err};
  if (int err = impl_->write_events_to_guest(guest, layout, id, events, nevents,
                                             host_data, data_size, data_left)) {
    impl_->release_layout(guest, layout);
    return {.err = err};
  }
  ThreadStart start = impl_->make_start(state, layout, 0, nevents, data_left, qos);
  uint32_t port = 0;
  if (int err = state.scheduler.create(guest, state, start, port)) {
    impl_->release_layout(guest, layout);
    return {.err = err};
  }
  if (service_token && service_token != port)
    idroid::kevent::workloop_rebind_thread(id, service_token, port);
  Impl::Worker worker;
  worker.port = port;
  worker.workloop_id = id;
  worker.qos = qos;
  worker.layout = layout;
  worker.flags = start.cpu.x[4];
  impl_->workers[port] = worker;
  auto& info = impl_->ensure_workloop(id);
  info.worker_port = port;
  info.service_token = 0;
  info.qos = static_cast<uint32_t>(qos);
  info.dirty = false;
  return {};
}

void WorkloopBridge::reap_stacks(Guest& guest) {
  if (impl_->releases.empty()) return;
  std::vector<Impl::ReleasedStack> pending;
  pending.swap(impl_->releases);
  for (const auto& r : pending) {
    if (guest.deallocate(r.base, r.size) != 0)
      impl_->releases.push_back(r);
  }
}

void WorkloopBridge::forget_workloop(uint64_t id) {
  auto it = impl_->workloops.find(id);
  if (it != impl_->workloops.end() && it->second.worker_port == 0 &&
      it->second.service_token == 0)
    impl_->workloops.erase(it);
}

size_t WorkloopBridge::mirror_count() const { return impl_->mirrors.size(); }
size_t WorkloopBridge::known_workloop_count() const { return impl_->workloops.size(); }
size_t WorkloopBridge::worker_count() const { return impl_->workers.size(); }
bool WorkloopBridge::is_worker(uint32_t port) const {
  return impl_->workers.find(port) != impl_->workers.end();
}

}  // namespace cider::unrosetta2::thread
