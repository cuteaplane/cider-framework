#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated native tests of the UnRosetta2 thread scheduler and signal service.

Compiles the real two modules with a synthetic guest address map and fake
guest-port allocator. No ARM backend, firmware, actual host signal or guest
instruction execution is involved. Run before enabling runtime integration:

    python3 -B tests/ports/UnRosetta2/thread_scheduler.py --cxx clang++-21

Use --benchmark to time rotating boundaries with a fixed guest clock.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
UNIT = r"""
#include "thread_service.h"
#include "darwin.h"
#include "gen/trap_names.inc"
#include "signals.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <vector>

// This isolated fixture must never reach the process kqueue or VM allocator.
namespace idroid::ipc {
uint64_t voucher_key;
uint32_t voucher_name;
int thread_set_voucher_by_key(uint64_t key, uint32_t name) {
  if (name == UINT32_MAX) return 17;
  voucher_key = key;
  voucher_name = name;
  return 0;
}
struct TranslatedKeventReceive;
const TranslatedKeventReceive* set_translated_kevent_receive(const TranslatedKeventReceive*) {
  std::abort();
}
}
namespace idroid::kevent {
struct WorkloopSync;
void workq_apply(uint64_t, int) { std::abort(); }
void workloop_rebind_thread(uint64_t, uint32_t, uint32_t) { std::abort(); }
int workloop_collect(uint64_t, uint64_t, int, uint64_t, uint64_t, uint64_t,
                     uint64_t*, bool, uint32_t, WorkloopSync*) { std::abort(); }
}
namespace cider::unrosetta2 {
uint64_t fake_counter = 0;
uint64_t counter_ticks() { return fake_counter; }
}
// The host timeout path is not exercised by these tests.
namespace idroid::darwin { int err(int e) { return e == EINTR ? EINTR_ : EIO_; } }

using namespace cider::unrosetta2;
namespace t = cider::unrosetta2::thread;
namespace d = idroid::darwin;
using namespace idroid::gen;

#define CHECK(x) do { if (!(x)) { std::cerr << "line " << __LINE__ << ": " << #x << '\n'; std::exit(1); } } while (false)
constexpr uint64_t kMain = 0x1000, kStart = 0x1040, kFunc = 0x1080, kTramp = 0x10c0;
constexpr uint64_t kMainStack = 0x20000, kChildStack = 0x28000, kPthread = 0x18000;
constexpr uint64_t kRegistration = 0x10000, kAction = 0x10100, kMask = 0x10120;
constexpr uint64_t kOutput = 0x10180, kAltStack = 0x10300, kAltBase = 0x30000;
constexpr uint32_t kMainPort = 0x204, kChildPort = 0x300;
constexpr uint32_t kSig = 30, kSig2 = 31;
constexpr uint32_t bit(uint32_t sig) { return 1u << (sig - 1); }

struct Fixture {
  alignas(16) std::array<uint8_t, 4096> text{};
  alignas(16) std::vector<uint8_t> data = std::vector<uint8_t>(0x28000);
  Guest guest;
  t::CpuContext cpu{};
  std::vector<uint32_t> retired;
  uint32_t next = kChildPort;
  bool allocate = true;
  t::State state;  // destroyed before captured allocator fields
  // These synthetic mappings borrow fixture storage, never munmap it.
  ~Fixture() { guest.mappings.clear(); }
  Fixture() {
    guest.mappings = {
      {0x1000, 0x2000, Read | Execute, Read | Execute, text.data(), 1},
      {0x10000, 0x30000, Read | Write, Read | Write, data.data(), 2},
      {0x30000, 0x37000, Read | Write, Read | Write, data.data() + 0x20000, 3},
      {0x37000, 0x38000, Read | Write, Read | Write, data.data() + 0x27000, 4},
    };
    CHECK(t::init(state, 100));
    state.thread_port = kMainPort;
    cpu.pc = kMain;
    cpu.sp = kMainStack;
    cpu.tsd = 0x15000;
    cpu.tpidr_el0 = cpu.tsd + 8;
    cpu.tpidrro_el0 = cpu.tsd;
    for (unsigned i = 0; i < cpu.x.size(); ++i) cpu.x[i] = 0x5000 + i;
    for (unsigned i = 0; i < cpu.q.size(); ++i) cpu.q[i] = {0x100 + i, UINT64_MAX - i};
    cpu.nzcv = 0xb0000000;
    cpu.fpcr = 0x400000;
    cpu.fpsr = 0x10;
  }
  template<class T> void put(uint64_t addr, T value) {
    auto* p = guest.translate(addr, sizeof(value), Write);
    CHECK(p);
    std::memcpy(p, &value, sizeof(value));
  }
  template<class T> T get(uint64_t addr) {
    T value{};
    auto* p = guest.translate(addr, sizeof(value), Read);
    CHECK(p);
    std::memcpy(&value, p, sizeof(value));
    return value;
  }
  t::Result call(uint64_t n, std::array<uint64_t,8> a = {}) {
    return t::dispatch(guest, state, n, a.data());
  }
  static bool complete(t::CpuContext& cpu, cider::upstream::threads::UlockResult result) noexcept {
    constexpr uint32_t carry = 1u << 29;
    cpu.x[0] = result.err ? uint64_t(result.err) : result.v0;
    if (result.err) cpu.nzcv |= carry;
    else { cpu.x[1] = 0; cpu.nzcv &= ~carry; }
    return true;
  }
  void enable(bool deferred = false) {
    CHECK(state.scheduler.enable(guest, state, cpu, 100, {
      [&]() -> uint32_t { return allocate ? next++ : 0; },
      [&](uint32_t port) { retired.push_back(port); }}, deferred ? complete : nullptr));
  }
  t::Boundary park(const t::Result& result) {
    CHECK(!result.err && result.deferred);
    return state.scheduler.park_boundary(guest, state, state.actions, cpu, state.pid, *result.deferred);
  }
  t::Boundary resume_idle() {
    return state.scheduler.resume_idle(guest, state, state.actions, cpu, state.pid);
  }
  t::Boundary boundary(bool rotate = false) {
    return state.scheduler.boundary(guest, state, state.actions, cpu, state.pid, rotate);
  }
  void register_pthread() {
    put<uint64_t>(kRegistration, 56);
    put<uint32_t>(kRegistration+24, 0x100); // TSD offset
    put<uint32_t>(kRegistration+32, 8);     // Mach port relative to TSD
    CHECK(call(B_bsdthread_register, {kStart, kStart, 0x1000, kRegistration, 56}).err == 0);
    CHECK(state.has_thread_offsets);
  }
  void action(uint32_t sig, int32_t flags, uint32_t mask = 0) {
    put(kAction, t::SignalAction{kFunc, kTramp, mask, flags});
    CHECK(call(B_sigaction, {sig,kAction}).err == 0);
  }
  void sigmask(uint64_t how, uint32_t bits) {
    put(kMask,bits);
    CHECK(call(B_sigprocmask,{how,kMask}).err == 0);
  }
  uint32_t pending() {
    CHECK(call(B_sigpending,{kOutput}).err == 0);
    return get<uint32_t>(kOutput);
  }
};

bool equal(const t::CpuContext& a,const t::CpuContext& b) {
  return a.x==b.x && a.q==b.q && a.pc==b.pc && a.sp==b.sp &&
    a.tsd==b.tsd && a.tpidr_el0==b.tpidr_el0 && a.tpidrro_el0==b.tpidrro_el0 &&
    a.nzcv==b.nzcv && a.fpcr==b.fpcr && a.fpsr==b.fpsr;
}
void legacy_and_failures() {
  Fixture f;
  CHECK(f.call(B_bsdthread_create).err==d::ENOTSUP_);
  CHECK(f.call(B_bsdthread_terminate).err==d::ENOTSUP_);
  CHECK(f.call(B_sigreturn).err==d::ENOSYS_);
  CHECK(f.call(B_kill,{100,kSig}).err==d::ENOTSUP_);
  f.sigmask(1,bit(kSig));
  CHECK(f.call(B_kill,{100,kSig}).err==0 && f.pending()==bit(kSig));
  f.put(kMask,bit(kSig));
  CHECK(f.call(B_sigprocmask,{2,kMask}).err==d::ENOTSUP_);
  f.enable();
  CHECK(f.call(B_bsdthread_create).err==d::EINVAL_);
  f.register_pthread();
  const auto start = std::array<uint64_t,8>{kFunc,42,kChildStack,kPthread,0x01000000};
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x21000000}).err==d::ENOTSUP_);
  CHECK(f.call(B_bsdthread_create,{kMask,42,kChildStack,kPthread,0x01000000}).err==d::EFAULT_);
  CHECK(f.call(B_bsdthread_create,{kFunc,42,0x2000,kPthread,0x01000000}).err==d::EFAULT_);
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kMain,0x01000000}).err==d::EFAULT_);
  // A creation that would reuse the main thread's active TSD fails before
  // rewriting that thread's identity or allocating a child port.
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,0x14f00,0x01000000}).err==d::EBUSY_);
  f.put<uint32_t>(kPthread+0x108,0xfeed);
  f.allocate=false;
  CHECK(f.call(B_bsdthread_create,start).err==d::EAGAIN_);
  CHECK(f.get<uint32_t>(kPthread+0x108)==0xfeed && f.next==kChildPort);
  CHECK(f.state.scheduler.live_count()==1 && f.retired.empty());
}
void lifecycle_and_delivery() {
  Fixture f;
  f.enable();
  f.register_pthread();
  f.action(kSig, 1 | 64);
  f.action(kSig2, 4); // reset disposition on nested delivery
  f.sigmask(1,bit(kSig));
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  CHECK(f.get<uint32_t>(kPthread+0x108)==kChildPort);
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).err==d::EBUSY_);
  CHECK(f.state.scheduler.live_count()==2);
  CHECK(f.call(B_ulock_wait,{1,kMask,0,0}).err==d::ENOTSUP_);
  CHECK(f.call(B___pthread_kill,{kChildPort+1,0}).err==d::ESRCH_);
  CHECK(f.call(B___pthread_kill,{kChildPort,kSig}).err==0 && f.pending()==0);
  CHECK(f.call(B___pthread_kill,{kChildPort,kSig}).err==0); // coalesced
  CHECK(f.call(B_kill,{101,kSig}).err==d::ESRCH_);
  auto main=f.cpu;
  auto sw=f.boundary(true);
  CHECK(sw.kind==t::BoundaryKind::Resume && sw.switched && !sw.delivered);
  CHECK(f.state.thread_port==kChildPort && f.state.tid==101 && f.pending()==bit(kSig));
  CHECK(f.cpu.pc==kStart && f.cpu.sp==kChildStack && f.cpu.x[0]==kPthread &&
        f.cpu.x[1]==kChildPort && f.cpu.x[2]==kFunc && f.cpu.x[3]==42 &&
        f.cpu.x[4]==kChildStack && f.cpu.x[5]==0x11000000 &&
        f.cpu.x[18]==kPthread+0x100 && f.cpu.tsd==f.cpu.x[18] &&
        f.cpu.tpidrro_el0==f.cpu.tsd && f.cpu.tpidr_el0==0); // single virtual CPU
  // User state survives a round-trip, not merely the argument registers.
  f.cpu.x[28]=0xa0b0; f.cpu.q[17]={17,29}; f.cpu.fpsr=0x10; f.cpu.fpcr=0x400000;
  f.cpu.nzcv=0x60000000; f.cpu.pc=kFunc;
  f.cpu.tpidr_el0+=8;
  const auto child=f.cpu;
  CHECK(f.boundary(true).switched && equal(f.cpu,main));
  CHECK(f.boundary(true).switched && equal(f.cpu,child));
  f.put(kAltStack,t::SignalStack{kAltBase,0x8000,0,0});
  CHECK(f.call(B_sigaltstack,{kAltStack}).err==0);
  f.sigmask(2,bit(kSig));
  auto delivery=f.boundary();
  CHECK(delivery.kind==t::BoundaryKind::Resume && delivery.delivered && !delivery.switched);
  CHECK(f.cpu.pc==kTramp && f.cpu.sp==kAltBase+0x8000-992 && !(f.cpu.sp&15));
  CHECK(f.cpu.x[0]==kFunc && f.cpu.x[1]==30 && f.cpu.x[2]==kSig &&
        f.cpu.x[3]==f.cpu.sp && f.cpu.x[4]==f.cpu.sp+112 && f.cpu.x[5]==0);
  CHECK(f.cpu.x[30]==child.pc && f.cpu.nzcv==0 && f.state.on_altstack);
  CHECK(f.get<uint32_t>(f.cpu.sp)==kSig && f.get<int32_t>(f.cpu.sp+12)==100);
  uint64_t uc=f.cpu.x[4], mc=f.get<uint64_t>(uc+48);
  CHECK(mc==f.cpu.sp+176 && f.get<uint64_t>(uc+40)==816);
  CHECK(f.get<uint64_t>(mc+16+28*8)==child.x[28]);
  CHECK(f.get<uint64_t>(mc+288+17*16)==child.q[17][0]);
  CHECK(f.state.signal_mask&bit(kSig));
  CHECK(f.call(B_sigaltstack,{kAltStack}).err==d::EPERM_);
  CHECK(f.call(B_sigreturn,{uc+8,30,0}).err==d::EINVAL_);
  CHECK(f.call(B_sigreturn,{uc,30,1}).err==d::ENOTSUP_);
  // A nested catch uses the current alternate stack; returns must be LIFO.
  auto outer=f.cpu;
  CHECK(f.call(B___pthread_kill,{kChildPort,kSig2}).err==0);
  CHECK(f.boundary().delivered && f.cpu.sp<outer.sp);
  CHECK(f.state.actions[kSig2].handler==0);
  uint64_t nested=f.cpu.x[4];
  CHECK(f.call(B_sigreturn,{uc,30,0}).err==d::EINVAL_);
  CHECK(f.call(B_sigreturn,{nested,1,0}).err==0);
  CHECK(f.boundary().kind==t::BoundaryKind::Resume && equal(f.cpu,outer));
  // Edited guest context must not be silently accepted.
  f.put<uint32_t>(uc+4,bit(kSig));
  CHECK(f.call(B_sigreturn,{uc,30,0}).err==d::ENOTSUP_);
  f.put<uint32_t>(uc+4,0);
  CHECK(f.call(B_sigreturn,{uc,30,0}).err==0);
  CHECK(f.boundary().kind==t::BoundaryKind::Resume && equal(f.cpu,child));
  CHECK(!f.state.on_altstack && f.state.signal_mask==0 && f.pending()==0);
  CHECK(f.call(B_sigreturn,{uc,30,0}).err==d::EINVAL_); // frame retired
  CHECK(f.call(B_bsdthread_terminate,{0,0,UINT64_MAX,0}).err==d::EINVAL_);
  // Stack reclamation is deferred. Even a different port cannot select the victim.
  CHECK(f.call(B_bsdthread_terminate,{kChildStack,0x4000,kMainPort,0}).err==0);
  CHECK(f.boundary().switched && equal(f.cpu,main));
  CHECK(f.retired==std::vector<uint32_t>{kChildPort} && f.state.scheduler.live_count()==1);
  CHECK(f.call(B___pthread_kill,{kChildPort,0}).err==d::ESRCH_);
  CHECK(f.call(B_bsdthread_terminate,{0,0,kMainPort,0}).err==0);
  CHECK(f.boundary().kind==t::BoundaryKind::GuestExit && f.state.scheduler.live_count()==0);
  f.state.scheduler.shutdown();
  CHECK(f.retired.size()==1);
}
void default_actions_and_atomic_frame() {
  Fixture f;
  f.enable();
  CHECK(f.call(B_kill,{100,20}).err==0 && f.boundary().kind==t::BoundaryKind::Resume);
  CHECK(f.call(B_kill,{100,17}).err==d::ENOTSUP_);
  f.action(kSig,1);
  f.put(kAltStack,t::SignalStack{kAltBase,0x8000,0,0});
  CHECK(f.call(B_sigaltstack,{kAltStack}).err==0);
  // Choose a writable/read-only split in the middle of the frame after
  // registration. Delivery failure must preserve the entire pending set
  // and never partially write even the first writable mapping.
  f.state.altstack.size=0x7200;
  f.guest.mappings.back().protection=Read;
  auto snapshot=f.data;
  t::CpuContext before=f.cpu;
  CHECK(f.call(B_kill,{100,kSig}).err==0);
  auto fail=f.boundary();
  CHECK(fail.kind==t::BoundaryKind::Error && fail.err==d::EFAULT_);
  CHECK(f.data==snapshot && equal(f.cpu,before) && !f.state.on_altstack);
  CHECK(f.state.scheduler.pending(f.state)==bit(kSig));
  f.put(kAction,t::SignalAction{1,0,0,0});
  CHECK(f.call(B_sigaction,{kSig,kAction}).err==0);
  CHECK(f.state.scheduler.pending(f.state)==0);
  CHECK(f.call(B_kill,{100,9}).err==0);
  auto fatal=f.boundary();
  CHECK(fatal.kind==t::BoundaryKind::GuestSignal && fatal.signal==9);
}
void worker_reuse() {
  Fixture f;
  f.enable(true);
  auto& s = f.state;
  CHECK(f.call(B_identitysvc,{2}).err == d::EPERM_);
  CHECK(!f.call(B_identitysvc,{0,60}).err);
  CHECK(!f.call(B_identitysvc,{4}).err);
  CHECK(f.call(B_workq_kernreturn,{4}).err == d::EINVAL_);
  t::ThreadStart start{};
  start.cpu = f.cpu;
  start.pthread = start.cpu.tsd = start.cpu.tpidrro_el0 = kPthread;
  start.port_slot = kPthread + 8;
  start.cpu.sp = kChildStack;
  uint32_t port = 0;
  CHECK(!s.scheduler.create(f.guest, s, start, port));
  s.workqueue_threads.insert(port);
  idroid::ThreadHost host{};
  host.thread_port = port;
  host.thread_port_key = (uint64_t{7} << 32) | port;
  f.guest.thread = &host;
  CHECK(f.call(B_bsdthread_ctl,{0x100,0,17,2}).err == d::ENOENT_);
  CHECK(!idroid::ipc::voucher_key);
  uint64_t self = 0;
  CHECK(!s.scheduler.idle_worker(self));
  for (unsigned i = 0; i < 256; ++i) {
    CHECK(f.boundary(true).switched && s.thread_port == port);
    CHECK(f.cpu.x[1] == port && f.cpu.tsd == kPthread);
    CHECK(!f.call(B_bsdthread_ctl,{0x100,0,17,2}).err);
    CHECK(idroid::ipc::voucher_key == host.thread_port_key && idroid::ipc::voucher_name == 17);
    CHECK(f.call(B_bsdthread_ctl,{0x100,0x4ff,UINT32_MAX,3}).err == d::ENOENT_);
    CHECK(s.qos_priority == 0x4ff && idroid::ipc::voucher_name == 17);
    CHECK(f.call(B_bsdthread_ctl,{0x100,0,18,3}).err == d::EINVAL_);
    CHECK(idroid::ipc::voucher_name == 18);
    CHECK(!f.call(B_workq_kernreturn,{4}).err);
    CHECK(idroid::ipc::voucher_key == host.thread_port_key && !idroid::ipc::voucher_name);
    CHECK(s.park_after_syscall && s.returning_worker);
    s.park_after_syscall = s.returning_worker = false;
    CHECK(s.scheduler.park_indefinite(f.guest,s,s.actions,f.cpu,s.pid,true).switched);
    CHECK(s.scheduler.idle_worker(self) == port && self == kPthread);
    CHECK(!s.scheduler.restart_worker(f.guest,port,start));
    CHECK(s.scheduler.restart_worker(f.guest,port,start) == d::EINVAL_);
  }
  CHECK(s.scheduler.live_count() == 2 && f.retired.empty());
  CHECK(f.boundary(true).switched);
  CHECK(s.scheduler.park_indefinite(f.guest,s,s.actions,f.cpu,s.pid).switched);
  CHECK(!s.scheduler.idle_worker(self));
  s.scheduler.shutdown();
  CHECK(f.retired.size() == 1 && f.retired.front() == port);
}
void add_children(Fixture& f, size_t count) {
  for (size_t i=0; i<count; ++i) {
    t::ThreadStart start{};
    start.cpu=f.cpu;
    start.pthread=kPthread+i*16;
    start.cpu.tsd=start.pthread;
    start.cpu.tpidr_el0=start.cpu.tpidrro_el0=start.cpu.tsd;
    start.cpu.sp=0x24000+i*32;
    start.port_slot=start.pthread+8;
    uint32_t port=0;
    CHECK(f.state.scheduler.create(f.guest,f.state,start,port)==0 && port==kChildPort+i);
  }
}
void resume_after_syscall() {
  Fixture f;
  f.enable(true);
  add_children(f, 1);
  f.action(kSig, 0);
  f.sigmask(1, bit(kSig));  // only the parent blocks the process signal
  CHECK(!f.call(B_kill, {100, kSig}).err);
  CHECK(!f.call(B_bsdthread_ctl, {0x100, 0x4ff, 0, 1}).err);
  const auto parent = f.cpu;
  const auto stay = f.boundary();
  CHECK(stay.kind == t::BoundaryKind::Resume && !stay.switched && !stay.delivered);
  CHECK(equal(f.cpu, parent) && f.pending() == bit(kSig));
  const auto child = f.boundary(true);
  CHECK(child.kind == t::BoundaryKind::Resume && child.switched && child.delivered);
  CHECK(f.state.thread_port == kChildPort && f.state.qos_priority == 0x8ff);
  CHECK(f.cpu.pc == kTramp && f.cpu.x[2] == kSig);
  const auto back = f.boundary(true);
  CHECK(back.kind == t::BoundaryKind::Resume && back.switched && !back.delivered);
  CHECK(equal(f.cpu, parent) && f.state.qos_priority == 0x4ff && !f.pending());

  // Even with nothing to deliver, a completed syscall can revoke the
  // selected thread's code or stack permissions.
  f.guest.mappings[0].protection = Read;
  const auto code = f.boundary();
  CHECK(code.kind == t::BoundaryKind::Error && code.err == d::EFAULT_);
  f.guest.mappings[0].protection = Read | Execute;
  f.guest.mappings[1].protection = Read;
  const auto stack = f.boundary(true);
  CHECK(stack.kind == t::BoundaryKind::Error && stack.err == d::EFAULT_);
}
void bounded_threads() {
  Fixture f;
  f.enable();
  add_children(f, t::Scheduler::kMaxThreads-1);
  t::ThreadStart extra{};
  uint32_t port=42;
  CHECK(f.state.scheduler.create(f.guest,f.state,extra,port)==d::EAGAIN_ && port==0);
  CHECK(f.state.scheduler.live_count()==t::Scheduler::kMaxThreads);
  f.state.scheduler.shutdown();
  CHECK(f.retired.size()==t::Scheduler::kMaxThreads-1);
  CHECK(!f.state.scheduler.enabled());
}
void virtual_waits() {
  fake_counter = 100;
  Fixture f;
  f.enable(true);
  f.register_pthread();
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  f.put<uint32_t>(kMask,0x10);
  auto mismatch=f.call(B_ulock_wait,{1,kMask,0x11,50});
  CHECK(!mismatch.err && !mismatch.deferred);
  CHECK(f.call(B_ulock_wait,{1,kMask+1,0x10,50}).err==d::EINVAL_);
  CHECK(f.call(B_ulock_wait,{1,0x8000,0x10,50}).err==d::EFAULT_);
  CHECK(f.call(B_ulock_wait,{3,kMask,0x10,50}).err==d::ENOTSUP_);
  CHECK(f.call(B_ulock_wait2,{1,kMask,0x10,50}).deferred->deadline==102);
  CHECK(f.call(B_ulock_wait,{1,kMask,0x10,0}).deferred->deadline==0);
  CHECK(f.call(B_ulock_wait,{1,kMask,0x10,1'000'001}).deferred->deadline==24'000'124);
  constexpr uint32_t carry=1u<<29;
  f.cpu.x[0]=1; f.cpu.x[1]=kMask; f.cpu.nzcv=0xb0000000;
  const auto main=f.cpu;
  auto parking=f.park(f.call(B_ulock_wait,{1,kMask,0x10,50}));
  CHECK(parking.kind==t::BoundaryKind::Resume && parking.switched &&
        f.state.thread_port==kChildPort);
  CHECK(f.state.scheduler.next_deadline()==1300);
  CHECK(f.state.scheduler.idle_until(1299)==1299);
  CHECK(f.state.scheduler.idle_until(1300)==1300);
  CHECK(f.state.scheduler.idle_until(1301)==1300);
  // Child wakes the guest-local word, no invented successful wait on the
  // second wake. The waiting CPU gets the exact result only at restoration.
  f.put<uint32_t>(kMask,0x11);
  CHECK(!f.call(B_ulock_wake,{1,kMask}).err);
  CHECK(f.call(B_ulock_wake,{1,kMask}).err==d::ENOENT_);
  CHECK(f.state.scheduler.idle_until(1400)==1400);  // stale floor after wake
  CHECK(f.boundary(true).switched && f.state.thread_port==kMainPort);
  CHECK(f.cpu.x[0]==0 && f.cpu.x[1]==0 && !(f.cpu.nzcv&carry) &&
        f.cpu.pc==main.pc && f.cpu.q==main.q);

  f.cpu.x[0]=0x01000001; f.cpu.x[1]=kMask;
  CHECK(f.park(f.call(B_ulock_wait,{0x01000001,kMask,0x11,10})).kind==t::BoundaryKind::Resume);
  f.cpu.x[0]=1; f.cpu.x[1]=0x987654; f.cpu.nzcv=0x80000000;
  auto idle=f.park(f.call(B_ulock_wait,{1,kMask,0x11,20}));
  CHECK(idle.kind==t::BoundaryKind::Idle && f.state.scheduler.live_count()==2 &&
        f.state.scheduler.next_deadline()==340);
  CHECK(f.state.scheduler.idle_until(600)==340);
  fake_counter=339;
  CHECK(f.resume_idle().kind==t::BoundaryKind::Idle);
  fake_counter=340;
  CHECK(f.resume_idle().kind==t::BoundaryKind::Resume && f.state.thread_port==kMainPort);
  CHECK(f.cpu.x[0]==static_cast<uint64_t>(-int64_t(d::ETIMEDOUT_)) &&
        f.cpu.x[1]==0 && !(f.cpu.nzcv&carry));
  fake_counter=580;
  CHECK(f.boundary(true).switched && f.state.thread_port==kChildPort);
  CHECK(f.cpu.x[0]==d::ETIMEDOUT_ && f.cpu.x[1]==0x987654 && (f.cpu.nzcv&carry));
  CHECK(!f.state.scheduler.next_deadline());
}
void invalidated_wait_and_signal() {
  fake_counter=100;
  Fixture f;
  f.enable(true);
  f.register_pthread();
  f.action(kSig,64);
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  f.put<uint32_t>(kMask,3);
  f.cpu.x[0]=1; f.cpu.x[1]=0x1234; f.cpu.nzcv=0;
  CHECK(f.park(f.call(B_ulock_wait,{1,kMask,3,50})).switched);
  // Same numeric address, DIFFERENT mapping lifetime: must not wake old word.
  f.guest.mappings[1].epoch=50;
  CHECK(f.call(B_ulock_wake,{1,kMask}).err==d::ENOENT_);
  CHECK(f.boundary(true).switched && f.state.thread_port==kMainPort);
  CHECK(f.cpu.x[0]==d::EFAULT_ && f.cpu.x[1]==0x1234 && (f.cpu.nzcv&(1u<<29)));

  // A caught virtual signal interrupts the specific parked guest thread.
  // Its restored syscall result must already be in the ARM signal frame.
  f.cpu.x[0]=1; f.cpu.x[1]=0xaabb; f.cpu.nzcv=0;
  CHECK(f.park(f.call(B_ulock_wait,{1,kMask,3,50})).switched);
  CHECK(!f.call(B___pthread_kill,{kMainPort,kSig}).err);
  CHECK(!f.state.scheduler.next_deadline());
  auto delivered=f.boundary(true);
  CHECK(delivered.switched && delivered.delivered && f.cpu.pc==kTramp);
  const uint64_t uc=f.cpu.x[4], mc=f.get<uint64_t>(uc+48);
  CHECK(f.get<uint64_t>(mc+16)==d::EINTR_ &&
        f.get<uint64_t>(mc+24)==0xaabb);
  CHECK(!f.call(B_sigreturn,{uc,30,0}).err && f.boundary().kind==t::BoundaryKind::Resume);
  CHECK(f.cpu.x[0]==d::EINTR_ && f.cpu.x[1]==0xaabb && (f.cpu.nzcv&(1u<<29)));
}
void woken_then_remapped() {
  fake_counter=100;
  Fixture f;
  f.enable(true);
  f.register_pthread();
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  CHECK(f.call(B_bsdthread_create,{kFunc,43,kChildStack+0x800,kPthread+0x1000,0x01000000}).v0==kPthread+0x1000);
  f.put<uint32_t>(kMask,3);
  f.cpu.x[0]=1; f.cpu.x[1]=0x2024; f.cpu.nzcv=0;
  CHECK(f.park(f.call(B_ulock_wait,{1,kMask,3,100})).switched &&
        f.state.thread_port==kChildPort);
  CHECK(!f.call(B_ulock_wake,{1,kMask}).err);
  // A third runnable guest executes before the woken main is selected.
  CHECK(f.boundary(true).switched && f.state.thread_port==kChildPort+1);
  f.guest.mappings[1].epoch=99;
  CHECK(f.boundary(true).switched && f.state.thread_port==kMainPort);
  CHECK(f.cpu.x[0]==d::EFAULT_ && f.cpu.x[1]==0x2024 && (f.cpu.nzcv&(1u<<29)));
}
void unfair_waits() {
  fake_counter = 100;
  Fixture f;
  f.enable(true);
  f.register_pthread();
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  constexpr uint32_t op = 0x01050002, carry = 1u << 29;
  f.put<uint32_t>(kMask, 0x103);
  CHECK(f.call(B_ulock_wait2,{op,kMask+1,0x103,0}).v0 == uint64_t(-int64_t(d::EINVAL_)));
  CHECK(f.call(B_ulock_wait2,{op,kMask,0x104,0}).deferred == std::nullopt);
  f.cpu.nzcv = carry;
  auto a = f.call(B_ulock_wait2,{op,kMask,0x103,0});
  CHECK(a.deferred && !a.deferred->deadline);
  CHECK(f.park(a).switched);
  CHECK(f.park(f.call(B_ulock_wait,{op,kMask,0x103,0})).kind == t::BoundaryKind::Idle);
  fake_counter += 3 * kCounterHz;
  CHECK(!f.state.scheduler.next_deadline() && f.resume_idle().kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_private(f.guest,a.deferred->address,1) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume && f.state.thread_port == kMainPort);
  CHECK(f.cpu.x[0] == 1 && !(f.cpu.nzcv & carry));
  CHECK(!f.call(B_ulock_wake,{0x01000002,kMask}).err);
  CHECK(f.boundary(true).switched && f.cpu.x[0] == 0);
  CHECK(f.call(B_ulock_wake,{0x01000002,kMask}).v0 == uint64_t(-int64_t(d::ENOENT_)));
  CHECK(f.call(B_ulock_wait2,{op,kMask,0x103,1}).deferred->deadline == fake_counter + 1);
  auto b = f.call(B_ulock_wait2,{op|0x02000000,kMask,0x103,fake_counter+3});
  CHECK(b.deferred && b.deferred->deadline == fake_counter + 3);
  CHECK(f.park(b).switched);
  fake_counter += 3;
  CHECK(f.boundary(true).switched && f.cpu.x[0] == uint64_t(-int64_t(d::ETIMEDOUT_)));
  CHECK(!(f.cpu.nzcv & carry));
  CHECK(f.call(B_ulock_wait2,{0x02000002,kMask,0x103,fake_counter}).err == d::ETIMEDOUT_);
}

void workloop_waits() {
  Fixture f;
  f.enable(true);
  f.register_pthread();
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  constexpr uint64_t loop = 0x7480c78100;
  t::Result wait{.deferred=t::DeferredWait{{loop,kMainPort,t::kWorkloopSyncDomain},0,{}}};
  f.cpu.x[0] = 0;
  f.cpu.x[1] = 123;
  f.cpu.nzcv = 0;
  CHECK(f.park(wait).switched && f.state.thread_port == kChildPort);
  CHECK(!f.state.scheduler.wake_workloop(loop+1,kMainPort));
  CHECK(!f.state.scheduler.wake_workloop(loop,kChildPort));
  CHECK(!f.boundary(true).switched);
  CHECK(f.state.scheduler.wake_workloop(loop,kMainPort) == 1);
  CHECK(!f.state.scheduler.wake_workloop(loop,kMainPort));
  CHECK(f.boundary(true).switched && f.state.thread_port == kMainPort);
  CHECK(!f.cpu.x[0] && f.cpu.x[1] == 123 && !f.cpu.nzcv);
}

void workloop_sticky_wakes() {
  Fixture f;
  f.enable(true);
  constexpr uint64_t loop = 0x7480c78200;
  t::Result wait{.deferred=t::DeferredWait{{loop,kMainPort,t::kWorkloopSyncDomain},0,{}}};
  f.cpu.x[0] = 0;
  f.cpu.x[1] = 77;
  f.cpu.nzcv = 0;
  CHECK(!f.state.scheduler.wake_workloop(0,kMainPort));
  CHECK(!f.state.scheduler.wake_workloop(loop,0));
  CHECK(!f.state.scheduler.wake_workloop(loop,kMainPort));
  CHECK(!f.state.scheduler.wake_workloop(loop,kMainPort));
  const auto first = f.park(wait);
  CHECK(first.kind == t::BoundaryKind::Resume && !first.switched &&
        f.state.thread_port == kMainPort);
  CHECK(!f.cpu.x[0] && f.cpu.x[1] == 77 && !f.cpu.nzcv);
  // The coalesced wake was consumed once; the next wait has nothing sticky.
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_workloop(loop,kMainPort) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume &&
        f.state.thread_port == kMainPort);
  // A wake for another workloop id is retained for that key only.
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  constexpr uint64_t other = loop + 1;
  CHECK(!f.state.scheduler.wake_workloop(other,kMainPort));
  CHECK(!f.state.scheduler.wake_workloop(other,kMainPort));
  CHECK(f.state.scheduler.wake_workloop(loop,kMainPort) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  t::Result other_wait{.deferred=t::DeferredWait{
      {other,kMainPort,t::kWorkloopSyncDomain},0,{}}};
  const auto second = f.park(other_wait);
  CHECK(second.kind == t::BoundaryKind::Resume && !second.switched);
  CHECK(!f.cpu.x[0] && f.cpu.x[1] == 77 && !f.cpu.nzcv);
  // EV_DELETE wake-and-drop never leaves sticky woken state.
  CHECK(!f.state.scheduler.wake_workloop(loop,kMainPort,true));
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_workloop(loop,kMainPort) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  // Drop deletes an existing sticky wake.
  CHECK(!f.state.scheduler.wake_workloop(other,kMainPort));
  CHECK(!f.state.scheduler.wake_workloop(other,kMainPort,true));
  CHECK(f.park(other_wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_workloop(other,kMainPort) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  // Drop wakes a parked waiter once and does not leave a sticky wake.
  CHECK(f.park(other_wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_workloop(other,kMainPort,true) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  CHECK(f.park(other_wait).kind == t::BoundaryKind::Idle);
}

void workloop_wake_lifecycle() {
  Fixture f;
  f.enable(true);
  f.register_pthread();
  constexpr uint64_t loop = 0x7480c78300;
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  CHECK(!f.state.scheduler.wake_workloop(loop,kChildPort));
  CHECK(f.boundary(true).switched && f.state.thread_port==kChildPort);
  CHECK(f.call(B_bsdthread_terminate,{0,0,kChildPort,0}).err==0);
  CHECK(f.boundary(true).switched && f.state.thread_port==kMainPort);
  CHECK(!f.state.scheduler.has_thread(kChildPort));
  // A recycled guest port must not inherit the exited thread's sticky wake.
  f.next = kChildPort;
  CHECK(f.call(B_bsdthread_create,{kFunc,43,kChildStack+0x800,kPthread+0x1000,0x01000000}).v0==kPthread+0x1000);
  CHECK(f.boundary(true).switched && f.state.thread_port==kChildPort);
  t::Result wait{.deferred=t::DeferredWait{
      {loop,kChildPort,t::kWorkloopSyncDomain},0,{}}};
  const auto parked = f.park(wait);
  CHECK(parked.kind == t::BoundaryKind::Resume && parked.switched &&
        f.state.thread_port == kMainPort);
  int st = -1, dom = -1;
  uint64_t tid = 0, addr = 0, epoch = 0;
  f.state.scheduler.debug_thread(kChildPort,&st,&dom,&tid,&addr,&epoch);
  CHECK(st == static_cast<int>(cider::upstream::threads::ThreadState::parked) &&
        dom == static_cast<int>(t::kWorkloopSyncDomain) &&
        addr == loop && epoch == kChildPort);
}

void workloop_wake_reset() {
  constexpr uint64_t loop = 0x7480c78400;
  Fixture f;
  f.enable(true);
  t::Result wait{.deferred=t::DeferredWait{
      {loop,kMainPort,t::kWorkloopSyncDomain},0,{}}};
  CHECK(!f.state.scheduler.wake_workloop(loop,kMainPort));
  f.state.scheduler.shutdown();
  f.enable(true);
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_workloop(loop,kMainPort) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  // Exec/fork rebind drops pending wakes from the replaced process image.
  CHECK(!f.state.scheduler.wake_workloop(loop,kMainPort));
  constexpr uint32_t new_port = kMainPort + 0x40;
  CHECK(f.state.scheduler.rebind_main_thread(f.guest,f.state,f.cpu,new_port,102));
  CHECK(f.state.thread_port == new_port && f.state.tid == 102);
  t::Result new_wait{.deferred=t::DeferredWait{
      {loop,new_port,t::kWorkloopSyncDomain},0,{}}};
  CHECK(f.park(new_wait).kind == t::BoundaryKind::Idle);
}

void workloop_wake_bound() {
  Fixture f;
  f.enable(true);
  constexpr uint64_t base = 0x123456000000;
  for (size_t i = 0; i < t::kMaxPendingWorkloopWakes; ++i)
    CHECK(!f.state.scheduler.wake_workloop(base + i,kMainPort));
  constexpr uint64_t overflow = base + t::kMaxPendingWorkloopWakes;
  CHECK(!f.state.scheduler.wake_workloop(overflow,kMainPort));
  t::Result over_wait{.deferred=t::DeferredWait{
      {overflow,kMainPort,t::kWorkloopSyncDomain},0,{}}};
  CHECK(f.park(over_wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_workloop(overflow,kMainPort) == 1);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  // Drop frees one bound slot; a later wake is retained again.
  CHECK(!f.state.scheduler.wake_workloop(base,kMainPort,true));
  CHECK(!f.state.scheduler.wake_workloop(overflow,kMainPort));
  CHECK(f.park(over_wait).kind == t::BoundaryKind::Resume);
}

void suspend_resume() {
  Fixture f;
  f.enable(true);
  f.register_pthread();
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  auto& scheduler=f.state.scheduler;
  CHECK(scheduler.change_suspend_count(kChildPort+1,true)==4);
  CHECK(scheduler.change_suspend_count(kChildPort,false)==5);
  CHECK(f.boundary(true).switched && f.state.thread_port==kChildPort);
  f.cpu.x[20]=0x1234;
  CHECK(!scheduler.change_suspend_count(kChildPort,true));
  CHECK(f.boundary().switched && f.state.thread_port==kMainPort);
  CHECK(!scheduler.change_suspend_count(kChildPort,true));
  CHECK(!scheduler.change_suspend_count(kChildPort,false));
  CHECK(!f.boundary(true).switched && f.state.thread_port==kMainPort);
  CHECK(!scheduler.change_suspend_count(kChildPort,false));
  CHECK(f.boundary(true).switched && f.state.thread_port==kChildPort && f.cpu.x[20]==0x1234);
  t::Result wait{.deferred=t::DeferredWait{{0x6c03,1,t::kSemaphoreDomain},0,{}}};
  CHECK(f.park(wait).switched && f.state.thread_port==kMainPort);
  CHECK(!scheduler.change_suspend_count(kChildPort,true));
  CHECK(scheduler.wake_semaphore(0x6c03,false)==1);
  CHECK(!f.boundary(true).switched);
  CHECK(!scheduler.change_suspend_count(kChildPort,false));
  CHECK(f.boundary(true).switched && f.state.thread_port==kChildPort && f.cpu.x[0]==0);
}

void mach_absolute_wait() {
  fake_counter = 100;
  Fixture f;
  f.enable(true);
  const auto before = f.cpu;
  t::Result wait{.deferred = t::DeferredWait{{kMainPort, 1, t::kMachWaitUntilDomain}, 101, {}}};
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.next_deadline() == 101);
  CHECK(!f.state.scheduler.wake_semaphore(kMainPort, true));
  CHECK(f.resume_idle().kind == t::BoundaryKind::Idle);
  fake_counter = 101;
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  CHECK(!f.state.scheduler.next_deadline() && !f.cpu.x[0]);
  CHECK(f.cpu.x[1] == before.x[1] && f.cpu.nzcv == before.nzcv && f.cpu.pc == before.pc);
  wait.deferred->deadline = 0;
  CHECK(f.park(wait).kind == t::BoundaryKind::Error);
}

void semaphore_waits() {
  fake_counter = 100;
  Fixture f;
  f.enable(true);
  f.cpu.x[1] = 123;
  f.cpu.nzcv = 1u << 29;
  t::Result wait{.deferred = t::DeferredWait{{0x6c03, 1, t::kSemaphoreDomain}, 0, {}}};
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  CHECK(!f.state.scheduler.next_deadline());
  CHECK(!f.state.scheduler.wake_semaphore(0x6d03, false));
  CHECK(f.state.scheduler.wake_semaphore(0x6c03, false) == 1);
  CHECK(!f.state.scheduler.wake_semaphore(0x6c03, true));
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume);
  CHECK(f.cpu.x[0] == 0 && f.cpu.x[1] == 123 && f.cpu.nzcv == (1u << 29));
  wait.deferred->deadline = 200;
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  fake_counter = 200;
  CHECK(!f.state.scheduler.wake_semaphore(0x6c03, false));
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume && f.cpu.x[0] == 49);
  f.register_pthread();
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0==kPthread);
  wait.deferred->deadline = 0;
  CHECK(f.park(wait).kind == t::BoundaryKind::Resume && f.state.thread_port == kChildPort);
  CHECK(f.park(wait).kind == t::BoundaryKind::Idle);
  CHECK(f.state.scheduler.wake_semaphore(0x6c03, true) == 2);
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume && f.cpu.x[0] == 0);
  CHECK(f.boundary(true).switched && f.cpu.x[0] == 0);
}

void snapshot_peers() {
  Fixture f;
  auto& s = f.state.scheduler;
  CHECK(s.trace_runnable_peers() == -1);
  f.enable(true);
  f.register_pthread();
  CHECK(s.trace_runnable_peers() == 0);
  CHECK(f.call(B_bsdthread_create,{kFunc,42,kChildStack,kPthread,0x01000000}).v0 == kPthread);
  CHECK(s.trace_runnable_peers() == 1);
  CHECK(!s.change_suspend_count(kChildPort,true) && s.trace_runnable_peers() == 0);
  CHECK(!s.change_suspend_count(kChildPort,false) && s.trace_runnable_peers() == 1);
  auto poll = std::make_shared<t::OrdinaryQueuePoll>();
  bool done = false;
  int polls = 0;
  poll->poll = [&](Guest&) -> std::optional<cider::upstream::threads::UlockResult> {
    ++polls;
    if (!done) return std::nullopt;
    return cider::upstream::threads::UlockResult{0,42};
  };
  t::Result wait{.deferred=t::DeferredWait{{kMainPort,f.state.tid,t::kOrdinaryQueueDomain},0,{},poll}};
  CHECK(f.park(wait).switched && f.state.thread_port==kChildPort);
  done = true;
  const int before = polls;
  CHECK(s.trace_runnable_peers() == 0 && before == polls);
  CHECK(f.boundary(true).switched && f.state.thread_port==kMainPort && f.cpu.x[0]==42);
  CHECK(s.trace_runnable_peers() == 1);
  std::cout<<"PASS peer snapshot ignores suspended and parked threads without polling or rotating\n";
}

void mixed_waits() {
  fake_counter = 100;
  Fixture f;
  f.enable(true);
  add_children(f, 3);
  auto& scheduler = f.state.scheduler;
  auto poll = std::make_shared<t::OrdinaryQueuePoll>();
  int polls = 0;
  poll->poll = [&](Guest&) {
    ++polls;
    return std::nullopt;
  };
  poll->timeout_result = 42;
  CHECK(f.park({.deferred=t::DeferredWait{{kMainPort,f.state.tid,t::kOrdinaryQueueDomain},
                                         200,{},poll}}).switched);
  auto word = f.call(B_ulock_wait,{1,kMask,0,0});
  CHECK(word.deferred);
  word.deferred->deadline = 200;
  CHECK(f.park(word).switched);
  CHECK(f.park({.deferred=t::DeferredWait{{7,1,t::kSemaphoreDomain},150}}).switched);
  CHECK(f.park({.deferred=t::DeferredWait{{8,1,t::kSemaphoreDomain},250}}).kind ==
        t::BoundaryKind::Idle);
  t::Scheduler moved(std::move(scheduler));
  scheduler = std::move(moved);
  CHECK(scheduler.next_deadline() == 150);
  // An early wake leaves a suspended completion, not an active deadline.
  CHECK(!scheduler.change_suspend_count(kChildPort + 1, true));
  CHECK(scheduler.wake_semaphore(7, false) == 1 && scheduler.next_deadline() == 200);
  CHECK(scheduler.idle_until(175) == 175);  // ignore the stale earlier semaphore
  CHECK(scheduler.idle_until(225) == 200);  // preserve the next genuine timeout
  const int before = polls;
  for (auto now : {149, 150, 199}) {
    fake_counter = now;
    CHECK(f.resume_idle().kind == t::BoundaryKind::Idle);
  }
  CHECK(polls == before + 3);
  // At equal ticks, invalidation precedes expiry and expiry precedes I/O.
  // Restore access before selecting the word waiter to test the saved result.
  fake_counter = 200;
  f.guest.mappings[1].protection = Write;
  CHECK(f.resume_idle().kind == t::BoundaryKind::Resume && f.state.thread_port == kMainPort);
  CHECK(f.cpu.x[0] == 42 && polls == before + 3 && scheduler.next_deadline() == 250);
  f.guest.mappings[1].protection = Read | Write;
  CHECK(f.boundary(true).switched && f.state.thread_port == kChildPort && f.cpu.x[0] == d::EFAULT_);
  fake_counter = 250;
  CHECK(!scheduler.wake_semaphore(8, false) && !scheduler.next_deadline());
  CHECK(f.boundary(true).switched && f.state.thread_port == kChildPort + 2 && f.cpu.x[0] == 49);
  CHECK(!scheduler.change_suspend_count(kChildPort + 1, false));
  CHECK(f.boundary(true).switched && f.state.thread_port == kMainPort);
  CHECK(f.boundary(true).switched && f.state.thread_port == kChildPort);
  CHECK(f.boundary(true).switched && f.state.thread_port == kChildPort + 1 && !f.cpu.x[0]);
}

uint64_t cpu_ns() {
  timespec ts{};
  CHECK(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts));
  return uint64_t(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
}

void benchmark() {
  fake_counter = 100;
  enum Mode { runnable, semaphore, timer, queue, mixed, idle };
  for (size_t count : {size_t{1}, size_t{16}, t::Scheduler::kMaxThreads}) {
    for (auto mode : {runnable, semaphore, timer, queue, mixed, idle}) {
      if (count == 1 && mode != runnable) continue;
      Fixture f;
      f.enable(true);
      add_children(f, count - 1);
      // Keep one runnable CPU except during idle. Mixed includes a private word, an ordinary
      // queue and timed semaphores. No host clock or actual I/O in the polls.
      for (size_t i = 1; mode != runnable && i < count; ++i) {
        const uint64_t deadline = mode == timer || mode == mixed || mode == idle ? 200 : 0;
        t::Result wait{.deferred=t::DeferredWait{{42,1,t::kSemaphoreDomain},deadline}};
        if ((mode == queue || mode == mixed) && i == 1) {
          auto poll = std::make_shared<t::OrdinaryQueuePoll>();
          poll->poll = [](Guest&) { return std::nullopt; };
          wait.deferred = t::DeferredWait{{kMainPort,f.state.tid,t::kOrdinaryQueueDomain},0,{},poll};
        } else if (mode == mixed && i == 2) {
          wait = f.call(B_ulock_wait,{1,kMask,0,0});
        }
        CHECK(f.park(wait).switched);
      }
      if (mode == idle)
        CHECK(f.park({.deferred=t::DeferredWait{{42,1,t::kSemaphoreDomain},200}}).kind ==
              t::BoundaryKind::Idle);
      constexpr size_t iterations = 30'000;
      std::array<uint64_t,7> times{};
      for (auto& elapsed : times) {
        const auto start = cpu_ns();
        for (size_t i = 0; i < iterations; ++i) {
          if (mode == idle) {
            CHECK(f.state.scheduler.idle_until(150) == 150);
            CHECK(f.resume_idle().kind == t::BoundaryKind::Idle);
          } else {
            CHECK(f.boundary(true).kind == t::BoundaryKind::Resume);
          }
        }
        elapsed = cpu_ns() - start;
      }
      std::sort(times.begin(), times.end());
      constexpr const char* names[] = {"runnable","semaphore","timer","queue","mixed","idle"};
      std::cout << count << " threads " << names[mode] << " "
                << double(times[times.size()/2]) / iterations << " ns/boundary\n";
    }
  }
}

int main(int argc, char** argv) {
  if (argc > 1 && !std::strcmp(argv[1],"--benchmark")) {
    benchmark();
    return 0;
  }
  if (argc > 1 && !std::strcmp(argv[1],"--ulock-only")) {
    unfair_waits(); virtual_waits(); invalidated_wait_and_signal(); woken_then_remapped();
    std::cout<<"PASS private ulock, unfair contention, timeout, NO_ERRNO and invalidation\n";
    return 0;
  }
  snapshot_peers();
  unfair_waits();
  mach_absolute_wait(); std::cout<<"PASS absolute Mach deadline and status\n";
  semaphore_waits(); std::cout<<"PASS Mach semaphore wait, wake and timeout\n";
  suspend_resume(); std::cout<<"PASS Mach thread self-suspend, nested holds and deferred wake\n";
  if (argc > 1) return 0;
  mixed_waits(); std::cout<<"PASS mixed waits, move, early wake and simultaneous invalidation/expiry\n";
  workloop_waits(); std::cout<<"PASS workloop sync handoff and key isolation\n";
  workloop_sticky_wakes(); std::cout<<"PASS workloop sync sticky wake before wait\n";
  workloop_wake_lifecycle(); std::cout<<"PASS workloop sync wake thread lifecycle and port reuse\n";
  workloop_wake_reset(); std::cout<<"PASS workloop sync wake shutdown and fork reset\n";
  workloop_wake_bound(); std::cout<<"PASS workloop sync wake bound and drop slot reuse\n";
  legacy_and_failures(); std::cout<<"PASS legacy and transactional registration/creation\n";
  lifecycle_and_delivery(); std::cout<<"PASS virtual lifecycle, complete context switch, nested signal return\n";
  default_actions_and_atomic_frame(); std::cout<<"PASS virtual default actions and atomic frame failure\n";
  worker_reuse(); std::cout<<"PASS worker reuse and ordinary park isolation\n";
  resume_after_syscall(); std::cout<<"PASS selected signal mask, QoS and resume permissions\n";
  bounded_threads(); std::cout<<"PASS bounded thread count and cleanup\n";
  virtual_waits(); std::cout<<"PASS bounded virtual wait, wake, idle and exact timeout restore\n";
  invalidated_wait_and_signal(); std::cout<<"PASS mapping lifetime invalidation and interrupt-before-signal restore\n";
  woken_then_remapped(); std::cout<<"PASS wake then remap before resume fails closed\n";
}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cxx", default=os.environ.get("CXX", "clang++"))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--semaphore-only", action="store_true")
    group.add_argument("--ulock-only", action="store_true")
    group.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    sources = ROOT / "ports/arch/arm64/threads"
    with tempfile.TemporaryDirectory(prefix="unrosetta2-thread-unit-") as tmp:
        unit = Path(tmp) / "unit.cpp"
        output = Path(tmp) / "unit"
        unit.write_text(UNIT, encoding="utf-8")
        try:
            subprocess.run(
                [args.cxx, "-std=c++20", *(["-O3"] if args.benchmark else ["-O1", "-g"]),
                 "-Wall", "-Wextra", "-Wpedantic",
                 "-Werror", "-I", str(ROOT / "ports"), "-I", str(sources),
                 "-I", str(ROOT / "kernel"),
                 str(unit), str(sources / "thread_service.cpp"),
                 str(sources / "thread_scheduler.cpp"),
                 str(sources.parent / "contract/guest_memory_provider.cpp"),
                 str(sources.parent / "contract/adapter.cpp"),
                 str(sources.parent / "vm/guest_memory.cpp"),
                 str(ROOT / "ports/host/linux/vm/host_shared_buffer.cpp"), "-o", str(output)],
                check=True, timeout=120,
            )
            mode = (["--semaphore-only"] if args.semaphore_only else
                    ["--ulock-only"] if args.ulock_only else
                    ["--benchmark"] if args.benchmark else [])
            subprocess.run([str(output)] + mode, check=True, timeout=30 if args.benchmark else 10)
        except (OSError, subprocess.SubprocessError) as exc:
            print(exc, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
