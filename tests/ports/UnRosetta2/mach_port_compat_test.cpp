// SPDX-License-Identifier: GPL-3.0-or-later
// Host-only contract tests with private synthetic memory and own-space hooks.
// No real IPC resources, host task ports or guest executables are involved.
#include "arch/arm64/dispatch/mach_port_compat.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <new>

namespace p = cider::unrosetta2::mach_port_compat;
namespace a = cider::api;

namespace {
unsigned assertions = 0;
#define CHECK(expr) do { ++assertions; if (!(expr)) { \
  std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); std::abort(); \
} } while (false)

constexpr uint64_t Base = 0x1'9000'0000ULL;
constexpr uint64_t Info = Base + 4, Count = Base + 64, Prev = Base + 72;
constexpr uint32_t Self = 0x103, Rx = 0x501, Send = 0x502, Once = 0x503,
                   NotifyRx = 0x504, SetA = 0x601, SetB = 0x602, Missing = 0x801;
constexpr uint32_t PreviousName = 0x701;

// Adjacent guest ranges with disjoint arrays; Info's first word crosses them.
struct Buffers {
  std::array<uint8_t, 7> first{};
  std::array<uint8_t, 121> second{};
  bool first_read = true, first_write = true, second_read = true, second_write = true;

  Buffers() { fill(); }
  void fill() { first.fill(0xAA); second.fill(0xAA); }
  auto snapshot() const { return std::pair{first, second}; }
  static a::GuestSpan resolve(const void* context, uint64_t address, size_t n,
                              a::MemoryProtection protection) {
    // These host arrays back only this synthetic address space.
    auto& b = *const_cast<Buffers*>(static_cast<const Buffers*>(context));
    if (address < Base || address >= Base + b.first.size() + b.second.size()) return {};
    size_t off = static_cast<size_t>(address - Base);
    const bool writing = protection == a::MemoryProtection::write;
    if (off < b.first.size()) {
      if (writing ? !b.first_write : !b.first_read) return {};
      return {b.first.data() + off, std::min(n, b.first.size() - off)};
    }
    off -= b.first.size();
    if (writing ? !b.second_write : !b.second_read) return {};
    return {b.second.data() + off, std::min(n, b.second.size() - off)};
  }
  a::GuestMemoryView view() { return {this, resolve}; }
  uint8_t& byte(uint64_t address) {
    const auto off = static_cast<size_t>(address - Base);
    CHECK(address >= Base && off < first.size() + second.size());
    return off < first.size() ? first[off] : second[off - first.size()];
  }
  void put(uint64_t address, uint32_t word) {
    for (unsigned i = 0; i < 4; ++i) byte(address+i) = static_cast<uint8_t>(word >> (8*i));
  }
  uint32_t get(uint64_t address) {
    uint32_t word = 0;
    for (unsigned i = 0; i < 4; ++i) word |= static_cast<uint32_t>(byte(address+i)) << (8*i);
    return word;
  }
};

// An injected final copyout refusal after preflight succeeds. This does not
// model a hostile backend: the write callback fulfills its atomic contract.
class TestMemory final : public p::Memory {
 public:
  explicit TestMemory(Buffers& b) : view(b.view()) {}
  p::KernReturn read_word(uint64_t address, uint32_t& out) noexcept override {
    return view.read_word(address, out);
  }
  p::KernReturn check_writable(uint64_t address, size_t n) noexcept override {
    ++checks;
    return view.check_writable(address, n);
  }
  p::KernReturn write_atomic(std::span<const p::Write> writes) noexcept override {
    ++write_calls;
    if (fail_publish) {
      fail_publish = false;
      return p::kProtectionFailure;
    }
    return view.write_atomic(writes);
  }
  p::ViewMemory view;
  bool fail_publish = false;
  unsigned checks = 0, write_calls = 0;
};

struct MockHooks final : p::Hooks {
  struct State {
    uint32_t notification = 0;
    bool send_once_available = true;
    bool previous_published = false;
    unsigned delivered = 0;
    uint32_t member_mask = 0;
    bool operator==(const State&) const = default;
  } state;
  bool authorize = true, allow_notifications = true, short_snapshot = false;
  bool invalid_snapshot = false;
  uint32_t reported_type = p::kSend | p::kReceive | p::kDnRequest;
  unsigned auth_calls = 0, type_calls = 0, attr_calls = 0, prepare_calls = 0,
           commits = 0, reservations = 0, member_calls = 0;
  p::NotificationRequest last{};
  p::KernReturn authorize_self_task(uint32_t task) noexcept override {
    ++auth_calls;
    return task == Self && authorize ? p::kSuccess : p::kInvalidTask;
  }
  uint32_t rights(uint32_t task, uint32_t port) const noexcept {
    if (task != Self || !authorize) return 0;
    switch (port) {
      case Rx: return reported_type;
      case Send: return p::kSend;
      case Once: return state.send_once_available ? p::kSendOnce : 0;
      case NotifyRx: return p::kReceive;
      case SetA: case SetB: return p::kPortSet;
      case p::kDead: return p::kDeadName;
      default: return 0;
    }
  }
  p::KernReturn port_type(uint32_t task, uint32_t name, uint32_t& out) noexcept override {
    ++type_calls;
    if (!authorize || task != Self) return p::kInvalidTask;
    out = rights(task,name);
    return out ? p::kSuccess : p::kInvalidName;
  }
  p::KernReturn receive_attributes(uint32_t task, uint32_t name, uint32_t flavor,
                                  p::AttributeSnapshot& snapshot) noexcept override {
    ++attr_calls;
    if (!authorize || task != Self) return p::kInvalidTask;
    const uint32_t type = rights(task, name);
    if (!type) return p::kInvalidName;
    if (!(type & p::kReceive)) return p::kInvalidRight;
    if (flavor == p::kLimitsInfo) {
      snapshot.count = short_snapshot ? 0 : 1;
      snapshot.words[0] = 16;
    } else if (flavor == p::kReceiveStatus) {
      snapshot.count = short_snapshot ? 9 : 10;
      snapshot.words = {2, 5, 7, 16, 3, 2, 1, 1, 0, 2};
      if (invalid_snapshot) snapshot.words[8] = 2;
    } else return p::kInvalidArgument;
    return p::kSuccess;
  }

  // Test fixture transaction only. It represents a reserved local previous
  // name and a proposed next state, not an independent Mach port service.
  struct Txn final : p::PreparedNotification {
    MockHooks& owner;
    State next;
    uint32_t old;
    Txn(MockHooks& o, State n, uint32_t prev) : owner(o), next(n), old(prev) {
      ++owner.reservations;
    }
    ~Txn() override { --owner.reservations; }
    uint32_t previous() const noexcept override { return old; }
    void commit() noexcept override {
      owner.state = next;
      ++owner.commits;
    }
  };

  p::KernReturn prepare_notification(const p::NotificationRequest& req,
      std::unique_ptr<p::PreparedNotification>& out) noexcept override {
    ++prepare_calls;
    last = req;
    if (!authorize || req.task != Self) return p::kInvalidTask;
    if (!allow_notifications) return p::kNotSupported;
    const uint32_t t = rights(req.task, req.name);
    if (!t) return p::kInvalidName;
    if ((req.msgid == p::kNoSenders || req.msgid == p::kPortDestroyed)
          ? !(t & p::kReceive)
          : !(t & (p::kSend | p::kReceive | p::kSendOnce))) return p::kInvalidRight;
    if (req.notify) {
      const uint32_t n = rights(req.task, req.notify);
      const uint32_t need = req.disposition == p::kMakeSendOnce ? p::kReceive : p::kSendOnce;
      if (!(n & need)) return p::kInvalidRight;
    }
    State next = state;
    const uint32_t previous = state.notification ? PreviousName : 0;
    next.previous_published = previous != 0;
    next.notification = req.notify;
    if (req.notify && req.disposition == p::kMoveSendOnce) next.send_once_available = false;
    // This synthetic scenario exercises a staged immediate-delivery effect.
    if (req.notify && req.msgid == p::kNoSenders && req.sync == 0) {
      next.notification = 0;
      ++next.delivered;
    }
    auto* prepared = new (std::nothrow) Txn(*this, next, previous);
    if (!prepared) return p::kResourceShortage;
    out.reset(prepared);
    return p::kSuccess;
  }

  p::KernReturn member(p::MemberOperation op, uint32_t task, uint32_t name,
                       uint32_t set) noexcept override {
    ++member_calls;
    if (!authorize || task != Self) return p::kInvalidTask;
    const uint32_t t = rights(task,name), s = rights(task,set);
    if (!t || (set && !s)) return p::kInvalidName;
    if (!(t & p::kReceive) || (set && !(s & p::kPortSet)))
      return op == p::MemberOperation::insert ? p::kInvalidRight : p::kInvalidName;
    const uint32_t bit = set == SetA ? 1 : set == SetB ? 2 : 0;
    if (op == p::MemberOperation::insert) {
      if (state.member_mask & bit) return p::kAlreadyInSet;
      state.member_mask |= bit;
    } else if (op == p::MemberOperation::extract) {
      if (!(state.member_mask & bit)) return p::kNotInSet;
      state.member_mask &= ~bit;
    } else {
      if (!bit && !state.member_mask) return p::kNotInSet;
      state.member_mask = bit;
    }
    return p::kSuccess;
  }
};

struct Fixture {
  Buffers buffers;
  TestMemory memory{buffers};
  MockHooks hooks;
  p::KernReturn call(int trap, std::initializer_list<uint64_t> args) {
    return p::dispatch(memory, hooks, Self, trap, {args.begin(), args.size()});
  }
  p::KernReturn notify(uint32_t id, uint32_t sync, uint32_t name = Rx,
                       uint32_t dst = NotifyRx, uint32_t disp = p::kMakeSendOnce,
                       uint64_t previous = Prev) {
    return call(77, {Self,name,id,sync,dst,disp,previous});
  }
};

void type_and_scope() {
  Fixture f;
  CHECK(p::handles(20) && p::handles(22) && p::handles(23) &&
        p::handles(40) && p::handles(76) && p::handles(77) && !p::handles(10));
  CHECK(f.call(10, {}) == p::kNotSupported);
  CHECK(f.call(76, {Self,Rx}) == p::kInvalidArgument);
  CHECK(f.call(76, {Self,Rx,Info}) == 0);
  CHECK(f.buffers.get(Info) == (p::kSend|p::kReceive|p::kDnRequest));
  f.hooks.reported_type |= p::kSpRequest | p::kSpRequestDelayed;
  CHECK(f.call(76, {Self,Rx,Info}) == 0);
  CHECK(f.buffers.get(Info) == f.hooks.reported_type);
  CHECK(f.call(76, {Self,p::kDead,Info}) == 0);
  CHECK(f.buffers.get(Info) == p::kDeadName);
  const auto prior = f.buffers.snapshot();
  auto calls = f.hooks.type_calls;
  CHECK(f.call(76, {Self+1,Rx,Info}) == p::kInvalidTask);
  CHECK(f.hooks.type_calls == calls);
  f.hooks.authorize = false;
  CHECK(f.call(76, {Self,Rx,Info}) == p::kInvalidTask);
  CHECK(f.hooks.type_calls == calls);
  f.hooks.authorize = true;
  CHECK(f.call(76, {Self,0,Info}) == p::kInvalidName);
  for (auto address : {uint64_t{0}, Info+1, Base+128, UINT64_MAX-3}) {
    CHECK(f.call(76, {Self,Rx,address}) == p::kInvalidAddress);
  }
  CHECK(f.hooks.type_calls == calls);
  CHECK(f.call(76, {Self,Missing,Info}) == p::kInvalidName);
  // Refuse malformed hook results, never mask off bits and claim success.
  for (auto type : {p::kPortSet|p::kDnRequest, p::kSend|p::kSpRequest,
                    p::kReceive|p::kDnRequest|p::kSpRequestDelayed, p::kSend|p::kDeadName,
                    p::kReceive|1u}) {
    f.hooks.reported_type = type;
    CHECK(f.call(76, {Self,Rx,Info}) == p::kFailure);
  }
  CHECK(f.buffers.snapshot() == prior);
  CHECK(p::valid_port_type(p::kSendOnce|p::kDnRequest));
  CHECK(p::valid_port_type(p::kReceive));
  CHECK(p::valid_port_type(p::kPortSet));
  CHECK(!p::valid_port_type(0));
}

void attributes() {
  Fixture f;
  f.buffers.put(Count, 1);
  CHECK(f.call(40,{Self,Rx,p::kLimitsInfo,Info,Count}) == 0);
  CHECK(f.buffers.get(Info)==16 && f.buffers.get(Count)==1);
  CHECK(f.buffers.get(Info+4)==0xAAAAAAAAu);
  f.buffers.put(Count, 20);
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count}) == 0);
  const uint32_t expected[] = {2,5,7,16,3,2,1,1,0,2};
  for (size_t i=0;i<10;++i) CHECK(f.buffers.get(Info+4*i)==expected[i]);
  CHECK(f.buffers.get(Count)==10 && f.buffers.get(Info+40)==0xAAAAAAAAu);
  // A huge input capacity must not drive allocations or output beyond flavor.
  f.buffers.put(Count, UINT32_MAX);
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count}) == 0);
  CHECK(f.buffers.get(Count)==10);
  f.buffers.put(Count, 9);
  auto prior = f.buffers.snapshot();
  auto calls = f.hooks.attr_calls;
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count}) == p::kFailure);
  CHECK(f.hooks.attr_calls==calls && f.buffers.snapshot()==prior);
  f.buffers.put(Count,10);
  prior=f.buffers.snapshot();
  CHECK(f.call(40,{Self,Rx,3,Info,Count})==p::kInvalidArgument);
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Count,Count})==p::kInvalidArgument);
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,0,Count})==p::kInvalidAddress);
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info+1,Count})==p::kInvalidAddress);
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,0})==p::kInvalidAddress);
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count+1})==p::kInvalidAddress);
  f.buffers.second_read=false;
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count})==p::kInvalidAddress);
  f.buffers.second_read=true;
  f.buffers.second_write=false;
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count})==p::kInvalidAddress);
  f.buffers.second_write=true;
  CHECK(f.hooks.attr_calls==calls && f.buffers.snapshot()==prior);
  CHECK(f.call(40,{Self,Send,p::kReceiveStatus,Info,Count})==p::kInvalidRight);
  CHECK(f.call(40,{Self,Missing,p::kReceiveStatus,Info,Count})==p::kInvalidName);
  f.hooks.short_snapshot=true;
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count})==p::kFailure);
  f.hooks.short_snapshot=false;
  f.hooks.invalid_snapshot=true;
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count})==p::kFailure);
  f.hooks.invalid_snapshot=false;
  f.memory.fail_publish=true;
  CHECK(f.call(40,{Self,Rx,p::kReceiveStatus,Info,Count})==p::kProtectionFailure);
  CHECK(f.buffers.snapshot()==prior);
  // Independent direct batch check: writable first range followed by a
  // failing second range, and a split-word range whose latter half is RO.
  const uint32_t one=0x11223344, two=0x55667788;
  const p::Write writes[]={{Base,{&one,1}},{Count,{&two,1}}};
  f.buffers.second_write=false;
  CHECK(f.memory.view.write_atomic(writes)==p::kInvalidAddress);
  CHECK(f.memory.view.write_atomic(std::span<const p::Write>(
    std::array<p::Write,1>{{{Info,{&one,1}}}}))==p::kInvalidAddress);
  CHECK(f.buffers.snapshot()==prior);
}

void notifications() {
  Fixture f;
  CHECK(f.notify(p::kNoSenders,9)==0);
  CHECK(f.buffers.get(Prev)==0 && f.hooks.state.notification==NotifyRx);
  CHECK(f.hooks.last.sync==9 && f.hooks.commits==1 && !f.hooks.reservations);
  auto state=f.hooks.state;
  const auto prior=f.buffers.snapshot();
  const auto calls=f.hooks.prepare_calls;
  CHECK(f.notify(65,0)==p::kInvalidArgument);
  CHECK(f.notify(p::kPortDestroyed,1)==p::kInvalidArgument);
  CHECK(f.notify(p::kDeadNameNotify,0,Rx,p::kDead)==p::kInvalidCapability);
  CHECK(f.notify(p::kDeadNameNotify,0,Rx,NotifyRx,19)==p::kInvalidRight);
  CHECK(f.notify(p::kDeadNameNotify,0,0)==p::kInvalidArgument);
  CHECK(f.notify(p::kDeadNameNotify,0,p::kDead)==p::kInvalidArgument);
  for (auto address : {uint64_t{0},Prev+1,Base+128,UINT64_MAX-3}) {
    CHECK(f.notify(p::kDeadNameNotify,0,Rx,NotifyRx,p::kMakeSendOnce,address)==p::kInvalidAddress);
  }
  CHECK(f.hooks.prepare_calls==calls);
  CHECK(f.call(77,{Self+1,Rx,p::kDeadNameNotify,0,NotifyRx,p::kMakeSendOnce,Prev})==
        p::kInvalidTask);
  CHECK(f.notify(p::kNoSenders,4,Send)==p::kInvalidRight);
  CHECK(f.notify(p::kSendPossible,1,Missing)==p::kInvalidName);
  CHECK(f.notify(p::kSendPossible,1,Rx,Send,p::kMoveSendOnce)==p::kInvalidRight);
  CHECK(f.hooks.state==state && f.buffers.snapshot()==prior);
  // Failure after a valid prepare, with a moved send-once right and prior
  // name reserved: caller retains old registration and send-once right.
  f.memory.fail_publish=true;
  CHECK(f.notify(p::kDeadNameNotify,1,Rx,Once,p::kMoveSendOnce)==p::kProtectionFailure);
  CHECK(f.hooks.state==state && f.buffers.snapshot()==prior);
  CHECK(f.hooks.commits==1 && !f.hooks.reservations);
  f.memory.fail_publish=true;
  CHECK(f.notify(p::kNoSenders,0)==p::kProtectionFailure);
  CHECK(f.hooks.state==state && f.buffers.snapshot()==prior);
  CHECK(f.hooks.commits==1 && !f.hooks.reservations);
  f.hooks.allow_notifications=false;
  CHECK(f.notify(p::kDeadNameNotify,1)==p::kNotSupported);
  CHECK(f.hooks.state==state && f.buffers.snapshot()==prior);
  f.hooks.allow_notifications=true;
  CHECK(f.notify(p::kDeadNameNotify,UINT32_MAX,Rx,Once,p::kMoveSendOnce)==0);
  CHECK(f.buffers.get(Prev)==PreviousName && f.hooks.state.previous_published);
  CHECK(f.hooks.state.notification==Once && !f.hooks.state.send_once_available);
  CHECK(f.hooks.commits==2 && !f.hooks.reservations);
  // Null notification cancels with a legal wire disposition.
  CHECK(f.notify(p::kDeadNameNotify,0,Rx,0,p::kMoveSendOnce)==0);
  CHECK(f.buffers.get(Prev)==PreviousName && !f.hooks.state.notification);
  CHECK(f.notify(p::kSendPossible,0)==0 && f.hooks.last.sync==0);
  CHECK(f.notify(p::kSendPossible,1)==0 && f.hooks.last.sync==1);
  CHECK(f.notify(p::kPortDestroyed,0)==0);
  CHECK(f.notify(p::kNoSenders,0)==0 && f.hooks.state.delivered==1);
  CHECK(!f.hooks.reservations);
}

void members() {
  Fixture f;
  CHECK(f.call(22,{Self,Rx,SetA})==0);
  CHECK(f.call(22,{Self,Rx,SetA})==p::kAlreadyInSet);
  CHECK(f.call(22,{Self,Rx,SetB})==0 && f.hooks.state.member_mask==3);
  CHECK(f.call(23,{Self,Rx,SetA})==0 && f.hooks.state.member_mask==2);
  CHECK(f.call(23,{Self,Rx,SetA})==p::kNotInSet);
  auto state=f.hooks.state;
  CHECK(f.call(22,{Self,Send,SetA})==p::kInvalidRight);
  CHECK(f.call(22,{Self,Rx,Send})==p::kInvalidRight);
  CHECK(f.call(20,{Self,Missing,SetA})==p::kInvalidName);
  auto calls=f.hooks.member_calls;
  CHECK(f.call(22,{Self,Rx,0})==p::kInvalidName);
  CHECK(f.call(23,{Self,Rx,p::kDead})==p::kInvalidName);
  CHECK(f.call(22,{Self+1,Rx,SetA})==p::kInvalidTask);
  CHECK(f.call(20,{Self,0,SetA})==p::kInvalidName);
  CHECK(f.hooks.member_calls==calls && f.hooks.state==state);
  CHECK(f.call(20,{Self,Rx,SetA})==0 && f.hooks.state.member_mask==1);
  CHECK(f.call(20,{Self,Rx,0})==0 && f.hooks.state.member_mask==0);
  CHECK(f.call(20,{Self,Rx,0})==p::kNotInSet);
}
}  // namespace

int main() {
  type_and_scope();
  attributes();
  notifications();
  members();
  std::printf("mach_port_compat: %u checks passed\n", assertions);
}
