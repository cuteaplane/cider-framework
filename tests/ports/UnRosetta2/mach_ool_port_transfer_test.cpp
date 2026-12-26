// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated ordinary Mach wire/ownership model and real guest-copy contracts.
// No host Mach ports, real IPC messages, process launch, system services, or
// real guest images. Wire/queue/right policy below is TEST-LOCAL, not an
// implementation or an end-to-end test of kernel/ipc.cpp.
#include "api/guest_memory.h"
#include "arch/arm64/dispatch/mach_port_compat.h"
#include "upstream/tests/services/synthetic_guest_memory.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <vector>

namespace a = cider::api;
namespace p = cider::unrosetta2::mach_port_compat;
using Guest = cider::tests::SyntheticGuestMemory;
using S = a::VmStatus;
using P = a::MemoryProtection;

namespace {
unsigned assertions = 0;
#define CHECK(x) do { ++assertions; if (!(x)) { \
  std::fprintf(stderr, "line %d: %s\n", __LINE__, #x); std::abort(); \
} } while (false)
constexpr auto RW = P::read | P::write;
constexpr uint64_t Page = Guest::kPage, Base = Guest::kBase;
constexpr uint64_t Envelope = Base + Page - 20, Data = Base+3*Page-3;
constexpr uint64_t Recv = Base+5*Page-32;
constexpr size_t Header = 24, Body = 4, Desc = 16, Capacity = 96;
constexpr uint32_t Complex = 0x80000000u, CopySend=19, MoveSend=17, MoveReceive=16;
constexpr uint32_t OwnName=0x511, ReplyName=0x521;
using Bytes = std::array<uint8_t, Capacity>;
using Payload = std::vector<uint8_t>;

template<class T>
T get(std::span<const uint8_t> b,size_t offset) {
  CHECK(offset <= b.size() && sizeof(T) <= b.size()-offset);
  T result=0;
  for (size_t i=0;i<sizeof(T);++i)
    result |= static_cast<T>(static_cast<T>(b[offset+i]) << (8*i));
  return result;
}
void put(std::span<uint8_t> b,size_t offset,uint64_t value,size_t length) {
  CHECK(length<=8 && offset<=b.size() && length<=b.size()-offset);
  for(size_t i=0;i<length;++i) b[offset+i]=static_cast<uint8_t>(value>>(8*i));
}

struct Mapping {
  Guest& memory;
  a::GuestAllocation allocation{};
  Mapping(Guest& g,uint64_t base,size_t n) : memory(g) {
    a::VmError error{};
    CHECK(memory.allocate_anonymous(base,n,RW,true,allocation,error)==S::ok);
  }
  ~Mapping() {
    a::VmError error{};
    CHECK(memory.release(allocation,error)==S::ok);
  }
  Mapping(const Mapping&)=delete;
  Mapping& operator=(const Mapping&)=delete;
};

struct Wire {
  Bytes bytes{};
  uint32_t length=Header+Body+Desc;
  Wire(uint64_t addr,uint32_t size,uint8_t type=1,uint8_t disposition=0) {
    put(bytes,0,Complex|CopySend,4); put(bytes,4,length,4);
    put(bytes,8,OwnName,4); put(bytes,12,ReplyName,4);
    put(bytes,20,41,4); put(bytes,24,1,4);
    put(bytes,28,addr,8); bytes[38]=disposition; bytes[39]=type;
    put(bytes,40,size,4);
  }
};

// Local narrow reference fixture for one normal LP64 descriptor. Constants
// agree with existing guest_provider_ipc_test.cpp and XNU mach/message.h.
// This never calls the real IPC parser. Its refusals are model policy, not
// observations about malformed input handling in production.
struct Snapshot {
  Wire wire{0,0};
  Payload payload;
  uint8_t type=1, disposition=0;
  uint32_t count=0;
  uint64_t source=0;
};

enum class Outcome { ok, shape, unsupported, memory, short_receive };

Outcome capture(Guest& guest,uint64_t address,size_t length,Snapshot& out) {
  if (length!=Header+Body+Desc || length>Capacity) return Outcome::shape;
  a::VmError error{};
  auto copy=guest.copy_operations();  // REAL public copy-operation adapter
  Snapshot next;
  next.wire.length=static_cast<uint32_t>(length);
  if (copy.copy_in(next.wire.bytes.data(),address,length,error)!=S::ok)
    return Outcome::memory;
  const auto b=std::span<const uint8_t>(next.wire.bytes).first(length);
  if (get<uint32_t>(b,4)!=length || !(get<uint32_t>(b,0)&Complex) ||
      get<uint32_t>(b,24)!=1) return Outcome::shape;
  next.source=get<uint64_t>(b,28); next.count=get<uint32_t>(b,40);
  next.type=b[39]; next.disposition=b[38];
  // Only small ordinary memory and owned-port arrays in this model.
  // Sender removal and other copy policies require separate ownership logic;
  // do not pretend unsupported requests succeeded.
  if (b[36]!=0 || b[37]>1 || (next.type!=1 && next.type!=2))
    return Outcome::unsupported;
  if (next.type==1 && next.disposition) return Outcome::shape;
  if (next.type==2 && next.disposition!=CopySend && next.disposition!=MoveSend &&
      next.disposition!=MoveReceive)
    return Outcome::unsupported;
  if (next.count>32) return Outcome::shape;
  const size_t amount=next.type==1 ? next.count : next.count*size_t(4);
  if (amount>UINT64_MAX-next.source) return Outcome::memory;
  next.payload.resize(amount);
  if (amount && copy.copy_in(next.payload.data(),next.source,amount,error)!=S::ok)
    return Outcome::memory;
  out=std::move(next);
  return Outcome::ok;
}

// Publish a synthetic receive message with an allocation owned by the fixture.
// A successful publisher returns the receipt to its caller. On failure the
// already-owned receive buffer and caller receipt are unchanged. This models
// a complete copy into a single receive envelope; it is not Mach scheduling,
// native send/deallocate, or kernel IPC copy policy.
Outcome publish(Guest& guest,const Snapshot& msg,uint64_t dst,size_t cap,
                a::GuestAllocation& receipt) {
  if (cap < msg.wire.length) return Outcome::short_receive;
  a::VmError error{};
  auto copy=guest.copy_operations();
  a::GuestAllocation staged{};
  Wire wire=msg.wire;
  if (!msg.payload.empty()) {
    if (guest.allocate_anonymous(0,msg.payload.size(),RW,false,staged,error)!=S::ok)
      return Outcome::memory;
    if (copy.copy_out(staged.range.start,msg.payload.data(),msg.payload.size(),error)!=S::ok) {
      CHECK(guest.release(staged,error)==S::ok); return Outcome::memory;
    }
  }
  // Receiver gets a bounded guest VA for its new ordinary payload, never a
  // host address or the sender's pointer. Zero-length transfers allocate none.
  put(wire.bytes,28,staged.range.start,8);
  if (copy.copy_out(dst,wire.bytes.data(),wire.length,error)!=S::ok) {
    if (staged.lifetime) CHECK(guest.release(staged,error)==S::ok);
    return Outcome::memory;
  }
  receipt=staged;
  return Outcome::ok;
}

struct Fixture {
  Guest guest;
  Mapping send{guest,Base,2*Page}, data{guest,Base+2*Page,2*Page},
      receive{guest,Base+4*Page,2*Page};
  a::VmError error{};
  void write(uint64_t addr,std::span<const uint8_t> data) {
    CHECK(guest.copy_operations().copy_out(addr,data.data(),data.size(),error)==S::ok);
  }
  template<size_t N>
  std::array<uint8_t,N> read(uint64_t addr) {
    std::array<uint8_t,N> result{};
    CHECK(guest.copy_operations().copy_in(result.data(),addr,N,error)==S::ok);
    return result;
  }
  void send_wire(const Wire& wire) {
    write(Envelope,std::span(wire.bytes).first(wire.length));
  }
  Bytes sentinel() {
    Bytes bytes{}; bytes.fill(0x59); write(Recv,bytes); return bytes;
  }
};

void ordinary_wire_and_roundtrip() {
  Fixture f;
  const std::array<uint8_t,8> payload{2,4,6,8,10,12,14,16};
  f.write(Data,payload);  // normal unaligned payload spans two owned 16KiB pages
  for (uint8_t mode:{uint8_t(0),uint8_t(1)}) {
    Wire wire(Data,payload.size()); wire.bytes[37]=mode;
    f.send_wire(wire);
    Snapshot snapshot;
    CHECK(capture(f.guest,Envelope,wire.length,snapshot)==Outcome::ok);
    CHECK(snapshot.payload==Payload(payload.begin(),payload.end()) &&
          snapshot.source==Data && snapshot.count==payload.size());
    const auto before=f.sentinel();
    const size_t pages=f.guest.owned_pages();
    a::GuestAllocation receipt{};
    CHECK(publish(f.guest,snapshot,Recv,Capacity,receipt)==Outcome::ok);
    const auto got=f.read<Capacity>(Recv);
    CHECK(get<uint32_t>(got,4)==wire.length && get<uint32_t>(got,24)==1);
    CHECK(get<uint64_t>(got,28)==receipt.range.start &&
          receipt.range.start!=Data && !(receipt.range.start&(Page-1)));
    CHECK(get<uint32_t>(got,40)==payload.size() && got[39]==1 && got[37]==mode);
    CHECK(std::equal(got.begin()+wire.length,got.end(),before.begin()+wire.length));
    CHECK(f.read<8>(receipt.range.start)==payload);
    CHECK(f.guest.owned_pages()==pages+1);
    CHECK(f.guest.release(receipt,f.error)==S::ok);
    CHECK(f.guest.owned_pages()==pages && f.read<8>(Data)==payload);
  }
  // Zero-length OOL is a normal descriptor, not a dereference or allocation.
  Wire empty(0,0); f.send_wire(empty);
  Snapshot snapshot;
  CHECK(capture(f.guest,Envelope,empty.length,snapshot)==Outcome::ok &&
        snapshot.payload.empty());
  a::GuestAllocation receipt{};
  const size_t pages=f.guest.owned_pages();
  CHECK(publish(f.guest,snapshot,Recv,Capacity,receipt)==Outcome::ok);
  CHECK(!receipt.lifetime && f.guest.owned_pages()==pages &&
        get<uint64_t>(f.read<Capacity>(Recv),28)==0);
}

void bounded_shapes_and_reads() {
  Fixture f;
  const std::array<uint8_t,6> bytes{1,2,3,4,5,6}; f.write(Data,bytes);
  Wire normal(Data,bytes.size()); f.send_wire(normal);
  Snapshot snapshot;
  CHECK(capture(f.guest,Envelope,normal.length,snapshot)==Outcome::ok);
  const auto baseline=snapshot.payload;
  // These checks exercise only this bounded reference fixture. No malformed
  // descriptor is sent to an actual kernel or service.
  CHECK(capture(f.guest,Envelope,normal.length-1,snapshot)==Outcome::shape);
  Wire invalid=normal;
  put(invalid.bytes,24,2,4); f.send_wire(invalid);
  CHECK(capture(f.guest,Envelope,normal.length,snapshot)==Outcome::shape);
  invalid=normal; invalid.bytes[39]=7; f.send_wire(invalid);
  CHECK(capture(f.guest,Envelope,normal.length,snapshot)==Outcome::unsupported);
  invalid=normal; invalid.bytes[36]=1; f.send_wire(invalid);
  CHECK(capture(f.guest,Envelope,normal.length,snapshot)==Outcome::unsupported);
  invalid=normal; put(invalid.bytes,40,33,4); f.send_wire(invalid);
  CHECK(capture(f.guest,Envelope,normal.length,snapshot)==Outcome::shape);
  f.send_wire(normal);
  CHECK(f.guest.protect({Base+3*Page,Base+4*Page},P::none,f.error)==S::ok);
  CHECK(capture(f.guest,Envelope,normal.length,snapshot)==Outcome::memory);
  CHECK(snapshot.payload==baseline);
  CHECK(f.guest.protect({Base+3*Page,Base+4*Page},RW,f.error)==S::ok);
  // Range arithmetic is rejected by the real public copy contract on our
  // own buffer model; neither guest memory nor destination bytes are changed.
  std::array<uint8_t,8> host{}; host.fill(0xB2);
  const auto sentinel=host;
  CHECK(f.guest.copy_operations().copy_in(host.data(),UINT64_MAX-3,host.size(),f.error)==S::overflow);
  CHECK(host==sentinel);
}

void receive_failures_and_receipts() {
  Fixture f;
  const std::array<uint8_t,8> data{11,22,33,44,55,66,77,88}; f.write(Data,data);
  Wire wire(Data,data.size()); f.send_wire(wire);
  Snapshot snapshot;
  CHECK(capture(f.guest,Envelope,wire.length,snapshot)==Outcome::ok);
  const auto before=f.sentinel();
  const size_t pages=f.guest.owned_pages();
  a::GuestAllocation out{};
  CHECK(publish(f.guest,snapshot,Recv,wire.length-1,out)==Outcome::short_receive);
  CHECK(!out.lifetime && f.read<Capacity>(Recv)==before);
  f.guest.fail_next_allocate=true;
  CHECK(publish(f.guest,snapshot,Recv,Capacity,out)==Outcome::memory);
  CHECK(!out.lifetime && f.guest.owned_pages()==pages && f.read<Capacity>(Recv)==before);
  f.guest.fail_next_copyout=true;
  CHECK(publish(f.guest,snapshot,Recv,Capacity,out)==Outcome::memory);
  CHECK(!out.lifetime && f.guest.owned_pages()==pages && f.read<Capacity>(Recv)==before);
  CHECK(f.guest.protect({Base+5*Page,Base+6*Page},P::read,f.error)==S::ok);
  CHECK(publish(f.guest,snapshot,Recv,Capacity,out)==Outcome::memory);
  CHECK(!out.lifetime && f.guest.owned_pages()==pages && f.read<Capacity>(Recv)==before);
  CHECK(f.guest.protect({Base+5*Page,Base+6*Page},RW,f.error)==S::ok);
  CHECK(publish(f.guest,snapshot,Recv,Capacity,out)==Outcome::ok);
  const auto old=out;
  CHECK(f.guest.release(out,f.error)==S::ok);
  a::GuestAllocation replacement{};
  CHECK(f.guest.allocate_anonymous(old.range.start,Page,RW,true,replacement,f.error)==S::ok);
  CHECK(replacement.lifetime!=old.lifetime);
  CHECK(f.guest.release(old,f.error)!=S::ok);
  CHECK(f.guest.release(replacement,f.error)==S::ok);
  CHECK(f.guest.owned_pages()==pages);
}

// All names are created and owned by this reference fixture, not Mach IPC.
// The generation check models ordinary stale-handle rejection; it does not
// prescribe the production namespace encoding or authorization algorithm.
struct LocalRights {
  unsigned generation=1, send_refs=2, recipient_send_refs=0;
  bool receive=true, recipient_receive=false, reply_once=true;
  // The two logical endpoints both belong to this fixture. Copy/move an
  // owned right into the local recipient; commit only after publication.
  bool take(uint32_t name,unsigned gen,uint8_t how,LocalRights& staged) const {
    if (name!=OwnName || gen!=generation) return false;
    if (how==MoveReceive) {
      if (!receive || recipient_receive) return false;
      staged=*this;
      staged.receive=false; staged.recipient_receive=true;
      return true;
    }
    if (!send_refs || (how!=CopySend && how!=MoveSend)) return false;
    staged=*this;
    if (how==MoveSend) --staged.send_refs;
    ++staged.recipient_send_refs;
    return true;
  }
  bool consume_reply(uint32_t name) {
    if (name!=ReplyName || !reply_once) return false;
    reply_once=false;
    return true;
  }
  void retire_and_reopen() {
    ++generation; send_refs=1; receive=true;
    recipient_send_refs=0; recipient_receive=false;
  }
};

void owned_port_array_model() {
  Fixture f;
  std::array<uint8_t,8> names{};
  put(names,0,OwnName,4); put(names,4,OwnName,4);
  f.write(Data,names);
  LocalRights owner;
  // Two references to the same owned name carry two ordinary copies.
  Wire wire(Data,2,2,CopySend); f.send_wire(wire);
  Snapshot request;
  CHECK(capture(f.guest,Envelope,wire.length,request)==Outcome::ok &&
        request.payload.size()==8 && request.type==2);
  LocalRights staged=owner, next;
  for(size_t i=0;i<2;++i) {
    CHECK(staged.take(get<uint32_t>(request.payload,i*4),owner.generation,
                     request.disposition,next));
    staged=next;
  }
  CHECK(staged.send_refs==owner.send_refs && staged.recipient_send_refs==2 &&
        owner.recipient_send_refs==0 && owner.receive && owner.reply_once);
  a::GuestAllocation receipt{};
  CHECK(publish(f.guest,request,Recv,Capacity,receipt)==Outcome::ok);
  owner=staged;
  CHECK(f.read<8>(receipt.range.start)==names);
  CHECK(f.guest.release(receipt,f.error)==S::ok);

  // A single move requires an existing reference. An unsuccessful staged
  // publication does not consume it; on success commit exactly one change.
  wire=Wire(Data,1,2,MoveSend); f.send_wire(wire);
  CHECK(capture(f.guest,Envelope,wire.length,request)==Outcome::ok);
  CHECK(owner.take(OwnName,owner.generation,MoveSend,staged) && staged.send_refs==1);
  const auto before=f.sentinel();
  f.guest.fail_next_copyout=true;
  CHECK(publish(f.guest,request,Recv,Capacity,receipt)==Outcome::memory);
  CHECK(owner.send_refs==2 && owner.recipient_send_refs==2 &&
        owner.reply_once && f.read<Capacity>(Recv)==before);
  CHECK(publish(f.guest,request,Recv,Capacity,receipt)==Outcome::ok);
  owner=staged;
  CHECK(owner.send_refs==1 && owner.recipient_send_refs==3 &&
        f.guest.release(receipt,f.error)==S::ok);
  // Move one receive right within the same entirely local fixture. It is
  // not duplicated; delivery failure leaves the old owner unchanged.
  wire=Wire(Data,1,2,MoveReceive); f.send_wire(wire);
  CHECK(capture(f.guest,Envelope,wire.length,request)==Outcome::ok);
  CHECK(owner.take(OwnName,owner.generation,request.disposition,staged) &&
        !staged.receive && staged.recipient_receive);
  f.guest.fail_next_allocate=true;
  CHECK(publish(f.guest,request,Recv,Capacity,receipt)==Outcome::memory);
  CHECK(owner.receive && !owner.recipient_receive);
  CHECK(publish(f.guest,request,Recv,Capacity,receipt)==Outcome::ok);
  owner=staged;
  CHECK(!owner.receive && owner.recipient_receive &&
        !owner.take(OwnName,owner.generation,MoveReceive,staged));
  CHECK(f.guest.release(receipt,f.error)==S::ok);
  // Reply token belongs solely to this fixture; consume it once.
  CHECK(owner.consume_reply(ReplyName) && !owner.consume_reply(ReplyName));
  const unsigned old_generation=owner.generation;
  owner.retire_and_reopen();
  CHECK(!owner.take(OwnName,old_generation,CopySend,staged));
  CHECK(!owner.take(0,owner.generation,CopySend,staged));
  CHECK(!owner.take(OwnName+1,owner.generation,CopySend,staged));
  CHECK(owner.send_refs==1 && owner.receive);
}

// Actual mach_port_compat.cpp memory publisher and own-name metadata query.
// Separate from the wire model. Backing spans are stable and disjoint.
struct View {
  std::array<uint8_t,32> first{},second{};
  bool second_writable=true;
  static a::GuestSpan resolve(const void* opaque,uint64_t address,size_t n,P access) {
    auto& self=*const_cast<View*>(static_cast<const View*>(opaque));
    if(address<Base || address>=Base+64) return {};
    const size_t off=address-Base;
    if(off<32) return {self.first.data()+off,std::min(n,size_t(32)-off)};
    if(access==P::write && !self.second_writable) return {};
    return {self.second.data()+off-32,std::min(n,size_t(64)-off)};
  }
  a::GuestMemoryView bind() { return {this,resolve}; }
};
struct OwnedHooks final : p::Hooks {
  p::KernReturn authorize_self_task(uint32_t task) noexcept override {
    return task==OwnName ? p::kSuccess : p::kInvalidTask;
  }
  p::KernReturn port_type(uint32_t,uint32_t name,uint32_t& type) noexcept override {
    if(name!=ReplyName) return p::kInvalidName;
    type=p::kSendOnce;
    return p::kSuccess;
  }
};
void real_copy_and_metadata_publisher() {
  View v;
  a::SpanGuestCopy data(v.bind());
  a::VmError error{};
  const std::array<uint8_t,8> payload{10,12,14,16,18,20,22,24};
  CHECK(data.copy_out(Base+28,payload.data(),payload.size(),error)==S::ok);
  std::array<uint8_t,8> recovered{};
  CHECK(data.copy_in(recovered.data(),Base+28,recovered.size(),error)==S::ok && recovered==payload);
  p::ViewMemory memory(v.bind());
  const std::array<uint32_t,2> words{0x123456,8};
  const uint32_t count=2;
  const std::array<p::Write,2> writes{{
    {Base+4,words},{Base+40,std::span<const uint32_t>(&count,1)}}};
  const auto one=v.first,two=v.second;
  v.second_writable=false;
  CHECK(memory.write_atomic(writes)!=p::kSuccess && v.first==one && v.second==two);
  v.second_writable=true;
  CHECK(memory.write_atomic(writes)==p::kSuccess);
  uint32_t observed=0;
  CHECK(memory.read_word(Base+4,observed)==p::kSuccess && observed==words[0]);
  CHECK(memory.read_word(Base+40,observed)==p::kSuccess && observed==count);
  OwnedHooks hooks;
  const std::array<uint64_t,3> query{OwnName,ReplyName,Base+48};
  CHECK(p::dispatch(memory,hooks,OwnName,76,query)==p::kSuccess);
  CHECK(memory.read_word(Base+48,observed)==p::kSuccess && observed==p::kSendOnce);
}
}

int main() {
  ordinary_wire_and_roundtrip();
  bounded_shapes_and_reads();
  receive_failures_and_receipts();
  owned_port_array_model();
  real_copy_and_metadata_publisher();
  std::printf("PASS 5 groups; %u assertions (synthetic wire/rights; real guest-copy + metadata publisher)\n",assertions);
}
