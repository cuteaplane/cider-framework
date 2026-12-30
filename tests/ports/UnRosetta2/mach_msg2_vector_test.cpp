// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the normal single-data-vector Mach trap through the real translated
// dispatch and shared IPC, without running a guest CPU or mounting an OS image.
#include "arch/arm64/contract/guest_memory_provider.h"
#include "arch/arm64/dispatch/mach_service.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "fileport.h"
#include "iokit.h"
#include "iosurface.h"
#include "ipc.h"
#include "log.h"
#include "memobj.h"
#include "mig.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "threads.h"
#include "trap.h"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>

namespace a = cider::api;
namespace r = cider::unrosetta2;
namespace i = idroid::ipc;
using P = a::MemoryProtection;
using S = a::VmStatus;
constexpr P RW = P::read | P::write;
constexpr uint64_t Base = 0x2'5000'0000ULL, Page = r::kPageSize;
constexpr uint64_t Vectors = Base + Page - 8;
constexpr uint64_t Send = Base + 3*Page - 16;
constexpr uint64_t Receive = Base + 5*Page - 16;
constexpr uint64_t Aux = Base + 5*Page + 512;
constexpr uint32_t Capacity = 256;
constexpr uint64_t VectorOption = 0x100000000ULL;
constexpr uint64_t SendMsg = 1, ReceiveMsg = 2, ReceiveTimeout = 0x100;
constexpr uint32_t CopySend = 19, MakeSend = 20;
constexpr int TrapMachMsg2 = 47;
constexpr uint64_t KernNotSupported = 46;
struct Vector {
  uint64_t data, rcv_addr;
  uint32_t send_size, rcv_size;
};
struct Message {
  uint32_t bits, size, remote, local, voucher, id;
  std::array<uint8_t,8> body;
  bool operator==(const Message&) const = default;
};
static_assert(sizeof(Vector) == 24 && sizeof(Message) == 32);

struct Root {
  std::string path;
  Root() {
    char dir[] = "/tmp/cider-mach-vector-XXXXXX";
    const char* made = ::mkdtemp(dir); assert(made); path = made;
    idroid::path::set_shm_parent(path.c_str());
    idroid::path::set_root(path.c_str());
    idroid::darwin::g_macos_ssv = true;
    idroid::log_init();
    idroid::shm::init();
    idroid::cpu_topo::init();
    idroid::threads::qos_nice_init();
    idroid::trap::init_status_lock();
    idroid::trap::init_ino_cache();
    idroid::iokit::init_panel_power();
    idroid::iokit::init();
    i::init(100);
    idroid::proc::init_first(100);
    idroid::fileport::init();
    idroid::memobj::init();
    idroid::iosurface::init();
    idroid::iokit::init_input();
  }
  ~Root() { std::error_code error; std::filesystem::remove_all(path,error); }
};

uint32_t channel() {
  const uint32_t port = i::port_allocate(1);
  assert(port && i::port_insert_right(port,port,MakeSend) == 0);
  return port;
}
bool queued(uint32_t port) { uint32_t size = 0; return i::peek(port,&size); }
void destroy(uint32_t port) { assert(i::port_destroy(i::current_task(),port) == 0); }

struct Harness {
  r::Guest guest;
  r::contract::ArmGuestMemoryProvider memory{guest};
  r::mach::State state{};
  a::VmError error{};
  std::array<a::GuestAllocation,6> allocations{};
  const std::array<uint8_t,8> body{1,3,5,7,9,11,13,15};
  Harness() {
    // The vector descriptor, request and receive buffer all straddle distinct
    // allocations. The guest VA is never cast to a host pointer in this test.
    for (size_t k=0;k<allocations.size();++k)
      assert(memory.allocate_anonymous(Base+k*Page,Page,RW,true,allocations[k],error)==S::ok);
  }
  ~Harness() {
    for (auto& allocation:allocations) assert(memory.release(allocation,error)==S::ok);
    assert(guest.mappings.empty());
  }
  template<class T> void put(uint64_t address,const T& value) {
    assert(memory.copy_out(address,&value,sizeof(value),error)==S::ok);
  }
  template<class T> T get(uint64_t address) {
    T value{}; assert(memory.copy_in(&value,address,sizeof(value),error)==S::ok); return value;
  }
  Message prepare(uint32_t destination,uint32_t id) {
    const Message msg{CopySend,sizeof(Message),destination,0,0,id,body};
    put(Send,msg); return msg;
  }
  uint64_t call(uint64_t options,const Message& msg,uint32_t recv_port,
                uint32_t send_vectors,uint32_t recv_vectors,i::DeferredReceive* wait=nullptr) {
    const std::array<uint64_t,8> args{
      Vectors, VectorOption | options,
      uint64_t(msg.bits) | (uint64_t(send_vectors)<<32),
      uint64_t(msg.remote) | (uint64_t(msg.local)<<32),
      uint64_t(msg.voucher) | (uint64_t(msg.id)<<32),
      uint64_t(recv_port)<<32, recv_vectors, 0};
    assert(a::current_guest_memory_provider()==nullptr);
    const uint64_t result = r::mach::dispatch(guest,state,TrapMachMsg2,args.data(),wait);
    assert(a::current_guest_memory_provider()==nullptr);
    return result;
  }
  uint64_t receive(uint32_t port,uint64_t address=Receive) {
    put(Vectors,Vector{address,0,0,Capacity});
    return call(ReceiveMsg | ReceiveTimeout,Message{},port,0,1);
  }
  void received(uint64_t address,uint32_t id) {
    const Message actual=get<Message>(address);
    assert(actual.id==id && actual.size==sizeof(Message) && actual.body==body);
  }
};

static void deferred_receives(Harness& h) {
  const auto request = channel(), reply = channel(), set = i::port_allocate(3);
  assert(set);
  auto resume = [&](uint32_t port, i::DeferredReceive& wait) {
    h.put(Vectors,Vector{Receive,0,0,Capacity});
    return h.call(ReceiveMsg,{},port,0,1,&wait);
  };
  auto post = [&](uint32_t id) {
    auto m = h.prepare(reply,id);
    h.put(Vectors,Vector{Send,0,sizeof(Message),0});
    assert(h.call(SendMsg,m,0,1,0)==0);
  };
  i::DeferredReceive wait{};
  assert(!wait.unchanged());
  auto m = h.prepare(request,201);
  h.put(Vectors,Vector{Send,Receive,sizeof(Message),Capacity});
  assert(h.call(SendMsg|ReceiveMsg,m,reply,1,1,&wait)==i::MACH_RCV_INTERRUPTED);
  assert(wait.unchanged() && queued(request));
  assert(h.receive(request)==0 && !queued(request) && wait.unchanged());
  h.received(Receive,201);
  post(202);
  assert(!wait.unchanged());
  // Another receiver can win. Re-arm only after a locked empty check.
  assert(h.receive(reply)==0);
  assert(resume(reply,wait)==i::MACH_RCV_INTERRUPTED && wait.unchanged());
  post(203);
  assert(!wait.unchanged() && resume(reply,wait)==0 && !queued(request));
  h.received(Receive,203);

  wait = {};
  assert(resume(set,wait)==i::MACH_RCV_INTERRUPTED && wait.unchanged());
  post(204);
  assert(wait.unchanged() && i::port_insert_member(reply,set)==0 && !wait.unchanged());
  assert(i::port_extract_member(reply,set)==0);
  assert(resume(set,wait)==i::MACH_RCV_INTERRUPTED && wait.unchanged());
  assert(i::port_insert_member(reply,set)==0 && !wait.unchanged());
  assert(resume(set,wait)==0);
  h.received(Receive,204);
  wait = {};
  assert(resume(set,wait)==i::MACH_RCV_INTERRUPTED && wait.unchanged());
  post(205);
  assert(!wait.unchanged() && resume(set,wait)==0);
  h.received(Receive,205);
  wait = {};
  assert(resume(set,wait)==i::MACH_RCV_INTERRUPTED);
  destroy(set);
  assert(!wait.unchanged() && resume(set,wait)==i::MACH_RCV_PORT_CHANGED);

  wait = {};
  assert(resume(reply,wait)==i::MACH_RCV_INTERRUPTED);
  post(206);
  auto stale = wait;
  ++stale.moves;
  assert(resume(reply,stale)==i::MACH_RCV_PORT_CHANGED && queued(reply));
  stale = wait;
  ++stale.generation;
  assert(resume(reply,stale)==i::MACH_RCV_PORT_CHANGED && queued(reply));
  assert(resume(reply,wait)==0);
  // Move the receive right through a queued port descriptor, retaining
  // the send right so copyout restores the exact same name and port.
  wait = {};
  assert(resume(reply,wait)==i::MACH_RCV_INTERRUPTED);
  constexpr uint32_t bits = 0x80000000u | CopySend, move_receive = 16;
  const std::array<uint32_t,10> transfer{
      bits,40,request,0,0,207,1,reply,0,move_receive << 16};
  h.put(Send,transfer);
  const std::array<uint64_t,8> args{
      Send,SendMsg,bits | (uint64_t{40}<<32),request,uint64_t{207}<<32,1,0,0};
  assert(r::mach::dispatch(h.guest,h.state,TrapMachMsg2,args.data())==0);
  assert(!wait.unchanged() && h.receive(request)==0);
  assert(h.get<uint32_t>(Receive+28)==reply && i::port_is_receive(reply));
  post(208);
  assert(resume(reply,wait)==i::MACH_RCV_PORT_CHANGED && queued(reply));
  assert(h.receive(reply)==0);
  h.received(Receive,208);
  wait = {};
  assert(resume(reply,wait)==i::MACH_RCV_INTERRUPTED);
  destroy(reply);
  assert(!wait.unchanged() && resume(reply,wait)==i::MACH_RCV_PORT_CHANGED);
  // Exercise actual name reuse across the free ring and six-bit generation.
  uint32_t replacement = 0;
  for (unsigned n = 0; n < 16384; ++n) {
    replacement = channel();
    if (replacement == reply) break;
    destroy(replacement);
  }
  assert(replacement == reply);
  post(209);
  assert(!wait.unchanged() && resume(reply,wait)==i::MACH_RCV_PORT_CHANGED);
  assert(h.receive(replacement)==0);
  h.received(Receive,209);
  destroy(replacement);
  destroy(request);
}

static void region_queries(Harness& h) {
  const auto reply = channel();
  auto query = [&](uint64_t address, uint32_t flavor, uint32_t count, bool recurse = false) {
    Message m{CopySend | (21u << 8),48,i::kTaskName,reply,0,recurse ? 4815u : 4816u,{}};
    m.body[4] = 1;
    h.put(Send,m);
    h.put(Send+32,address);
    h.put(Send+40,flavor);
    h.put(Send+44,count);
    h.put(Vectors,Vector{Send,Receive,48,Capacity});
    assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,reply,1,1)==i::MACH_MSG_SUCCESS);
    const auto header=h.get<Message>(Receive);
    assert(header.id==m.id+100);
    return header.size;
  };
  // Metal's no-copy validation walks readable regions and detects holes.
  assert(query(Base+41,9,9)==104);
  assert(h.get<uint32_t>(Receive+24)==1 && h.get<uint32_t>(Receive+28)==0);
  assert(h.get<uint64_t>(Receive+48)==Base && h.get<uint64_t>(Receive+56)==Page);
  assert(h.get<uint32_t>(Receive+64)==9 && h.get<uint32_t>(Receive+68)==3);
  assert(h.get<uint32_t>(Receive+72)==7);
  assert(query(Base-1,9,9)==104 && h.get<uint64_t>(Receive+48)==Base);
  assert(query(Base+6*Page,9,9)==36 && h.get<uint32_t>(Receive+32)==1);
  assert(query(Base,9,8)==36 && h.get<uint32_t>(Receive+32)==4);
  assert(query(Base+Page,0,19,true)==136);
  assert(h.get<uint64_t>(Receive+36)==Base+Page && h.get<uint32_t>(Receive+56)==19);
  const auto id=h.get<uint64_t>(Receive+128);
  assert(id && h.get<uint32_t>(Receive+104)==(2u<<24));
  assert(query(Base+Page,0,12,true)==108);
  assert(h.get<uint32_t>(Receive+88)==(2u<<24) && h.get<uint32_t>(Receive+100)==uint32_t(id));
  destroy(reply);
}

int main() {
  Root root;
  Harness h;
  deferred_receives(h);
  region_queries(h);
  const uint32_t port = channel(), empty = channel();
  std::array<uint8_t,Capacity> sentinel{}; sentinel.fill(0x53);

  // Single vector, one shared send/receive buffer: exactly one normal reply.
  auto m = h.prepare(port,101);
  h.put(Vectors,Vector{Send,0,sizeof(Message),Capacity});
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,port,1,1)==i::MACH_MSG_SUCCESS);
  h.received(Send,101); assert(!queued(port));

  // The same ABI can use an independent receive address. Original send data
  // is preserved and the received body occupies only the selected buffer.
  m = h.prepare(port,102);
  h.put(Receive,sentinel);
  h.put(Vectors,Vector{Send,Receive,sizeof(Message),Capacity});
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,port,1,1)==i::MACH_MSG_SUCCESS);
  h.received(Receive,102); assert(h.get<Message>(Send)==m && !queued(port));

  // A complete header at the mapping edge does not make the body readable.
  // Reject before publishing a message or writing the receive buffer.
  constexpr uint64_t edge = Base + 6 * Page - 24;
  assert(h.memory.copy_out(edge,&m,24,h.error)==S::ok);
  h.put(Receive,sentinel);
  h.put(Vectors,Vector{edge,Receive,sizeof(Message),Capacity});
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,port,1,1)==1);  // KERN_INVALID_ADDRESS
  assert((!queued(port) && h.get<std::array<uint8_t,Capacity>>(Receive)==sentinel));

  // Both legacy traps still source the header from guest memory. The
  // request straddles two mappings and carries no register-side header.
  for (int trap : {31,32}) {
    m = h.prepare(port,200+trap);
    const std::array<uint64_t,8> args{Send,SendMsg,sizeof(Message)};
    assert(r::mach::dispatch(h.guest,h.state,trap,args.data())==i::MACH_MSG_SUCCESS);
    assert(h.receive(port)==i::MACH_MSG_SUCCESS && !queued(port));
    h.received(Receive,m.id);
  }

  // Send-only and receive-only, without a receive-side interpretation of the
  // send vector's size. No message is implicitly replayed.
  m = h.prepare(port,103);
  h.put(Vectors,Vector{Send,0,sizeof(Message),0});
  assert(h.call(SendMsg,m,0,1,0)==i::MACH_MSG_SUCCESS && queued(port));
  h.put(Receive,sentinel);
  assert(h.receive(port)==i::MACH_MSG_SUCCESS && !queued(port));
  h.received(Receive,103);
  assert(h.receive(port)==i::MACH_RCV_TIMED_OUT);
  m = h.prepare(port,106);
  h.put(Vectors,Vector{Send,0,sizeof(Message),0});
  assert(h.call(SendMsg,m,0,1,0)==i::MACH_MSG_SUCCESS);
  h.put(Vectors,Vector{Send,Receive,0,Capacity});
  assert(h.call(ReceiveMsg|ReceiveTimeout,Message{},port,0,1)==i::MACH_MSG_SUCCESS);
  h.received(Receive,106); assert(h.get<Message>(Send)==m && !queued(port));

  // A normal combined request may send successfully and then time out on a
  // separate empty receive port. One message, not zero or two, is pending.
  m = h.prepare(port,104);
  h.put(Vectors,Vector{Send,Receive,sizeof(Message),Capacity});
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,empty,1,1)==i::MACH_RCV_TIMED_OUT);
  assert(queued(port) && !queued(empty));
  assert(h.receive(port)==i::MACH_MSG_SUCCESS && !queued(port));
  h.received(Receive,104);
  assert(h.receive(port)==i::MACH_RCV_TIMED_OUT);

  // An empty aux header is published only with a received message. A
  // failed receive must leave both guest output vectors untouched.
  m = h.prepare(port,105);
  h.put(Receive,sentinel);
  h.put(Aux,std::array<uint32_t,2>{8,0});
  h.put(Vectors,std::array<Vector,2>{{
    {Send,Receive,sizeof(Message),Capacity}, {Aux,Aux,8,8}}});
  assert(h.call(ReceiveMsg|ReceiveTimeout,Message{},empty,0,2)==i::MACH_RCV_TIMED_OUT);
  assert(h.get<uint64_t>(Aux)==8);
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,port,3,2)==KernNotSupported);
  assert((!queued(port) && h.get<std::array<uint8_t,Capacity>>(Receive)==sentinel));
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,port,2,2)==i::MACH_MSG_SUCCESS);
  h.received(Receive,105);
  assert(!queued(port) && h.get<uint64_t>(Aux)==0);
  h.put(Aux,uint64_t{8});
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,port,2,1)==i::MACH_MSG_SUCCESS);
  h.received(Receive,105);
  assert(!queued(port) && h.get<uint64_t>(Aux)==8);

  destroy(port); destroy(empty);

  // Legacy 92-byte mach_vm_remap (4813) has out-only cur/max and a 44-byte
  // inline payload. libobjc-trampolines uses it to copy its executable text
  // over a fixed allocated destination. It must reach the translated Guest
  // ledger rather than the native host vm/maps.
  {
    r::Guest remap_guest;
    r::contract::ArmGuestMemoryProvider remap_memory(remap_guest);
    a::GuestAllocation src{}, dst{};
    a::VmError remap_error{};
    constexpr uint64_t kRemapBase = 0x3'0000'0000ULL;
    constexpr P kRX = P::read | P::execute;
    const std::array<uint8_t, 16> pattern{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x17, 0x28,
                                          0x39, 0x4a, 0x5b, 0x6c, 0x7d, 0x8e, 0x9f, 0x10};
    assert(remap_memory.allocate_anonymous(kRemapBase, Page, RW, true, src, remap_error) == S::ok);
    assert(remap_memory.copy_out(kRemapBase + 64, pattern.data(), pattern.size(), remap_error) ==
           S::ok);
    assert(remap_memory.protect(src.range, kRX, remap_error) == S::ok);
    assert(remap_memory.allocate_anonymous(kRemapBase + 4 * Page, Page, RW, true, dst,
                                           remap_error) == S::ok);

    uint8_t body[68] = {};
    const uint32_t dcnt = 1, src_port = i::kTaskName;
    memcpy(body, &dcnt, 4);
    memcpy(body + 4, &src_port, 4);
    body[15] = 0;  // MACH_MSG_PORT_DESCRIPTOR
    static constexpr uint8_t kNdr[8] = {0, 0, 0, 0, 1, 0, 0, 0};
    memcpy(body + 16, kNdr, sizeof kNdr);
    uint64_t target = kRemapBase + 4 * Page, size = Page, mask = 0, src_addr = kRemapBase;
    uint32_t flags = 0x4000u;  // VM_FLAGS_OVERWRITE
    int32_t copy = 1, inherit = 1;
    memcpy(body + 24, &target, 8);
    memcpy(body + 32, &size, 8);
    memcpy(body + 40, &mask, 8);
    memcpy(body + 48, &flags, 4);
    memcpy(body + 52, &src_addr, 8);
    memcpy(body + 60, &copy, 4);
    memcpy(body + 64, &inherit, 4);
    idroid::mig::Request rq{};
    rq.bits = 0x80000000u | 0x1513u;
    rq.size = 24 + sizeof body;
    rq.remote = i::kTaskName;
    rq.local = 0x2003;
    rq.id = 4813;
    rq.body = body;
    rq.kobj_data = 0;
    rq.kobj_pid = i::pid_of_task(0);
    assert(idroid::mig::parse(rq) && rq.nports == 1 && rq.ports[0] == src_port &&
           rq.data_size == 44);
    uint8_t reply[128] = {};
    uint32_t rsize = 0;
    uint64_t notifier = 0;
    idroid::trap::Ctx ctx{};
    {
      a::ScopedGuestMemoryProvider scope(remap_memory);
      assert(a::current_guest_memory_provider() == &remap_memory);
      idroid::mig::serve(ctx, idroid::mig::Kobj::kTask, rq, reply, sizeof reply, &rsize,
                         &notifier);
    }
    int32_t rc = -1, rcur = 0, rmax = 0;
    uint64_t raddr = 0;
    memcpy(&rc, reply + 32, 4);
    memcpy(&raddr, reply + 36, 8);
    memcpy(&rcur, reply + 44, 4);
    memcpy(&rmax, reply + 48, 4);
    assert(rsize == 52 && rc == 0 && raddr == target &&
           rcur == static_cast<int32_t>(kRX) &&
           rmax == static_cast<int32_t>(P::read | P::write | P::execute));
    std::array<uint8_t, 16> actual{};
    assert(remap_memory.copy_in(actual.data(), target + 64, actual.size(), remap_error) ==
           S::ok && actual == pattern);
    assert(remap_memory.accessible(target, Page, P::execute, remap_error) == S::ok);
  }

  std::puts("PASS ARM mach_msg2 vectors: shared/independent buffers, phase-only, one send, auxiliary header and timeout");
}
