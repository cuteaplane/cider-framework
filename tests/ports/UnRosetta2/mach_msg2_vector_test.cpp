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
                uint32_t send_vectors,uint32_t recv_vectors) {
    const std::array<uint64_t,8> args{
      Vectors, VectorOption | options,
      uint64_t(msg.bits) | (uint64_t(send_vectors)<<32),
      uint64_t(msg.remote) | (uint64_t(msg.local)<<32),
      uint64_t(msg.voucher) | (uint64_t(msg.id)<<32),
      uint64_t(recv_port)<<32, recv_vectors, 0};
    assert(a::current_guest_memory_provider()==nullptr);
    const uint64_t result = r::mach::dispatch(guest,state,TrapMachMsg2,args.data());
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

int main() {
  Root root;
  Harness h;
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

  // Current supported subset excludes a second (auxiliary) vector. An
  // otherwise ordinary request must fail explicitly before queueing data.
  m = h.prepare(port,105);
  h.put(Receive,sentinel);
  h.put(Aux,std::array<uint32_t,2>{8,0});
  h.put(Vectors,std::array<Vector,2>{{
    {Send,Receive,sizeof(Message),Capacity}, {Aux,Aux,8,8}}});
  assert(h.call(SendMsg|ReceiveMsg|ReceiveTimeout,m,port,2,2)==KernNotSupported);
  assert((!queued(port) && h.get<std::array<uint8_t,Capacity>>(Receive)==sentinel));

  destroy(port); destroy(empty);
  std::puts("PASS ARM mach_msg2 single data vector: shared/independent receive buffers, phase-only, one send, explicit auxiliary-vector rejection");
}
