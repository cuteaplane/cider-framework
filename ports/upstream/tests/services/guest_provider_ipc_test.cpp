// SPDX-License-Identifier: GPL-3.0-or-later
// Real kernel scalar Mach IPC/MIG round trips using a synthetic, guest-scoped
// non-identity memory provider. All ports, buffers and root contents belong
// to this process's isolated test. No external target or actual guest image.
#include "synthetic_guest_memory.h"
#include "upstream/devices/display/translated_gpu_wait.h"

#include "cpu_topo.h"
#include "darwin.h"
#include "fileport.h"
#include "iokit.h"
#include "iosurface.h"
#include "ipc.h"
#include "kcdata.h"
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
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <span>
#include <string>
#include <ucontext.h>

namespace a = cider::api;
namespace i = idroid::ipc;
using Memory = cider::tests::SyntheticGuestMemory;
using S = a::VmStatus;
using P = a::MemoryProtection;
constexpr auto RW=P::read|P::write;
constexpr uint64_t Base=Memory::kBase, Page=Memory::kPage;
constexpr uint64_t Send=Base+Page-16, Recv=Base+3*Page-32;
constexpr uint64_t Payload=Base+5*Page-4, Ports=Base+7*Page-4;
constexpr uint32_t Capacity=256, SendMsg=1, ReceiveMsg=2, ReceiveTimeout=0x100;
constexpr uint32_t Complex=0x80000000u, CopySend=19, MakeSend=20, MakeSendOnce=21, MoveReceive=16;
constexpr uint64_t SendInvalidMemory=0x1000000c;
struct Header { uint32_t bits,size,remote,local,voucher,id; };
static_assert(sizeof(Header)==24);
using Desc=std::array<uint8_t,16>;
using Buffer=std::array<uint8_t,Capacity>;

struct Root {
  std::string path;
  Root() {
    char dir[]="/tmp/cider-provider-ipc-XXXXXX";
    const char* made=::mkdtemp(dir); assert(made); path=made;
    idroid::path::set_shm_parent(path.c_str());
    idroid::path::set_root(path.c_str());
    idroid::darwin::g_macos_ssv=true;
    idroid::log_init();
    idroid::shm::init();
    idroid::cpu_topo::init();
    idroid::threads::qos_nice_init();
    idroid::trap::init_status_lock();
    idroid::trap::init_ino_cache();
    idroid::iokit::init_panel_power();
    idroid::iokit::init();
    idroid::ipc::init(100);
    idroid::proc::init_first(100);
    idroid::fileport::init();
    idroid::memobj::init();
    idroid::kcdata::init();
    idroid::iosurface::init();
    idroid::iokit::init_input();
  }
  ~Root() { std::error_code error; std::filesystem::remove_all(path,error); }
};

template<class T> void put(Desc& d,size_t off,T value) {
  assert(off+sizeof(value)<=d.size()); std::memcpy(d.data()+off,&value,sizeof(value));
}
// Normal LP64 OOL descriptor: pointer value in the sender guest address
// space, explicit transfer flags, and a small payload owned by the fixture.
Desc ool(uint64_t address,uint32_t bytes,uint8_t copy=0,bool deallocate=false) {
  Desc d{}; put(d,0,address); d[8]=deallocate; d[9]=copy; d[11]=1; put(d,12,bytes); return d;
}
Desc port_array(uint64_t address,uint32_t count) {
  Desc d{}; put(d,0,address); d[9]=0; d[10]=CopySend; d[11]=2; put(d,12,count); return d;
}
Desc guarded_receive(uint32_t port,uint64_t context) {
  Desc d{}; put(d,0,context); d[10]=MoveReceive; d[11]=4; put(d,12,port); return d;
}

struct Message { Header h{}; Buffer bytes{}; };
Message message(uint32_t dest,uint32_t id,std::initializer_list<Desc> descs={},
                std::span<const uint8_t> body={},uint32_t reply=0) {
  Message m;
  m.h.bits=CopySend | (reply ? MakeSendOnce<<8 : 0) | (descs.size()?Complex:0);
  m.h.remote=dest; m.h.local=reply; m.h.id=id;
  size_t off=sizeof(Header);
  if (descs.size()) {
    const uint32_t count=descs.size();
    std::memcpy(m.bytes.data()+off,&count,4); off+=4;
    for(const auto& d:descs) { assert(off+d.size()<=m.bytes.size()); std::memcpy(m.bytes.data()+off,d.data(),d.size()); off+=d.size(); }
  }
  assert(off+body.size()<=m.bytes.size());
  if(!body.empty()) std::memcpy(m.bytes.data()+off,body.data(),body.size());
  m.h.size=static_cast<uint32_t>(off+body.size());
  std::memcpy(m.bytes.data(),&m.h,sizeof(m.h));
  return m;
}
uint32_t channel() {
  uint32_t port=i::port_allocate(1);
  assert(port && i::port_insert_right(port,port,MakeSend)==0);
  return port;
}
uint32_t refs(uint32_t port) {
  uint32_t value=0;
  assert(i::port_get_refs(i::current_task(),port,0,&value)==0);
  return value;
}
void destroy(uint32_t port) { assert(i::port_destroy(i::current_task(),port)==0); }
void send_right(uint32_t name) {
  uint32_t type=0;
  assert(name && i::port_type(name,&type)==0 && (type&i::TYPE_SEND));
}
bool queued(uint32_t port) { uint32_t size=0; return i::peek(port,&size); }

struct Harness {
  Memory memory;
  a::GuestAllocation send{},receive{},payload{},ports{};
  a::VmError error{};
  ucontext_t uc{};
  idroid::trap::Ctx ctx{&uc,nullptr};
  Harness() {
    assert(memory.allocate_anonymous(Base,2*Page,RW,true,send,error)==S::ok);
    assert(memory.allocate_anonymous(Base+2*Page,2*Page,RW,true,receive,error)==S::ok);
    assert(memory.allocate_anonymous(Base+4*Page,2*Page,RW,true,payload,error)==S::ok);
    assert(memory.allocate_anonymous(Base+6*Page,2*Page,RW,true,ports,error)==S::ok);
  }
  ~Harness() {
    assert(memory.release(send,error)==S::ok && memory.release(receive,error)==S::ok);
    assert(memory.release(payload,error)==S::ok && memory.release(ports,error)==S::ok);
    assert(memory.owned_pages()==0);
  }
  void write(uint64_t addr,const void* data,size_t n) { assert(memory.copy_out(addr,data,n,error)==S::ok); }
  void read(uint64_t addr,void* data,size_t n) { assert(memory.copy_in(data,addr,n,error)==S::ok); }
  template<class T> T get(uint64_t addr) { T out{}; read(addr,&out,sizeof(out)); return out; }
  uint64_t send_msg(const Message& m) {
    write(Send,m.bytes.data(),m.h.size);
    i::MsgArgs args{};
    args.options=SendMsg; args.bits=m.h.bits; args.send_size=m.h.size;
    args.remote=m.h.remote; args.local=m.h.local; args.voucher=m.h.voucher;
    args.id=m.h.id; args.buf=Send;
    return i::mach_msg(ctx,args);
  }
  uint64_t recv_msg(uint32_t port,uint64_t options=ReceiveMsg|ReceiveTimeout) {
    i::MsgArgs args{};
    args.options=options; args.buf=Recv; args.rcv_size=Capacity; args.rcv_name=port;
    args.timeout_ms=0;
    return i::mach_msg(ctx,args);
  }
  void prefill() { Buffer fill{}; fill.fill(0x51); write(Recv,fill.data(),fill.size()); }
  void unchanged() { Buffer out{}; read(Recv,out.data(),out.size()); for(auto b:out) assert(b==0x51); }
  Header reply(uint32_t expected) { auto h=get<Header>(Recv); assert(h.id==expected && h.size>=sizeof(Header)); return h; }
  void free_ool(uint64_t ptr) {
    assert(ptr>=Memory::kBase && ptr<Memory::kEnd && !(ptr&(Page-1)));
    assert(memory.deallocate({ptr,ptr+Page},error)==S::ok);
  }
};

void crash_snapshot(Harness& h) {
  namespace kc = idroid::kcdata;
  const std::array<uint8_t,5> bytes{0x47,0x4e,0x41,0x46,0};
  const auto slot=kc::create(bytes.data(),bytes.size());
  assert(slot);
  uint64_t address=0,size=0;
  const auto pages=h.memory.owned_pages();
  h.memory.fail_next_copyout=true;
  assert(kc::map_into_self(slot,&address,&size)!=0 && !address && !size);
  assert(h.memory.owned_pages()==pages);
  assert(kc::map_into_self(slot,&address,&size)==0 && size==bytes.size());
  kc::port_gone(slot);
  std::array<uint8_t,5> copy{};
  h.read(address,copy.data(),copy.size());
  assert(copy==bytes);
  h.free_ool(address);
  assert(kc::map_into_self(slot,&address,&size)!=0 && h.memory.owned_pages()==pages);
}

void inline_message(Harness& h,uint32_t dest) {
  const std::array<uint8_t,8> data{1,2,3,4,5,6,7,8};
  const auto m=message(dest,100,{},data);
  assert(h.send_msg(m)==i::MACH_MSG_SUCCESS && queued(dest));
  h.prefill();
  // Preflight failure before dequeue: no partial prefix and no lost message.
  assert(h.memory.protect({Base+3*Page,Base+4*Page},P::read,h.error)==S::ok);
  assert(h.recv_msg(dest)==i::MACH_RCV_INVALID_DATA && queued(dest));
  h.unchanged();
  assert(h.memory.protect({Base+3*Page,Base+4*Page},RW,h.error)==S::ok);
  assert(h.recv_msg(dest)==i::MACH_MSG_SUCCESS && !queued(dest));
  assert(h.reply(100).size==32);
  std::array<uint8_t,8> got{}; h.read(Recv+24,got.data(),got.size()); assert(got==data);
  assert(h.recv_msg(dest)==i::MACH_RCV_TIMED_OUT);
  // This synchronous translated boundary must not wait on a host futex.
  assert(h.recv_msg(dest,ReceiveMsg)==i::MACH_RCV_INTERRUPTED);
}
void deferred_reply(Harness& h) {
  const auto port = channel();
  const auto key = i::ready_hook_key(port);
  const std::array<uint32_t, 3> body{0, 1, 0xe00002be};
  assert(key && i::kernel_reply_once(key, 2965, body.data(), sizeof body));
  assert(h.recv_msg(port) == i::MACH_MSG_SUCCESS);
  const auto reply = h.reply(2965);
  assert(reply.size == 36 && ((reply.bits >> 8) & 0x1f) == 18);
  assert(h.get<uint32_t>(Recv + 32) == body.back());
  constexpr uint64_t wakes = 0x123456789abcdef0ull;
  cider::devices::display::GpuCompletionWait::reply(key, 2965, 0, wakes);
  assert(h.recv_msg(port) == i::MACH_MSG_SUCCESS);
  const auto success = h.reply(2965);
  assert(success.size == 60 && success.local == port && !(success.bits & Complex));
  assert(h.get<uint32_t>(Recv + 28) == 1 && h.get<uint32_t>(Recv + 32) == 0);
  assert(h.get<uint32_t>(Recv + 36) == 0 && h.get<uint32_t>(Recv + 40) == 1);
  assert(h.get<uint64_t>(Recv + 44) == wakes && h.get<uint64_t>(Recv + 52) == 0);
  destroy(port);
  // A completion racing client teardown must not reach the next port even
  // if IPC recycles its original table slot.
  const auto replacement = channel();
  assert(!i::kernel_reply_once(key, 2965, body.data(), sizeof body));
  assert(h.recv_msg(replacement) == i::MACH_RCV_TIMED_OUT);
  destroy(replacement);
}

void ool_message(Harness& h,uint32_t dest) {
  const std::array<uint8_t,8> data{21,22,23,24,25,26,27,28};
  h.write(Payload,data.data(),data.size());
  const size_t pages=h.memory.owned_pages();
  for (uint8_t copy:{0,1}) {
    assert(h.send_msg(message(dest,110+copy,{ool(Payload,data.size(),copy)}))==i::MACH_MSG_SUCCESS);
    assert(h.recv_msg(dest)==i::MACH_MSG_SUCCESS);
    assert((h.reply(110+copy).bits&Complex) && h.get<uint32_t>(Recv+24)==1);
    const uint64_t ptr=h.get<uint64_t>(Recv+28);
    assert(ptr!=Payload && h.memory.owned_pages()==pages+1);
    assert(h.get<uint32_t>(Recv+40)==data.size());
    std::array<uint8_t,8> got{}; h.read(ptr,got.data(),got.size()); assert(got==data);
    h.free_ool(ptr); assert(h.memory.owned_pages()==pages);
    h.read(Payload,got.data(),got.size()); assert(got==data);
  }
  const auto before=refs(dest);
  // An unaligned virtual copy spans two sender pages. Snapshot the bytes
  // before releasing both, even if the receiver later reuses that address.
  assert(h.send_msg(message(dest,113,{ool(Payload,data.size(),1,true)}))==i::MACH_MSG_SUCCESS);
  assert(queued(dest) && h.memory.owned_pages()==pages-2);
  assert(h.memory.allocate_anonymous(Base+4*Page,2*Page,RW,true,h.payload,h.error)==S::ok);
  assert(h.recv_msg(dest)==i::MACH_MSG_SUCCESS && h.reply(113).id==113);
  const auto moved=h.get<uint64_t>(Recv+28);
  std::array<uint8_t,8> snapshot{};
  h.read(moved,snapshot.data(),snapshot.size());
  assert(snapshot==data);
  h.free_ool(moved);
  assert(!queued(dest) && refs(dest)==before && h.memory.owned_pages()==pages);
  // Ordinary payload permission failure after a valid first guest span.
  assert(h.memory.protect({Base+5*Page,Base+6*Page},P::none,h.error)==S::ok);
  assert(h.send_msg(message(dest,114,{ool(Payload,data.size())}))==SendInvalidMemory);
  assert(!queued(dest) && refs(dest)==before && h.memory.owned_pages()==pages);
  assert(h.memory.protect({Base+5*Page,Base+6*Page},RW,h.error)==S::ok);
  // An explicitly host-owned kernel-generated OOL payload has a different
  // address domain. It is staged internally, then copied into guest pages.
  const auto kernel=message(dest,115,{ool(reinterpret_cast<uint64_t>(data.data()),data.size())});
  assert(i::kernel_send(dest,CopySend,kernel.bytes.data(),kernel.h.size)==i::MACH_MSG_SUCCESS);
  assert(h.recv_msg(dest)==i::MACH_MSG_SUCCESS && h.reply(115).id==115);
  const auto ptr=h.get<uint64_t>(Recv+28);
  std::array<uint8_t,8> got{}; h.read(ptr,got.data(),got.size()); assert(got==data);
  h.free_ool(ptr); assert(h.memory.owned_pages()==pages);
}

void ool_ports_and_rollback(Harness& h,uint32_t dest) {
  const uint32_t p1=channel(),p2=channel();
  const std::array<uint32_t,2> names{p1,p2};
  const uint32_t refs1=refs(p1),refs2=refs(p2);
  h.write(Ports,names.data(),sizeof(names));
  const auto d=port_array(Ports,names.size());
  const size_t pages=h.memory.owned_pages();
  assert(h.send_msg(message(dest,120,{d}))==i::MACH_MSG_SUCCESS);
  assert(h.recv_msg(dest)==i::MACH_MSG_SUCCESS && (h.reply(120).bits&Complex));
  assert(h.get<uint32_t>(Recv+24)==1 && h.get<uint32_t>(Recv+40)==names.size());
  const uint64_t ptr=h.get<uint64_t>(Recv+28);
  std::array<uint32_t,2> out{}; h.read(ptr,out.data(),sizeof(out));
  for (auto name:out) { send_right(name); assert(i::port_deallocate(name)==0); }
  h.free_ool(ptr);
  assert(refs(p1)==refs1 && refs(p2)==refs2 && h.memory.owned_pages()==pages);

  // Allocation failure of a normal port-array receipt must roll back the
  // receiver's inserted rights; its queued message was already consumed.
  h.prefill();
  assert(h.send_msg(message(dest,121,{d}))==i::MACH_MSG_SUCCESS);
  h.memory.fail_next_allocate=true;
  assert(h.recv_msg(dest)==i::MACH_RCV_INVALID_DATA);
  h.unchanged();
  assert(!queued(dest) && refs(p1)==refs1 && refs(p2)==refs2 && h.memory.owned_pages()==pages);

  const std::array<uint8_t,8> data{1,3,5,7,9,11,13,15};
  h.write(Payload,data.data(),data.size());
  h.prefill();
  assert(h.send_msg(message(dest,122,{ool(Payload,data.size()),d}))==i::MACH_MSG_SUCCESS);
  const unsigned allocations=h.memory.allocations,releases=h.memory.releases;
  // First ordinary OOL succeeds, second allocation succeeds but its copyout
  // fails. Both allocations and all newly inserted rights must be undone.
  h.memory.fail_copyout_on_allocation=2;
  assert(h.recv_msg(dest)==i::MACH_RCV_INVALID_DATA);
  h.unchanged();
  assert(!queued(dest) && h.memory.allocations==allocations+2 && h.memory.releases==releases+2);
  assert(refs(p1)==refs1 && refs(p2)==refs2 && h.memory.owned_pages()==pages);
  // Subsequent normal traffic remains usable; no stale provider state.
  assert(h.send_msg(message(dest,123,{},data))==i::MACH_MSG_SUCCESS);
  assert(h.recv_msg(dest)==i::MACH_MSG_SUCCESS && h.reply(123).id==123);
  destroy(p1); destroy(p2);
}
void guarded_transfer(Harness& h,uint32_t dest) {
  constexpr uint64_t context=0x1234;
  uint32_t recv=i::port_construct(0,context);
  assert(recv && i::port_is_receive(recv));
  assert(h.send_msg(message(dest,130,{guarded_receive(recv,context)}))==i::MACH_MSG_SUCCESS);
  assert(h.recv_msg(dest)==i::MACH_MSG_SUCCESS && (h.reply(130).bits&Complex));
  assert(h.get<uint32_t>(Recv+24)==1 && h.get<uint64_t>(Recv+28)==context);
  const uint32_t out=h.get<uint32_t>(Recv+40);
  uint64_t got_context=0;
  assert(out && i::port_is_receive(out) && i::port_get_context(out,&got_context)==0 && got_context==context);
  destroy(out);
}
void registry_rpc(Harness& h) {
  // Genuine kernel MIG -> IOKit on the isolated empty registry, no driver
  // or GPU interaction. Request and reply cross non-identity guest mappings.
  uint32_t host=0;
  assert(i::host_special_get(1,&host)==0 && host);
  uint32_t reply=i::port_allocate(1); assert(reply);
  auto rpc=[&](uint32_t port,uint32_t id) {
    assert(h.send_msg(message(port,id,{}, {},reply))==i::MACH_MSG_SUCCESS);
    assert(h.recv_msg(reply)==i::MACH_MSG_SUCCESS);
    return h.reply(id+100);
  };
  assert(rpc(host,205).bits&Complex);
  uint32_t main=h.get<uint32_t>(Recv+28); send_right(main);
  assert(i::kobject_of(main)==idroid::mig::Kobj::kIoMain);
  assert(rpc(main,2827).bits&Complex);
  uint32_t root=h.get<uint32_t>(Recv+28); send_right(root);
  uint64_t node=1;
  assert(i::kobject_of(root,&node)==idroid::mig::Kobj::kIoObject && node==0);
  rpc(root,2810);
  assert(h.get<uint32_t>(Recv+40)==5);
  std::array<char,5> name{}; h.read(Recv+44,name.data(),name.size());
  assert(std::memcmp(name.data(),"Root",5)==0);
  assert(i::port_deallocate(root)==0 && i::port_deallocate(main)==0);
  assert(i::port_deallocate(host)==0); destroy(reply);
}
int main() {
  Root root;
  Harness h;
  uint32_t dest=channel();
  {
    a::ScopedGuestMemoryProvider scope(h.memory);
    crash_snapshot(h);
    inline_message(h,dest);
    deferred_reply(h);
    ool_message(h,dest);
    ool_ports_and_rollback(h,dest);
    guarded_transfer(h,dest);
    registry_rpc(h);
  }
  assert(!a::current_guest_memory_provider() && !queued(dest));
  assert(h.memory.owned_pages()==8);
  destroy(dest);
  std::puts("PASS kernel scalar IPC provider: inline/OOL/ports/guarded, ordinary rollback, no leaked guest mappings/rights, synthetic IOKit MIG");
}
