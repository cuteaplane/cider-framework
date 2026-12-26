// SPDX-License-Identifier: GPL-3.0-or-later
// Real transport is confined to newly created, private AF_UNIX socketpairs;
// all guest addresses, messages and ancillary rejection inputs are synthetic.
#include "upstream/bsd/socket_io_adapter.h"
#include "darwin.h"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>

namespace io=cider::upstream::bsd_abi::socket_io;
namespace s=cider::upstream::bsd_abi::socket;
namespace a=cider::api;
namespace d=idroid::darwin;
namespace {
unsigned checks=0, completed=0, may_consume=0;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
  std::fprintf(stderr,"line %d: %s\n",__LINE__,#expr); std::abort(); \
} } while(false)

io::Result observed(io::Result result) {
  if(result.transport_completed) ++completed;
  if(result.receive_may_have_consumed) ++may_consume;
  return result;
}
// Standalone fixture mapping; integration uses idroid::darwin::err.
int fixture_errno(int host) {
  if(host==EAGAIN || host==EWOULDBLOCK) return d::EAGAIN_;
  if(host==EPIPE) return d::EPIPE_;
  if(host==EMSGSIZE) return s::kMessageSize;
  if(host==EBADF) return d::EBADF_;
  if(host==ENOMEM) return d::ENOMEM_;
  if(host==EINVAL) return d::EINVAL_;
  if(host==EINTR) return d::EINTR_;
  return d::EIO_;
}

int fd_count() {
  DIR* dir=::opendir("/proc/self/fd");
  CHECK(dir);
  int count=0;
  while(auto* e=::readdir(dir)) {
    if(e->d_name[0]!='.') ++count;
  }
  CHECK(::closedir(dir)==0);
  return count; // includes the same enumeration fd on every measurement
}

constexpr uint64_t Base=0x1'9000'0000ULL, Hdr=Base+40, Iov=Base+120,
                   A=Base+253, B=Base+511, Name=Base+700, Ctrl=Base+760;
struct Memory {
  std::vector<uint8_t> bytes;
  uint64_t refuse_second_write_at=0;
  unsigned write_hits=0;
  explicit Memory(size_t n=4096):bytes(n,0xA5){}
  a::GuestMemoryView view(){ return {this,resolve}; }
  static a::GuestSpan resolve(const void* context,uint64_t addr,size_t limit,
                              a::MemoryProtection mode) {
    auto& m=*const_cast<Memory*>(static_cast<const Memory*>(context));
    if (addr<Base || addr-Base>=m.bytes.size()) return {};
    if(mode==a::MemoryProtection::write && addr==m.refuse_second_write_at &&
       ++m.write_hits>=2) return {};
    const size_t off=static_cast<size_t>(addr-Base);
    // Synthetic mapping splits in the middle of a header/iovec/data range.
    return {m.bytes.data()+off,std::min({limit,m.bytes.size()-off,64-off%64})};
  }
  uint8_t& at(uint64_t addr) {
    CHECK(addr>=Base && addr-Base<bytes.size());return bytes[addr-Base];
  }
  void put(uint64_t addr,uint64_t value,unsigned n) {
    for(unsigned i=0;i<n;++i)at(addr+i)=static_cast<uint8_t>(value>>(8*i));
  }
  uint64_t get(uint64_t addr,unsigned n) {
    uint64_t out=0;
    for(unsigned i=0;i<n;++i)out|=uint64_t(at(addr+i))<<(8*i);
    return out;
  }
  void copy(uint64_t addr,std::span<const uint8_t> data) {
    for(uint8_t value:data)at(addr++)=value;
  }
  void header(uint64_t x,uint64_t xn,uint64_t y=0,uint64_t yn=0,
              uint32_t count=2,uint64_t name=0,uint32_t name_len=0,
              uint64_t ctrl=0,uint32_t ctrl_len=0) {
    put(Hdr,name,8);put(Hdr+8,name_len,4);put(Hdr+16,Iov,8);
    put(Hdr+24,count,4);put(Hdr+32,ctrl,8);put(Hdr+40,ctrl_len,4);
    put(Hdr+44,0xDEADBEEF,4);
    put(Iov,x,8);put(Iov+8,xn,8);put(Iov+16,y,8);put(Iov+24,yn,8);
  }
};

void stream_round_trip() {
  io::Pair pair;
  CHECK(io::open_pair(io::Kind::stream,fixture_errno,pair)==0);
  Memory tx,rx;
  constexpr std::array<uint8_t,6> first{'c','i','d','e','r','-'};
  constexpr std::array<uint8_t,5> last{'s','t','r','e','a'};
  tx.copy(A,first);tx.copy(B,last);
  tx.header(A,first.size(),B,last.size());
  s::PreparedMessage prepared;
  CHECK(s::prepare_message(tx.view(),Hdr,s::Direction::send,prepared)==0);
  auto r=observed(pair.left.send_prepared(prepared,0));
  CHECK(!r.err && r.bytes==11 && r.transport_bytes==11 && r.transport_completed);
  // Name and control output capacities are honored, but unnamed pairs
  // produce no identity/control data. WAITALL never blocks this runtime.
  rx.header(A,8,B,16,2,Name,8,Ctrl,32);
  r=observed(pair.right.receive_message(rx.view(),Hdr,s::kMsgWaitAll));
  CHECK(!r.err && r.bytes==11 && r.transport_bytes==11 && r.receive_may_have_consumed);
  CHECK(rx.at(A)=='c' && rx.at(A+5)=='-' && rx.at(A+6)=='s' && rx.at(A+7)=='t');
  CHECK(rx.at(B)=='r' && rx.at(B+1)=='e' && rx.at(B+2)=='a' && rx.at(B+3)==0xA5);
  CHECK(rx.get(Hdr+8,4)==0 && rx.get(Hdr+40,4)==0 && rx.get(Hdr+44,4)==0);
  CHECK(rx.at(Name)==0xA5 && rx.at(Ctrl)==0xA5);
  rx.header(A,8,B,16);
  const auto before=rx.bytes;
  r=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(r.err==d::EAGAIN_ && !r.transport_completed && rx.bytes==before);
  // Peek is a genuine non-consuming read; the following read gets same bytes.
  tx.header(A,6,0,0,1);
  CHECK(observed(pair.left.send_message(tx.view(),Hdr,0)).bytes==6);
  r=observed(pair.right.receive_message(rx.view(),Hdr,s::kMsgPeek));
  CHECK(!r.err && r.bytes==6 && r.transport_completed && !r.receive_may_have_consumed);
  rx.header(A,6,0,0,1);
  r=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(!r.err && r.bytes==6 && r.receive_may_have_consumed && rx.at(A)=='c');
  pair.right.close();
  rx.header(A,8,0,0,1);
  r=observed(pair.left.receive_message(rx.view(),Hdr,0));
  CHECK(!r.err && r.bytes==0 && r.transport_completed && !r.receive_may_have_consumed);
  r=observed(pair.left.send_message(tx.view(),Hdr,0));
  CHECK(r.err==d::EPIPE_ && r.guest_sigpipe && !r.transport_completed);
  r=observed(pair.left.send_message(tx.view(),Hdr,s::kMsgNoSignal));
  CHECK(r.err==d::EPIPE_ && !r.guest_sigpipe);
  r=observed(pair.left.send_message(tx.view(),Hdr,0,true));
  CHECK(r.err==d::EPIPE_ && !r.guest_sigpipe);
  pair.left.close();
  CHECK(pair.left.send_message(tx.view(),Hdr,0).err==d::EBADF_);
  CHECK(pair.right.receive_message(rx.view(),Hdr,0).err==d::EBADF_);
}

void datagram_round_trip() {
  io::Pair pair;CHECK(io::open_pair(io::Kind::datagram,fixture_errno,pair)==0);
  Memory tx,rx;
  constexpr std::array<uint8_t,11> data{1,2,3,4,5,6,7,8,9,10,11};
  tx.copy(A,data);tx.header(A,data.size(),0,0,1);
  auto r=observed(pair.left.send_message(tx.view(),Hdr,0));
  CHECK(!r.err && r.bytes==data.size() && r.transport_completed);
  // Unsupported flag is rejected before the queue is consumed.
  rx.header(A,3,B,2);
  const auto before=rx.bytes;
  r=observed(pair.right.receive_message(rx.view(),Hdr,s::kMsgTrunc));
  CHECK(r.err==d::ENOTSUP_ && !r.transport_completed && rx.bytes==before);
  r=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(!r.err && r.bytes==5 && r.transport_bytes==5 && r.receive_may_have_consumed);
  CHECK(rx.get(Hdr+44,4)==s::kMsgTrunc);
  CHECK(rx.at(A)==1 && rx.at(A+2)==3 && rx.at(B)==4 && rx.at(B+1)==5);
  CHECK(rx.at(A+3)==0xA5 && rx.at(B+2)==0xA5);
  const auto after=rx.bytes;
  r=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(r.err==d::EAGAIN_ && !r.receive_may_have_consumed && rx.bytes==after);
  // An empty datagram is a real completed message, not stream EOF.
  tx.header(0,0,0,0,1);
  r=observed(pair.left.send_message(tx.view(),Hdr,0));
  CHECK(!r.err && r.bytes==0 && r.transport_completed);
  r=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(!r.err && r.bytes==0 && r.transport_completed && r.receive_may_have_consumed);
  CHECK(observed(pair.right.receive_message(rx.view(),Hdr,0)).err==d::EAGAIN_);
}

void backpressure() {
  io::Pair pair;
  CHECK(io::open_pair(io::Kind::stream,fixture_errno,pair,4096)==0);
  Memory tx(128u<<10),rx(128u<<10);
  constexpr uint64_t Payload=Base+2048;
  constexpr size_t Length=64u<<10;
  std::fill_n(tx.bytes.begin()+(Payload-Base),Length,uint8_t{0x5A});
  tx.header(Payload,Length,0,0,1);
  size_t sent=0;bool short_write=false,blocked=false;
  // Explicit caller attempts, no internal retry. Queue deliberately undrained.
  for(unsigned i=0;i<16;++i) {
    auto r=observed(pair.left.send_message(tx.view(),Hdr,0));
    if(r.err==d::EAGAIN_) { CHECK(!r.transport_completed);blocked=true;break; }
    CHECK(!r.err && r.transport_completed && r.bytes>0 && r.bytes<=Length);
    short_write |= r.bytes<Length;
    sent+=r.bytes;
  }
  CHECK(short_write && blocked && sent>0);
  rx.header(Payload,Length,0,0,1);
  size_t received=0;
  bool empty=false;
  for(unsigned i=0;i<16;++i) {
    auto r=observed(pair.right.receive_message(rx.view(),Hdr,s::kMsgWaitAll));
    if(r.err==d::EAGAIN_){empty=true;break;}
    CHECK(!r.err && r.bytes>0 && r.transport_completed && r.receive_may_have_consumed);
    CHECK(std::all_of(rx.bytes.begin()+(Payload-Base),
        rx.bytes.begin()+(Payload-Base)+r.bytes,[](uint8_t c){return c==0x5A;}));
    received+=r.bytes;
  }
  CHECK(empty && received==sent);
  std::printf("stream backpressure: %zu bytes accepted/drained, short write and EAGAIN observed\n",sent);
}

void validation_and_publication() {
  io::Pair pair;CHECK(io::open_pair(io::Kind::stream,fixture_errno,pair)==0);
  Memory tx,rx;
  tx.header(A,6,B,4);rx.header(A,6,B,4);
  const auto before=rx.bytes;
  tx.put(Hdr+24,0,4);
  auto result=observed(pair.left.send_message(tx.view(),Hdr,0));
  CHECK(result.err==s::kMessageSize && !result.transport_completed);
  tx.header(0,7,0,0,1);
  result=observed(pair.left.send_message(tx.view(),Hdr,0));
  CHECK(result.err==d::EFAULT_ && !result.transport_completed);
  // A valid guest name has no authority to designate any host endpoint.
  constexpr uint8_t guest_name[]={4,1,'x','y'};
  tx.copy(Name,guest_name);
  tx.header(A,6,0,0,1,Name,sizeof guest_name);
  result=observed(pair.left.send_message(tx.view(),Hdr,0));
  CHECK(result.err==d::ENOTSUP_ && !result.transport_completed);
  // Synthetic control records only. No such record can ever reach sendmsg.
  tx.header(A,6,0,0,1,0,0,Ctrl,16);
  tx.put(Ctrl,16,4);tx.put(Ctrl+4,s::kSolSocket,4);
  tx.put(Ctrl+12,0,4);
  for(uint32_t type:{s::kScmRights,s::kScmCreds}) {
    tx.put(Ctrl+8,type,4);
    result=observed(pair.left.send_message(tx.view(),Hdr,0));
    CHECK(result.err==d::ENOTSUP_ && !result.transport_completed);
  }
  tx.put(Ctrl,5,4);
  CHECK(pair.left.send_message(tx.view(),Hdr,0).err==d::EINVAL_);
  result=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(result.err==d::EAGAIN_ && rx.bytes==before);

  // Preflight-invalid receive must not consume the queued ordinary data.
  constexpr uint8_t left[]={1,2,3,4,5,6},right[]={7,8,9,10};
  tx.copy(A,left);tx.copy(B,right);tx.header(A,6,B,4);
  CHECK(observed(pair.left.send_message(tx.view(),Hdr,0)).bytes==10);
  rx.header(A,6,0,4);
  auto bad=rx.bytes;
  result=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(result.err==d::EFAULT_ && !result.transport_completed && rx.bytes==bad);
  rx.header(A,6,B,4);
  // Simulate a write-capability refusal at the second output during the
  // final publication preflight (after the first range was prepared).
  const auto intact=rx.bytes;
  rx.refuse_second_write_at=B;
  result=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(result.err==d::EFAULT_ && result.transport_completed &&
        result.receive_may_have_consumed && result.bytes==0 && result.transport_bytes==10);
  CHECK(rx.bytes==intact && rx.write_hits==2);
  rx.refuse_second_write_at=0;
  result=observed(pair.right.receive_message(rx.view(),Hdr,0));
  CHECK(result.err==d::EAGAIN_ && !result.transport_completed && rx.bytes==intact);
}

void ownership() {
  const int baseline=fd_count();
  {
    io::Pair pair;
    CHECK(io::open_pair(io::Kind::stream,fixture_errno,pair)==0);
    CHECK(fd_count()==baseline+2);
    CHECK(io::open_pair(io::Kind::stream,nullptr,pair)==d::EINVAL_);
    CHECK(io::open_pair(io::Kind::stream,fixture_errno,pair,65537)==d::EINVAL_);
    CHECK(io::open_pair(static_cast<io::Kind>(99),fixture_errno,pair)==d::ENOTSUP_);
    CHECK(pair.left.valid() && pair.right.valid() && fd_count()==baseline+2);
    io::Pair moved=std::move(pair);
    CHECK(!pair.left.valid() && !pair.right.valid() && fd_count()==baseline+2);
    CHECK(io::open_pair(io::Kind::datagram,fixture_errno,moved)==0);
    CHECK(fd_count()==baseline+2);
    moved.right.close();moved.right.close();
    CHECK(fd_count()==baseline+1);
  }
  CHECK(fd_count()==baseline);
}
} // namespace
int main() {
  const int baseline=fd_count();
  stream_round_trip();datagram_round_trip();backpressure();validation_and_publication();ownership();
  const int final=fd_count();
  CHECK(final==baseline);
  std::printf("socket_io_adapter: %u assertions, %u completed host message operations, "
              "%u possibly consuming receives, fd count %d -> %d\n",
              checks,completed,may_consume,baseline,final);
}
