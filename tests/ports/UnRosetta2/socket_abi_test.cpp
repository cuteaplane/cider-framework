// SPDX-License-Identifier: GPL-3.0-or-later
// Pure wire/guest-memory contract tests. No sockets or host descriptor calls.
#include "upstream/bsd/socket_abi.h"
#include "darwin.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>

namespace s=cider::upstream::bsd_abi::socket;
namespace a=cider::api;
namespace d=idroid::darwin;
namespace {
unsigned checks=0;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
  std::fprintf(stderr,"line %d: %s\n",__LINE__,#expr); std::abort(); \
} } while(false)

constexpr uint64_t Base=0x1'9000'0000ULL, Hdr=Base+32, Iov=Base+112,
                   A=Base+181, B=Base+270, Name=Base+340, Control=Base+380, Len=Base+464;

struct Memory {
  std::array<std::array<uint8_t,64>,8> blocks{};
  std::array<bool,8> read{},write{};
  Memory(){ for(auto& b:blocks)b.fill(0xA5); read.fill(true);write.fill(true); }
  a::GuestMemoryView view(){ return {this,resolve}; }
  static a::GuestSpan resolve(const void* ctx,uint64_t address,size_t size,a::MemoryProtection mode) {
    auto& m=*const_cast<Memory*>(static_cast<const Memory*>(ctx));
    if (address<Base || address>=Base+512) return {};
    const size_t i=static_cast<size_t>(address-Base)/64, off=(address-Base)%64;
    if (!(mode==a::MemoryProtection::read?m.read[i]:m.write[i])) return {};
    return {m.blocks[i].data()+off,std::min<size_t>(size,64-off)};
  }
  uint8_t& at(uint64_t address) {
    CHECK(address>=Base && address<Base+512);
    return blocks[(address-Base)/64][(address-Base)%64];
  }
  void put(uint64_t address,uint64_t value,size_t n) {
    for(size_t i=0;i<n;++i) at(address+i)=static_cast<uint8_t>(value>>(8*i));
  }
  uint64_t get(uint64_t address,size_t n) {
    uint64_t value=0;
    for(size_t i=0;i<n;++i) value|=uint64_t(at(address+i))<<(8*i);
    return value;
  }
  void copy(uint64_t address,std::span<const uint8_t> bytes) {
    for(auto v:bytes) at(address++)=v;
  }
  void header(uint32_t count=3,uint64_t name=0,uint32_t namelen=0,
              uint64_t control=0,uint32_t controllen=0) {
    put(Hdr,name,8);put(Hdr+8,namelen,4);
    put(Hdr+16,Iov,8);put(Hdr+24,count,4);
    put(Hdr+32,control,8);put(Hdr+40,controllen,4);
    put(Hdr+44,0xAEAEAEAE,4);
    iov(0,A,18);iov(1,UINT64_MAX,0);iov(2,B,7);
  }
  void iov(size_t i,uint64_t base,uint64_t len) {
    put(Iov+16*i,base,8);put(Iov+16*i+8,len,8);
  }
};
void put(std::span<uint8_t> p,size_t at,uint64_t value,size_t n) {
  for(size_t i=0;i<n;++i)p[at+i]=static_cast<uint8_t>(value>>(8*i));
}
uint64_t get(std::span<const uint8_t> p,size_t at,size_t n) {
  uint64_t value=0;
  for(size_t i=0;i<n;++i)value|=uint64_t(p[at+i])<<(8*i);
  return value;
}

constexpr std::array<uint8_t,8> Path{0,1,'/','t','m','p','/','s'};
std::array<uint8_t,32> timestamp() {
  std::array<uint8_t,32> bytes{};
  put(bytes,0,32,8);put(bytes,8,SOL_SOCKET,4);put(bytes,12,SCM_TIMESTAMP,4);
  put(bytes,16,1234567890,8);put(bytes,24,123456,8);
  return bytes;
}

void addresses() {
  s::UnixAddress addr;
  CHECK(s::decode_unix_address(Path,s::AddressUse::destination,addr)==0);
  CHECK(addr.length==8 && addr.wire()[0]==8 && addr.path()=="/tmp/s");
  // Effective syscall length always wins over supplied sun_len.
  auto wrong=Path;wrong[0]=2;
  CHECK(s::decode_unix_address(wrong,s::AddressUse::destination,addr)==0);
  CHECK(addr.wire()[0]==8);
  std::array<uint8_t,106> padded{};
  std::copy(Path.begin(),Path.end(),padded.begin());
  CHECK(s::decode_unix_address(padded,s::AddressUse::destination,addr)==0 && addr.length==106);
  CHECK(addr.path()=="/tmp/s");
  std::array<uint8_t,106> full{};
  full.fill('x');full[0]=106;full[1]=1;
  CHECK(s::decode_unix_address(full,s::AddressUse::destination,addr)==0);
  CHECK(addr.path().size()==104);
  const auto prior=addr.bytes;
  constexpr uint8_t unnamed[]={2,1};
  constexpr uint8_t abstract[]={5,1,0,'a','b'};
  constexpr uint8_t ambiguous[]={5,1,'a',0,'b'};
  constexpr uint8_t other_family[]={4,2,'x','x'};
  CHECK(s::decode_unix_address(unnamed,s::AddressUse::destination,addr)==d::EINVAL_);
  CHECK(s::decode_unix_address(abstract,s::AddressUse::destination,addr)==d::ENOTSUP_);
  CHECK(s::decode_unix_address(ambiguous,s::AddressUse::destination,addr)==d::EINVAL_);
  CHECK(s::decode_unix_address(other_family,s::AddressUse::destination,addr)==d::EAFNOSUPPORT_);
  CHECK(s::decode_unix_address(std::span(Path).first(1),s::AddressUse::destination,addr)==d::EINVAL_);
  CHECK(s::decode_unix_address(std::array<uint8_t,107>{},s::AddressUse::destination,addr)==d::ENAMETOOLONG_);
  CHECK(addr.bytes==prior && addr.path().size()==104);
  CHECK(s::decode_unix_address(unnamed,s::AddressUse::reported,addr)==0 && addr.path().empty());

  Memory m; m.copy(Name,Path);
  CHECK(s::read_unix_address(m.view(),Name,Path.size(),s::AddressUse::destination,addr)==0);
  CHECK(s::read_unix_address(m.view(),0,Path.size(),s::AddressUse::destination,addr)==d::EFAULT_);
  CHECK(s::read_unix_address(m.view(),Base+510,Path.size(),s::AddressUse::destination,addr)==d::EFAULT_);
  m.put(Len,3,4);
  CHECK(s::write_unix_address(m.view(),Control,Len,Path)==0);
  CHECK(m.get(Len,4)==8 && m.at(Control)==8 && m.at(Control+1)==1 &&
        m.at(Control+2)=='/' && m.at(Control+3)==0xA5);
  m.put(Len,0,4);
  CHECK(s::write_unix_address(m.view(),0,Len,Path)==0 && m.get(Len,4)==8);
  m.put(Len,8,4);
  const auto before=m.blocks;
  m.write[(Len-Base)/64]=false;
  CHECK(s::write_unix_address(m.view(),Control,Len,Path)==d::EFAULT_ && m.blocks==before);
}

void messages() {
  Memory m; m.header(3,Name,Path.size()); m.copy(Name,Path);
  for(unsigned i=0;i<18;++i)m.at(A+i)=static_cast<uint8_t>(i+1);
  for(unsigned i=0;i<7;++i)m.at(B+i)=static_cast<uint8_t>(20+i);
  s::PreparedMessage msg;
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==0);
  CHECK(msg.destination().path()=="/tmp/s" && msg.payload().size()==25);
  CHECK(msg.guest_iovecs().size()==3);
  std::vector<iovec> native;
  CHECK(msg.host_iovecs(native)==0);
  CHECK(native.size()==3 && native[0].iov_len==18 && native[1].iov_base==nullptr &&
        native[1].iov_len==0 && native[2].iov_len==7);
  CHECK(native[0].iov_base==msg.payload().data() &&
        native[0].iov_base!=&m.at(A) && native[2].iov_base==msg.payload().data()+18);
  for(unsigned i=0;i<18;++i) CHECK(msg.payload()[i]==i+1);
  for(unsigned i=0;i<7;++i) CHECK(msg.payload()[18+i]==20+i);
  const auto saved=std::vector<uint8_t>(msg.payload().begin(),msg.payload().end());

  CHECK(s::prepare_message(m.view(),0,s::Direction::send,msg)==d::EFAULT_);
  CHECK(s::prepare_message(m.view(),Base+490,s::Direction::send,msg)==d::EFAULT_);
  for (uint32_t count:{0u,1025u,UINT32_MAX}) {
    m.put(Hdr+24,count,4);
    CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==s::kMessageSize);
  }
  m.header();m.iov(0,A,s::kMaxPayload);m.iov(1,0,0);m.iov(2,B,1);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==s::kMessageSize);
  m.header();m.iov(0,UINT64_MAX-1,4);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::EFAULT_);
  m.header();m.iov(0,0,1);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::EFAULT_);
  m.header();m.put(Hdr+16,Base+500,8);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::EFAULT_);
  m.header();m.read[(B-Base)/64]=false;
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::EFAULT_);
  m.read[(B-Base)/64]=true;
  m.header(3,0,2);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::EFAULT_);
  m.header(3,Name,0);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::EINVAL_);
  m.header(3,0,0,Control,s::kMaxControl+1);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==s::kMessageSize);
  CHECK(std::equal(msg.payload().begin(),msg.payload().end(),saved.begin(),saved.end()));

  // A single zero-length iovec is legal even with no base.
  m.header(1);m.iov(0,0,0);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==0);
  CHECK(msg.payload().empty() && msg.host_iovecs(native)==0 &&
        native.size()==1 && native[0].iov_base==nullptr);

  m.header(3,Name,3,Control,28);
  s::PreparedMessage recv;
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::receive,recv)==0);
  CHECK(recv.payload().size()==25 && recv.name_capacity()==3 && recv.control_capacity()==28);
  CHECK(recv.host_iovecs(native)==0);
  for(unsigned i=0;i<25;++i)recv.payload()[i]=0x30+i;
  auto before=m.blocks;
  Memory other;
  CHECK(s::finish_receive(other.view(),recv,23,Path,timestamp(),0)==d::EFAULT_);
  auto denied=timestamp();put(denied,12,SCM_RIGHTS,4);
  CHECK(s::finish_receive(m.view(),recv,23,Path,denied,0)==d::ENOTSUP_ && m.blocks==before);
  auto incomplete=timestamp();put(incomplete,0,33,8);
  CHECK(s::finish_receive(m.view(),recv,23,Path,incomplete,0)==d::EINVAL_ && m.blocks==before);
  CHECK(s::finish_receive(m.view(),recv,26,Path,timestamp(),0)==d::EINVAL_);
  m.write[(B-Base)/64]=false;
  CHECK(s::finish_receive(m.view(),recv,23,Path,timestamp(),0)==d::EFAULT_ && m.blocks==before);
  m.write[(B-Base)/64]=true;
  m.write[(Control+27-Base)/64]=false;
  CHECK(s::finish_receive(m.view(),recv,23,Path,timestamp(),0)==d::EFAULT_ && m.blocks==before);
  m.write[(Control+27-Base)/64]=true;
  CHECK(s::finish_receive(m.view(),recv,23,Path,timestamp(),MSG_EOR)==0);
  for(unsigned i=0;i<18;++i) CHECK(m.at(A+i)==0x30+i);
  for(unsigned i=0;i<5;++i) CHECK(m.at(B+i)==0x42+i);
  CHECK(m.at(B+5)==before[(B+5-Base)/64][(B+5-Base)%64]);
  CHECK(m.get(Hdr+8,4)==8 && m.get(Hdr+40,4)==28 && m.get(Hdr+44,4)==s::kMsgEor);
  CHECK(m.get(Hdr,8)==Name && m.get(Hdr+16,8)==Iov && m.get(Hdr+24,4)==3 &&
        m.get(Hdr+32,8)==Control);
  CHECK(m.at(Name)==8 && m.at(Name+1)==1 && m.at(Name+2)=='/');
  CHECK(m.get(Control,4)==28 && m.get(Control+4,4)==s::kSolSocket &&
        m.get(Control+8,4)==s::kScmTimestamp && m.get(Control+20,4)==123456);

  // Move-only staging must not retain a second usable receipt after a move.
  s::PreparedMessage moved(std::move(recv));
  CHECK(recv.host_iovecs(native)==d::EINVAL_);
  CHECK(moved.host_iovecs(native)==0);
  CHECK(s::finish_receive(m.view(),recv,0,{}, {},0)==d::EINVAL_);
  m.header(1,Name,0,Control,3);m.iov(0,0,0);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::receive,recv)==0);
  CHECK(s::finish_receive(m.view(),recv,0,Path,timestamp(),0)==0);
  CHECK(m.get(Hdr+8,4)==0 && m.get(Hdr+40,4)==3 &&
        m.get(Hdr+44,4)==s::kMsgCTrunc && m.at(Control)==28);
}

void control_and_flags() {
  CHECK(s::validate_send_control({})==0);
  std::array<uint8_t,16> guest{};
  put(guest,0,16,4);put(guest,4,s::kSolSocket,4);put(guest,8,s::kScmRights,4);
  CHECK(s::validate_send_control(guest)==d::ENOTSUP_);
  put(guest,8,s::kScmCreds,4);
  CHECK(s::validate_send_control(guest)==d::ENOTSUP_);
  put(guest,0,11,4);CHECK(s::validate_send_control(guest)==d::EINVAL_);
  put(guest,0,17,4);CHECK(s::validate_send_control(guest)==d::EINVAL_);
  CHECK(s::validate_send_control(std::span(guest).first(8))==d::EINVAL_);

  s::ControlOutput out;
  auto ts=timestamp();
  CHECK(s::translate_receive_control(ts,28,out)==0 && out.bytes.size()==28 && !out.truncated);
  CHECK(get(out.bytes,0,4)==28 && get(out.bytes,4,4)==s::kSolSocket &&
        get(out.bytes,8,4)==s::kScmTimestamp);
  CHECK(get(out.bytes,12,8)==1234567890 && get(out.bytes,20,4)==123456 &&
        get(out.bytes,24,4)==0);
  const auto full=out.bytes;
  for(uint32_t cap=0;cap<28;++cap) {
    CHECK(s::translate_receive_control(ts,cap,out)==0 && out.truncated && out.bytes.size()==cap);
    CHECK(std::equal(out.bytes.begin(),out.bytes.end(),full.begin()));
  }
  std::array<uint8_t,64> two{};
  std::copy(ts.begin(),ts.end(),two.begin());
  std::copy(ts.begin(),ts.end(),two.begin()+32);
  CHECK(s::translate_receive_control(two,56,out)==0 && out.bytes.size()==56 && !out.truncated);
  const auto prior=out.bytes;
  put(ts,12,SCM_RIGHTS,4);
  CHECK(s::translate_receive_control(ts,64,out)==d::ENOTSUP_ && out.bytes==prior);
  put(ts,12,SCM_CREDENTIALS,4);
  CHECK(s::translate_receive_control(ts,64,out)==d::ENOTSUP_ && out.bytes==prior);
  ts=timestamp();put(ts,24,1000000,8);
  CHECK(s::translate_receive_control(ts,64,out)==d::EINVAL_ && out.bytes==prior);
  ts=timestamp();put(ts,0,15,8);
  CHECK(s::translate_receive_control(ts,64,out)==d::EINVAL_ && out.bytes==prior);

  // Full message staging never converts or forwards resource-bearing user control.
  Memory m;m.header(3,0,0,Control,guest.size());
  put(guest,0,16,4);put(guest,8,s::kScmRights,4);m.copy(Control,guest);
  s::PreparedMessage msg;
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::ENOTSUP_);
  m.header(3,0,0,Control,8);
  CHECK(s::prepare_message(m.view(),Hdr,s::Direction::send,msg)==d::EINVAL_);

  int flags=123;
  CHECK(s::translate_message_flags(s::Direction::send,s::kMsgDontWait|s::kMsgNoSignal,
       false,flags)==0 && flags==(MSG_DONTWAIT|MSG_NOSIGNAL));
  CHECK(s::translate_message_flags(s::Direction::send,0,true,flags)==0 && flags==MSG_NOSIGNAL);
  CHECK(s::translate_message_flags(s::Direction::receive,s::kMsgPeek|s::kMsgWaitAll,
       false,flags)==0 && flags==(MSG_PEEK|MSG_WAITALL));
  CHECK(s::translate_message_flags(s::Direction::receive,s::kMsgNoSignal,false,flags)==d::ENOTSUP_);
  uint32_t returned=0;
  CHECK(s::receive_flags(MSG_EOR|MSG_TRUNC|MSG_CTRUNC,returned)==0 &&
        returned==(s::kMsgEor|s::kMsgTrunc|s::kMsgCTrunc));
  CHECK(s::receive_flags(MSG_PEEK,returned)==d::ENOTSUP_);
}

int error_map(int host) { return host==EAGAIN?d::EAGAIN_:d::EIO_; }
void options() {
  Memory m;
  s::OptionPlan plan;
  CHECK(s::plan_option(s::kSolSocket,s::kReuseAddr,true,plan)==0 &&
        plan.host_level==SOL_SOCKET && plan.host_option==SO_REUSEADDR);
  CHECK(s::plan_option(s::kSolSocket,s::kReusePort,true,plan)==0 &&
        plan.host_option==SO_REUSEPORT);
  int32_t value=99;
  m.put(A,0xFFFFFFFFu,4);
  CHECK(s::read_set_option(m.view(),plan,A,5,value)==0 && value==1);
  m.put(A,0,4);
  CHECK(s::read_set_option(m.view(),plan,A,4,value)==0 && value==0);
  CHECK(s::read_set_option(m.view(),plan,A,3,value)==d::EINVAL_);
  CHECK(s::read_set_option(m.view(),plan,0,4,value)==d::EFAULT_);
  CHECK(s::plan_option(s::kSolSocket,s::kNoSigPipe,true,plan)==0 &&
        plan.kind==s::OptionKind::guest_nosigpipe && !plan.host_level && !plan.host_option);
  CHECK(s::plan_option(s::kSolSocket,s::kSoError,true,plan)==d::ENOTSUP_);
  CHECK(s::plan_option(s::kSolSocket,s::kSoType,true,plan)==d::ENOTSUP_);
  CHECK(s::plan_option(s::kSolLocal,s::kLocalPeerCred,false,plan)==d::ENOTSUP_);
  CHECK(s::plan_option(s::kSolSocket,SO_PEERCRED,false,plan)==d::ENOTSUP_);
  CHECK(s::plan_option(s::kSolSocket,0xfffffff0,false,plan)==d::ENOTSUP_);
  CHECK(s::plan_option(s::kSolSocket,s::kReuseAddr,false,plan)==0);
  s::GetOption request;
  m.put(Len,2,4);m.put(A,0xA5A5A5A5,4);
  CHECK(s::prepare_get_option(m.view(),plan,A,Len,request)==0 && request.capacity==2);
  CHECK(s::finish_get_option(m.view(),request,1)==0);
  CHECK(m.get(A,4)==0xA5A50001 && m.get(Len,4)==2);
  CHECK(s::plan_option(s::kSolSocket,s::kSoError,false,plan)==0 &&
        plan.kind==s::OptionKind::host_error && plan.host_option==SO_ERROR);
  m.put(Len,4,4);m.put(A,0xA5A5A5A5,4);
  CHECK(s::prepare_get_option(m.view(),plan,A,Len,request)==0);
  const auto old=m.blocks;
  CHECK(s::finish_get_option(m.view(),request,EAGAIN)==d::ENOTSUP_ && m.blocks==old);
  Memory other;
  CHECK(s::finish_get_option(other.view(),request,EAGAIN,error_map)==d::EFAULT_);
  m.write[(Len-Base)/64]=false;
  CHECK(s::finish_get_option(m.view(),request,EAGAIN,error_map)==d::EFAULT_ && m.blocks==old);
  m.write[(Len-Base)/64]=true;
  CHECK(s::finish_get_option(m.view(),request,EAGAIN,error_map)==0 &&
        m.get(A,4)==d::EAGAIN_ && m.get(Len,4)==4);
  CHECK(s::plan_option(s::kSolSocket,s::kSoType,false,plan)==0);
  CHECK(s::prepare_get_option(m.view(),plan,A,Len,request)==0);
  CHECK(s::finish_get_option(m.view(),request,SOCK_SEQPACKET)==0 && m.get(A,4)==5);
  CHECK(s::finish_get_option(m.view(),request,SOCK_RAW)==d::ENOTSUP_);
  CHECK(s::plan_option(s::kSolSocket,s::kNoSigPipe,false,plan)==0);
  CHECK(s::prepare_get_option(m.view(),plan,0,Len,request)==0 && request.capacity==0);
  CHECK(s::finish_get_option(m.view(),request,1)==0 && m.get(Len,4)==0);
  CHECK(s::prepare_get_option(m.view(),plan,A,0,request)==d::EFAULT_);
  // A stale or wrongly assembled plan is not accepted as a general host option.
  s::OptionPlan invalid{s::OptionKind::host_boolean,SOL_SOCKET,SO_PEERCRED,false};
  CHECK(s::prepare_get_option(m.view(),invalid,A,Len,request)==d::ENOTSUP_);
  invalid.setter=true;
  CHECK(s::read_set_option(m.view(),invalid,A,4,value)==d::ENOTSUP_);
}
} // namespace
int main(){
  addresses();messages();control_and_flags();options();
  std::printf("socket_abi: %u checks passed\n",checks);
}
