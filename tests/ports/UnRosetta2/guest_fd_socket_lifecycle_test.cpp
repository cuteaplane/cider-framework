// SPDX-License-Identifier: GPL-3.0-or-later
// Normal guest-owned AF_UNIX and descriptor lifecycle only. Every endpoint is
// private to this fixture. No network, external pathname/service, malformed
// socket inputs, output-fault injection or real guest execution.
#include "upstream/bsd/guest_service.h"
#include "upstream/bsd/guest_vfs.h"
#include "upstream/bsd/descriptor_table.h"
#include "gen/trap_names.inc"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <string_view>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace a=cider::api;
namespace b=cider::upstream::bsd;
namespace abi=cider::upstream::bsd_abi;
namespace d=idroid::darwin;
using namespace idroid::gen;
using P=a::MemoryProtection;
constexpr uint64_t Base=0x43000000, Block=1024;
constexpr uint64_t Pair=Base+Block-4, Addr=Base+2*Block-32, Len=Base+128, Data=Base+3*Block+64;
constexpr uint32_t Unix=1, Stream=1, SockCloexec=0x10000000, SockNonblock=0x20000000;
constexpr uint32_t GetFd=1, SetFd=2, GetFl=3, SetFl=4;
constexpr uint8_t Sentinel=0xda;
constexpr size_t AddressCapacity=106;
constexpr size_t XnuUnnamedLength=16;
unsigned normal_checks=0, model_checks=0, abi_checks=0, abi_mismatches=0;

void require(bool condition,const char* label,int line) {
  ++normal_checks;
  if(!condition) {std::fprintf(stderr,"Operational check failed at line %d: %s\n",line,label);std::abort();}
}
#define CHECK(x) require((x),#x,__LINE__)
void expect(b::Result r,uint64_t v,const char* label,int line) {
  ++normal_checks;
  if(r.err || r.v0!=v || r.v1) {
    std::fprintf(stderr,"Operational check failed at line %d: %s (err=%d, value=%llu, expected=%llu)\n",
        line,label,r.err,static_cast<unsigned long long>(r.v0),static_cast<unsigned long long>(v));
    std::abort();
  }
}
#define OK(x,v) expect((x),(v),#x,__LINE__)
void compatibility(bool condition,const char* label) {
  ++abi_checks;
  std::printf("%s ordinary compatibility: %s\n",condition?"PASS":"DIFF",label);
  if(!condition) ++abi_mismatches;
}

struct Memory {
  std::array<std::array<uint8_t,Block>,4> blocks{};
  static a::GuestSpan resolve(const void* opaque,uint64_t addr,size_t n,P access) {
    const auto* m=static_cast<const Memory*>(opaque);
    if(addr<Base || addr-Base>=4*Block || (access!=P::read && access!=P::write)) return {};
    const size_t offset=addr-Base;
    return {const_cast<uint8_t*>(m->blocks[offset/Block].data())+offset%Block,std::min(n,Block-offset%Block)};
  }
  a::GuestMemoryView view() const {return {this,resolve};}
  uint8_t& byte(uint64_t addr){CHECK(addr>=Base && addr-Base<4*Block);return blocks[(addr-Base)/Block][(addr-Base)%Block];}
  void fill(uint64_t addr,size_t n,uint8_t value){for(size_t i=0;i<n;++i) byte(addr+i)=value;}
  void put(uint64_t addr,const void* data,size_t n){for(size_t i=0;i<n;++i) byte(addr+i)=static_cast<const uint8_t*>(data)[i];}
  template<class T> void put(uint64_t addr,const T& value){put(addr,&value,sizeof(value));}
  template<class T> T get(uint64_t addr){T value{};for(size_t i=0;i<sizeof(T);++i) reinterpret_cast<uint8_t*>(&value)[i]=byte(addr+i);return value;}
};

size_t own_fd_count() {
  // Count only this test process's own numeric descriptor entries; never read
  // links or contents of other descriptors/processes or report host paths.
  DIR* dir=::opendir("/proc/self/fd"); CHECK(dir!=nullptr);
  size_t n=0;
  while(auto* ent=::readdir(dir)) {
    const auto name=std::string_view(ent->d_name);
    if(name!="." && name!="..") ++n;
  }
  CHECK(::closedir(dir)==0);return n;
}
struct Root {
  std::string path;
  b::OwnedFd fd;
  Root(){char p[]="/tmp/cider-fd-life-XXXXXX";const char* made=::mkdtemp(p);CHECK(made);path=made;
    CHECK(::mkdir((path+"/root").c_str(),0700)==0);
    fd.reset(::open((path+"/root").c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC));CHECK(fd.get()>=0);}
  ~Root(){fd.reset();std::error_code error;std::filesystem::remove_all(path,error);CHECK(!error);}
};
struct Name {
  uint32_t length=0;
  std::array<uint8_t,AddressCapacity> bytes{};
  bool layout() const {return length>=2 && length<=bytes.size() && bytes[0]==length && bytes[1]==Unix;}
  bool same_name(std::string_view text) const {
    if(!layout())return false;
    const auto* first=reinterpret_cast<const char*>(bytes.data()+2);
    const auto* end=first+(length-2);
    const auto* nul=std::find(first,end,'\0');
    return std::string_view(first,static_cast<size_t>(nul-first))==text;
  }
  bool same_unnamed(const Name& other)const {
    if(!layout()||!other.layout()||length!=other.length)return false;
    return std::equal(bytes.begin(),bytes.begin()+length,other.bytes.begin());
  }
};
struct Service {
  Memory memory;
  b::GuestService core;
  explicit Service(Root& root,bool writable=false){std::string error;CHECK(core.init(root.fd.get(),123,error));
    if(writable) CHECK(core.enable_writable_root(error));}
  b::Result call(uint64_t code,std::initializer_list<uint64_t> args={}) {
    std::array<uint64_t,8> values{};CHECK(args.size()<=values.size());
    std::copy(args.begin(),args.end(),values.begin());b::GuestBsdContext ctx{};ctx.memory=memory.view();
    return core.dispatch(ctx,code,values.data());
  }
  uint64_t descriptor(b::Result result){CHECK(!result.err && result.v0>=3 && !result.v1);return result.v0;}
  uint64_t socket(uint32_t flags=0){return descriptor(call(B_socket,{Unix,Stream|flags,0}));}
  std::array<uint32_t,2> pair(uint32_t flags=0) {
    memory.fill(Pair-4,16,Sentinel);
    // Valid, fully backed output; the descriptor pair straddles two mappings.
    OK(call(B_socketpair,{Unix,Stream|flags,0,Pair}),0);
    const auto fds=memory.get<std::array<uint32_t,2>>(Pair);
    CHECK(fds[0]>=3 && fds[1]>=3 && fds[0]!=fds[1]);
    for(unsigned k=0;k<4;++k)CHECK(memory.byte(Pair-4+k)==Sentinel&&memory.byte(Pair+8+k)==Sentinel);
    return fds;
  }
  uint64_t dup(uint64_t source){return descriptor(call(B_dup,{source}));}
  void close(uint64_t fd){OK(call(B_close,{fd}),0);}
  uint64_t flags(uint64_t fd,uint32_t operation){auto r=call(B_fcntl,{fd,operation,0});CHECK(!r.err&&!r.v1);return r.v0;}
  void set(uint64_t fd,uint32_t operation,uint32_t value){OK(call(B_fcntl,{fd,operation,value}),0);}
  void prepare_address(){memory.fill(Addr,AddressCapacity+4,Sentinel);memory.put(Len,static_cast<uint32_t>(AddressCapacity));}
  Name read_address(){Name n{memory.get<uint32_t>(Len),memory.get<std::array<uint8_t,AddressCapacity>>(Addr)};
    CHECK(n.length<=AddressCapacity);
    for(size_t i=n.length;i<AddressCapacity+4;++i) CHECK(memory.byte(Addr+i)==Sentinel);
    return n;}
  Name name(uint64_t fd,uint64_t code=B_getsockname){prepare_address();OK(call(code,{fd,Addr,Len}),0);return read_address();}
  void exchange(uint64_t sender,uint64_t receiver,std::string_view text) {
    CHECK(!text.empty()&&text.size()<64);
    memory.put(Data,text.data(),text.size());OK(call(B_write,{sender,Data,text.size()}),text.size());
    memory.fill(Data,text.size()+4,Sentinel);
    size_t done=0;
    while(done<text.size()) {
      auto r=call(B_read,{receiver,Data+done,text.size()-done});CHECK(!r.err && r.v0>0 && r.v0<=text.size()-done && !r.v1);
      done+=static_cast<size_t>(r.v0);
    }
    for(size_t i=0;i<text.size();++i)CHECK(memory.byte(Data+i)==static_cast<uint8_t>(text[i]));
    for(size_t i=text.size();i<text.size()+4;++i)CHECK(memory.byte(Data+i)==Sentinel);
  }
  size_t local_address(std::string_view name) {
    CHECK(name.starts_with('/')&&name.size()<20);  // fixture's own short name only
    const size_t n=2+name.size()+1;
    memory.fill(Addr,n,0);memory.byte(Addr)=static_cast<uint8_t>(n);memory.byte(Addr+1)=Unix;
    memory.put(Addr+2,name.data(),name.size());return n;
  }
};

void duplicate_lifecycle() {
  Root root; Service s(root);const auto base=own_fd_count();
  auto pair=s.pair(SockCloexec|SockNonblock);
  const auto left=pair[0],right=pair[1];
  const auto initial=s.name(left),other=s.name(right,B_getpeername);
  CHECK(initial.layout() && other.layout() && initial.same_unnamed(other));
  // XNU's ordinary unnamed sockaddr is 16 bytes. The compact representation
  // can differ without changing the actual connected stream's lifecycle.
  compatibility(initial.length==XnuUnnamedLength,"unnamed AF_UNIX address size follows XNU sockaddr representation");
  CHECK(s.flags(left,GetFd)==1 && s.flags(right,GetFd)==1);
  CHECK((s.flags(left,GetFl)&d::O_NONBLOCK_) && (s.flags(right,GetFl)&d::O_NONBLOCK_));
  const auto alias=s.dup(left), target=s.socket(SockCloexec);
  CHECK(s.flags(alias,GetFd)==0 && s.flags(target,GetFd)==1);
  OK(s.call(B_dup2,{left,target}),target);
  CHECK(s.flags(target,GetFd)==0 && (s.flags(target,GetFl)&d::O_NONBLOCK_));
  CHECK(s.name(alias).same_unnamed(initial) && s.name(target).same_unnamed(initial));
  s.set(alias,SetFd,1);OK(s.call(B_dup2,{alias,alias}),alias);
  CHECK(s.flags(alias,GetFd)==1 && s.flags(target,GetFd)==0);
  s.exchange(alias,right,"first");s.exchange(right,target,"shared receive queue");
  // Query flags after a normal status change; no operation tries to block or
  // exercise a resource failure just to detect whether the flags were shared.
  s.set(alias,SetFl,0);
  CHECK((s.flags(alias,GetFl)&d::O_NONBLOCK_)==0);
  compatibility((s.flags(target,GetFl)&d::O_NONBLOCK_)==0,"dup aliases share normal file-status updates");
  s.set(alias,SetFl,d::O_NONBLOCK_);
  s.close(left);s.exchange(target,right,"after original close");
  const auto peer=s.dup(right);CHECK(peer==left && s.flags(peer,GetFd)==0);
  // Simulate the descriptor part of a successful exec. No process is executed.
  s.core.close_on_exec();
  s.exchange(target,peer,"surviving unflagged aliases");
  auto fresh=s.pair();
  CHECK(fresh[0]!=target && fresh[1]!=target && fresh[0]!=peer && fresh[1]!=peer);
  CHECK(fresh[0]==right && fresh[1]==alias); // marked descriptors freed; peer already reused left
  CHECK(s.name(fresh[0]).same_unnamed(initial));
  CHECK(s.flags(fresh[0],GetFd)==0 && (s.flags(fresh[0],GetFl)&d::O_NONBLOCK_)==0);
  s.exchange(fresh[0],fresh[1],"fresh pair");s.close(fresh[0]);s.close(fresh[1]);
  s.close(target);s.memory.fill(Data,8,Sentinel);
  OK(s.call(B_read,{peer,Data,8}),0);CHECK(s.memory.byte(Data)==Sentinel);s.close(peer);
  CHECK(own_fd_count()==base);
  // Bounded normal allocations and explicit closes, not an exhaustion or
  // leak-trigger scenario. Each iteration owns both endpoints until cleanup.
  for(unsigned cycle=0;cycle<24;++cycle) {
    auto fds=s.pair();CHECK(fds[0]==left&&fds[1]==right);
    s.exchange(fds[0],fds[1],"ordinary lifecycle");s.close(fds[0]);s.close(fds[1]);
    CHECK(own_fd_count()==base);
  }
}

void short_local_listener() {
  // Fresh service and namespace. Only this short file in a newly created
  // private root is named. Never query or print external/host path metadata.
  Root root;Service s(root,true);const auto base=own_fd_count();
  constexpr std::string_view path="/local.sock";
  const auto listener=s.socket(SockNonblock);
  size_t len=s.local_address(path);OK(s.call(B_bind,{listener,Addr,len}),0);
  const auto bound=s.name(listener);CHECK(bound.layout()&&bound.same_name(path));
  OK(s.call(B_listen,{listener,2}),0);
  const auto client=s.socket();len=s.local_address(path);OK(s.call(B_connect,{client,Addr,len}),0);
  // There is a connected peer already waiting before accept. The valid output
  // buffers are supplied in full, no copyout fault or partial publication.
  s.prepare_address();const auto accepted=s.descriptor(s.call(B_accept,{listener,Addr,Len}));
  const auto returned=s.read_address();CHECK(returned.length>=2 && returned.bytes[1]==Unix);
  compatibility((s.flags(accepted,GetFl)&d::O_NONBLOCK_)!=0,"accepted stream inherits listener nonblocking status");
  compatibility(returned.layout() && returned.length==XnuUnnamedLength,"accept's ordinary unnamed peer address has Darwin length/family layout");
  const auto peer=s.name(client,B_getpeername);CHECK(peer.layout());
  compatibility(peer.same_name(path),"connected client reports its own short named peer");
  s.exchange(client,accepted,"client to listener child");s.exchange(accepted,client,"listener child to client");
  // One ordinary half-close of an owned connected stream, not a malformed
  // shutdown mode. The other direction stays usable until explicit close.
  OK(s.call(B_shutdown,{client,1}),0);s.memory.fill(Data,4,Sentinel);OK(s.call(B_read,{accepted,Data,4}),0);
  CHECK(s.memory.byte(Data)==Sentinel);s.exchange(accepted,client,"half close reply");
  s.close(client);s.close(accepted);s.close(listener);
  // Remove only the fixture's own short path, after all sockets are closed.
  CHECK(::unlinkat(root.fd.get(),"local.sock",0)==0);CHECK(own_fd_count()==base);
}

// Separate pure shared descriptor-table contract. No actual socket/file or
// failed guest-memory publication exists here. These model results are not
// counted as real production socket error-path acceptance.
void pure_descriptor_model(){
  struct Slot:abi::DescriptorState {bool used=false;bool occupied()const{return used;}void clear(){used=false;flags=0;cloexec=false;}};
  abi::DescriptorTable<Slot,4> table;
  auto model=[&](bool pass){++model_checks;if(!pass)std::abort();};
  int target=-1;model(table.duplicate_target(2,0,false,target)==d::EBADF_ && target==-1);
  table[1].used=true;table[1].opened(d::O_RDWR_|d::O_CLOEXEC_);
  model(table.duplicate_target(1,-1,false,target)==d::EINVAL_);
  model(table.duplicate_target(1,2,true,target)==0&&target==2&&!table.lookup(2));
  table[2].used=true;table[2].duplicated_from(table[1]);
  model(table[1].getfd()==1&&table[2].getfd()==0);
  table.close_on_exec();model(!table.lookup(1)&&table.lookup(2));
  model(table.close(2)&&!table.close(2));
}
int main(){
  const auto begin=own_fd_count();duplicate_lifecycle();short_local_listener();pure_descriptor_model();
  CHECK(own_fd_count()==begin);
  std::printf("Operational PASS %u checks; pure model PASS %u checks; ordinary ABI checks %u, mismatches %u; no outstanding fixture descriptors\n",
      normal_checks,model_checks,abi_checks,abi_mismatches);
  // Report an actual compatibility disagreement as nonzero, without stopping
  // cleanup or disguising it as a passing acceptance run.
  return abi_mismatches?2:0;
}
