// SPDX-License-Identifier: GPL-3.0-or-later
// Ordinary regular-file I/O through the real GuestService and Vfs. All data
// and backing directories are created by this fixture; no real guest OS,
// other process, external target, or existing user file is accessed.
#include "upstream/bsd/guest_service.h"
#include "upstream/bsd/guest_vfs.h"
#include "gen/trap_names.inc"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <span>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace a=cider::api;
namespace b=cider::upstream::bsd;
namespace d=idroid::darwin;
using namespace idroid::gen;
using P=a::MemoryProtection;
constexpr P RW=P::read|P::write;
constexpr size_t MiB=1u<<20, CacheLike=1426064, Cap=16*MiB, Extra=4096;
constexpr size_t Block=MiB, Blocks=19, Guard=64;
constexpr uint64_t Base=0x60000000ULL, Path=Base+128, Data=Base+Block-37;
constexpr uint8_t GuardByte=0x5d;

unsigned checks=0;
// Interpose only in this test executable. A regression must never actually
// sync the host's filesystems, even when the test is run on a busy machine.
static unsigned host_sync_calls;
extern "C" void sync() noexcept { ++host_sync_calls; }

// Observe the actual Linux calls and model a backing store declining hints.
struct Hint { int fd; off_t offset, length; int advice; };
static std::array<Hint,32> hints;
static size_t hinted;
extern "C" int posix_fadvise(int fd,off_t offset,off_t length,int advice) noexcept {
  if(hinted>=hints.size()) std::abort();
  hints[hinted++]={fd,offset,length,advice};
  return ENOSYS;
}

void check(bool ok,const char* operation,int line) {
  ++checks;
  if(!ok) {std::fprintf(stderr,"FAIL line %d: %s\n",line,operation); std::abort();}
}
#define CHECK(x) check((x),#x,__LINE__)
void expect(b::Result result,int err,uint64_t v0,const char* operation,int line) {
  ++checks;
  if(result.err!=err || result.v0!=v0 || result.v1) {
    std::fprintf(stderr,"FAIL line %d: %s got err=%d bytes/value=%llu expected err=%d value=%llu\n",line,operation,
      result.err,static_cast<unsigned long long>(result.v0),err,static_cast<unsigned long long>(v0));
    std::abort();
  }
}
#define OK(expr,value) expect((expr),0,(value),#expr,__LINE__)
#define ERR(expr,code) expect((expr),(code),0,#expr,__LINE__)

struct Memory {
  struct Region {std::vector<uint8_t> bytes; P permissions=RW; bool present=true;};
  std::array<Region,Blocks> regions;
  Memory(){ for(auto& r:regions) r.bytes.resize(Block); }
  // Trusted synthetic mapping resolver. These addresses are just fixture
  // identifiers; every mapping has separate backing, never a raw guest VA.
  static a::GuestSpan resolve(const void* opaque,uint64_t addr,size_t n,P access) {
    const auto* self=static_cast<const Memory*>(opaque);
    if(addr<Base || addr-Base>=Blocks*Block) return {};
    const auto off=static_cast<size_t>(addr-Base), index=off/Block, local=off%Block;
    const auto& region=self->regions[index];
    if(!region.present || !a::has_protection(region.permissions,access)) return {};
    return {const_cast<uint8_t*>(region.bytes.data())+local,std::min(n,Block-local)};
  }
  a::GuestMemoryView view() const {return {this,resolve};}
  // Fixture-owned memory inspection, including denied mappings, solely for
  // verifying bytes unchanged. Not used as a production guest-memory path.
  template<class Fn> void chunks(uint64_t addr,size_t n,Fn f) {
    CHECK(addr>=Base && addr-Base<=Blocks*Block && n<=Blocks*Block-(addr-Base));
    size_t off=static_cast<size_t>(addr-Base), done=0;
    while(done<n) {
      auto& region=regions[off/Block]; const size_t local=off%Block;
      const size_t take=std::min(n-done,Block-local);
      f(region.bytes.data()+local,take,done); done+=take; off+=take;
    }
  }
  void put(uint64_t addr,std::span<const uint8_t> data) {
    chunks(addr,data.size(),[&](uint8_t* p,size_t n,size_t off){std::memcpy(p,data.data()+off,n);});
  }
  void str(const char* name){put(Path,{reinterpret_cast<const uint8_t*>(name),std::strlen(name)+1});}
  void fill(uint64_t addr,size_t n,uint8_t value=GuardByte){chunks(addr,n,[&](uint8_t* p,size_t size,size_t){std::fill_n(p,size,value);});}
  bool matches(uint64_t addr,std::span<const uint8_t> data) {
    bool same=true;
    chunks(addr,data.size(),[&](uint8_t* p,size_t size,size_t off){same &= std::memcmp(p,data.data()+off,size)==0;});
    return same;
  }
  bool filled(uint64_t addr,size_t n,uint8_t value=GuardByte) {
    bool same=true; chunks(addr,n,[&](uint8_t* p,size_t size,size_t){same &= std::all_of(p,p+size,[&](uint8_t x){return x==value;});});
    return same;
  }
  void set_data(std::span<const uint8_t> bytes){fill(Data-Guard,bytes.size()+2*Guard); put(Data,bytes);}
  void empty_data(size_t n){fill(Data-Guard,n+2*Guard);}
  void guard(size_t n){CHECK(filled(Data-Guard,Guard) && filled(Data+n,Guard));}
};
std::vector<uint8_t> pattern(size_t n,uint32_t seed=0x7632c1u) {
  std::vector<uint8_t> out(n);
  for(size_t i=0;i<n;++i) {seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;out[i]=static_cast<uint8_t>(seed);}
  return out;
}
using Bytes=std::span<const uint8_t>;
struct Root {
  std::string path;
  b::OwnedFd root,scratch;
  explicit Root(Bytes sample) {
    char top[]="/tmp/cider-large-io-XXXXXX"; const auto* p=::mkdtemp(top); CHECK(p); path=p;
    CHECK(::mkdir((path+"/root").c_str(),0700)==0);
    CHECK(::mkdir((path+"/scratch").c_str(),0700)==0);
    root.reset(::open((path+"/root").c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC));
    scratch.reset(::open((path+"/scratch").c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC));
    CHECK(root.get()>=0 && scratch.get()>=0);
    b::OwnedFd fd(::openat(root.get(),"sample",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600));
    CHECK(fd.get()>=0);
    size_t done=0;
    while(done<sample.size()) {const auto n=::write(fd.get(),sample.data()+done,sample.size()-done); CHECK(n>0);done+=static_cast<size_t>(n);}
  }
  ~Root() {root.reset();scratch.reset();std::error_code error;std::filesystem::remove_all(path,error);CHECK(!error);}
  // Host verification is limited to the exact files this fixture created.
  void verify(int dir,const char* file,Bytes expected) const {
    b::OwnedFd fd(::openat(dir,file,O_RDONLY|O_CLOEXEC|O_NOFOLLOW)); CHECK(fd.get()>=0);
    struct stat st{}; CHECK(::fstat(fd.get(),&st)==0 && S_ISREG(st.st_mode));
    CHECK(st.st_size>=0 && static_cast<uint64_t>(st.st_size)==expected.size());
    std::vector<uint8_t> block(std::min(expected.size(),MiB));
    size_t offset=0;
    while(offset<expected.size()) {
      const auto amount=std::min(block.size(),expected.size()-offset);
      const auto n=::pread(fd.get(),block.data(),amount,static_cast<off_t>(offset)); CHECK(n>0);
      CHECK(std::memcmp(block.data(),expected.data()+offset,static_cast<size_t>(n))==0);
      offset+=static_cast<size_t>(n);
    }
  }
};
struct Service {
  Memory& memory;
  b::GuestService core;
  Service(Memory& m,Root& root):memory(m) {
    std::string error;
    CHECK(core.init(root.root.get(),123,error));
    CHECK(core.enable_writable_tmp(root.scratch.get(),error));
  }
  b::Result call(uint64_t code,std::initializer_list<uint64_t> args) {
    std::array<uint64_t,8> values{}; CHECK(args.size()<=values.size());
    std::copy(args.begin(),args.end(),values.begin());
    b::GuestBsdContext context{}; context.memory=memory.view();
    return core.dispatch(context,code,values.data());
  }
  uint64_t open(const char* path,uint32_t flags) {
    memory.str(path);auto r=call(B_open,{Path,flags,0600}); CHECK(r.err==0 && r.v0>=3 && r.v1==0); return r.v0;
  }
  void close(uint64_t fd){OK(call(B_close,{fd}),0);}
  void seek(uint64_t fd,uint64_t pos){OK(call(B_lseek,{fd,pos,SEEK_SET}),pos);}
  void position(uint64_t fd,uint64_t pos){OK(call(B_lseek,{fd,0,SEEK_CUR}),pos);}
};

void sync_scope(Service& s) {
  OK(s.call(B_sync,{}),0);
  CHECK(host_sync_calls==0);
  const auto fd=s.open("/tmp/sync",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
  OK(s.call(B_fsync,{fd}),0);
  OK(s.call(B_fsync_nocancel,{fd}),0);
  OK(s.call(B_fdatasync,{fd}),0);
  s.close(fd);
  ERR(s.call(B_fsync,{fd}),d::EBADF_);
  ERR(s.call(B_fdatasync,{fd}),d::EBADF_);
}

void read_advice(Service& s,Memory& m) {
  auto fd=s.open("/sample",d::O_RDONLY_);
  s.seek(fd,37);
  const auto arg=Base+Block-8; // both ABI structures cross the fixture boundary
  struct {int64_t offset;int32_t count,reserved;} ra{17,2*MiB,0};
  m.put(arg,{reinterpret_cast<const uint8_t*>(&ra),sizeof ra});
  OK(s.call(B_fcntl,{fd,44,arg}),0);
  CHECK(hinted==2 && hints[0].offset==17 && hints[0].length==MiB);
  CHECK(hints[1].offset==MiB+17 && hints[1].length==CacheLike+1024-MiB-17);
  CHECK(hints[0].fd==s.core.vfs_for_exec()->host_fd_of_guest(fd));
  CHECK(hints[0].advice==POSIX_FADV_WILLNEED && hints[1].advice==POSIX_FADV_WILLNEED);
  OK(s.call(B_fcntl,{fd,45,0}),0);
  OK(s.call(B_fcntl,{fd,45,1}),0);
  CHECK(hinted==4 && hints[2].advice==POSIX_FADV_RANDOM && hints[3].advice==POSIX_FADV_NORMAL);
  ra.count=-1;
  m.put(arg,{reinterpret_cast<const uint8_t*>(&ra),sizeof ra});
  ERR(s.call(B_fcntl,{fd,44,arg}),d::EINVAL_);
  ERR(s.call(B_fcntl,{fd,101,0}),d::EFAULT_);
  s.position(fd,37);
  s.close(fd);
  ERR(s.call(B_fcntl,{fd,101,0}),d::EBADF_);
  fd=s.open("/",d::O_RDONLY_);
  ERR(s.call(B_fcntl,{fd,44,0}),d::EINVAL_);
  ERR(s.call(B_fcntl,{fd,101,0}),d::EINVAL_);
  s.close(fd);
  CHECK(hinted==4);
  fd=s.open("/tmp/advice",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
  OK(s.call(B_ftruncate,{fd,Cap+Extra}),0);
  struct {uint32_t flags,reserved;int64_t offset,length;} sr{0,0,1,INT64_MAX};
  m.put(arg,{reinterpret_cast<const uint8_t*>(&sr),sizeof sr});
  OK(s.call(B_fcntl_nocancel,{fd,101,arg}),0);
  CHECK(hinted==20);
  for(size_t i=0;i<16;++i)
    CHECK(hints[4+i].offset==off_t(i*MiB+1) && hints[4+i].length==MiB);
  sr.offset=INT64_MAX;
  m.put(arg,{reinterpret_cast<const uint8_t*>(&sr),sizeof sr});
  OK(s.call(B_fcntl,{fd,101,arg}),0);
  CHECK(hinted==20);
  s.close(fd);
}

void source_reads(Service& s,Memory& m,Root& root,Bytes sample) {
  const auto fd=s.open("/sample",d::O_RDONLY_);
  m.empty_data(MiB); OK(s.call(B_read,{fd,Data,MiB}),MiB);
  CHECK(m.matches(Data,sample.first(MiB)));m.guard(MiB);s.position(fd,MiB);
  m.empty_data(CacheLike); OK(s.call(B_pread,{fd,Data,CacheLike,0}),CacheLike);
  CHECK(m.matches(Data,sample.first(CacheLike)));m.guard(CacheLike);s.position(fd,MiB);
  const size_t remainder=257;s.seek(fd,sample.size()-remainder);m.empty_data(MiB);
  OK(s.call(B_read,{fd,Data,MiB}),remainder);
  CHECK(m.matches(Data,sample.last(remainder)) && m.filled(Data+remainder,MiB-remainder));m.guard(MiB);
  s.position(fd,sample.size());
  m.empty_data(MiB);OK(s.call(B_read,{fd,Data,MiB}),0);
  CHECK(m.filled(Data-Guard,MiB+2*Guard));
  OK(s.call(B_read,{fd,0,0}),0);OK(s.call(B_pread,{fd,0,0,0}),0);s.position(fd,sample.size());
  m.set_data(sample.first(MiB));ERR(s.call(B_write,{fd,Data,MiB}),d::EROFS_);
  ERR(s.call(B_pwrite,{fd,Data,MiB,0}),d::EROFS_);s.position(fd,sample.size());
  ERR(s.call(B_write,{fd,0,0}),d::EROFS_);
  root.verify(root.root.get(),"sample",sample);
  m.str("/sample");ERR(s.call(B_open,{Path,d::O_WRONLY_,0600}),d::EROFS_);
  s.close(fd);
  ERR(s.call(B_read,{fd,Data,MiB}),d::EBADF_);ERR(s.call(B_write,{fd,Data,MiB}),d::EBADF_);
}
void read_write_and_position(Service& s,Memory& m,Root& root,Bytes data) {
  for(const auto n:{MiB,CacheLike}) {
    const char* name=n==MiB?"size-1m":"size-136m";
    const auto path=std::string("/tmp/")+name;
    auto fd=s.open(path.c_str(),d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
    const auto value=data.first(n);m.set_data(value);
    OK(s.call(B_write,{fd,Data,n}),n);CHECK(m.matches(Data,value));m.guard(n);s.position(fd,n);
    root.verify(root.scratch.get(),name,value);
    OK(s.call(B_write,{fd,0,0}),0);OK(s.call(B_pwrite,{fd,0,0,0}),0);s.position(fd,n);
    s.seek(fd,0);m.empty_data(n);OK(s.call(B_read,{fd,Data,n}),n);
    CHECK(m.matches(Data,value));m.guard(n);s.close(fd);
  }
  const size_t total=CacheLike+1024;
  auto expected=pattern(total,0x76u), replacement=pattern(CacheLike,0x163u);
  auto fd=s.open("/tmp/positional",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
  m.set_data(expected);OK(s.call(B_write,{fd,Data,total}),total);
  s.seek(fd,123);m.empty_data(CacheLike);OK(s.call(B_pread,{fd,Data,CacheLike,512}),CacheLike);
  CHECK(m.matches(Data,Bytes(expected).subspan(512,CacheLike)));m.guard(CacheLike);s.position(fd,123);
  m.set_data(replacement);OK(s.call(B_pwrite,{fd,Data,CacheLike,256}),CacheLike);
  CHECK(m.matches(Data,replacement));m.guard(CacheLike);s.position(fd,123);
  std::copy(replacement.begin(),replacement.end(),expected.begin()+256);
  root.verify(root.scratch.get(),"positional",expected);
  m.empty_data(CacheLike);OK(s.call(B_pread,{fd,Data,CacheLike,total-129}),129);
  CHECK(m.matches(Data,Bytes(expected).last(129)) && m.filled(Data+129,CacheLike-129));m.guard(CacheLike);s.position(fd,123);
  s.close(fd);
}
void append(Service& s,Memory& m,Root& root,Bytes data) {
  auto fd=s.open("/tmp/append",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
  m.set_data(data.first(CacheLike));OK(s.call(B_write,{fd,Data,CacheLike}),CacheLike);s.close(fd);
  fd=s.open("/tmp/append",d::O_RDWR_|d::O_APPEND_);
  s.seek(fd,0);auto extra=data.subspan(CacheLike,MiB);m.set_data(extra);
  OK(s.call(B_write,{fd,Data,MiB}),MiB);s.position(fd,CacheLike+MiB);m.guard(MiB);
  // Current VFS explicitly rejects positional writes on append descriptors
  // instead of silently accepting Linux's different append behavior.
  ERR(s.call(B_pwrite,{fd,Data,MiB,0}),d::ENOTSUP_);s.position(fd,CacheLike+MiB);
  root.verify(root.scratch.get(),"append",data.first(CacheLike+MiB));s.close(fd);
}
void safe_error_paths(Service& s,Memory& m,Root& root,Bytes data) {
  const auto fd=s.open("/tmp/denial",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
  auto original=data.first(CacheLike);m.set_data(original);OK(s.call(B_write,{fd,Data,CacheLike}),CacheLike);
  s.seek(fd,0);m.empty_data(CacheLike);
  // A normal guest span includes a read-only mapping: do not copy to a
  // valid prefix or advance its file offset before validating all mappings.
  m.regions[1].permissions=P::read;
  ERR(s.call(B_read,{fd,Data,CacheLike}),d::EFAULT_);
  CHECK(m.filled(Data-Guard,CacheLike+2*Guard));s.position(fd,0);
  m.regions[1].permissions=RW;
  m.regions[2].present=false;ERR(s.call(B_read,{fd,Data,CacheLike}),d::EFAULT_);
  CHECK(m.filled(Data-Guard,CacheLike+2*Guard));s.position(fd,0);m.regions[2].present=true;
  // Failure on a synthetic input permission denial also leaves the file and
  // logical offset alone. No real invalid/host address is ever accessed.
  const auto changed=data.subspan(CacheLike,CacheLike);m.set_data(changed);
  m.regions[1].permissions=P::write;
  ERR(s.call(B_write,{fd,Data,CacheLike}),d::EFAULT_);s.position(fd,0);
  CHECK(m.matches(Data,changed));m.guard(CacheLike);m.regions[1].permissions=RW;
  root.verify(root.scratch.get(),"denial",original);
  m.regions[2].present=false;ERR(s.call(B_pwrite,{fd,Data,CacheLike,0}),d::EFAULT_);s.position(fd,0);
  m.regions[2].present=true;root.verify(root.scratch.get(),"denial",original);
  s.close(fd);
  ERR(s.call(B_read,{fd,Data,MiB}),d::EBADF_);
  ERR(s.call(B_write,{fd,Data,MiB}),d::EBADF_);
  ERR(s.call(B_read,{uint64_t{512},Data,0}),d::EBADF_);
  const auto read_only=s.open("/tmp/denial",d::O_RDONLY_);
  ERR(s.call(B_write,{read_only,Data,MiB}),d::EBADF_);
  s.close(read_only);root.verify(root.scratch.get(),"denial",original);

  // Pure range arithmetic rejection: no real buffer resolver is called, no
  // syscall/host I/O is attempted, and this is not a production exploit probe.
  unsigned resolutions=0;
  a::GuestMemoryView abstract{&resolutions,[](const void* context,uint64_t,size_t,P)->a::GuestSpan {
    ++*const_cast<unsigned*>(static_cast<const unsigned*>(context));return {};
  }};
  a::GuestCopyRange range;
  CHECK(!range.prepare(abstract,UINT64_MAX-1,4,P::write) && resolutions==0);
}
void bounded_request(Service& s,Memory& m,Root& root,Bytes data) {
  const size_t n=Cap+Extra;const auto value=data.first(n);
  const auto fd=s.open("/tmp/bounded",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
  // This is a completely mapped, benign request slightly larger than a
  // staging chunk, not a malformed size or a partial mapping exploitation test.
  m.set_data(value);OK(s.call(B_write,{fd,Data,n}),Cap);s.position(fd,Cap);
  root.verify(root.scratch.get(),"bounded",value.first(Cap));
  OK(s.call(B_write,{fd,Data+Cap,Extra}),Extra);s.position(fd,n);
  CHECK(m.matches(Data,value));m.guard(n);root.verify(root.scratch.get(),"bounded",value);
  s.seek(fd,0);m.empty_data(n);OK(s.call(B_read,{fd,Data,n}),Cap);s.position(fd,Cap);
  CHECK(m.matches(Data,value.first(Cap)) && m.filled(Data+Cap,Extra));m.guard(n);
  OK(s.call(B_read,{fd,Data+Cap,Extra}),Extra);s.position(fd,n);
  CHECK(m.matches(Data,value));m.guard(n);s.close(fd);
}
void perf(Service& s,Memory& m,Root& root,Bytes data) {
  const auto value=data.first(Cap);const auto fd=s.open("/tmp/perf",d::O_RDWR_|d::O_CREAT_|d::O_EXCL_);
  using Clock=std::chrono::steady_clock;
  for(int trial=1;trial<=3;++trial) {
    s.seek(fd,0);m.set_data(value);
    auto begin=Clock::now();auto written=s.call(B_write,{fd,Data,Cap});auto end=Clock::now();
    const double w=std::chrono::duration<double,std::milli>(end-begin).count();OK(written,Cap);
    CHECK(m.matches(Data,value));m.guard(Cap);s.position(fd,Cap);
    s.seek(fd,0);m.empty_data(Cap);
    begin=Clock::now();auto read=s.call(B_read,{fd,Data,Cap});end=Clock::now();
    const double r=std::chrono::duration<double,std::milli>(end-begin).count();OK(read,Cap);
    CHECK(m.matches(Data,value));m.guard(Cap);s.position(fd,Cap);
    std::printf("perf sample %d: 16 MiB write %.3f ms, read %.3f ms, total %.3f ms\n",trial,w,r,w+r);
  }
  root.verify(root.scratch.get(),"perf",value);s.close(fd);
}
int main(){
  auto data=pattern(Cap+Extra);const auto sample=Bytes(data).first(CacheLike+1024);
  {Root root(sample);Memory m;Service s(m,root);
   sync_scope(s);
   read_advice(s,m);
   source_reads(s,m,root,sample);read_write_and_position(s,m,root,data);append(s,m,root,data);
   safe_error_paths(s,m,root,data);bounded_request(s,m,root,data);perf(s,m,root,data);
   root.verify(root.root.get(),"sample",sample);}
  std::printf("PASS %u checks: ordinary large I/O, EOF/offsets/append, atomic synthetic guards, 16 MiB bounded staging\n",checks);
}
