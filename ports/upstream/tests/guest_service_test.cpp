// SPDX-License-Identifier: GPL-3.0-or-later
// Normal guest BSD service regression over synthetic non-identity memory and
// a guest-scoped temporary root. No backend, real guest or system material.
#include "api/host_shared_buffer.h"
#include "upstream/bsd/guest_service.h"
#include "upstream/bsd/guest_vfs.h"
#include "upstream/bsd/wall_clock.h"
#include "gen/trap_names.inc"
#include "path.h"
#include "proc.h"
#include "shm.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <initializer_list>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace a = cider::api;
namespace b = cider::upstream::bsd;
namespace d = idroid::darwin;
namespace abi = cider::upstream::bsd_abi;
using namespace idroid::gen;
using P = a::MemoryProtection;
constexpr uint64_t Base = 0x400000, Block = 1024, Clock = 0x123456789;

struct Memory {
  struct Region { uint64_t begin; uint8_t* bytes; size_t n; P prot; };
  std::array<uint8_t, Block> first{}, second{}, third{};
  std::array<Region, 3> regions{{{Base, first.data(), first.size(), P::read | P::write},
      {Base+Block, second.data(), second.size(), P::read | P::write},
      {Base+Block*2, third.data(), third.size(), P::read | P::write}}};
  static a::GuestSpan resolve(const void* opaque, uint64_t addr, size_t n, P access) {
    const auto& m = *static_cast<const Memory*>(opaque);
    for (const auto& r : m.regions) {
      if (addr < r.begin || addr - r.begin >= r.n) continue;
      if (!a::has_protection(r.prot, access)) return {};
      const auto off = addr - r.begin;
      return {r.bytes + off, std::min<uint64_t>(n, r.n - off)};
    }
    return {};
  }
  a::GuestMemoryView view() const { return {this, resolve}; }
  // Trusted fixture access only, deliberately independent of current guest
  // permissions in order to check that failing writes did not alter bytes.
  uint8_t& at(uint64_t addr) {
    assert(addr >= Base && addr - Base < Block*3);
    auto off = addr - Base;
    return regions[off/Block].bytes[off%Block];
  }
  void put(uint64_t addr, const void* data, size_t n) {
    for (size_t i=0; i<n; ++i) at(addr+i)=static_cast<const uint8_t*>(data)[i];
  }
  void str(uint64_t addr, const char* text) { put(addr,text,std::strlen(text)+1); }
  void fill(uint64_t addr, size_t n, uint8_t value) {
    for (size_t i=0;i<n;++i) at(addr+i)=value;
  }
  template<class T> T load(uint64_t addr) {
    T result{};
    for (size_t i=0;i<sizeof(T);++i) reinterpret_cast<uint8_t*>(&result)[i]=at(addr+i);
    return result;
  }
  bool matches(uint64_t addr, std::string_view text) {
    for (size_t i=0;i<text.size();++i) if (at(addr+i) != static_cast<uint8_t>(text[i])) return false;
    return true;
  }
};
struct RootFixture {
  std::string top;
  b::OwnedFd root, scratch;
  RootFixture() {
    auto path = (std::filesystem::temp_directory_path()/"cider-guest-service-XXXXXX").string();
    const char* dir = ::mkdtemp(path.data()); assert(dir); top = dir;
    assert(::mkdir((top+"/root").c_str(),0700)==0);
    assert(::mkdir((top+"/scratch").c_str(),0700)==0);
    root.reset(::open((top+"/root").c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC));
    scratch.reset(::open((top+"/scratch").c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC));
    assert(root.get()>=0 && scratch.get()>=0);
    b::OwnedFd data(::openat(root.get(),"sample",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600));
    assert(data.get()>=0 && ::write(data.get(),"abcdef",6)==6);
    assert(::symlinkat("sample",root.get(),"link")==0);
  }
  ~RootFixture() {
    root.reset(); scratch.reset();
    std::error_code error;
    std::filesystem::remove_all(top,error);
    assert(!error);
  }
  void unchanged() const {
    b::OwnedFd data(::openat(root.get(),"sample",O_RDONLY|O_CLOEXEC));
    std::array<char,6> bytes{};
    assert(data.get()>=0 && ::read(data.get(),bytes.data(),6)==6 && !memcmp(bytes.data(),"abcdef",6));
  }
};

// Fixture adapter: same public test operations are used to compare the
// original translated dispatcher and this architecture-neutral service.
struct Adapter {
  b::GuestService core;
  Memory& memory;
  bool present = false;
  uint64_t tid = 9001;
  mutable unsigned calls = 0;
  explicit Adapter(Memory& m) : memory(m) {}
  b::GuestBsdContext context() {
    return {memory.view(), this,
        [](const void* opaque, uint64_t& out) {
          const auto& self = *static_cast<const Adapter*>(opaque);
          if (!self.present) return false;
          out = self.tid;
          return true;
        },
        [](const void* opaque) -> uint64_t {
          const auto& self = *static_cast<const Adapter*>(opaque);
          ++self.calls;
          return Clock;
        }};
  }
  b::Result call(uint64_t n, std::initializer_list<uint64_t> args = {}) {
    std::array<uint64_t, 8> values{};
    assert(args.size() <= values.size());
    std::copy(args.begin(),args.end(),values.begin());
    return core.dispatch(context(),n,values.data());
  }
  b::Result null_args(uint64_t n) { return core.dispatch(context(),n,nullptr); }
};

void expect(b::Result r, int err=0, uint64_t v=0) {
  assert(r.err==err && r.v0==v && r.v1==0);
}
int descriptor(b::Result r) { assert(!r.err && r.v0>=3 && !r.v1); return r.v0; }
void run_fixture() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory);
  std::string error;
  expect(service.call(B_getpid),d::ENOSYS_);
  expect(service.null_args(B_getpid),d::ENOSYS_);
  assert(!service.core.init(fixture.root.get(),0,error));
  assert(service.core.init(fixture.root.get(),123,error));
  expect(service.null_args(B_getpid),d::EFAULT_);
  expect(service.call(B_getpid),0,123);
  expect(service.call(B_thread_selfid),0,123);
  service.present=true;
  expect(service.call(B_thread_selfid),0,9001);
  service.present=false;
  expect(service.call(B_getpgrp),0,123);
  expect(service.call(B_getppid));
  expect(service.call(UINT64_MAX),d::ENOSYS_);
  expect(service.call(B_write,{3,UINT64_MAX,1}),d::EBADF_);
  expect(service.call(B_write,{1,UINT64_MAX,0}));
  expect(service.call(B_write,{1,UINT64_MAX,1}),d::EFAULT_);

  constexpr uint64_t path=Base+Block-2, data=Base+Block*2-2, other=Base+128;
  memory.str(path,"/sample");
  int fd=descriptor(service.call(B_open,{path,d::O_RDONLY_|d::O_CLOEXEC_}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),1,0}),0,1);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),63,0}),0,4);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),64,4}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),95,1}));
  expect(service.call(B_fcntl_nocancel,{static_cast<uint64_t>(fd),96}));

  // Darwin advisory controls validate a vnode descriptor but do not require a
  // host cache policy. F_DUPFD_CLOEXEC keeps the duplicated open description
  // while setting only the new descriptor's close-on-exec bit.
  const int cloexec_dup = descriptor(service.call(B_fcntl,
      {static_cast<uint64_t>(fd),67,4}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(cloexec_dup),1}),0,1);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),45,0}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),45,1}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),48,0}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),48,1}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),55,0}));
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),55,1}));
  expect(service.call(B_fcntl,{511,48,1}),d::EBADF_);

  struct Radvisory { int64_t offset; int32_t count; int32_t reserved; };
  static_assert(sizeof(Radvisory) == 16);
  Radvisory advice{0,1,0};
  memory.put(other,&advice,sizeof advice);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),44,other}));
  advice.offset=-1;
  memory.put(other,&advice,sizeof advice);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),44,other}),d::EINVAL_);
  advice.offset=0; advice.count=-1;
  memory.put(other,&advice,sizeof advice);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),44,other}),d::EINVAL_);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),44,UINT64_MAX}),d::EFAULT_);
  expect(service.call(B_fcntl,{511,44,other}),d::EBADF_);
  expect(service.call(B_close,{static_cast<uint64_t>(cloexec_dup)}));

  // Root device status is the one non-sensitive fsctl query implemented by
  // the guest VFS. Package-extension and private requests remain unsupported.
  memory.str(path,"/");
  memory.fill(data,8,0x5a);
  expect(service.call(B_fsctl,{path,0x40084a6aU,data,0}));
  assert(memory.load<uint64_t>(data)==0);
  expect(service.call(B_fsctl,{path,0x80104102U,data,0}),d::ENOTSUP_);
  expect(service.call(B_fsctl,{path,0xdeadbeefU,data,0}),d::ENOTSUP_);
  memory.str(path,"/sample");

  memory.fill(data,4,0x5c);
  memory.regions[2].prot=P::read;
  expect(service.call(B_read,{static_cast<uint64_t>(fd),data,4}),d::EFAULT_);
  assert(memory.load<uint32_t>(data)==0x5c5c5c5c);
  expect(service.call(B_lseek,{static_cast<uint64_t>(fd),0,SEEK_CUR}));
  memory.regions[2].prot=P::read|P::write;
  expect(service.call(B_read,{static_cast<uint64_t>(fd),data,2}),0,2);
  assert(memory.matches(data,"ab"));
  expect(service.call(B_pread,{static_cast<uint64_t>(fd),data,4,2}),0,4);
  assert(memory.matches(data,"cdef"));
  expect(service.call(B_lseek,{static_cast<uint64_t>(fd),0,SEEK_CUR}),0,2);
  int dup=descriptor(service.call(B_dup,{static_cast<uint64_t>(fd)}));
  expect(service.call(B_read,{static_cast<uint64_t>(dup),data,4}),0,4);
  assert(memory.matches(data,"cdef"));

  // A short readv ends inside the last vector. Neither the unread tail
  // nor a second read at EOF may publish bytes from the staging allocation.
  const uint64_t vectors[] = {data, 3, 0, 0, data + 8, 16};
  memory.put(other, vectors, sizeof vectors);
  memory.fill(data, 24, 0x5c);
  expect(service.call(B_lseek,{static_cast<uint64_t>(dup),0,SEEK_SET}));
  expect(service.call(B_readv,{static_cast<uint64_t>(dup),other,3}),0,6);
  assert(memory.matches(data,"abc") && memory.matches(data+8,"def"));
  expect(service.call(B_readv_nocancel,{static_cast<uint64_t>(dup),other,3}),0,0);
  assert(memory.matches(data,"abc") && memory.matches(data+8,"def"));
  for (size_t i=3; i<24; ++i)
    if (i<8 || i>=11) assert(memory.at(data+i)==0x5c);

  expect(service.call(B_write,{static_cast<uint64_t>(dup),data,1}),d::EROFS_);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(dup),50,other}));
  assert(memory.matches(other,"/sample") && memory.at(other+7)==0);
  service.core.close_on_exec();
  expect(service.call(B_lseek,{static_cast<uint64_t>(fd),0,SEEK_CUR}),d::EBADF_);
  for (uint64_t op : {63,64,95,96})
    expect(service.call(B_fcntl,{static_cast<uint64_t>(fd),op}),d::EBADF_);
  expect(service.call(B_lseek,{static_cast<uint64_t>(dup),0,SEEK_CUR}),0,6);
  expect(service.call(B_fstat64,{static_cast<uint64_t>(dup),data}));
  const auto st=memory.load<d::stat64_>(data);
  assert(st.size==6 && st.mode==0100600);
  expect(service.call(B_fstat,{static_cast<uint64_t>(dup),data}));
  const auto old=memory.load<abi::StatInode32>(data);
  assert(old.size==6 && old.mode==0100600);
  expect(service.call(B_close,{static_cast<uint64_t>(dup)}));

  memory.str(path,"/sample");
  expect(service.call(B_open,{path,d::O_WRONLY_}),d::EROFS_);
  expect(service.call(B_open,{path,d::O_TRUNC_}),d::EROFS_);
  memory.fill(other,1024,'a');
  expect(service.call(B_open,{other,d::O_RDONLY_}),d::ENAMETOOLONG_);
  memory.fill(Base+Block*3-1,1,'a');
  expect(service.call(B_open,{Base+Block*3-1,d::O_RDONLY_}),d::EFAULT_);
  memory.str(path,"/link");
  expect(service.call(B_readlink,{path,data,6}),0,6);
  assert(memory.matches(data,"sample"));
  memory.str(path,"/");
  int dir=descriptor(service.call(B_open,{path,d::O_RDONLY_|d::O_DIRECTORY_}));
  b::AttrList attrs{5,0,abi::kReturned|abi::kAttrName,0,0,0,0};
  memory.put(other,&attrs,sizeof(attrs));
  expect(service.call(B_getattrlistbulk,{static_cast<uint64_t>(dir),other,Base+Block*3-3,256,0}),d::EFAULT_);
  expect(service.call(B_lseek,{static_cast<uint64_t>(dir),0,SEEK_CUR}));
  auto bulk=service.call(B_getattrlistbulk,{static_cast<uint64_t>(dir),other,Base+Block*2,256,0});
  expect(bulk,0,2);
  expect(service.call(B_lseek,{static_cast<uint64_t>(dir),0,SEEK_SET}));
  auto entries=service.call(B_getdirentries64,{static_cast<uint64_t>(dir),Base+Block*2,256,other});
  assert(!entries.err && entries.v0 > 0 && memory.load<int64_t>(other)==0);
  expect(service.call(B_close,{static_cast<uint64_t>(dir)}));

  constexpr uint64_t tv=Base+Block-4, zone=Base+64, tick=Base+80;
  memory.fill(tv,16,0x31);
  expect(service.call(B_gettimeofday,{tv,Base+Block*3-3,tick}),d::EFAULT_);
  assert(memory.load<uint64_t>(tv)==0x3131313131313131ULL && service.calls==0);
  expect(service.call(B_gettimeofday,{tv,zone,tick}));
  const auto time=memory.load<abi::WallTimeval>(tv);
  assert(time.usec>=0 && time.usec<1000000 && !time.padding);
  assert(memory.load<uint64_t>(zone)==0 && memory.load<uint64_t>(tick)==Clock && service.calls==1);
  expect(service.call(B_getrlimit,{3,data}));
  assert(memory.load<uint64_t>(data)==(8u<<20) && memory.load<uint64_t>(data+8)==(8u<<20));
  expect(service.call(B_getentropy,{UINT64_MAX,257}),d::EINVAL_);
  expect(service.call(B_getentropy,{UINT64_MAX,0}));
  expect(service.call(B_getentropy,{UINT64_MAX,1}),d::EFAULT_);
  memory.str(path,"/tmp/sample");
  expect(service.call(B_open,{path,d::O_CREAT_|d::O_RDWR_,0600}),d::EROFS_);
  assert(service.core.enable_writable_tmp(fixture.scratch.get(),error));
  int tmp=descriptor(service.call(B_open,{path,d::O_CREAT_|d::O_RDWR_,0600}));
  memory.put(data,"tmp",3);
  expect(service.call(B_write,{static_cast<uint64_t>(tmp),data,3}),0,3);
  expect(service.call(B_lseek,{static_cast<uint64_t>(tmp),0,SEEK_SET}));
  expect(service.call(B_read,{static_cast<uint64_t>(tmp),data,3}),0,3);
  assert(memory.matches(data,"tmp"));
  expect(service.call(B_close,{static_cast<uint64_t>(tmp)}));
  const uint64_t cookie = 0x1234567887654321ULL;
  memory.put(other,&cookie,sizeof cookie);
  const uint64_t guarded = descriptor(service.call(B_guarded_open_np,
      {path, other, 0x1f, d::O_RDWR_|d::O_NOFOLLOW_|d::O_CLOEXEC_|d::O_CLOFORK_}));
  expect(service.call(B_fcntl,{guarded,1}),0,3);
  memory.put(data,"X",1);
  expect(service.call(B_guarded_pwrite_np,{guarded,other,data,1,1}),0,1);
  expect(service.call(B_fcntl,{guarded,51}));
  expect(service.call(B_read,{guarded,data,3}),0,3);
  assert(memory.matches(data,"tXp"));
  expect(service.call(B_dup,{guarded}),d::EPERM_);
  service.core.vfs_for_exec()->close_on_fork();
  expect(service.call(B_fcntl,{guarded,1}),d::EBADF_);
  fixture.unchanged();
}

void guarded_files() {
  RootFixture fixture;
  std::filesystem::create_directories(fixture.top + "/root/private/var/db");
  Memory memory;
  Adapter service(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(),123,error));
  // The ID straddles non-contiguous guest spans. A wrong ID differs only
  // in its high word, and moving the correct value must not invalidate it.
  constexpr uint64_t path = Base, key = Base+Block-4, other = Base+64, zero = Base+80;
  constexpr uint64_t data = Base+128, vec = Base+256, out = Base+2*Block, fault = Base+3*Block-4;
  constexpr uint64_t id = 0x1234567812345678ULL, wrong = id ^ (1ULL << 59);
  memory.put(key,&id,sizeof id);
  memory.put(other,&wrong,sizeof wrong);
  // Raw authd arguments on macOS 27: x2 is the guard mask, x3 the flags.
  constexpr uint64_t ro = 0x09000100, rw = 0x09000102, create = 0x09000302;
  memory.str(path,"/private/var/db/auth.db");
  expect(service.call(B_guarded_open_np,{path,key,0x1f,create,0644}),d::EROFS_);
  assert(service.core.enable_writable_root(error));
  for (auto n : {B_guarded_open_np, B_guarded_open_dprotected_np}) {
    expect(service.call(n,{path,key,0x1f,create & ~d::O_CLOEXEC_}),d::EINVAL_);
    expect(service.call(n,{path,key,1,create}),d::EINVAL_);
    expect(service.call(n,{path,key,0x22,create}),d::EINVAL_);
    expect(service.call(n,{path,zero,2,create}),d::EINVAL_);
    expect(service.call(n,{path,fault,2,create}),d::EFAULT_);
    expect(service.call(n,{path,key,2,create | 0x80000000u}),d::ENOTSUP_);
    expect(service.call(n,{path,key,0x1f,rw}),d::ENOENT_);
  }
  const uint64_t db = descriptor(service.call(B_guarded_open_np,{path,key,0x1f,create,0644}));
  expect(service.call(B_fstat64,{db,out}));
  assert(memory.load<d::stat64_>(out).mode==0100644);
  expect(service.call(B_fcntl,{db,1}),0,3);
  expect(service.call(B_fcntl,{db,3}),0,d::O_RDWR_);
  expect(service.call(B_fcntl,{db,2,0}),d::EPERM_);
  expect(service.call(B_fcntl,{db,2,1}));
  expect(service.call(B_fcntl,{db,1}),0,3);
  expect(service.call(B_dup2,{db,db}),d::EPERM_);
  expect(service.call(B_dup2,{db,31}),d::EPERM_);
  expect(service.call(B_dup2,{1,db}),d::EPERM_);
  expect(service.call(B_fcntl,{db,0,31}),d::EPERM_);
  expect(service.call(B_fcntl_nocancel,{db,67,31}),d::EPERM_);
  expect(service.call(B_fileport_makeport,{db,out}),d::EPERM_);
  expect(service.call(B_close,{db}),d::EPERM_);
  expect(service.call(B_close_nocancel,{db}),d::EPERM_);
  expect(service.call(B_guarded_close_np,{db,fault}),d::EFAULT_);
  expect(service.call(B_guarded_close_np,{db,other}),d::EPERM_);

  memory.str(data,"abcdef");
  const uint64_t iov[] = {data+2,2,data+4,2};
  memory.put(vec,iov,sizeof iov);
  for (auto n : {B_write,B_write_nocancel,B_pwrite,B_pwrite_nocancel})
    expect(service.call(n,{db,data,1,0}),d::EPERM_);
  for (auto n : {B_writev,B_writev_nocancel})
    expect(service.call(n,{db,vec,2}),d::EPERM_);
  for (auto n : {B_guarded_write_np,B_guarded_pwrite_np,B_guarded_writev_np}) {
    expect(service.call(n,{db,other,data,0}),d::EPERM_);
    expect(service.call(n,{db,fault,data,1}),d::EFAULT_);
  }
  expect(service.call(B_lseek,{db,0,SEEK_END}));
  expect(service.call(B_guarded_write_np,{db,key,data,2}),0,2);
  expect(service.call(B_guarded_writev_np,{db,key,vec,2}),0,4);
  expect(service.call(B_guarded_pwrite_np,{db,key,data,1,3}),0,1);
  expect(service.call(B_lseek,{db,0,SEEK_CUR}),0,6);
  memory.put(other,&id,sizeof id);
  memory.put(key,&wrong,sizeof wrong);
  expect(service.call(B_guarded_close_np,{db,key}),d::EPERM_);
  expect(service.call(B_guarded_close_np,{db,other}));
  expect(service.call(B_guarded_close_np,{db,other}),d::EBADF_);

  for (auto flags : {ro,rw}) {
    const uint64_t fd = descriptor(service.call(B_guarded_open_np,{path,other,0x1f,flags}));
    expect(service.call(B_fcntl,{fd,3}),0,flags & d::O_ACCMODE_);
    if (flags == ro) expect(service.call(B_guarded_write_np,{fd,other,data,1}),d::EBADF_);
    expect(service.call(B_read,{fd,out,6}),0,6);
    assert(memory.matches(out,"abcaef"));
    expect(service.call(B_guarded_close_np,{fd,other}));
  }
  memory.str(path,"/link");
  expect(service.call(B_guarded_open_np,{path,other,0x1f,ro}),d::ELOOP_);
  memory.str(path,"/private/var/db/auth.db-wal");
  const uint64_t wal = descriptor(service.call(B_guarded_open_np,{path,other,0x1f,create,0600}));
  expect(service.call(B_fstat64,{wal,out}));
  assert(memory.load<d::stat64_>(out).mode==0100600);
  memory.str(path,"/private/var/db/auth.db-shm");
  const uint64_t shm = descriptor(service.call(B_guarded_open_dprotected_np,
      {path,other,2,create & ~d::O_CLOFORK_,4,0,0640}));
  expect(service.call(B_fstat64,{shm,out}));
  assert(memory.load<d::stat64_>(out).mode==0100640);
  expect(service.call(B_fcntl,{shm,1}),0,3);
  expect(service.call(B_write,{shm,data,1}),0,1);
  expect(service.call(B_dup,{shm}),d::EPERM_);
  expect(service.call(B_close,{shm}));
  service.core.close_on_exec();
  expect(service.call(B_fcntl,{wal,1}),d::EBADF_);
  fixture.unchanged();
}

void guard_changes() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(),123,error));
  assert(service.core.enable_writable_tmp(fixture.scratch.get(),error));
  constexpr uint64_t path = Base, first = Base+64, second = Base+80, flags = Base+2*Block;
  memory.str(path,"/tmp/guard");
  memory.fill(first,8,0x11);
  memory.fill(second,8,0x22);
  const uint64_t fd = descriptor(service.call(B_open,{path,d::O_CREAT_|d::O_RDWR_,0600}));
  const uint64_t alias = descriptor(service.call(B_dup,{fd}));
  expect(service.call(B_guarded_close_np,{fd,first}),d::EINVAL_);
  expect(service.call(B_guarded_write_np,{fd,first,path,1}),d::EINVAL_);
  expect(service.call(B_change_fdguard_np,{fd,0,0,0,0}),d::EINVAL_);
  expect(service.call(B_change_fdguard_np,{fd,0,0,first,1}),d::EINVAL_);
  memory.regions[2].prot = P::read;
  expect(service.call(B_change_fdguard_np,{fd,0,0,first,0x1f,flags}),d::EFAULT_);
  expect(service.call(B_fcntl,{fd,1}));
  memory.regions[2].prot = P::read|P::write;
  memory.fill(flags,4,0xff);
  expect(service.call(B_change_fdguard_np,{fd,0,0,first,0x1f,flags}));
  assert(memory.load<int32_t>(flags)==0);
  expect(service.call(B_fcntl,{fd,1}),0,3);
  expect(service.call(B_write,{alias,path,1}),0,1);
  expect(service.call(B_write,{fd,path,1}),d::EPERM_);
  expect(service.call(B_change_fdguard_np,{fd,0,0,second,2}),d::EINVAL_);
  expect(service.call(B_change_fdguard_np,{fd,second,0x1f,0,0}),d::EPERM_);
  expect(service.call(B_change_fdguard_np,{fd,first,2,second,2}),d::EPERM_);
  expect(service.call(B_change_fdguard_np,{fd,first,0x1f,UINT64_MAX,2}),d::EFAULT_);
  expect(service.call(B_change_fdguard_np,{fd,first,0x1f,second,2,flags}));
  assert(memory.load<int32_t>(flags)==3);
  expect(service.call(B_fcntl,{fd,1}),0,1);
  expect(service.call(B_guarded_write_np,{fd,first,path,1}),d::EPERM_);
  expect(service.call(B_guarded_write_np,{fd,second,path,1}),0,1);
  expect(service.call(B_write,{fd,path,1}),0,1);
  expect(service.call(B_change_fdguard_np,{fd,second,2,0,0,flags}));
  assert(memory.load<int32_t>(flags)==1);
  expect(service.call(B_fcntl,{fd,1}),0,3);
  expect(service.call(B_guarded_close_np,{fd,second}),d::EINVAL_);
  expect(service.call(B_change_fdguard_np,{fd,0,0,first,2}));
  // GUARD_DUP restricts the source, not replacement of a closeable target.
  expect(service.call(B_dup2,{alias,fd}),0,fd);
  expect(service.call(B_fcntl,{fd,1}));
  expect(service.call(B_close,{alias}));
  expect(service.call(B_close,{fd}));
}

void readable_backings() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(),123,error));
  assert(service.core.enable_writable_tmp(fixture.scratch.get(),error));
  constexpr uint64_t path = Base, data = Base+Block;
  memory.str(path,"/tmp/snapshot");
  memory.str(data,"old");
  const uint64_t fd = descriptor(service.call(B_open,{path,d::O_CREAT_|d::O_RDWR_,0600}));
  expect(service.call(B_write,{fd,data,3}),0,3);
  // The guest path no longer resolves to the opened inode.
  expect(service.call(B_unlink,{path}));
  const uint64_t writer = descriptor(service.call(B_open,{path,d::O_CREAT_|d::O_WRONLY_,0600}));
  int backing = -1;
  uint64_t size = 0;
  assert(!service.core.backing_fd(fd,&backing,&size) && size==3);
  b::OwnedFd pinned(backing);
  assert((::fcntl(backing,F_GETFL)&O_ACCMODE)==O_RDONLY);
  assert(::fcntl(backing,F_GETFD)&FD_CLOEXEC);
  assert(::pwrite(backing,"X",1,0)==-1 && errno==EBADF);
  expect(service.call(B_lseek,{fd,0,SEEK_CUR}),0,3);
  expect(service.call(B_close,{fd}));
  char bytes[3];
  assert(::pread(backing,bytes,sizeof bytes,0)==3 && !std::memcmp(bytes,"old",3));
  assert(service.core.backing_fd(writer,&backing,&size)==d::EACCES_ && backing==-1 && !size);
  expect(service.call(B_close,{writer}));
  // Stored guest access cannot upgrade an unreadable host capability.
  auto* fs = service.core.vfs_for_exec();
  for (int flags : {O_WRONLY, O_PATH}) {
    const int host = ::openat(fixture.scratch.get(),"snapshot",flags|O_CLOEXEC);
    assert(host>=0);
    const uint64_t slot = descriptor(fs->install_file(host,d::O_RDWR_));
    assert(service.core.backing_fd(slot,&backing,&size)==d::EACCES_ && backing==-1 && !size);
    expect(service.call(B_close,{slot}));
  }
}

void persona_pidinfo() {
  RootFixture fixture;
  // A TV process has an upstream system persona ID. Register the record
  // explicitly as usermanagerd does; do not assign a persona to macOS pids.
  const std::string root = fixture.top + "/root";
  const std::string cache = root + "/System/Library/Caches/idroid";
  std::filesystem::create_directories(cache);
  b::OwnedFd identity(::open((cache + "/identity").c_str(), O_WRONLY|O_CREAT|O_EXCL, 0600));
  constexpr char machine[] = "machine=AppleTV11,1\n";
  assert(identity.get() >= 0 && ::write(identity.get(), machine, sizeof machine-1) == sizeof machine-1);
  // Identity and the proc table are process-global, so isolate this boot.
  const pid_t child = ::fork();
  assert(child >= 0);
  if (child != 0) {
    int status;
    assert(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return;
  }
  idroid::path::set_root(root.c_str());
  idroid::shm::init();
  constexpr int32_t self = 123, other = 124;
  idroid::proc::init_first(self);
  Memory memory;
  Adapter service(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(), self, error));
  constexpr uint64_t idp = Base+Block-2, info = Base+2*Block-12, count = Base+32;
  constexpr uint32_t id = idroid::proc::kSystemPersona, uid = 501;
  constexpr uint32_t v1 = 1, v2 = 2, bad = 3;
  const uint32_t header[] = {v2, id, 4, 101, 1, 77};
  memory.put(info, header, sizeof header);
  memory.str(info+88, "test-system");
  memory.put(info+344, &uid, sizeof uid);
  memory.put(idp, &self, sizeof self);
  expect(service.call(B_persona,{6,0,info,idp}),d::ESRCH_);  // not registered
  expect(service.call(B_persona,{1,0,info,idp}));
  assert(memory.load<uint32_t>(idp) == id);
  memory.put(idp, &other, sizeof other);
  expect(service.call(B_persona,{6,0,info,idp}),d::ESRCH_);  // nonexistent PID
  expect(service.call(B_seteuid,{501}));
  expect(service.call(B_persona,{6,0,info,idp}),d::EPERM_);
  memory.put(idp, &self, sizeof self);
  expect(service.call(B_persona,{6,0,info,0}),d::EFAULT_);
  expect(service.call(B_persona,{6,0,0,idp}),d::EFAULT_);
  memory.put(info, &bad, sizeof bad);
  expect(service.call(B_persona,{6,0,info,idp}),d::EINVAL_);
  memory.fill(info,352,0xab);
  memory.put(info, &v1, sizeof v1);
  memory.fill(count,8,0x5c);
  expect(service.call(B_persona,{6,UINT32_MAX,info,idp,count}));
  assert(memory.load<uint32_t>(info) == v1 && memory.load<uint32_t>(info+4) == id);
  assert(memory.load<uint32_t>(info+8) == 4 && memory.matches(info+88,"test-system"));
  for (size_t i=12; i<88; ++i) assert(!memory.at(info+i));
  assert(!memory.at(info+99) && !memory.at(info+343));
  assert(memory.load<uint32_t>(info+344) == 0xabababab);
  assert(memory.load<uint64_t>(count) == 0x5c5c5c5c5c5c5c5cULL);
  memory.put(info, &v2, sizeof v2);
  memory.regions[2].prot = P::read;
  expect(service.call(B_persona,{6,0,info,idp}),d::EFAULT_);
  memory.regions[2].prot = P::read|P::write;
  expect(service.call(B_persona,{6,0,info,idp}));
  assert(memory.load<uint32_t>(info) == v2 && memory.load<uint32_t>(info+344) == uid);
  assert(memory.load<uint32_t>(info+348) == 0xabababab && memory.load<int32_t>(idp) == self);

  // The audit-token variant reads all eight words, not just the pid at +20.
  constexpr uint64_t end = Base+3*Block;
  memory.put(end-4, &self, sizeof self);
  expect(service.call(B_persona,{10,0,info,end-24}),d::EFAULT_);
  memory.put(end-12, &self, sizeof self);
  memory.fill(info+4,344,0xab);
  expect(service.call(B_persona,{10,0,info,end-32}));
  assert(memory.load<uint32_t>(info+4) == id && memory.load<uint32_t>(info+344) == uid);
  ::_exit(0);
}

void boot_named_objects() {
  RootFixture fixture;
  idroid::path::set_shm_parent(fixture.top.c_str());
  Memory memory;
  Adapter service(memory), peer(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(),123,error));
  assert(peer.core.init(fixture.root.get(),124,error));
  constexpr uint64_t name = Base+Block-2, out = Base+Block*2;
  constexpr uint32_t create = d::O_CREAT_, exclusive = create|d::O_EXCL_;
  expect(service.call(B_sem_open,{UINT64_MAX,create,0600,1}),d::EFAULT_);
  memory.str(name,"");
  expect(service.call(B_sem_open,{name,create,0600,1}),d::EINVAL_);
  memory.str(name,"com.apple.lsd.firstboot");
  expect(service.call(B_sem_open,{name,0,UINT64_MAX,UINT64_MAX}),d::ENOENT_);
  expect(service.call(B_sem_open,{name,create,0600,32768}),d::EINVAL_);
  const uint64_t sem = descriptor(service.call(B_sem_open,{name,create,0400,0}));
  expect(peer.call(B_sem_open,{name,exclusive,0600,1}),d::EEXIST_);
  const uint64_t other = descriptor(peer.call(B_sem_open,{name,create,0600,1}));
  expect(peer.call(B_sem_trywait,{other}),d::EAGAIN_);  // reopening does not reset the count
  expect(service.call(B_sem_post,{sem}));
  expect(peer.call(B_sem_wait_nocancel,{other}));
  expect(service.call(B_sem_trywait,{sem}),d::EAGAIN_);
  expect(service.call(B_write,{sem,out,4}),d::EBADF_);
  expect(service.call(B_ftruncate,{sem,0}),d::EBADF_);
  expect(service.call(B_dup,{sem}),d::EBADF_);
  expect(service.call(B_fileport_makeport,{sem,out}),d::EBADF_);
  // A new open in another process must use the same counter/futex inode.
  const pid_t child = ::fork();
  assert(child>=0);
  if (child==0) {
    ::alarm(5);
    const uint64_t fresh = descriptor(peer.call(B_sem_open,{name,0,UINT64_MAX,UINT64_MAX}));
    expect(peer.call(B_sem_wait,{fresh}));
    expect(peer.call(B_sem_close,{fresh}));
    ::_exit(0);
  }
  expect(service.call(B_sem_post,{sem}));
  int status = 0;
  assert(::waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
  expect(peer.call(B_sem_trywait,{other}),d::EAGAIN_);

  // Same name, disjoint namespace. Use the real file-backed (not CLI
  // memfd) path and the production shared-buffer verifier on both opens.
  expect(service.call(B_umask,{077}),0,022);
  const uint64_t shm = descriptor(service.call(B_shm_open,{name,create|d::O_RDWR_,0777}));
  expect(service.call(B_sem_post,{shm}),d::EBADF_);
  expect(service.call(B_sem_close,{shm}),d::EBADF_);
  expect(service.call(B_ftruncate,{shm,4}));
  expect(service.call(B_fstat64,{shm,out}));
  const auto st = memory.load<d::stat64_>(out);
  assert(st.size==4 && (st.mode&0777)==0600);
  const uint64_t ro = descriptor(peer.call(B_shm_open,{name,d::O_RDONLY_}));
  using Buffer = a::HostOwnedSharedBuffer;
  std::unique_ptr<Buffer> rw_view, ro_view;
  a::VmError vm_error{};
  const int rw_fd = service.core.vfs_for_exec()->host_fd_of_guest(shm);
  const int ro_fd = peer.core.vfs_for_exec()->host_fd_of_guest(ro);
  assert(Buffer::create_from_file(rw_fd,Buffer::kAlignment,rw_view,vm_error)==a::VmStatus::ok);
  assert(Buffer::create_from_file(ro_fd,Buffer::kAlignment,ro_view,vm_error)==a::VmStatus::ok);
  a::HostSharedView alias;
  assert(ro_view->map_guest_view(P::read|P::write,alias,vm_error)==a::VmStatus::permission_denied);
  assert(ro_view->map_guest_view(P::read,alias,vm_error)==a::VmStatus::ok);
  expect(peer.call(B_shm_unlink,{name}));
  expect(service.call(B_shm_open,{name,d::O_RDONLY_}),d::ENOENT_);
  expect(service.call(B_close,{shm}));
  expect(peer.call(B_close,{ro}));
  rw_view->host_bytes()[3] = 42;
  assert(alias.data()[3]==42);

  expect(peer.call(B_sem_unlink,{name}));
  expect(service.call(B_sem_open,{name,0}),d::ENOENT_);
  expect(service.call(B_sem_unlink,{name}),d::ENOENT_);
  const uint64_t replacement = descriptor(service.call(B_sem_open,{name,exclusive,0600,1}));
  expect(peer.call(B_sem_trywait,{other}),d::EAGAIN_);
  expect(service.call(B_sem_trywait,{replacement}));
  expect(service.call(B_sem_post,{sem}));
  expect(peer.call(B_sem_trywait,{other}));
  expect(service.call(B_sem_close,{sem}));
  expect(service.call(B_sem_close,{sem}),d::EBADF_);
  expect(service.call(B_sem_unlink,{name}));
  expect(peer.call(B_sem_close,{other}));
  service.core.close_on_exec();
  expect(service.call(B_sem_post,{replacement}),d::EBADF_);
}

void protected_opens() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(),123,error));
  constexpr uint64_t path = Base+Block-2, data = Base+Block*2;
  constexpr uint64_t high = 0xabcdef0100000000ULL;
  constexpr uint32_t write_flags = d::O_WRONLY_|d::O_NOFOLLOW_|d::O_CREAT_|d::O_TRUNC_;
  constexpr uint32_t exclusive = d::O_RDWR_|d::O_CREAT_|d::O_EXCL_;
  memory.str(path,"/folder/metadata.plist");
  expect(service.call(B_open_dprotected_np,{path,write_flags,UINT32_MAX,0,0600}),d::EROFS_);
  assert(service.core.enable_writable_root(error));
  expect(service.call(B_open_dprotected_np,{UINT64_MAX,write_flags,4,0,0600}),d::EFAULT_);
  expect(service.call(B_open_dprotected_np,{path,write_flags,4,0,0600}),d::ENOENT_);
  assert(::mkdirat(fixture.root.get(),"folder",0700)==0);
  memory.str(data,"plist");
  // containermanagerd_system: class -1 and dpflags 0 are not the file mode.
  const auto create = [&] {
    return descriptor(service.call(B_open_dprotected_np,
        {path,high|write_flags,UINT32_MAX,0,high|0600,0777}));
  };
  const uint64_t fd = create();
  expect(service.call(B_fcntl,{fd,3}),0,d::O_WRONLY_);
  expect(service.call(B_write,{fd,data,5}),0,5);
  expect(service.call(B_close,{fd}));
  memory.str(path,"/folder");
  const uint64_t dir = descriptor(service.call(B_open,{path,d::O_DIRECTORY_}));
  memory.str(path,"metadata.plist");
  expect(service.call(B_openat_dprotected_np,{high|511,path,exclusive,4,0,0600}),d::EBADF_);
  expect(service.call(B_openat_dprotected_np,{dir,UINT64_MAX,exclusive,4,0,0600}),d::EFAULT_);
  expect(service.call(B_openat_dprotected_np,{dir,path,exclusive,4,0,0600}),d::EEXIST_);
  const uint64_t reader = descriptor(service.call(B_openat_dprotected_np,
      {high|dir,path,d::O_RDONLY_,4,0,0}));
  expect(service.call(B_fstat64,{reader,data}));
  const auto st = memory.load<d::stat64_>(data);
  assert(st.mode==0100600 && st.size==5);
  expect(service.call(B_read,{reader,data,5}),0,5);
  assert(memory.matches(data,"plist"));
  expect(service.call(B_close,{reader}));
  memory.str(path,"/folder/metadata.plist");
  const uint64_t truncated = create();
  expect(service.call(B_fstat64,{truncated,data}));
  assert(memory.load<d::stat64_>(data).size==0);
  expect(service.call(B_close,{truncated}));
  memory.str(path,"/link");
  expect(service.call(B_open_dprotected_np,{path,write_flags,4,0,0600}),d::ELOOP_);
  fixture.unchanged();

  // Mode is x5, not the protection class, dpflags or the trailing slot.
  memory.str(path,"relative");
  const uint64_t relative = descriptor(service.call(B_openat_dprotected_np,
      {high|dir,path,high|exclusive|d::O_CLOEXEC_,4,1,high|0640,0777}));
  expect(service.call(B_fcntl,{relative,1}),0,1);
  expect(service.call(B_fstat64,{relative,data}));
  assert(memory.load<d::stat64_>(data).mode==0100640);
  memory.str(data,"new");
  expect(service.call(B_write,{relative,data,3}),0,3);
  service.core.close_on_exec();
  expect(service.call(B_read,{relative,data,1}),d::EBADF_);
  memory.str(path,"/folder/relative");
  const uint64_t check = descriptor(service.call(B_open,{path,d::O_RDONLY_}));
  memory.fill(data,3,0);
  expect(service.call(B_read,{check,data,3}),0,3);
  assert(memory.matches(data,"new"));
  expect(service.call(B_close,{check}));
  expect(service.call(B_close,{dir}));
}

void constrained_opens() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory);
  std::string error;
  const int root = fixture.root.get();
  assert(service.core.init(root,123,error));
  assert(::mkdirat(root,"dir",0700)==0);
  assert(::mkdirat(root,"dir/sub",0700)==0);
  assert(::linkat(root,"sample",root,"dir/file",0)==0);
  assert(::symlinkat("../sample",root,"dir/escape")==0);
  assert(::symlinkat("/dir/file",root,"dir/absolute")==0);
  assert(::symlinkat("file",root,"dir/local")==0);
  constexpr uint64_t path = Base, out = Base+Block;
  constexpr uint32_t unique = 0x2000, beneath = 0x1000;
  constexpr int not_capable = 107;
  memory.str(path,"/dir");
  expect(service.call(B_open,{path,beneath}),not_capable);
  const uint64_t dir = descriptor(service.call(B_open,{path,0x102100}));
  expect(service.call(B_fcntl,{dir,3}),0,d::O_RDONLY_);
  memory.str(path,"file");
  expect(service.call(B_openat,{dir,path,unique}),not_capable);
  expect(service.call(B_openat,{300,path,beneath}),d::EBADF_);
  memory.str(path,"sub/../local");
  const uint64_t file = descriptor(service.call(B_openat,{dir,path,beneath}));
  expect(service.call(B_read,{file,out,6}),0,6);
  assert(memory.matches(out,"abcdef"));
  expect(service.call(B_close,{file}));
  expect(service.call(B_openat,{dir,path,beneath|d::O_NOFOLLOW_ANY_}),d::ELOOP_);
  assert(service.core.enable_writable_root(error));
  for (const char* name : {"../sample", "escape", "absolute", "/sample"}) {
    memory.str(path,name);
    expect(service.call(B_openat,{dir,path,beneath}),not_capable);
    expect(service.call(B_openat,{dir,path,beneath|d::O_TRUNC_|d::O_WRONLY_}),not_capable);
  }
  memory.str(path,"file");
  expect(service.call(B_openat,{dir,path,unique|d::O_TRUNC_|d::O_WRONLY_}),not_capable);
  fixture.unchanged();
  memory.str(path,"sub/new");
  const uint64_t created = descriptor(service.call(B_openat_dprotected_np,
      {dir,path,beneath|unique|d::O_CREAT_|d::O_RDWR_,4,0,0600}));
  expect(service.call(B_fcntl,{created,3}),0,d::O_RDWR_);
  expect(service.call(B_close,{created}));
  expect(service.call(B_fchdir,{dir}));
  expect(service.call(B_close,{dir}));
  memory.str(path,"../sample");
  expect(service.call(B_open_nocancel,{path,beneath}),not_capable);
  memory.str(path,"sub/new");
  const uint64_t relative = descriptor(service.call(B_open_nocancel,{path,beneath|unique}));
  expect(service.call(B_close,{relative}));
}

void protected_removal() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory), peer(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(),123,error));
  assert(peer.core.init(fixture.root.get(),124,error));
  constexpr uint64_t path = Base, other = Base+128, out = Base+Block, attr = Base+2*Block;
  constexpr uint64_t cwd = static_cast<uint64_t>(d::AT_FDCWD_);
  constexpr uint32_t nounlink = 0x100000;
  memory.str(path,"/sample");
  const uint64_t ro = descriptor(service.call(B_open,{path,0}));
  expect(service.call(B_fchflags,{ro,nounlink}),d::EROFS_);
  expect(service.call(B_chflags,{path,nounlink}),d::EROFS_);
  expect(service.call(B_fchflags,{500,nounlink}),d::EBADF_);
  expect(service.call(B_close,{ro}));
  assert(service.core.enable_writable_tmp(fixture.scratch.get(),error));
  // An imported descriptor can name the read-only root's real /tmp, not
  // the isolated scratch directory backing the same guest spelling.
  assert(::mkdirat(fixture.root.get(),"tmp",0700)==0);
  const int imported = ::openat(fixture.root.get(),"tmp",O_DIRECTORY|O_CLOEXEC);
  assert(imported>=0);
  const uint64_t raw = descriptor(service.core.vfs_for_exec()->install_file(imported,0));
  expect(service.call(B_fchflags,{raw,nounlink}),d::EROFS_);
  expect(service.call(B_close,{raw}));
  memory.str(path,"/tmp/item");
  const uint64_t tmp = descriptor(service.call(B_open,{path,d::O_RDWR_|d::O_CREAT_,0600}));
  expect(service.call(B_chflags,{path,nounlink}));
  expect(service.call(B_fstat64,{tmp,out}));
  assert(memory.load<d::stat64_>(out).flags==nounlink);
  expect(service.call(B_unlink,{path}),d::EPERM_);
  expect(service.call(B_fchflags,{tmp,0}));
  expect(service.call(B_close,{tmp}));
  expect(service.call(B_unlinkat,{cwd,path,0x20}));

  assert(service.core.enable_writable_root(error));
  memory.str(path,"/T");
  expect(service.call(B_mkdir,{path,0700}));
  const uint64_t parent = descriptor(service.call(B_open,{path,0x40100000}));
  memory.str(path,"com.apple.fskitd");
  expect(service.call(B_mkdirat,{parent,path,0700}));
  const uint64_t dir = descriptor(service.call(B_openat,{parent,path,0x60100000}));
  expect(service.call(B_fchflags,{dir,nounlink}));
  expect(service.call(B_close,{dir}));
  const uint64_t again = descriptor(service.call(B_openat,{parent,path,0x60100000}));
  expect(service.call(B_fstat64,{again,out}));
  assert(memory.load<d::stat64_>(out).flags==nounlink);
  expect(service.call(B_fstatat64,{parent,path,out,0x800}));
  assert(memory.load<d::stat64_>(out).flags==nounlink);
  expect(service.call(B_fstat,{again,out}));
  assert(memory.load<abi::StatInode32>(out).flags==nounlink);
  const b::AttrList request{5,0,0x40000,0,0,0,0};
  memory.put(attr,&request,sizeof request);
  expect(service.call(B_fgetattrlist,{again,attr,out,8,0}));
  assert(memory.load<uint32_t>(out+4)==nounlink);
  expect(service.call(B_fchflags,{again,0x200000}),d::EINVAL_);
  expect(service.call(B_fchflags,{again,2}),d::ENOTSUP_);
  expect(service.call(B_unlinkat,{parent,path,0x880}),d::EPERM_);
  expect(service.call(B_unlinkat,{parent,path,0x28}),d::EINVAL_);
  expect(service.call(B_unlinkat,{parent,UINT64_MAX,0x80|0x40}),d::EINVAL_);
  memory.str(path,"/T/com.apple.fskitd");
  memory.str(other,"/T/replacement");
  expect(peer.call(B_stat64,{path,out}));
  assert(memory.load<d::stat64_>(out).flags==nounlink);
  expect(service.call(B_rmdir,{path}),d::EPERM_);
  expect(service.call(B_rename,{path,other}),d::EPERM_);
  expect(service.call(B_mkdir,{other,0700}));
  expect(service.call(B_rename,{other,path}),d::EPERM_);
  expect(service.call(B_renameatx_np,{cwd,other,cwd,path,2}),d::EPERM_);
  memory.str(other,"idroid.flags");
  expect(service.call(B_removexattr,{path,other,0}),d::EPERM_);
  const uint32_t vault = 0x80;
  memory.put(out,&vault,sizeof vault);
  expect(service.call(B_setattrlist,{path,attr,UINT64_MAX,4,1}),d::EFAULT_);
  expect(service.call(B_setattrlist,{path,attr,out,4,1}));
  expect(service.call(B_fstat64,{again,out}));
  assert(memory.load<d::stat64_>(out).flags==vault);
  expect(service.call(B_chflags,{path,0}));
  expect(service.call(B_fstat64,{again,out}));
  assert(!memory.load<d::stat64_>(out).flags);
  expect(service.call(B_close,{again}));
  assert(::symlinkat("T",fixture.root.get(),"alias")==0);
  memory.str(path,"/alias/com.apple.fskitd");
  expect(service.call(B_unlinkat,{cwd,path,0x880}),d::ELOOP_);
  memory.str(path,"com.apple.fskitd/");
  expect(service.call(B_unlinkat,{parent,path,0x880}));
  memory.str(path,"/alias");
  expect(service.call(B_unlinkat,{cwd,path,0x880}),d::ENOTDIR_);
  expect(service.call(B_unlinkat,{cwd,path,0x800}));  // the link itself, never T
  memory.str(path,"replacement");
  expect(service.call(B_unlinkat,{parent,path,0xa0}));
  expect(service.call(B_close,{parent}));
  fixture.unchanged();
}

void locked_opens() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory);
  std::string error;
  assert(service.core.init(fixture.root.get(),123,error));
  assert(service.core.enable_writable_tmp(fixture.scratch.get(),error));
  assert(service.core.enable_writable_root(error));
  constexpr uint64_t path = Base, data = Base+Block;
  constexpr uint32_t writer = d::O_WRONLY_|d::O_EXLOCK_|d::O_CREAT_;
  constexpr uint32_t attempt = writer|d::O_NONBLOCK_;
  constexpr uint32_t reader = d::O_SHLOCK_|d::O_NONBLOCK_;
  for (const char* name : {"/tmp/preferences.lock", "/preferences.lock"}) {
    memory.str(path,name);
    const uint64_t fd = descriptor(service.call(B_open,{path,writer,0600}));
    memory.str(data,"keep");
    expect(service.call(B_write,{fd,data,4}),0,4);
    expect(service.call(B_open,{path,attempt,0600}),d::EAGAIN_);
    expect(service.call(B_open,{path,reader}),d::EAGAIN_);
    const uint64_t alias = descriptor(service.call(B_dup,{fd}));
    expect(service.call(B_close,{fd}));
    // Failed opens neither truncate the file nor release POSIX record locks
    // belonging to another descriptor for this inode.
    const int host = service.core.vfs_for_exec()->host_fd_of_guest(alias);
    struct flock record{};
    record.l_type = F_WRLCK;
    record.l_whence = SEEK_SET;
    assert(::fcntl(host,F_SETLK,&record)==0);
    expect(service.call(B_open,{path,attempt|d::O_TRUNC_,0600}),d::EAGAIN_);
    assert(::fcntl(host,F_OFD_GETLK,&record)==0 && record.l_type==F_WRLCK);
    expect(service.call(B_close,{alias}));
    const uint64_t next = descriptor(service.call(B_open,{path,attempt,0600}));
    expect(service.call(B_close,{next}));
    const uint64_t first = descriptor(service.call(B_open,{path,reader}));
    const uint64_t second = descriptor(service.call(B_open,{path,reader}));
    expect(service.call(B_open,{path,reader|d::O_EXLOCK_}),d::EAGAIN_);
    memory.fill(data,4,0);
    expect(service.call(B_read,{second,data,4}),0,4);
    assert(memory.matches(data,"keep"));
    expect(service.call(B_close,{first}));
    expect(service.call(B_close,{second}));
    const uint64_t trunc = descriptor(service.call(B_open,{path,attempt|d::O_TRUNC_,0600}));
    expect(service.call(B_fstat64,{trunc,data}));
    assert(memory.load<d::stat64_>(data).size==0);
    expect(service.call(B_close,{trunc}));
  }
  fixture.unchanged();
}
void search_and_access() {
  RootFixture fixture;
  Memory memory;
  Adapter service(memory);
  std::string error;
  const int root = fixture.root.get();
  assert(service.core.init(root,123,error));
  assert(::mkdirat(root,"dir",0700)==0);
  assert(::symlinkat("missing",root,"dangling")==0);
  assert(::symlinkat("dir",root,"alias")==0);
  assert(::symlinkat("../sample",root,"dir/escape")==0);
  assert(::linkat(root,"sample",root,"dir/file",0)==0);
  constexpr uint64_t cwd = static_cast<uint64_t>(d::AT_FDCWD_);
  constexpr uint64_t path = Base, out = Base+Block;
  constexpr uint32_t nofollow = d::AT_SYMLINK_NOFOLLOW_ | d::AT_EACCESS_;
  constexpr uint32_t any = d::AT_SYMLINK_NOFOLLOW_ANY_;
  constexpr uint32_t beneath = 0x2000;
  expect(service.call(B_faccessat,{cwd,UINT64_MAX,F_OK,0x400}),d::EINVAL_);
  memory.str(path,"/sample");
  expect(service.call(B_faccessat,{cwd,path,R_OK,d::AT_EACCESS_}));
  expect(service.call(B_faccessat,{cwd,path,W_OK,nofollow}),d::EROFS_);
  expect(service.call(B_faccessat,{cwd,path,F_OK,beneath}),d::EXDEV_);
  expect(service.call(B_open,{path,d::O_SEARCH_}),d::ENOTDIR_);
  memory.str(path,"/dangling");
  expect(service.call(B_access,{path,F_OK,0,nofollow}),d::ENOENT_);
  expect(service.call(B_faccessat,{cwd,path,F_OK,d::AT_EACCESS_}),d::ENOENT_);
  expect(service.call(B_faccessat,{cwd,path,X_OK,nofollow}));
  expect(service.call(B_faccessat,{cwd,path,F_OK,any}));
  memory.str(path,"/alias/file");
  expect(service.call(B_faccessat,{cwd,path,F_OK,nofollow}));
  expect(service.call(B_faccessat,{cwd,path,F_OK,any}),d::ELOOP_);
  memory.str(path,"/alias/");
  expect(service.call(B_faccessat,{cwd,path,X_OK,nofollow}));
  memory.str(path,"/link/");
  expect(service.call(B_faccessat,{cwd,path,F_OK,nofollow}),d::ENOTDIR_);
  memory.str(path,"/sample/");
  expect(service.call(B_faccessat,{cwd,path,F_OK,any}),d::ENOTDIR_);
  memory.str(path,"/alias");
  expect(service.call(B_open,{path,d::O_SEARCH_|d::O_NOFOLLOW_}),d::ELOOP_);

  memory.str(path,"/dir");
  assert(::fchmodat(root,"dir",0600,0)==0);
  if (::geteuid()!=0) expect(service.call(B_open,{path,d::O_SEARCH_}),d::EACCES_);
  assert(::fchmodat(root,"dir",0100,0)==0);  // search, but not list
  const uint64_t dir = descriptor(service.call(B_open,{path,d::O_SEARCH_|d::O_DIRECTORY_|
      d::O_NOFOLLOW_|d::O_NONBLOCK_|d::O_CLOEXEC_|d::O_CLOFORK_}));
  expect(service.call(B_fstat64,{dir,out}));
  assert(S_ISDIR(memory.load<d::stat64_>(out).mode));
  expect(service.call(B_fcntl,{dir,50,out}));
  assert(memory.matches(out,"/dir") && !memory.at(out+4));
  expect(service.call(B_fcntl,{dir,1}),0,3);
  expect(service.call(B_fcntl,{dir,3}),0,d::O_SEARCH_|d::O_NONBLOCK_);
  expect(service.call(B_read,{dir,out,1}),d::EBADF_);
  expect(service.call(B_write,{dir,out,1}),d::EBADF_);
  expect(service.call(B_getdirentries64,{dir,out,256,0}),d::EBADF_);
  int backing = -1;
  uint64_t size = 0;
  assert(service.core.backing_fd(dir,&backing,&size)==d::EBADF_ && backing==-1);
  expect(service.call(B_fchdir,{dir}));
  memory.str(path,"file");
  expect(service.call(B_access,{path,R_OK}));
  expect(service.call(B_faccessat,{dir,path,F_OK,beneath|0x8000}));  // AT_UNIQUE
  const uint64_t child = descriptor(service.call(B_openat,{dir,path,d::O_RDONLY_}));
  expect(service.call(B_read,{child,out,6}),0,6);
  assert(memory.matches(out,"abcdef"));
  expect(service.call(B_close,{child}));
  memory.str(path,"escape");
  expect(service.call(B_faccessat,{dir,path,F_OK,beneath}),d::EXDEV_);
  expect(service.call(B_faccessat,{dir,path,F_OK,beneath|any}));
  memory.str(path,"../sample");
  expect(service.call(B_faccessat,{dir,path,F_OK,beneath}),d::EXDEV_);
  const uint64_t copy = descriptor(service.call(B_dup,{dir}));
  expect(service.call(B_dup2,{dir,30}),0,30);
  expect(service.call(B_fcntl,{copy,1}));
  expect(service.call(B_fcntl,{copy,4,0}));
  service.core.vfs_for_exec()->close_on_fork();
  expect(service.call(B_fstat64,{dir,out}),d::EBADF_);
  expect(service.call(B_read,{copy,out,1}),d::EBADF_);
  expect(service.call(B_write,{30,out,1}),d::EBADF_);
  expect(service.call(B_fcntl,{30,3}),0,d::O_SEARCH_);
  expect(service.call(B_close,{30}));
  expect(service.call(B_close,{copy}));
  assert(::fchmodat(root,"dir",0700,0)==0);

  assert(service.core.enable_writable_tmp(fixture.scratch.get(),error));
  assert(service.core.enable_writable_root(error));
  for (const char* name : {"/tmp", "/dir"}) {
    memory.str(path,name);
    const uint64_t search = descriptor(service.call(B_open,{path,d::O_SEARCH_|d::O_CLOEXEC_}));
    expect(service.call(B_getdirentries64,{search,out,256,0}),d::EBADF_);
    memory.str(path,"new");
    const uint64_t file = descriptor(service.call(B_openat,{search,path,d::O_CREAT_|d::O_RDWR_,0600}));
    expect(service.call(B_close,{file}));
    service.core.close_on_exec();
    expect(service.call(B_fstat64,{search,out}),d::EBADF_);
  }
  fixture.unchanged();
}
void missing_callbacks() {
  b::GuestService service;
  std::string error;
  assert(service.init(AT_FDCWD,123,error));
  Memory memory;
  b::GuestBsdContext context{memory.view()};
  const uint64_t args[8] = {Base,Base+32,Base+64};
  memory.fill(Base,72,0x43);
  expect(service.dispatch(context,B_thread_selfid,args),d::ENOSYS_);
  expect(service.dispatch(context,B_gettimeofday,args),d::ENOSYS_);
  assert(memory.load<uint64_t>(Base)==0x4343434343434343ULL && memory.load<uint64_t>(Base+64)==0x4343434343434343ULL);
}
int main() {
  persona_pidinfo();
  run_fixture();
  guarded_files();
  guard_changes();
  locked_opens();
  search_and_access();
  missing_callbacks();
  readable_backings();
  protected_opens();
  constrained_opens();
  protected_removal();
  boot_named_objects();
  std::puts("PASS guest BSD service: memory/FD/path, ABI, offsets, time/identity, readonly, isolated tmp and named IPC");
}
