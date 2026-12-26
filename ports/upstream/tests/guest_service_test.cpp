// SPDX-License-Identifier: GPL-3.0-or-later
// Normal guest BSD service regression over synthetic non-identity memory and
// a guest-scoped temporary root. No backend, real guest or system material.
#include "upstream/bsd/guest_service.h"
#include "upstream/bsd/guest_vfs.h"
#include "upstream/bsd/wall_clock.h"
#include "gen/trap_names.inc"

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
    char path[] = "/tmp/cider-guest-service-XXXXXX";
    const char* dir = ::mkdtemp(path); assert(dir); top = dir;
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
  expect(service.call(B_write,{static_cast<uint64_t>(dup),data,1}),d::EROFS_);
  expect(service.call(B_fcntl,{static_cast<uint64_t>(dup),50,other}));
  assert(memory.matches(other,"/sample") && memory.at(other+7)==0);
  service.core.close_on_exec();
  expect(service.call(B_lseek,{static_cast<uint64_t>(fd),0,SEEK_CUR}),d::EBADF_);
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
  run_fixture();
  missing_callbacks();
  std::puts("PASS guest BSD service: memory/FD/path, ABI, offsets, time/identity, readonly and isolated tmp");
}
