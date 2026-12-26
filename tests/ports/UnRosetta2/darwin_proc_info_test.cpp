// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone synthetic data only. No host process tables or real OS material.
#include "arch/arm64/machine/darwin_proc_info.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <stdexcept>
#include <type_traits>

using namespace cider::unrosetta2::procinfo;
namespace {
constexpr uint64_t base=0x1000, addr=base+117; // deliberately unaligned across pages
constexpr int32_t pid=123;
constexpr std::byte poison{0xA5};
unsigned checks{};
#define CHECK(expr) do { ++checks; if (!(expr)) { std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#expr); std::abort(); } } while(false)
struct Mock final: Hooks {
  Identity who{7,pid,22}, target{7,pid,22};
  ProcessSnapshot p;
  std::array<std::byte,8192> mem;
  std::array<bool,128> writable;
  unsigned auths{}, snapshots{}, copies{};
  int auth_err{}, snapshot_err{}, copy_err{};
  bool allow_other{}, throw_alloc{};
  Flavor last_flavor{};
  bool last_zombie{};
  Mock() {
    mem.fill(poison); writable.fill(true);
    p.identity=target;
    p.bsd=BsdSnapshot{
      .flags=0x10,.status=2,.exit_status=0xaabbccdd,.ppid=55,
      .uid=501,.gid=20,.ruid=502,.rgid=21,.svuid=503,.svgid=22,
      .comm="0123456789abcdefMORE",.name=std::string(40,'x'),
      .fd_table_slots=32,.pgid=444,.jobc=8,.tty_dev=0xaabb,.tty_pgid=333,.nice=-6,
      .start_sec=0x1122334455667788,.start_usec=999999};
    p.task=TaskSnapshot{
      .virtual_size=0x1234567887654321,.resident_size=65536,.total_user=111,.total_system=222,
      .threads_user=77,.threads_system=66,.policy=1,.faults=2,.pageins=3,.cow_faults=4,
      .messages_sent=5,.messages_received=6,.syscalls_mach=7,.syscalls_unix=8,.context_switches=9,
      .thread_count=3,.running_threads=1,.priority=-7};
    p.fd_table_slots=32;
    p.fds=std::vector<FdSnapshot>{{8,5},{1,1},{4,2}};
    p.threads=std::vector<ThreadSnapshot>{{0x10002000,0x111111111},{0x30004000,0x222222222},{0,0x333333333}};
    VnodeSnapshot v{
      .dev=66,.mode=0x41ed,.nlink=5,.ino=0x1234567812345678,.uid=501,.gid=20,
      .access={1,987654321},.modified={2,20},.changed={-3,30},.birth={4,40},
      .size=4096,.blocks=8,.block_size=16384,.flags=0xc1,.generation=0xc2,.rdev=0xc3,
      .type=2,.fsid0=0x11223344,.fsid1=-8,.path="/Users/mock"};
    p.vnodes=VnodePathsSnapshot{v,v};
    p.vnodes->root->path="/";
    p.executable="/mock/bin/tool";
    p.workqueue=WorkqueueSnapshot{11,5,3,2};
  }
  Identity caller()const noexcept override{return who;}
  int authorize(const Identity& c,int32_t req,Flavor f,bool zombie,Identity& out) override {
    ++auths; CHECK(c==who); CHECK(req==target.pid);
    last_flavor=f; last_zombie=zombie;
    if (auth_err) return auth_err;
    if (!allow_other && c!=target) return 1;
    out=target; return 0;
  }
  int snapshot(const Identity& c,const Identity& t,Flavor f,bool zombie,ProcessSnapshot& out) override {
    ++snapshots; CHECK(c==who&&t==target&&f==last_flavor&&zombie==last_zombie);
    if (snapshot_err) return snapshot_err;
    if (throw_alloc) throw std::bad_alloc{};
    out=p; return 0;
  }
  int copyout_atomic(uint64_t a,std::span<const std::byte> b) noexcept override {
    ++copies;
    if(copy_err) return copy_err;
    if(a<base || a-base>mem.size() || b.size()>mem.size()-(a-base)) return 14;
    for(size_t n=0;n<b.size();++n) if(!writable[(a-base+n)/64]) return 14;
    std::copy(b.begin(),b.end(),mem.begin()+static_cast<ptrdiff_t>(a-base)); return 0;
  }
  Result get(uint32_t f,size_t cap,uint64_t ptr=addr,uint64_t arg=0) {
    return pidinfo(*this,target.pid,f,arg,ptr,cap);
  }
  std::byte byte(size_t off) const {return mem[addr-base+off];}
  uint64_t val(size_t off,size_t n)const {
    uint64_t v=0;
    for(size_t i=0;i<n;++i) v|=uint64_t(std::to_integer<uint8_t>(byte(off+i)))<<(8*i);
    return v;
  }
  bool zero(size_t off,size_t n)const {
    for(size_t k=0;k<n;++k) if(byte(off+k)!=std::byte{}) return false;
    return true;
  }
  bool untouched()const {return std::all_of(mem.begin(),mem.end(),[](auto b){return b==poison;});}
};
void result(Result r,size_t n) {CHECK(r.err==0&&r.v0==n&&r.copied==n);}
void fixed_abi() {
  Mock h;
  result(h.get(bsd_info,bsd_size+16),136);
  CHECK(h.val(0,4)==16 && h.val(4,4)==2 && h.val(8,4)==0xaabbccdd);
  CHECK(h.val(12,4)==pid && h.val(16,4)==55);
  CHECK(h.val(20,4)==501 && h.val(24,4)==20 && h.val(28,4)==502 && h.val(32,4)==21);
  CHECK(h.val(36,4)==503 && h.val(40,4)==22 && h.zero(44,4));
  CHECK(h.byte(48)==std::byte{'0'} && h.byte(62)==std::byte{'e'} && h.zero(63,1));
  CHECK(h.byte(64)==std::byte{'x'} && h.byte(94)==std::byte{'x'} && h.zero(95,1));
  CHECK(h.val(96,4)==32 && h.val(100,4)==444 && h.val(104,4)==8);
  CHECK(h.val(108,4)==0xaabb && h.val(112,4)==333 && h.val(116,4)==uint32_t(-6));
  CHECK(h.val(120,8)==0x1122334455667788 && h.val(128,8)==999999 && h.byte(136)==poison);
  h.mem.fill(poison); result(h.get(task_info,96),96);
  CHECK(h.val(0,8)==0x1234567887654321 && h.val(8,8)==65536);
  CHECK(h.val(16,8)==111 && h.val(24,8)==222 && h.val(32,8)==77 && h.val(40,8)==66);
  for(size_t i=0;i<9;++i) CHECK(h.val(48+i*4,4)==i+1);
  CHECK(h.val(84,4)==3 && h.val(88,4)==1 && h.val(92,4)==uint32_t(-7) && h.byte(96)==poison);
  h.mem.fill(poison); result(h.get(task_all,232),232);
  CHECK(h.val(12,4)==pid && h.val(136,8)==0x1234567887654321 && h.val(220,4)==3);
  CHECK(h.val(228,4)==uint32_t(-7) && h.byte(232)==poison);
  h.mem.fill(poison); result(h.get(workqueue_info,16),16);
  CHECK(h.val(0,4)==11&&h.val(4,4)==5&&h.val(8,4)==3&&h.val(12,4)==2&&h.byte(16)==poison);
}
void lists() {
  Mock h;
  auto size=h.get(list_fds,0,0);
  CHECK(size.err==0&&size.v0==416&&size.copied==0&&h.copies==0&&h.untouched());
  result(h.get(list_fds,19),16);
  CHECK(h.val(0,4)==1 && h.val(4,4)==1 && h.val(8,4)==4 && h.val(12,4)==2 && h.byte(16)==poison);
  result(h.get(list_fds,512),24);
  CHECK(h.val(16,4)==8&&h.val(20,4)==5&&h.byte(24)==poison);
  h.mem.fill(poison); result(h.get(list_threads,23),16);
  CHECK(h.val(0,8)==0x10002000 && h.val(8,8)==0x30004000 && h.byte(16)==poison);
  h.mem.fill(poison); result(h.get(list_thread_ids,31),24);
  CHECK(h.val(0,8)==0x111111111 && h.val(8,8)==0x222222222 && h.val(16,8)==0x333333333&&h.byte(24)==poison);
  h.mem.fill(poison); result(h.get(list_threads,24),24);
  CHECK(h.val(16,8)==0);
  h.mem.fill(poison);
  h.p.fds->clear(); h.p.threads->clear();
  result(h.get(list_fds,8),0); result(h.get(list_threads,8),0); CHECK(h.untouched());
  h.p.fds->assign({{32,1}}); CHECK(h.get(list_fds,32).err==22 && h.untouched());
  h.p.fds->assign({{2,1},{2,2}}); CHECK(h.get(list_fds,8).err==22 && h.untouched());
  h.p.fds->assign(max_entries+1,FdSnapshot{}); CHECK(h.get(list_fds,8).err==84 && h.untouched());
  h.p.fd_table_slots=UINT32_MAX; CHECK(h.get(list_fds,0,0).err==84&&h.untouched());
  h.p.threads->assign({{0,1},{4,1}}); CHECK(h.get(list_thread_ids,16).err==22&&h.untouched());
}
void paths() {
  Mock h; result(h.get(vnode_paths,2352),2352);
  CHECK(h.val(0,4)==66&&h.val(4,2)==0x41ed&&h.val(6,2)==5&&h.val(8,8)==0x1234567812345678);
  CHECK(h.val(16,4)==501 && h.val(20,4)==20 && h.val(24,8)==1 && h.val(32,8)==987654321);
  CHECK(h.val(40,8)==2 && h.val(48,8)==20 && h.val(56,8)==uint64_t(-3) && h.val(64,8)==30);
  CHECK(h.val(72,8)==4 && h.val(80,8)==40 && h.val(88,8)==4096 && h.val(96,8)==8);
  CHECK(h.val(104,4)==16384 && h.val(108,4)==0xc1 && h.val(112,4)==0xc2 && h.val(116,4)==0xc3);
  CHECK(h.zero(120,16)&&h.val(136,4)==2&&h.zero(140,4)&&h.val(144,4)==0x11223344&&h.val(148,4)==uint32_t(-8));
  CHECK(h.byte(152)==std::byte{'/'} && h.byte(153)==std::byte{'U'} && h.zero(163,1013));
  CHECK(h.val(1176,4)==66&&h.byte(1328)==std::byte{'/'}&&h.zero(1329,1023)&&h.byte(2352)==poison);
  h.p.vnodes->root.reset(); h.mem.fill(poison);
  h.p.vnodes->cwd->path="/"+std::string(1018,'a')+"/foo/bar";
  result(h.get(vnode_paths,2352),2352);
  CHECK(h.byte(152)==std::byte{'/'}&&h.byte(153)==std::byte{'f'}&&h.zero(160,1016)&&h.zero(1176,1176));
  h.mem.fill(poison); h.p.vnodes->cwd->access.nsec=-1;
  CHECK(h.get(vnode_paths,2352).err==22&&h.untouched());
  auto p=h.get(path_info,1024); CHECK(p.err==0 && p.v0==0 && p.copied==1024);
  CHECK(h.byte(0)==std::byte{'/'}&&h.byte(13)==std::byte{'l'}&&h.zero(14,1010)&&h.byte(1024)==poison);
  h.mem.fill(poison); h.p.executable="/"+std::string(1022,'b'); CHECK(!h.get(path_info,1024).err&&h.zero(1023,1));
  h.mem.fill(poison); h.p.executable="/"+std::string(1023,'b'); CHECK(h.get(path_info,1024).err==28&&h.untouched());
  CHECK(!h.get(path_info,4096).err&&h.zero(1024,3072));
  h.mem.fill(poison); h.p.executable=std::string("/foo\0bar",8); CHECK(h.get(path_info,1024).err==22&&h.untouched());
  h.p.executable.reset(); CHECK(h.get(path_info,1024).err==3&&h.untouched());
}
void denials_and_errors() {
  Mock h;
  // All supported flavors fail closed, including normally less privileged PATHINFO.
  for(auto f:{list_fds,task_all,bsd_info,task_info,list_threads,vnode_paths,path_info,workqueue_info,list_thread_ids}) {
    h.auth_err=1;
    CHECK(h.get(f,4096).err==1&&h.snapshots==0&&h.copies==0&&h.untouched());
  }
  h.auth_err=0;
  CHECK(pidinfo(h,-1,bsd_info,0,addr,136).err==22);
  CHECK(pidinfo(h,0,bsd_info,0,addr,136).err==3);
  CHECK(pidinfo(h,0,workqueue_info,0,addr,16).err==22);
  for(auto f:{0u,10u,13u,23u,4096u,UINT32_MAX}) CHECK(h.get(f,4096).err==22);
  CHECK(h.get(task_all,231).err==12 && h.get(list_fds,7).err==12 && h.get(list_thread_ids,7).err==12);
  CHECK(h.get(path_info,1023).err==12 && h.get(path_info,4097).err==84);
  CHECK(h.get(bsd_info,UINT64_MAX).err==84 && h.get(bsd_info,136,UINT64_MAX-4).err==14 && h.get(bsd_info,136,0).err==14);
  CHECK(h.get(list_threads,8,0).err==14 && h.get(path_info,1024,0).err==14 && h.copies==0);
  h.target={8,456,333}; h.allow_other=true;
  CHECK(h.get(bsd_info,136).err==1&&h.snapshots==0);
  h.target={7,456,444}; h.allow_other=false; h.p.identity=h.target;
  CHECK(h.get(bsd_info,136).err==1&&h.snapshots==0);
  h.allow_other=true; h.p.identity.generation++;
  CHECK(h.get(bsd_info,136).err==3&&h.untouched());
  h.p.identity=h.target; h.snapshot_err=45;
  CHECK(h.get(bsd_info,136).err==45&&h.copies==0);
  h.snapshot_err=0; h.throw_alloc=true;
  CHECK(h.get(bsd_info,136).err==12&&h.copies==0);
  h.throw_alloc=false; h.p.zombie=true;
  CHECK(h.get(bsd_info,136).err==3&&h.copies==0&&!h.last_zombie);
  result(h.get(bsd_info,136,addr,1),136); CHECK(h.last_zombie && h.val(12,4)==456);
  h.mem.fill(poison); h.p.zombie=false;
  h.copy_err=14; CHECK(h.get(vnode_paths,2352).err==14&&h.untouched());
  h.copy_err=0; h.writable[12]=false;
  CHECK(h.get(vnode_paths,2352).err==14&&h.untouched()); h.writable[12]=true;
  result(h.get(vnode_paths,2352),2352);
  h.mem.fill(poison); h.p.bsd.reset(); CHECK(h.get(task_all,232).err==45&&h.untouched());
  h.p.task.reset(); CHECK(h.get(task_info,96).err==45&&h.untouched());
  h.p.fds.reset(); CHECK(h.get(list_fds,8).err==45&&h.untouched());
  h.p.vnodes.reset(); CHECK(h.get(vnode_paths,2352).err==45&&h.untouched());
  h.p.workqueue.reset(); CHECK(h.get(workqueue_info,16).err==3&&h.untouched());
  h.who={}; CHECK(h.get(list_fds,0,0).err==1&&h.untouched());
}
}  // namespace
int main() {
  fixed_abi(); lists(); paths(); denials_and_errors();
  std::printf("darwin_proc_info: %u synthetic assertions passed\n",checks);
}
