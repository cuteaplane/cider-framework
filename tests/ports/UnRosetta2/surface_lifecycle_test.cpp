// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone mock-only geometry and ownership tests; no graphics device.
#include "arch/arm64/gpu/surface_lifecycle.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <vector>
using namespace cider::unrosetta2::surface;
namespace {
constexpr Identity OWNER{7,1,2}, DISPLAY{7,221,33}, DISPLAY2{7,222,44};
constexpr uint64_t base=0x1000, in=base+56, out=base+512+56;
constexpr GuestOut output{out,status_wire_size};
constexpr std::byte poison{0xa5};
unsigned checks{};
#define CHECK(x) do{++checks;if(!(x)){std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x);std::abort();}}while(false)
struct Mock final:Hooks{
  Caller me{OWNER,10};
  std::array<std::byte,4096> memory;
  std::array<uint8_t,64> permissions;
  std::vector<Effect> planned,applied;
  std::vector<std::byte> bytes;
  uint64_t dest{};
  std::optional<Action> fail,deny;
  Handle deny_handle{};
  bool display_denied{},fail_write{};
  int read_err{};
  unsigned aborts{},reads{},calls{},display_calls{};
  Mock(){memory.fill(poison);permissions.fill(3);}
  Caller caller()const noexcept override{return me;}
  int authorize(const Caller& c,Action a,Handle h)noexcept override{
    ++calls;CHECK(c==me);
    if(deny==a && (!deny_handle.id||deny_handle==h))return 13;
    return 0;
  }
  int authorize_display(const Caller& c,Action,const Identity& d)noexcept override{
    ++display_calls;CHECK(c==me);
    return display_denied||(d!=DISPLAY&&d!=DISPLAY2)?13:0;
  }
  bool valid(uint64_t ptr,size_t n,unsigned needed) const{
    if(ptr<base||ptr-base>memory.size()||n>memory.size()-(ptr-base))return false;
    for(size_t k=0;k<n;++k)if(!(permissions[(ptr-base+k)/64]&needed))return false;
    return true;
  }
  int read(uint64_t ptr,std::span<std::byte> b)noexcept override{
    ++reads;if(read_err)return read_err;
    if(!valid(ptr,b.size(),1))return 14;
    std::copy_n(memory.begin()+ptrdiff_t(ptr-base),b.size(),b.begin());return 0;
  }
  int validate_write(uint64_t ptr,size_t n)noexcept override{return valid(ptr,n,2)?0:14;}
  int reserve(const Effect& e)noexcept override{
    planned.push_back(e);return fail==e.action?12:0;
  }
  int stage_write(uint64_t ptr,std::span<const std::byte> b)noexcept override{
    if(!valid(ptr,b.size(),2))return 14;
    dest=ptr;bytes.assign(b.begin(),b.end());return fail_write?14:0;
  }
  void publish()noexcept override{
    applied.insert(applied.end(),planned.begin(),planned.end());planned.clear();
    if(dest)std::copy(bytes.begin(),bytes.end(),memory.begin()+ptrdiff_t(dest-base));
    dest=0;bytes.clear();
  }
  void abort()noexcept override{++aborts;planned.clear();dest=0;bytes.clear();}
  void reset_out(){std::fill(memory.begin()+ptrdiff_t(out-base),memory.end(),poison);}
  bool untouched()const{return std::all_of(memory.begin()+ptrdiff_t(out-base),memory.end(),[](auto b){return b==poison;});}
  uint64_t val(size_t offset,size_t size)const{
    uint64_t v=0;for(size_t i=0;i<size;++i)v|=uint64_t(std::to_integer<uint8_t>(memory[out-base+offset+i]))<<(8*i);return v;
  }
};
Geometry packed(uint64_t width=13,uint64_t height=5){Geometry g;g.format=bgra;g.width=width;g.height=height;return g;}
Geometry yuv(uint32_t format=nv12_video){
  Geometry g;g.format=format;g.width=1920;g.height=1080;g.plane_count=2;g.planes[1].offset=auto_offset;return g;
}
constexpr uint64_t align16k(uint64_t n){return (n+16383)&~uint64_t(16383);}
void geometry(){
  Geometry g,r;Limits l;g=packed();CHECK(!layout(g,l,r));
  CHECK(r.plane_count==0&&r.row_bytes==64&&r.alloc_size==16384);
  CHECK(r.planes[0].width==13&&r.planes[0].height==5&&r.planes[0].size==320&&r.planes[0].bytes_per_element==4);
  g.plane_count=1;g.row_bytes=128;g.planes[0].offset=16384;
  CHECK(!layout(g,l,r)&&r.planes[0].size==640&&r.alloc_size==32768&&r.plane_count==1);
  g.format=rgba;CHECK(!layout(g,l,r)&&r.format==rgba);
  for(auto f:{nv12_video,nv12_full}){
    g=yuv(f);CHECK(!layout(g,l,r));
    CHECK(r.plane_count==2&&r.row_bytes==1920&&r.planes[0].size==2073600&&r.planes[0].bytes_per_element==1);
    CHECK(r.planes[1].width==960&&r.planes[1].height==540&&r.planes[1].row_bytes==1920&&r.planes[1].bytes_per_element==2);
    CHECK(r.planes[1].offset==align16k(2073600)&&r.planes[1].size==1036800&&r.alloc_size==align16k(r.planes[1].offset+1036800));
  }
  g=yuv();g.planes[1].offset=0;CHECK(layout(g,l,r)==22);
  g=yuv();g.planes[1].width=959;CHECK(layout(g,l,r)==22);
  g=yuv();g.width=1919;CHECK(layout(g,l,r)==45);
  g=yuv();g.planes[1].offset=1;CHECK(layout(g,l,r)==22);
  g=yuv();g.planes[1].offset=UINT64_MAX-16383;CHECK(layout(g,l,r)==22);
  g=packed(0,1);CHECK(layout(g,l,r)==22);
  g=packed(UINT64_MAX,1);CHECK(layout(g,l,r)==22);
  g=packed(16385,2);CHECK(layout(g,l,r)==22);
  g=packed();g.row_bytes=63;CHECK(layout(g,l,r)==22);
  g.row_bytes=32;CHECK(layout(g,l,r)==22);
  g.row_bytes=UINT64_MAX-63;CHECK(layout(g,l,r)==22);
  g=packed();g.planes[0].size=319;CHECK(layout(g,l,r)==22);
  g=packed();g.alloc_size=512;CHECK(layout(g,l,r)==22);
  g.alloc_size=UINT64_MAX;CHECK(layout(g,l,r)==22);
  g=packed();g.planes[1].size=12;CHECK(layout(g,l,r)==22);
  g=packed();g.format=123;CHECK(layout(g,l,r)==45);
  g=packed();l.max_surface_bytes=8192;CHECK(layout(g,l,r)==12);
  l=Limits{};l.row_alignment=3;CHECK(layout(g,l,r)==22);
  l=Limits{};l.row_alignment=1;g.row_bytes=53;CHECK(layout(g,l,r)==22);
  CHECK(next_seed(UINT32_MAX)==0&&next_seed(9)==10);
}
void wire(){
  Mock m;Registry r(OWNER,{},m);Geometry g=packed(1920,1080);
  CHECK(!encode_geometry(g,std::span{m.memory}.subspan(in-base,geometry_wire_size)));
  auto a=r.allocate_from_guest(in,geometry_wire_size,output);
  CHECK(!a.err&&a.status.geometry.width==1920&&a.status.geometry.row_bytes==7680);
  CHECK(m.val(0,4)==1&&m.val(4,4)==a.status.surface.id&&m.val(8,8)==a.status.surface.generation);
  CHECK(m.val(16,4)==0&&m.val(20,4)==0&&m.val(24,4)==0&&m.val(28,4)==0&&m.val(32,4)==0);
  CHECK(m.val(36,4)==0&&m.val(40,8)==0&&m.val(48,8)==0);
  CHECK(m.val(56,4)==1&&m.val(60,4)==bgra&&m.val(64,8)==1920&&m.val(72,8)==1080&&m.val(80,8)==7680);
  CHECK(m.val(88,8)==align16k(7680*1080)&&m.val(96,4)==0&&m.val(100,4)==0);
  CHECK(m.val(104,8)==1920&&m.val(112,8)==1080&&m.val(120,8)==7680&&m.val(128,8)==0&&m.val(136,8)==7680*1080&&m.val(144,4)==4);
  CHECK(m.memory[out-base+status_wire_size]==poison);
  Geometry decoded;CHECK(!decode_geometry(std::span<const std::byte>{m.memory}.subspan(out-base+56,geometry_wire_size),decoded)&&decoded.width==1920);
  CHECK(r.allocate_from_guest(in,geometry_wire_size-1).err==22);
  CHECK(r.allocate_from_guest(in+1,geometry_wire_size).err==14&&r.allocate_from_guest(0,geometry_wire_size).err==14);
  CHECK(r.allocate_from_guest(UINT64_MAX-7,geometry_wire_size).err==14);
  m.permissions[(in-base+geometry_wire_size-1)/64]=0;
  CHECK(r.allocate_from_guest(in,geometry_wire_size).err==14);m.permissions.fill(3);
  m.read_err=14;CHECK(r.allocate_from_guest(in,geometry_wire_size).err==14);m.read_err=0;
  m.memory[in-base+44]=std::byte{1};CHECK(r.allocate_from_guest(in,geometry_wire_size).err==22&&r.live()==1);
  CHECK(!r.shutdown()&&r.live()==0);
}
void lifetime(){
  Mock m;Registry r(OWNER,{},m);
  auto a=r.allocate(packed());auto b=r.allocate(yuv());
  CHECK(!a.err&&!b.err&&a.status.surface.id!=b.status.surface.id&&r.live()==2);
  auto h=a.status.surface,k=b.status.surface;
  CHECK(r.release({h.id,h.generation+1}).err==70);
  CHECK(!r.lock(h,Lock::read_only).err);CHECK(r.lock(h,Lock::read_only).status.read_locks==2);
  CHECK(r.lock(h,Lock::read_write).err==16&&r.release(h).err==16);
  m.me.thread=20;CHECK(r.lock(h,Lock::read_only).status.read_locks==3);
  CHECK(r.unlock(h,Lock::read_write).err==1&&r.unlock(h,Lock::read_only).status.read_locks==2);
  CHECK(r.unlock(h,Lock::read_only).err==1);m.me.thread=10;
  CHECK(!r.unlock(h,Lock::read_only).err);auto ro=r.unlock(h,Lock::read_only);
  CHECK(!ro.err&&ro.status.read_locks==0&&ro.status.seed==0&&!ro.status.dirty);
  CHECK(!r.lock(h,Lock::read_write).err&&r.lock(h,Lock::read_write).status.write_locks==2);
  m.me.thread=20;CHECK(r.unlock(h,Lock::read_write).err==1&&r.lock(h,Lock::read_write).err==16);
  m.me.thread=10;CHECK(r.unlock(h,Lock::read_write).status.seed==1);
  auto wr=r.unlock(h,Lock::read_write);CHECK(!wr.err&&wr.status.seed==2&&wr.status.dirty);
  CHECK(r.retain(h).status.use_count==1&&r.release(h).err==16&&r.lock(h,Lock::read_write).err==16);
  m.me.thread=20;CHECK(r.release_use(h).err==1);m.me.thread=10;CHECK(!r.release_use(h).err);
  CHECK(!r.attach(h,DISPLAY).err&&r.query(h).status.use_count==1);
  CHECK(r.attach(h,DISPLAY).err==37&&r.attach(h,DISPLAY2).err==16);
  CHECK(!r.attach(k,DISPLAY).err);
  auto present=r.present(h,DISPLAY);CHECK(!present.err&&present.status.presented&&!present.status.dirty&&present.status.seed==2);
  CHECK(r.lock(h,Lock::read_write).err==16&&r.release(h).err==16);
  CHECK(!r.lock(k,Lock::read_write).err&&r.present(k,DISPLAY).err==16);
  CHECK(r.unlock(k,Lock::read_write).status.dirty);
  CHECK(!r.present(k,DISPLAY).err&&r.query(k).status.presented&&!r.query(h).status.presented);
  CHECK(m.applied.back().previous_presented==h); // one atomic swap
  CHECK(!r.detach(h,DISPLAY).err&&r.query(h).status.use_count==0);
  CHECK(!r.release(h).err&&r.release(h).err==70&&r.live()==1);
  auto replacement=r.allocate(packed());CHECK(!replacement.err&&replacement.status.surface.id==h.id&&replacement.status.surface.generation!=h.generation);
  CHECK(r.query(h).err==70&&r.lock(h,Lock::read_only).err==70);
  CHECK(!r.detach(k,DISPLAY).err&&r.release(k).err==0);
  CHECK(!r.shutdown()&&r.allocated_bytes()==0);
  Registry later(OWNER,{},m);auto another=later.allocate(packed());
  CHECK(another.status.surface.id==replacement.status.surface.id&&another.status.surface.generation!=replacement.status.surface.generation);
  CHECK(later.query(replacement.status.surface).err==70&&!later.shutdown());
}
void failures(){
  Mock m;Registry r(OWNER,{},m);
  m.fail=Action::allocate;CHECK(r.allocate(packed(),output).err==12&&r.live()==0&&r.allocated_bytes()==0&&m.untouched());
  m.fail.reset();m.fail_write=true;CHECK(r.allocate(packed(),output).err==14&&r.live()==0&&m.untouched()&&m.aborts==2);
  m.fail_write=false;auto a=r.allocate(packed()), b=r.allocate(packed());auto h=a.status.surface,k=b.status.surface;
  auto total=m.applied.size();m.fail=Action::lock_read;
  CHECK(r.lock(h,Lock::read_only,output).err==12&&r.query(h).status.read_locks==0&&m.untouched()&&m.applied.size()==total);
  m.fail=Action::lock_write;CHECK(r.lock(h,Lock::read_write).err==12&&r.query(h).status.write_locks==0);
  m.fail.reset();CHECK(!r.lock(h,Lock::read_only).err);
  m.fail=Action::unlock_read;CHECK(r.unlock(h,Lock::read_only).err==12&&r.query(h).status.read_locks==1);
  m.fail.reset();CHECK(!r.unlock(h,Lock::read_only).err);
  CHECK(!r.lock(h,Lock::read_write).err);m.fail=Action::unlock_write;
  CHECK(r.unlock(h,Lock::read_write).err==12&&r.query(h).status.seed==0&&r.query(h).status.write_locks==1);
  m.fail.reset();m.fail_write=true;
  CHECK(r.unlock(h,Lock::read_write,output).err==14&&r.query(h).status.seed==0&&m.untouched());
  m.fail_write=false;CHECK(r.unlock(h,Lock::read_write).status.seed==1);
  m.fail=Action::retain;CHECK(r.retain(h).err==12&&r.query(h).status.use_count==0);m.fail.reset();
  CHECK(!r.retain(h).err);m.fail=Action::release_use;CHECK(r.release_use(h).err==12&&r.query(h).status.use_count==1);
  m.fail.reset();CHECK(!r.release_use(h).err);
  m.fail=Action::attach;CHECK(r.attach(h,DISPLAY).err==12&&r.query(h).status.use_count==0);
  m.fail.reset();CHECK(!r.attach(h,DISPLAY).err&&!r.attach(k,DISPLAY).err&&!r.present(h,DISPLAY).err);
  m.fail=Action::present;CHECK(r.present(k,DISPLAY).err==12&&r.query(h).status.presented&&!r.query(k).status.presented);
  m.fail.reset();m.fail_write=true;
  CHECK(r.present(k,DISPLAY,output).err==14&&r.query(h).status.presented&&!r.query(k).status.presented&&m.untouched());
  m.fail_write=false;CHECK(!r.present(k,DISPLAY).err);
  m.fail=Action::detach;CHECK(r.detach(k,DISPLAY).err==12&&r.query(k).status.presented&&r.query(k).status.use_count==1);
  m.fail.reset();CHECK(!r.detach(k,DISPLAY).err);
  m.fail=Action::release;CHECK(r.release(k).err==12&&r.live()==2);
  m.fail.reset();CHECK(!r.release(k).err);
  CHECK(!r.lock(h,Lock::read_only).err&&!r.retain(h).err);
  total=m.applied.size();m.fail=Action::release;
  CHECK(r.shutdown()==12&&r.live()==1&&r.query(h).status.read_locks==1&&r.query(h).status.use_count==2&&m.applied.size()==total);
  m.fail.reset();CHECK(!r.shutdown()&&r.live()==0&&r.allocated_bytes()==0&&m.planned.empty());
}
void auth_and_limits(){
  Mock m;Limits l;l.max_surfaces=2;l.max_total_bytes=32768;l.max_surface_bytes=16384;l.max_references=2;
  Registry r(OWNER,l,m);
  auto h=r.allocate(packed()).status.surface,k=r.allocate(packed()).status.surface;
  CHECK(h.id&&k.id&&r.allocate(packed()).err==12);
  m.me.process.generation++;CHECK(r.query(h).err==1&&r.release(h).err==1&&r.allocate(packed()).err==1);m.me.process=OWNER;
  m.deny=Action::lock_write;CHECK(r.lock(h,Lock::read_write).err==13&&r.query(h).status.write_locks==0);m.deny.reset();
  CHECK(r.attach(h,{8,DISPLAY.object,DISPLAY.generation}).err==1);
  m.display_denied=true;CHECK(r.attach(h,DISPLAY).err==13);m.display_denied=false;
  CHECK(!r.attach(h,DISPLAY).err&&!r.attach(k,DISPLAY).err&&!r.present(h,DISPLAY).err);
  m.deny=Action::present;m.deny_handle=h;
  CHECK(r.present(k,DISPLAY).err==13&&r.query(h).status.presented&&!r.query(k).status.presented);
  m.deny.reset();
  CHECK(r.lock(h,Lock::read_only).status.read_locks==1&&r.lock(h,Lock::read_only).err==12);
  CHECK(r.detach(h,DISPLAY).err==16);CHECK(!r.unlock(h,Lock::read_only).err);
  CHECK(r.query(h).err==0&&!r.shutdown());
}
void retirement(){
  Mock m;Registry r(OWNER,{},m);
  auto a=r.allocate(packed()).status.surface,b=r.allocate(packed()).status.surface;
  CHECK(!r.attach(a,DISPLAY).err&&!r.attach(b,DISPLAY).err);
  CHECK(!r.present(a,DISPLAY).err&&!r.lock(a,Lock::read_only).err&&!r.retain(a).err);
  CHECK(!r.lock(b,Lock::read_write).err);
  m.me.thread=20;
  CHECK(!r.lock(a,Lock::read_only).err);
  Caller deceased{OWNER,10};
  m.fail=Action::release_use;
  CHECK(r.retire_thread(deceased)==12&&r.query(a).status.read_locks==2&&r.query(b).status.write_locks==1);
  m.fail.reset();
  CHECK(r.retire_thread({{8,1,2},10})==1);
  CHECK(!r.retire_thread(deceased)&&r.query(a).status.read_locks==1&&r.query(a).status.use_count==1);
  CHECK(!r.query(b).status.write_locks&&r.query(b).status.seed==1&&r.query(b).status.dirty);
  CHECK(!r.retire_thread(deceased)&&r.query(b).status.seed==1);
  CHECK(!r.retire_display({DISPLAY.space,DISPLAY.object,DISPLAY.generation+1})&&r.query(a).status.presented);
  m.fail=Action::detach;CHECK(r.retire_display(DISPLAY)==12&&r.query(a).status.presented&&r.query(b).status.use_count==1);
  m.fail.reset();CHECK(!r.retire_display(DISPLAY)&&!r.query(a).status.presented&&!r.query(b).status.use_count);
  CHECK(!r.query(a).status.display.object&&r.query(a).status.read_locks==1);
  CHECK(!r.unlock(a,Lock::read_only).err&&!r.release(a).err&&!r.release(b).err&&!r.shutdown());
}
void bad_output_panel(){
  Mock m;Registry r(OWNER,{},m);auto h=r.allocate(packed()).status.surface;
  CHECK(r.query(h,{out,status_wire_size-1}).err==12&&r.query(h,{0,status_wire_size}).err==14);
  CHECK(r.query(h,{UINT64_MAX-7,status_wire_size}).err==14&&r.query(h,{out+1,status_wire_size}).err==14);
  m.permissions[(out-base+status_wire_size-1)/64]=1;
  CHECK(r.lock(h,Lock::read_only,output).err==14&&r.query(h).status.read_locks==0&&m.untouched());
  m.permissions.fill(3);CHECK(!r.query(h,output).err&&m.val(4,4)==h.id);
  CHECK(!r.shutdown());
  PanelMode mode{1920,1080,60000,bgra,{88,44,148,4,5,36},148500000};
  PanelGeometry p;CHECK(!panel_layout(mode,{},p)&&p.htotal==2200&&p.vtotal==1125&&p.pixel_clock_hz==148500000);
  CHECK(p.framebuffer.row_bytes==7680&&p.framebuffer.alloc_size==align16k(7680*1080));
  mode.pixel_clock_hz++;CHECK(panel_layout(mode,{},p)==22);mode.pixel_clock_hz=0;
  mode.timing={};CHECK(!panel_layout(mode,{},p)&&p.pixel_clock_hz==0&&p.htotal==0);
  mode.timing.hfront=1;CHECK(panel_layout(mode,{},p)==22);
  mode.timing={0,UINT32_MAX,0,0,1,0};CHECK(panel_layout(mode,{},p)==45);
  mode.timing={};mode.refresh_millihz=0;CHECK(panel_layout(mode,{},p)==22);
  mode.refresh_millihz=UINT64_MAX;CHECK(panel_layout(mode,{},p)==22);
  mode.refresh_millihz=60000;mode.format=nv12_video;CHECK(panel_layout(mode,{},p)==45);
}
} // namespace
int main(){geometry();wire();lifetime();failures();auth_and_limits();retirement();bad_output_panel();std::printf("surface_lifecycle: %u synthetic assertions passed\n",checks);}
