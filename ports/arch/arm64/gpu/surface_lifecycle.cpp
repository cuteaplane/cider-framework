// SPDX-License-Identifier: GPL-3.0-or-later
#include "surface_lifecycle.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <map>
#include <new>
#include <type_traits>
#include <utility>
#include <vector>

namespace cider::unrosetta2::surface {
namespace {
constexpr int perm=1,missing=2,nomem=12,fault=14,busy=16,invalid=22,already=37,
              unsupported=45,stale=70,overflow=84;
bool plus(uint64_t a,uint64_t b,uint64_t& c){if(b>UINT64_MAX-a)return false;c=a+b;return true;}
bool times(uint64_t a,uint64_t b,uint64_t& c){if(a&&b>UINT64_MAX/a)return false;c=a*b;return true;}
bool align(uint64_t n,uint64_t a,uint64_t& out){
  uint64_t delta=(a-(n&(a-1)))&(a-1);return plus(n,delta,out);
}
bool aligned(uint64_t n,uint64_t a){return (n&(a-1))==0;}
bool valid_limits(const Limits& l){
  auto ok=[](uint64_t a){return std::has_single_bit(a)&&a<=uint64_t(1<<20);};
  return ok(l.row_alignment)&&ok(l.plane_alignment)&&ok(l.allocation_alignment)&&
      l.max_dimension&&l.max_dimension<=65535&&l.max_surface_bytes&&l.max_total_bytes&&
      l.max_surface_bytes<=l.max_total_bytes&&l.max_surfaces&&l.max_surfaces<=65536&&
      l.max_references&&l.max_references<=65536;
}
bool valid(const Identity& i){return i.space&&i.object&&i.generation;}
bool empty(const Plane& p){return !p.width&&!p.height&&!p.row_bytes&&!p.offset&&!p.size&&!p.bytes_per_element;}
bool valid_wire(uint64_t ptr,uint64_t size){return ptr&&!(ptr&7)&&size&&size-1<=UINT64_MAX-ptr;}
template<class T> T get(std::span<const std::byte> b,size_t off){
  static_assert(std::is_unsigned_v<T>);
  uint64_t v=0;for(size_t i=0;i<sizeof(T);++i)v|=uint64_t(std::to_integer<uint8_t>(b[off+i]))<<(8*i);
  return static_cast<T>(v);
}
template<class T> void put(std::span<std::byte> b,size_t off,T v){
  static_assert(std::is_unsigned_v<T>);
  for(size_t i=0;i<sizeof(T);++i)b[off+i]=std::byte((v>>(i*8))&0xff);
}
uint32_t new_epoch(){
  static std::atomic<uint32_t> serial{};
  auto s=serial.load(std::memory_order_relaxed);
  while(s!=UINT32_MAX)if(serial.compare_exchange_weak(s,s+1,std::memory_order_relaxed))return s+1;
  return 0;
}
} // namespace

int layout(const Geometry& req,const Limits& l,Geometry& result) noexcept {
  if(!valid_limits(l)||!req.width||!req.height||req.width>l.max_dimension||req.height>l.max_dimension)
    return invalid;
  bool yuv=req.format==nv12_video||req.format==nv12_full;
  if(!yuv&&req.format!=bgra&&req.format!=rgba)return unsupported;
  if(yuv){
    if(req.plane_count!=2)return invalid;
    if((req.width&1)||(req.height&1))return unsupported;
  }else if(req.plane_count>1||!empty(req.planes[1]))return invalid;
  Geometry g=req;
  uint64_t end=0;
  for(unsigned i=0;i<(yuv?2u:1u);++i){
    auto& p=g.planes[i];uint64_t width=req.width,height=req.height;
    uint32_t bpe=4;
    if(yuv){if(i){width/=2;height/=2;bpe=2;}else bpe=1;}
    if((p.width&&p.width!=width)||(p.height&&p.height!=height)||
       (p.bytes_per_element&&p.bytes_per_element!=bpe))return invalid;
    p.width=width;p.height=height;p.bytes_per_element=bpe;
    if(!i&&req.row_bytes){
      if(p.row_bytes&&p.row_bytes!=req.row_bytes)return invalid;
      p.row_bytes=req.row_bytes;
    }
    uint64_t min_row{};
    if(!times(width,bpe,min_row))return invalid;
    uint64_t row_align=std::max<uint64_t>(l.row_alignment,bpe);
    uint64_t plane_align=std::max<uint64_t>(l.plane_alignment,bpe);
    if(!p.row_bytes){if(!align(min_row,row_align,p.row_bytes))return invalid;}
    if(p.row_bytes<min_row||!aligned(p.row_bytes,row_align))return invalid;
    uint64_t min_size{};
    if(!times(p.row_bytes,height,min_size))return invalid;
    if(!p.size)p.size=min_size;
    if(p.size<min_size)return invalid;
    if(p.offset==auto_offset){if(!align(end,plane_align,p.offset))return invalid;}
    if(!aligned(p.offset,plane_align)||p.offset<end)return invalid;
    if(!plus(p.offset,p.size,end))return invalid;
    if(end>l.max_surface_bytes)return nomem;
  }
  g.row_bytes=g.planes[0].row_bytes;
  if(!g.alloc_size){if(!align(end,l.allocation_alignment,g.alloc_size))return invalid;}
  if(g.alloc_size<end||!aligned(g.alloc_size,l.allocation_alignment))return invalid;
  if(g.alloc_size>l.max_surface_bytes)return nomem;
  result=g;return 0;
}
int decode_geometry(std::span<const std::byte> b,Geometry& result) noexcept {
  if(b.size()!=geometry_wire_size||get<uint32_t>(b,0)!=1||get<uint32_t>(b,44))return invalid;
  Geometry g;g.format=get<uint32_t>(b,4);g.width=get<uint64_t>(b,8);g.height=get<uint64_t>(b,16);
  g.row_bytes=get<uint64_t>(b,24);g.alloc_size=get<uint64_t>(b,32);g.plane_count=get<uint32_t>(b,40);
  for(size_t i=0;i<g.planes.size();++i){
    size_t at=48+48*i;auto& p=g.planes[i];
    if(get<uint32_t>(b,at+44))return invalid;
    p.width=get<uint64_t>(b,at);p.height=get<uint64_t>(b,at+8);p.row_bytes=get<uint64_t>(b,at+16);
    p.offset=get<uint64_t>(b,at+24);p.size=get<uint64_t>(b,at+32);p.bytes_per_element=get<uint32_t>(b,at+40);
  }
  result=g;return 0;
}
int encode_geometry(const Geometry& g,std::span<std::byte> b) noexcept {
  if(b.size()!=geometry_wire_size)return invalid;
  std::fill(b.begin(),b.end(),std::byte{});
  put(b,0,uint32_t{1});put(b,4,g.format);put(b,8,g.width);put(b,16,g.height);put(b,24,g.row_bytes);
  put(b,32,g.alloc_size);put(b,40,g.plane_count);
  for(size_t i=0;i<g.planes.size();++i){
    size_t at=48+48*i;const auto& p=g.planes[i];
    put(b,at,p.width);put(b,at+8,p.height);put(b,at+16,p.row_bytes);put(b,at+24,p.offset);
    put(b,at+32,p.size);put(b,at+40,p.bytes_per_element);
  }
  return 0;
}
int encode_status(const Status& s,std::span<std::byte> b) noexcept {
  if(b.size()!=status_wire_size)return invalid;
  std::fill(b.begin(),b.end(),std::byte{});
  put(b,0,uint32_t{1});put(b,4,s.surface.id);put(b,8,s.surface.generation);put(b,16,s.seed);
  put(b,20,s.read_locks);put(b,24,s.write_locks);put(b,28,s.use_count);
  put(b,32,uint32_t((s.dirty?1:0)|(s.presented?2:0)|(valid(s.display)?4:0)));
  put(b,40,s.display.object);put(b,48,s.display.generation);
  return encode_geometry(s.geometry,b.subspan(56));
}
int panel_layout(const PanelMode& m,const Limits& l,PanelGeometry& result) noexcept {
  if(!m.refresh_millihz||m.refresh_millihz>1000000)return invalid;
  if(m.format!=bgra&&m.format!=rgba)return unsupported;
  PanelGeometry p;
  Geometry g;g.format=m.format;g.width=m.width;g.height=m.height;
  if(int e=layout(g,l,p.framebuffer))return e;
  p.width=m.width;p.height=m.height;p.refresh_millihz=m.refresh_millihz;
  const auto& t=m.timing;
  bool timings=t.hfront||t.hsync||t.hback||t.vfront||t.vsync||t.vback;
  if(timings){
    if(!t.hsync||!t.vsync)return invalid;
    p.htotal=m.width+uint64_t(t.hfront)+t.hsync+t.hback;
    p.vtotal=m.height+uint64_t(t.vfront)+t.vsync+t.vback;
    if(p.htotal>65535||p.vtotal>65535)return unsupported;
    uint64_t rate{};
    if(!times(p.htotal,p.vtotal,rate)||!times(rate,m.refresh_millihz,rate)||!plus(rate,500,rate))
      return overflow;
    p.pixel_clock_hz=rate/1000;
    if(m.pixel_clock_hz&&m.pixel_clock_hz!=p.pixel_clock_hz)return invalid;
  }else if(m.pixel_clock_hz)return invalid;
  result=p;return 0;
}

namespace {
struct Record {
  Status s;
  std::map<uint64_t,uint32_t> readers,users;
  uint64_t writer{};
};
struct State {
  std::map<uint32_t,Record> live;
  uint64_t bytes{};
  uint32_t serial{};
  bool closed{};
};
struct Plan {std::vector<Effect> effects;};
} // namespace

struct Registry::Impl {
  Identity owner;Limits lim;Hooks& h;State state;uint32_t epoch;
  int check(const Caller& c,Action op,Handle handle) const {
    if(!valid(owner)||c.process!=owner||!c.thread)return perm;
    return h.authorize(c,op,handle);
  }
  int get(State& s,Handle handle,Record*& r) const {
    if(!handle.id||!handle.generation)return invalid;
    auto it=s.live.find(handle.id);
    if(it==s.live.end())return stale;
    if(it->second.s.surface!=handle)return stale;
    r=&it->second;return 0;
  }
  int check_out(GuestOut out) const {
    if(!out.address&&!out.capacity)return 0;
    if(out.capacity<status_wire_size)return nomem;
    if(!valid_wire(out.address,out.capacity))return fault;
    return h.validate_write(out.address,status_wire_size);
  }
  int check_display(const Caller& c,Action op,const Identity& d) const {
    if(!valid(d)||d.space!=owner.space)return perm;
    return h.authorize_display(c,op,d);
  }
  void effect(Plan& p,Action a,const Caller& c,const Status& before,const Status& after,
              Handle previous={},uint32_t count=1){
    p.effects.push_back({a,c,before,after,previous,count});
  }
  template<class F> Result tx(GuestOut out,F f){
    if(!epoch)return {overflow,{}};
    if(!valid_limits(lim))return {invalid,{}};
    if(state.closed)return {missing,{}};
    try{
      if(int rc=check_out(out))return {rc,{}};
      State s=state;Plan p;Result r=f(s,p);
      if(r.err)return r;
      std::array<std::byte,status_wire_size> bytes{};
      if(out.address){if(int rc=encode_status(r.status,bytes))return {rc,{}};}
      for(const auto& e:p.effects)if(int rc=h.reserve(e)){h.abort();return {rc,{}};}
      if(out.address)if(int rc=h.stage_write(out.address,bytes)){h.abort();return {rc,{}};}
      static_assert(std::is_nothrow_swappable_v<State>);
      std::swap(state,s);h.publish();return r;
    }catch(const std::bad_alloc&){return {nomem,{}};}
  }
  template<class F> Result operation(Action a,Handle handle,GuestOut out,F f){
    return tx(out,[&](State& s,Plan& p)->Result{
      Caller c=h.caller();if(int rc=check(c,a,handle))return {rc,{}};
      Record* r=nullptr;if(int rc=get(s,handle,r))return {rc,{}};
      Status before=r->s;Handle swap{};
      if(int rc=f(s,*r,c,swap))return {rc,{}};
      if(a==Action::release){
        effect(p,a,c,before,{});
        s.bytes-=before.geometry.alloc_size;s.live.erase(handle.id);
        return {};
      }
      if(a!=Action::query)effect(p,a,c,before,r->s,swap);
      return {0,r->s};
    });
  }
  static bool locked(const Record& r){return r.s.read_locks||r.s.write_locks;}
  static uint64_t references(const Record& r){
    return uint64_t(r.s.read_locks)+r.s.write_locks+r.s.use_count;
  }
};
Registry::Registry(Identity owner,Limits lim,Hooks& h):impl_(new Impl{owner,lim,h,{},new_epoch()}){}
Registry::~Registry()=default;

Result Registry::allocate(const Geometry& req,GuestOut out){
  auto& i=*impl_;
  return i.tx(out,[&](State& s,Plan& p)->Result{
    Caller c=i.h.caller();if(int rc=i.check(c,Action::allocate,{}))return {rc,{}};
    Geometry g;if(int rc=layout(req,i.lim,g))return {rc,{}};
    if(s.live.size()>=i.lim.max_surfaces||g.alloc_size>i.lim.max_total_bytes-s.bytes)return {nomem,{}};
    if(s.serial==UINT32_MAX)return {overflow,{}};
    uint32_t id=1;while(s.live.contains(id))++id;
    Record r;r.s.surface={id,uint64_t(i.epoch)<<32|++s.serial};r.s.geometry=g;
    i.effect(p,Action::allocate,c,{},r.s);
    s.bytes+=g.alloc_size;s.live.emplace(id,r);return {0,r.s};
  });
}
Result Registry::allocate_from_guest(uint64_t address,uint64_t size,GuestOut out){
  auto& i=*impl_;Caller c=i.h.caller();
  if(int e=i.check(c,Action::allocate,{}))return {e,{}};
  if(size!=geometry_wire_size)return {invalid,{}};
  if(!valid_wire(address,size))return {fault,{}};
  std::array<std::byte,geometry_wire_size> bytes;
  if(int e=i.h.read(address,bytes))return {e,{}};
  Geometry g;if(int e=decode_geometry(bytes,g))return {e,{}};
  return allocate(g,out);
}
Result Registry::query(Handle h,GuestOut out){
  return impl_->operation(Action::query,h,out,[](State&,Record&,const Caller&,Handle&){return 0;});
}
Result Registry::release(Handle h){
  return impl_->operation(Action::release,h,{},[](State&,Record& r,const Caller&,Handle&){
    return Impl::locked(r)||r.s.use_count||valid(r.s.display)?busy:0;
  });
}
Result Registry::lock(Handle h,Lock mode,GuestOut out){
  if(mode!=Lock::read_only&&mode!=Lock::read_write)return {invalid,{}};
  auto& i=*impl_;
  return i.operation(mode==Lock::read_only?Action::lock_read:Action::lock_write,h,out,
    [&](State&,Record& r,const Caller& c,Handle&){
      if(Impl::references(r)>=i.lim.max_references)return nomem;
      if(mode==Lock::read_only){
        if(r.s.write_locks)return busy;
        ++r.readers[c.thread];++r.s.read_locks;
      }else{
        // No mutation of a surface still acquired by consumers or displayed.
        uint32_t attachment=valid(r.s.display)?1:0;
        if(r.s.read_locks||r.s.presented||r.s.use_count>attachment||
           (r.s.write_locks&&r.writer!=c.thread))return busy;
        r.writer=c.thread;++r.s.write_locks;
      }
      return 0;
    });
}
Result Registry::unlock(Handle h,Lock mode,GuestOut out){
  if(mode!=Lock::read_only&&mode!=Lock::read_write)return {invalid,{}};
  return impl_->operation(mode==Lock::read_only?Action::unlock_read:Action::unlock_write,h,out,
    [&](State&,Record& r,const Caller& c,Handle&){
      if(mode==Lock::read_only){
        auto it=r.readers.find(c.thread);if(it==r.readers.end())return perm;
        if(--it->second==0)r.readers.erase(it);
        --r.s.read_locks;
      }else{
        if(!r.s.write_locks||r.writer!=c.thread)return perm;
        if(--r.s.write_locks==0)r.writer=0;
        r.s.seed=next_seed(r.s.seed);r.s.dirty=true;
      }
      return 0;
    });
}
Result Registry::retain(Handle h,GuestOut out){
  auto& i=*impl_;
  return i.operation(Action::retain,h,out,[&](State&,Record& r,const Caller& c,Handle&){
    if(Impl::references(r)>=i.lim.max_references)return nomem;
    if(r.s.write_locks)return busy;
    ++r.users[c.thread];++r.s.use_count;return 0;
  });
}
Result Registry::release_use(Handle h,GuestOut out){
  return impl_->operation(Action::release_use,h,out,[](State&,Record& r,const Caller& c,Handle&){
    auto it=r.users.find(c.thread);if(it==r.users.end())return perm;
    if(--it->second==0)r.users.erase(it);
    --r.s.use_count;return 0;
  });
}
Result Registry::attach(Handle h,const Identity& display,GuestOut out){
  auto& i=*impl_;
  return i.operation(Action::attach,h,out,[&](State& s,Record& r,const Caller& c,Handle&){
    if(int e=i.check_display(c,Action::attach,display))return e;
    if(valid(r.s.display))return r.s.display==display?already:busy;
    if(Impl::locked(r))return busy;
    if(Impl::references(r)>=i.lim.max_references)return nomem;
    // Only one generation of the same virtual display may be in use; no
    // silently treating a hotplug replacement as the old attachment.
    for(const auto& [id,other]:s.live)
      if(valid(other.s.display)&&other.s.display.object==display.object&&other.s.display!=display)return stale;
    r.s.display=display;++r.s.use_count;return 0;
  });
}
Result Registry::present(Handle h,const Identity& display,GuestOut out){
  auto& i=*impl_;
  return i.operation(Action::present,h,out,[&](State& s,Record& r,const Caller& c,Handle& previous){
    if(int e=i.check_display(c,Action::present,display))return e;
    if(r.s.display!=display)return invalid;
    if(Impl::locked(r))return busy;
    for(auto& [id,other]:s.live){
      if(id==h.id||!other.s.presented||other.s.display!=display)continue;
      if(int e=i.check(c,Action::present,other.s.surface))return e;
      previous=other.s.surface;other.s.presented=false;
    }
    r.s.presented=true;r.s.dirty=false;return 0;
  });
}
Result Registry::detach(Handle h,const Identity& display,GuestOut out){
  auto& i=*impl_;
  return i.operation(Action::detach,h,out,[&](State&,Record& r,const Caller& c,Handle&){
    if(int e=i.check_display(c,Action::detach,display))return e;
    if(r.s.display!=display)return invalid;
    if(Impl::locked(r))return busy;
    r.s.display={};r.s.presented=false;--r.s.use_count;return 0;
  });
}
int Registry::retire_thread(const Caller& c){
  auto& i=*impl_;
  return i.tx({},[&](State& s,Plan& p)->Result{
    if(!valid(c.process)||c.process!=i.owner||!c.thread)return {perm,{}};
    for(auto& [id,r]:s.live){
      if(auto it=r.readers.find(c.thread);it!=r.readers.end()){
        auto before=r.s;auto n=it->second;r.s.read_locks-=n;r.readers.erase(it);
        i.effect(p,Action::unlock_read,c,before,r.s,{},n);
      }
      if(r.writer==c.thread&&r.s.write_locks){
        auto before=r.s;auto n=r.s.write_locks;r.s.write_locks=0;r.writer=0;
        r.s.seed+=n;r.s.dirty=true;
        i.effect(p,Action::unlock_write,c,before,r.s,{},n);
      }
      if(auto it=r.users.find(c.thread);it!=r.users.end()){
        auto before=r.s;auto n=it->second;r.s.use_count-=n;r.users.erase(it);
        i.effect(p,Action::release_use,c,before,r.s,{},n);
      }
    }
    return {};
  }).err;
}
int Registry::retire_display(const Identity& display){
  auto& i=*impl_;
  return i.tx({},[&](State& s,Plan& p)->Result{
    if(!valid(display)||display.space!=i.owner.space)return {perm,{}};
    for(auto& [id,r]:s.live){
      if(r.s.display!=display)continue;
      auto before=r.s;r.s.display={};r.s.presented=false;--r.s.use_count;
      i.effect(p,Action::detach,{i.owner,0},before,r.s);
    }
    return {};
  }).err;
}
int Registry::shutdown(){
  auto& i=*impl_;if(i.state.closed)return 0;
  return i.tx({},[&](State& s,Plan& p)->Result{
    if(!valid(i.owner))return {perm,{}};
    for(auto& [id,r]:s.live){
      // Teardown from trusted owner-lifecycle callback. Not callable using a
      // guest-selected identity; actor.thread=0 denotes forced lifecycle ops.
      for(const auto& [tid,n]:r.readers){
        auto before=r.s;r.s.read_locks-=n;
        i.effect(p,Action::unlock_read,{i.owner,tid},before,r.s,{},n);
      }
      if(r.s.write_locks){
        auto before=r.s;uint32_t n=r.s.write_locks;
        r.s.write_locks=0;r.s.seed+=n;r.s.dirty=true;
        i.effect(p,Action::unlock_write,{i.owner,r.writer},before,r.s,{},n);
      }
      for(const auto& [tid,n]:r.users){
        auto before=r.s;r.s.use_count-=n;
        i.effect(p,Action::release_use,{i.owner,tid},before,r.s,{},n);
      }
      if(valid(r.s.display)){
        auto before=r.s;r.s.display={};r.s.presented=false;--r.s.use_count;
        i.effect(p,Action::detach,{i.owner,0},before,r.s);
      }
      i.effect(p,Action::release,{i.owner,0},r.s,{});
    }
    s.live.clear();s.bytes=0;s.closed=true;return {};
  }).err;
}
size_t Registry::live()const noexcept{return impl_->state.live.size();}
uint64_t Registry::allocated_bytes()const noexcept{return impl_->state.bytes;}
} // namespace cider::unrosetta2::surface
