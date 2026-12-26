// SPDX-License-Identifier: GPL-3.0-or-later
#include "workloop_worker_pool.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

namespace cider::unrosetta2::thread::workloop_pool {
namespace {
constexpr int denied=1,missing=3,nomem=12,busy=16,invalid=22,no_space=28,
              already=37,stale=70,overflow=84;
bool valid(const Identity& x){return x.space&&x.object&&x.generation;}
bool owned(const Identity& x,const Identity& owner){return valid(x)&&x.space==owner.space;}
bool valid_worker(const Worker& w,const Identity& owner){
  return w.process==owner&&owned(w.thread,owner)&&w.port;
}
bool same_object(const Identity& a,const Identity& b){
  return valid(a)&&valid(b)&&a.space==b.space&&a.object==b.object;
}
bool plus(uint64_t a,uint64_t b,uint64_t& c){if(b>UINT64_MAX-a)return false;c=a+b;return true;}
bool limits_ok(const Limits& l){
  return l.workers&&l.workers<=max_threads&&l.history>=l.workers&&l.history<=65536&&
      l.affinities&&l.affinities<=65536&&l.max_events&&l.max_events<=65536&&
      l.max_suspend_count&&std::has_single_bit(l.stack_granule)&&l.stack_granule<=1ull<<30&&
      l.max_layout_bytes&&l.max_total_layout_bytes>=l.max_layout_bytes&&l.max_buffer_bytes;
}
auto areas(const Layout& l){return std::array{l.stack_low,l.pthread,l.tsb};}
bool layout_size(const Layout& l,const Identity& owner,const Limits& lim,uint64_t& bytes){
  auto a=areas(l);
  for(size_t i=0;i<a.size();++i){
    if(!owned(a[i].token,owner)||!a[i].capacity)return false;
    for(size_t j=0;j<i;++j)if(same_object(a[i].token,a[j].token))return false;
  }
  if(l.stack_low.capacity%lim.stack_granule)return false;
  return plus(l.stack_low.capacity,l.pthread.capacity,bytes)&&plus(bytes,l.tsb.capacity,bytes)&&bytes<=lim.max_layout_bytes;
}
bool area_conflict(const Layout& l,const Area& a){
  for(const auto& x:areas(l))if(same_object(x.token,a.token))return true;
  return false;
}
bool overlap(const Layout& a,const Layout& b){
  for(const auto& x:areas(a))if(area_conflict(b,x))return true;
  return false;
}
bool stale_layout(const Layout& next,const Layout& old){
  for(const auto& x:areas(next))for(const auto& y:areas(old))
    if(same_object(x.token,y.token)&&x.token.generation<=y.token.generation)return true;
  return false;
}
bool work_ok(const Work& w,const Identity& owner,const Limits& l){
  if(!owned(w.affinity,owner)||!w.batch.id||!w.batch.count||w.batch.count>l.max_events||
     w.batch.error_count>w.batch.count||!owned(w.event_list.token,owner)||
     w.event_list.capacity<uint64_t(w.batch.count)*event_record_bytes||
     w.event_list.capacity>l.max_buffer_bytes||w.data_bytes>w.data.capacity||w.data.capacity>l.max_buffer_bytes)return false;
  if(w.data.capacity)
    return owned(w.data.token,owner)&&!same_object(w.event_list.token,w.data.token);
  return w.data.token==Identity{}&&!w.data_bytes;
}
uint32_t epoch(){
  static std::atomic<uint32_t> next{};
  auto n=next.load(std::memory_order_relaxed);
  while(n!=UINT32_MAX)if(next.compare_exchange_weak(n,n+1,std::memory_order_relaxed))return n+1;
  return 0;
}
struct Tombstone {Worker worker;Layout layout;};
struct Mark {Identity queue;uint64_t batch_id{};};
struct State {
  std::vector<Record> live;
  std::vector<Tombstone> history;
  std::vector<Mark> marks;
  uint64_t bytes{},park_order{},retired{};
  bool closed{};
};
struct Plan {std::vector<Effect> effects;bool external{};};
} // namespace

struct Pool::Impl {
  Identity owner;Limits lim;Hooks& h;State state;std::optional<State> staged;
  uint64_t transaction{};uint32_t prefix{},serial{};
  Impl(Identity o,Limits l,Hooks& hooks):owner(o),lim(l),h(hooks),prefix(epoch()){}
  uint64_t fresh(){return serial==UINT32_MAX?0:(uint64_t(prefix)<<32)|++serial;}
  int ready() const{
    if(!valid(owner)||!limits_ok(lim))return invalid;
    if(!prefix)return overflow;
    return state.closed?stale:0;
  }
  int auth(Action a,const Worker& w,const Identity& q) const{
    return h.authorize(a,owner,w,q);
  }
  int lookup(State& s,const Worker& w,Record*& r)const{
    if(!valid_worker(w,owner))return denied;
    for(auto& x:s.live)if(x.worker==w){r=&x;return 0;}
    return stale;
  }
  int remember_work(State& s,const Work& w){
    for(auto& m:s.marks)if(m.queue==w.affinity){
      if(w.batch.id<=m.batch_id)return stale;
      m.batch_id=w.batch.id;return 0;
    }
    if(s.marks.size()>=lim.affinities)return no_space;
    s.marks.push_back({w.affinity,w.batch.id});return 0;
  }
  int validate_work(const State& s,const Work& w,const Worker* for_worker=nullptr)const{
    if(!owned(w.affinity,owner))return denied;
    if(!work_ok(w,owner,lim))return invalid;
    for(const auto& m:s.marks){
      if(same_object(m.queue,w.affinity)&&m.queue.generation>w.affinity.generation)return stale;
      if(m.queue==w.affinity&&w.batch.id<=m.batch_id)return stale;
    }
    for(const auto& x:s.live)
      if(same_object(x.affinity,w.affinity)&&x.affinity!=w.affinity)return busy;
    if(int rc=h.authorize_work(owner,w))return rc;
    for(const auto& x:s.live){
      // These IDs are separate opaque allocations, not pointer ranges.
      if(area_conflict(x.layout,w.event_list)||area_conflict(x.layout,w.data))return invalid;
      if(for_worker&&x.worker==*for_worker)continue;
      const auto& c=x.context;
      if(c.dispatch_ticket&&(same_object(c.work.event_list.token,w.event_list.token)||
          same_object(c.work.event_list.token,w.data.token)||
          same_object(c.work.data.token,w.event_list.token)||
          same_object(c.work.data.token,w.data.token)))return busy;
    }
    return 0;
  }
  int validate_fresh(const State& s,const Worker& w,const Layout& l,uint64_t& n)const{
    if(!valid_worker(w,owner))return denied;
    if(!layout_size(l,owner,lim,n))return invalid;
    if(n>lim.max_total_layout_bytes-s.bytes)return nomem;
    for(const auto& x:s.live){
      if(same_object(w.thread,x.worker.thread)||w.port==x.worker.port)return busy;
      if(overlap(l,x.layout)||area_conflict(l,x.context.work.event_list)||area_conflict(l,x.context.work.data))return busy;
    }
    for(const auto& x:s.history)
      if((same_object(w.thread,x.worker.thread)&&w.thread.generation<=x.worker.thread.generation)||stale_layout(l,x.layout))return stale;
    return 0;
  }
  void effect(Plan& p,Action a,const Record& before,const Record& after){
    p.effects.push_back({a,before,after});
  }
  int prepare_record(State& s,Plan& p,Record& r,const Work& work){
    if(int rc=auth(Action::prepare_work,r.worker,r.affinity))return rc;
    if(int rc=remember_work(s,work))return rc;
    uint64_t dispatch=fresh();if(!dispatch)return overflow;
    Record before=r;
    r.phase=Phase::ready;r.park_order=0;
    r.context={work,dispatch,uint64_t(work.batch.count)*event_record_bytes,r.started};
    effect(p,Action::prepare_work,before,r);return 0;
  }
  template<class F> Reservation tx(F fn){
    if(int e=ready())return {e};
    if(staged)return {busy};
    Plan p;
    try{
      State next=state;
      Reservation r=fn(next,p);
      if(r.err){if(p.external)h.abort();return r;}
      uint64_t t=fresh();if(!t){if(p.external)h.abort();return {overflow};}
      for(const auto& e:p.effects){
        p.external=true;
        if(int rc=h.reserve(e)){h.abort();return {rc};}
      }
      staged.emplace(std::move(next));transaction=t;r.transaction=t;
      return r;
    }catch(const std::bad_alloc&){if(p.external)h.abort();return {nomem};}
  }
  template<class F> Reservation op(Action a,const Worker& w,F fn){
    return tx([&](State& s,Plan& p)->Reservation{
      Record* r=nullptr;if(int rc=lookup(s,w,r))return {rc};
      if(int rc=auth(a,w,r->affinity))return {rc};
      return fn(s,p,*r);
    });
  }
  void retire_record(Plan& p,Record& r){
    Record before=r;
    if(r.phase==Phase::ready)effect(p,Action::requeue_batch,before,before);
    r.phase=Phase::retiring;r.context={};r.park_order=0;
    effect(p,Action::retire,before,r);
  }
  void release_record(State& s,Plan& p,const Record& r){
    uint64_t n{};
    layout_size(r.layout,owner,lim,n);
    s.bytes-=n;++s.retired;s.history.push_back({r.worker,r.layout});
    effect(p,Action::release_layout,r,{});
  }
};
Pool::Pool(Identity owner,Limits lim,Hooks& h):impl_(new Impl{owner,lim,h}){}
Pool::~Pool()=default;

Reservation Pool::reserve_acquire(const Work& w){
  auto& i=*impl_;
  return i.tx([&](State& s,Plan& p)->Reservation{
    if(!owned(w.affinity,i.owner))return {denied};
    if(int rc=i.auth(Action::acquire,{},w.affinity))return {rc};
    if(int rc=i.validate_work(s,w))return {rc};
    Record* pick=nullptr;
    for(auto& r:s.live){
      if(r.phase==Phase::parked&&!r.suspend_count&&r.affinity==w.affinity&&
         (!pick||r.park_order>pick->park_order))pick=&r;
    }
    if(!pick){
      if(s.live.size()>=i.lim.workers||s.live.size()+s.history.size()>=i.lim.history)return {no_space};
      Worker worker;Layout layout;p.external=true;
      if(int rc=i.h.reserve_fresh(i.owner,w.affinity,worker,layout))return {rc};
      uint64_t n{};if(int rc=i.validate_fresh(s,worker,layout,n))return {rc};
      if(area_conflict(layout,w.event_list)||area_conflict(layout,w.data))return {invalid};
      if(int rc=i.auth(Action::allocate,worker,w.affinity))return {rc};
      Record r;r.worker=worker;r.affinity=w.affinity;r.layout=layout;
      s.bytes+=n;s.live.push_back(r);pick=&s.live.back();
      i.effect(p,Action::allocate,{},r);
    }else if(int rc=i.auth(Action::acquire,pick->worker,pick->affinity))return {rc};
    if(int rc=i.prepare_record(s,p,*pick,w))return {rc};
    return {0,0,*pick};
  });
}
Reservation Pool::reserve_activate(const Worker& w,uint64_t ticket){
  auto& i=*impl_;
  return i.op(Action::activate,w,[&](State&,Plan& p,Record& r)->Reservation{
    if(r.phase!=Phase::ready||!ticket||ticket!=r.context.dispatch_ticket)return {stale};
    if(r.suspend_count)return {busy};
    // Ensure the enclosing event provider still holds this actual batch.
    if(int rc=i.h.authorize_work(i.owner,r.context.work))return {rc};
    Record before=r;r.phase=Phase::running;r.started=true;
    i.effect(p,Action::activate,before,r);return {0,0,r};
  });
}
Reservation Pool::reserve_begin_return(const Worker& w){
  auto& i=*impl_;return i.op(Action::begin_return,w,[&](State&,Plan& p,Record& r)->Reservation{
    if(r.phase!=Phase::running||!r.started)return {busy};
    Record before=r;r.phase=Phase::returning;r.context={};
    i.effect(p,Action::begin_return,before,r);return {0,0,r};
  });
}
Reservation Pool::reserve_restart(const Worker& w,const Work& work){
  auto& i=*impl_;return i.op(Action::restart,w,[&](State& s,Plan& p,Record& r)->Reservation{
    if(r.phase!=Phase::returning||!r.started||r.suspend_count)return {busy};
    if(work.affinity!=r.affinity)return {stale};
    if(int rc=i.validate_work(s,work,&w))return {rc};
    if(int rc=i.prepare_record(s,p,r,work))return {rc};
    return {0,0,r};
  });
}
Reservation Pool::reserve_park(const Worker& w){
  auto& i=*impl_;return i.op(Action::park,w,[&](State& s,Plan& p,Record& r)->Reservation{
    if(r.phase!=Phase::returning||!r.started)return {busy};
    if(s.park_order==UINT64_MAX)return {overflow};
    Record before=r;r.phase=Phase::parked;r.park_order=++s.park_order;r.context={};
    i.effect(p,Action::park,before,r);return {0,0,r};
  });
}
Reservation Pool::reserve_suspend_count(const Worker& w,uint32_t count){
  auto& i=*impl_;return i.op(Action::suspend,w,[&](State&,Plan& p,Record& r)->Reservation{
    if(count>i.lim.max_suspend_count)return {invalid};
    if(r.phase!=Phase::ready&&r.phase!=Phase::parked)return {busy};
    Record before=r;r.suspend_count=count;i.effect(p,Action::suspend,before,r);return {0,0,r};
  });
}
Reservation Pool::reserve_retire(const Worker& w){
  auto& i=*impl_;return i.op(Action::retire,w,[&](State&,Plan& p,Record& r)->Reservation{
    if(r.phase==Phase::retiring)return {already};
    // Hook's authorization is a trusted stopped/lifecycle assertion; it must
    // not approve retirement while the worker can still execute.
    i.retire_record(p,r);return {0,0,r};
  });
}
Reservation Pool::reserve_finish_retirement(const Worker& w){
  auto& i=*impl_;return i.op(Action::release_layout,w,[&](State& s,Plan& p,Record& r)->Reservation{
    if(r.phase!=Phase::retiring)return {busy};
    i.release_record(s,p,r);
    std::erase_if(s.live,[&](const Record& x){return x.worker==w;});
    return {};
  });
}
Reservation Pool::reserve_teardown(const Identity& owner){
  auto& i=*impl_;return i.tx([&](State& s,Plan& p)->Reservation{
    if(owner!=i.owner)return {denied};
    if(int rc=i.auth(Action::teardown,{},{}))return {rc};
    for(auto& r:s.live){
      // No implicit termination of running or returning workers.
      if(r.phase==Phase::running||r.phase==Phase::returning)return {busy};
      if(r.phase!=Phase::retiring){
        if(int rc=i.auth(Action::retire,r.worker,r.affinity))return {rc};
        i.retire_record(p,r);
      }
      if(int rc=i.auth(Action::release_layout,r.worker,r.affinity))return {rc};
      i.release_record(s,p,r);
    }
    s.live.clear();s.closed=true;return {};
  });
}
int Pool::publish(uint64_t t) noexcept{
  auto& i=*impl_;if(!t||!i.staged||i.transaction!=t)return stale;
  static_assert(std::is_nothrow_swappable_v<State>);
  std::swap(i.state,*i.staged);i.staged.reset();i.transaction=0;i.h.publish();return 0;
}
int Pool::abort(uint64_t t) noexcept{
  auto& i=*impl_;if(!t||!i.staged||i.transaction!=t)return stale;
  i.staged.reset();i.transaction=0;i.h.abort();return 0;
}
int Pool::query(const Worker& w,Record& result)const noexcept{
  const auto& i=*impl_;
  if(int e=i.ready())return e;
  if(!valid_worker(w,i.owner))return denied;
  for(const auto& x:i.state.live)if(x.worker==w){
    if(int e=i.auth(Action::query,w,x.affinity))return e;
    result=x;return 0;
  }
  return missing;
}
Status Pool::status()const noexcept{
  const auto& i=*impl_;Status s;
  s.closed=i.state.closed;s.transaction_active=i.staged.has_value();
  s.live=static_cast<uint32_t>(i.state.live.size());s.layout_bytes=i.state.bytes;s.retired=i.state.retired;
  for(const auto& r:i.state.live)switch(r.phase){
    case Phase::ready:++s.ready;break;case Phase::running:++s.running;break;
    case Phase::returning:++s.returning;break;case Phase::parked:++s.parked;break;
    case Phase::retiring:++s.retiring;break;
  }
  return s;
}
} // namespace cider::unrosetta2::thread::workloop_pool
