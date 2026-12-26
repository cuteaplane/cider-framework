// SPDX-License-Identifier: GPL-3.0-or-later
// Detached, self-owned synthetic fixtures. No real event source, thread,
// memory address, signal, IPC, credentials, protected material or OS boot.
#include "arch/arm64/threads/event_readiness_scan.h"
#include "arch/arm64/threads/workloop_event_provider.h"
#include "arch/arm64/threads/workloop_return_state.h"
#include "arch/arm64/threads/workloop_worker_pool.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <vector>

namespace sc=cider::unrosetta2::thread::event_scan;
namespace ep=cider::unrosetta2::thread::workloop_events;
namespace wr=cider::unrosetta2::thread::workloop_return;
namespace wp=cider::unrosetta2::thread::workloop_pool;
namespace {
constexpr wr::Identity owner{91,1,1},q1{91,101,1},q2{91,102,1};
constexpr wr::Worker w1{owner,{91,11,1},11},w2{owner,{91,12,1},12},w2r{owner,{91,12,2},12};
unsigned checks{};
#define CHECK(x) do{++checks;if(!(x)){std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x);std::abort();}}while(false)
wr::Identity identity(sc::Identity i){return {i.space,i.object,i.generation};}
sc::Identity note_id(wr::Identity i){return {i.space,i.object,i.generation};}

struct Sample {
  sc::Note note;
  sc::Readiness expected;
  uint64_t occurrence{};
  bool posted{},delivered{};
};
struct LocalSampler final:sc::Provider{
  size_t calls{};
  sc::BatchResult poll(std::span<const sc::Query>,std::span<sc::Reply>)noexcept override{
    ++calls;return {0,45}; // this detached test uses local data only
  }
};
struct Fixture final:ep::Hooks {
  wr::Identity queue;
  wr::Worker worker;
  ep::Provider provider;
  std::vector<Sample> source;
  std::vector<sc::Note> extra;
  LocalSampler sampler;
  size_t accepted{},delivered{};
  uint64_t occurrence{},next_registration{};
  sc::Summary last_scan{};
  Fixture(wr::Identity q,wr::Worker w):queue(q),worker(w),provider(owner,q,{3,2,8},*this){}
  int authorize(ep::Action,const wr::Identity& o,const wr::Identity& q,const wr::Worker& w)noexcept override{
    return o==owner&&q==queue&&(!w.port||w==worker)?0:1;
  }
  Sample* find(uint64_t n){
    for(auto& s:source)if(s.occurrence==n)return &s;
    return nullptr;
  }
  int authorize_event(const ep::Notice& n,const ep::Descriptor& d)noexcept override{
    auto* s=find(d.occurrence);
    return n.owner==owner&&n.queue==queue&&s&&!d.error&&identity(s->note.source)==d.source&&!s->posted?0:13;
  }
  sc::Note make(sc::Filter f){
    uint64_t id=queue.object*100+ ++next_registration;
    sc::Note n;n.registration=note_id({owner.space,id,1});n.source=note_id({owner.space,id+100000,1});n.filter=f;return n;
  }
  void user(int64_t data,uint32_t flags){
    auto n=make(sc::Filter::user);n.user={true,data,flags};
    source.push_back({n,{sc::State::ready,data,flags,false,0},++occurrence});
  }
  void timer(){
    auto n=make(sc::Filter::timer);n.timer={true,100,5};
    // All scans use now=115: exactly four observed expirations in this fixture.
    source.push_back({n,{sc::State::ready,4,0,false,0},++occurrence});
  }
  void io(sc::Filter f,int64_t data,uint32_t flags,bool eof=false){
    auto n=make(f);n.local_io={sc::State::ready,data,flags,eof,0};
    source.push_back({n,n.local_io,++occurrence});
  }
  void inert(){
    auto n=make(sc::Filter::timer);n.timer={true,200,0};extra.push_back(n);
    n=make(sc::Filter::user);n.enabled=false;n.user={true,999,0};extra.push_back(n);
    n=make(sc::Filter::write);n.local_io={};extra.push_back(n);
  }
  void duplicate_first_note(){CHECK(!source.empty());extra.push_back(source.front().note);}
  struct Collector final:sc::Observer{
    Fixture& f;size_t limit;bool cancel_immediately;
    std::vector<ep::Descriptor> ready;
    Collector(Fixture& x,size_t n,bool cancel):f(x),limit(n),cancel_immediately(cancel){ready.reserve(n);}
    bool cancelled()const noexcept override{return cancel_immediately;}
    sc::Flow observe(const sc::Observation& obs)noexcept override{
      if(obs.readiness.state!=sc::State::ready)return sc::Flow::next;
      for(const auto& s:f.source){
        if(s.note.registration!=obs.registration)continue;
        CHECK(s.note.source==obs.source&&s.note.filter==obs.filter&&s.expected==obs.readiness);
        // The fixture is the occurrence authority. Repeated READY samples
        // do not generate new event occurrence IDs.
        if(!s.posted){
          ready.push_back({identity(obs.source),s.occurrence,false});
          if(ready.size()==limit)return sc::Flow::stop;
        }
        return sc::Flow::next;
      }
      CHECK(false);return sc::Flow::cancel;
    }
  };
  int produce(size_t limit=16,bool cancel=false){
    std::vector<sc::Note> notes;
    for(const auto& s:source)notes.push_back(s.note);
    notes.insert(notes.end(),extra.begin(),extra.end());
    Collector observer(*this,limit,cancel);
    last_scan=sc::scan(owner.space,115,notes,sampler,observer);
    CHECK(last_scan.outcome==sc::Outcome::complete||last_scan.outcome==sc::Outcome::stopped||
          last_scan.outcome==sc::Outcome::cancelled);
    CHECK(!last_scan.err&&sampler.calls==0);
    if(last_scan.outcome==sc::Outcome::cancelled||observer.ready.empty())return 0;
    int e=provider.post({owner,queue,provider.status().producer_sequence+1},observer.ready);
    if(e)return e;
    for(auto d:observer.ready){
      auto* s=find(d.occurrence);CHECK(s&&!s->posted);s->posted=true;++accepted;
    }
    return 0;
  }
  void invariant()const{
    const auto s=provider.status();
    CHECK(s.delivered==delivered&&uint64_t(s.pending)+s.held+s.delivered+s.discarded==accepted);
  }
  std::vector<ep::Descriptor> batch(wr::Batch b){
    CHECK(b.count&&b.count<=2&&!b.error_count);
    std::vector<ep::Descriptor> ds(b.count);
    CHECK(!provider.copy_batch(worker,queue,b,ds));
    for(const auto& d:ds){
      auto* s=find(d.occurrence);
      CHECK(s&&s->posted&&!s->delivered&&!d.error&&identity(s->note.source)==d.source);
    }
    if(ds.size()>1)CHECK(ds[0].occurrence<ds[1].occurrence);
    return ds;
  }
  void record_delivery(std::span<const ep::Descriptor> ds){
    for(const auto& d:ds){
      auto* s=find(d.occurrence);CHECK(s&&s->posted&&!s->delivered);s->delivered=true;++delivered;
    }
    invariant();
  }
};

struct PoolPolicy final:wp::Hooks{
  std::array<Fixture*,2> fixtures;
  std::vector<wp::Effect> staged;
  std::vector<wr::Worker> live;
  unsigned allocations{},releases{},requeues{};
  bool reserved{};
  explicit PoolPolicy(Fixture& a,Fixture& b):fixtures{&a,&b}{}
  Fixture* get(wr::Identity queue)const{
    for(auto* f:fixtures)if(f->queue==queue)return f;
    return nullptr;
  }
  int authorize(wp::Action,const wr::Identity& o,const wr::Worker& w,const wr::Identity& q)noexcept override{
    if(o!=owner)return 1;
    if(q==wr::Identity{})return !w.port?0:1;
    auto* f=get(q);return f&&(!w.port||w==f->worker)?0:1;
  }
  int authorize_work(const wr::Identity& o,const wp::Work& work)noexcept override{
    auto* f=get(work.affinity);if(o!=owner||!f||work.batch.count>2)return 1;
    std::array<ep::Descriptor,2> b{};
    return f->provider.copy_batch(f->worker,work.affinity,work.batch,b);
  }
  int reserve_fresh(const wr::Identity& o,const wr::Identity& q,wr::Worker& w,wp::Layout& l)noexcept override{
    auto* f=get(q);if(o!=owner||!f)return 1;
    CHECK(!reserved);reserved=true;w=f->worker;
    uint64_t x=q.object*1000,gen=w.thread.generation;
    l={{{owner.space,x+1,gen},16384},{{owner.space,x+2,gen},256},{{owner.space,x+3,gen},256}};return 0;
  }
  int reserve(const wp::Effect& e)noexcept override{staged.push_back(e);return 0;}
  void publish()noexcept override{
    for(const auto& e:staged){
      if(e.action==wp::Action::allocate){CHECK(reserved);reserved=false;live.push_back(e.after.worker);++allocations;}
      if(e.action==wp::Action::release_layout){
        auto p=std::find(live.begin(),live.end(),e.before.worker);CHECK(p!=live.end());live.erase(p);++releases;
      }
      if(e.action==wp::Action::requeue_batch){CHECK(e.before.context.work.batch.count>0);++requeues;}
    }
    staged.clear();CHECK(!reserved);
  }
  void abort()noexcept override{staged.clear();reserved=false;}
};
wp::Record pool_publish(wp::Pool& p,wp::Reservation r){CHECK(!r.err&&r.transaction&&!p.publish(r.transaction));return r.record;}
wp::Record query(wp::Pool& p,wr::Worker w){wp::Record r;CHECK(!p.query(w,r));return r;}

struct Coordinator final:wr::Hooks {
  Fixture& f;wp::Pool& pool;
  std::unique_ptr<wr::Machine> machine;
  wr::Binding lease{};
  uint64_t ptx{},wtx{},dispatch{},lease_serial{};
  bool late_scan{},fail_activation{},fail_retirement{};
  std::vector<wr::Effect> effects;
  std::vector<ep::Descriptor> delivery;
  Coordinator(Fixture& fixture,wp::Pool& p):f(fixture),pool(p){}
  wr::Worker current()const noexcept override{return f.worker;}
  int authorize(wr::Action a,const wr::Worker& w,const wr::Identity& q,const wr::Binding& b)noexcept override{
    if(w!=f.worker||q!=f.queue)return 1;
    if(a==wr::Action::bind)return lease==wr::Binding{}&&b.loop==q&&b.servicer_token?0:70;
    if(a==wr::Action::prepare_restart||a==wr::Action::admit)return b.loop==q&&b.servicer_token?0:70;
    return b==wr::Binding{}||b==lease?0:70;
  }
  wp::Work work(wr::Batch b){
    (void)f.batch(b); // actual owned descriptor association, not a payload reconstruction
    return {f.queue,b,{{owner.space,900000+f.queue.object,b.id},uint64_t(b.count)*wp::event_record_bytes},{},0};
  }
  int collect(const wr::CollectionRequest& r,wr::Collection& out)noexcept override{
    if(r.changes)return 45;
    auto batch=f.provider.reserve_collect({r.worker,r.affinity,r.ticket,r.wake_upper_bound,r.wake_already_acknowledged,2});
    if(batch.err)return batch.err;
    CHECK(!ptx);ptx=batch.transaction;out.batch=batch.batch;out.drained_through=batch.drained_through;
    if(out.batch.count)out.binding=r.parked?wr::Binding{f.queue,++lease_serial,lease_serial}:r.binding;
    if(late_scan){late_scan=false;CHECK(!f.produce(2));}
    return 0;
  }
  int stage_pool(wp::Reservation r){if(r.err)return r.err;CHECK(!wtx);wtx=r.transaction;return 0;}
  int reserve(const wr::Effect& e)noexcept override{
    effects.push_back(e);
    switch(e.action){
      case wr::Action::park:return stage_pool(pool.reserve_park(f.worker));
      case wr::Action::prepare_restart:{
        auto w=work(e.after.batch);
        auto r=e.before.phase==wr::Phase::parked?pool.reserve_acquire(w):pool.reserve_restart(f.worker,w);
        if(r.err)return r.err;
        CHECK(r.record.worker==f.worker&&r.record.context.reuse);
        dispatch=r.record.context.dispatch_ticket;return stage_pool(r);
      }
      case wr::Action::activate_restart:{
        if(int rc=stage_pool(pool.reserve_activate(f.worker,dispatch)))return rc;
        auto r=f.provider.reserve_consume(f.worker,f.queue,e.before.batch);if(r.err)return r.err;
        CHECK(!ptx);ptx=r.transaction;delivery=f.batch(e.before.batch);
        return fail_activation?12:0;
      }
      case wr::Action::retire:{
        if(int rc=stage_pool(pool.reserve_retire(f.worker)))return rc;
        auto r=f.provider.reserve_retire(f.worker,f.queue);if(r.err)return r.err;
        CHECK(!ptx);ptx=r.transaction;return fail_retirement?12:0;
      }
      case wr::Action::invalidate:return stage_pool(pool.reserve_finish_retirement(f.worker));
      default:return 0;
    }
  }
  void publish()noexcept override{
    if(ptx){CHECK(!f.provider.publish(ptx));ptx=0;}
    if(wtx){CHECK(!pool.publish(wtx));wtx=0;}
    if(!delivery.empty()){f.record_delivery(delivery);delivery.clear();}
    for(const auto& e:effects){
      if(e.action==wr::Action::admit||e.action==wr::Action::bind)lease=e.after.binding;
      if(e.action==wr::Action::release_binding)lease={};
    }
    effects.clear();f.invariant();
  }
  void abort()noexcept override{
    if(ptx){CHECK(!f.provider.abort(ptx));ptx=0;}
    if(wtx){CHECK(!pool.abort(wtx));wtx=0;}
    delivery.clear();effects.clear();f.invariant();
  }
  void admit_initial(){
    CHECK(!lease.servicer_token&&!f.provider.attach_worker(f.worker,f.queue));
    auto r=f.provider.reserve_collect({f.worker,f.queue,1,0,0,1});
    CHECK(!r.err&&r.batch.count==1);
    auto pending=pool.reserve_acquire(work(r.batch));
    CHECK(!pending.err&&pending.record.worker==f.worker&&!pending.record.context.reuse);
    CHECK(!f.provider.publish(r.transaction));auto rec=pool_publish(pool,pending);
    auto activate=pool.reserve_activate(f.worker,rec.context.dispatch_ticket);
    auto consume=f.provider.reserve_consume(f.worker,f.queue,r.batch);
    CHECK(!activate.err&&!consume.err);auto ds=f.batch(r.batch);
    CHECK(!f.provider.publish(consume.transaction));pool_publish(pool,activate);f.record_delivery(ds);
    machine=std::make_unique<wr::Machine>(f.worker,f.queue,*this);
    CHECK(!machine->admit(f.worker,{f.queue,++lease_serial,lease_serial},1).err);
  }
  uint64_t notify(){
    auto n=f.provider.offer_notice(f.worker,f.queue);CHECK(!n.err);
    if(n.sequence){CHECK(!machine->notify(f.worker,f.queue,n.sequence).err);CHECK(!f.provider.ack_notice(f.worker,f.queue,n.sequence));}
    return n.sequence;
  }
  wr::Result finish_return(){
    auto b=machine->begin_return(0);CHECK(!b.err);pool_publish(pool,pool.reserve_begin_return(f.worker));
    return machine->finish_return(b.ticket);
  }
  void retire(){
    auto r=machine->cancel(f.worker,wr::CancelReason::worker_exit);CHECK(!r.err&&r.phase==wr::Phase::retiring);
    CHECK(!machine->finish_retirement(f.worker,r.ticket).err);f.invariant();
  }
};

void run(){
  Fixture a(q1,w1),b(q2,w2);
  PoolPolicy policy(a,b);wp::Limits limits;limits.workers=2;wp::Pool pool(owner,limits,policy);
  Coordinator c(a,pool),d(b,pool);
  a.user(11,1);a.inert();a.duplicate_first_note();b.user(21,2);
  CHECK(!a.produce()&&a.accepted==1&&a.last_scan.skipped==2);
  auto scan0=a.last_scan.scan;CHECK(!a.produce()&&a.accepted==1&&a.last_scan.scan!=scan0);
  CHECK(!b.produce());c.admit_initial();d.admit_initial();
  CHECK(pool.status().running==2&&policy.allocations==2&&pool.status().layout_bytes==33792);
  const auto alayout=query(pool,w1).layout,blayout=query(pool,w2).layout;
  CHECK(c.notify()==1&&d.notify()==1);
  // Both fixtures can park independently. Q1 has genuine readiness emitted
  // after the provider's empty reservation; Q2 has no new occurrence.
  a.timer();a.io(sc::Filter::read,17,3);c.late_scan=true;
  auto park1=c.finish_return();auto park2=d.finish_return();
  CHECK(!park1.err&&park1.phase==wr::Phase::parked&&!park1.poll_queued);
  CHECK(!park2.err&&park2.phase==wr::Phase::parked&&pool.status().parked==2);
  CHECK(a.accepted==3&&a.provider.status().pending==2&&a.last_scan.outcome==sc::Outcome::stopped);
  CHECK(a.delivered==1&&b.delivered==1&&query(pool,w1).layout==alayout&&query(pool,w2).layout==blayout);
  auto stable=b.provider.status().latest_wake;
  auto empty=d.machine->poll_parked(w2,park2.ticket);
  CHECK(!empty.err&&empty.phase==wr::Phase::parked&&empty.events==0&&b.provider.status().latest_wake==stable);
  CHECK(c.notify()==2&&!c.notify());
  auto r=c.machine->poll_parked(w1,park1.ticket);
  CHECK(!r.err&&r.phase==wr::Phase::restart_ready&&r.events==2&&pool.status().ready==1&&pool.status().parked==1);
  CHECK(query(pool,w1).context.reuse&&policy.allocations==2&&a.provider.status().held==2);
  // Full capacity includes held occurrences. Two fresh samples can't fit;
  // cancelled scan and failed post both leave occurrence authority untouched.
  a.user(31,4);a.io(sc::Filter::write,32,5,true);
  CHECK(!a.produce(2,true)&&a.last_scan.outcome==sc::Outcome::cancelled&&a.accepted==3);
  CHECK(a.produce(2)==28&&a.accepted==3&&a.provider.status().held==2&&!a.provider.status().pending);
  c.fail_activation=true;
  CHECK(c.machine->activate_restart(w1,r.ticket).err==12&&a.delivered==1&&a.provider.status().held==2&&pool.status().ready==1);
  c.fail_activation=false;
  CHECK(!c.machine->activate_restart(w1,r.ticket).err&&a.delivered==3&&pool.status().running==1);
  CHECK(c.machine->activate_restart(w1,r.ticket).err==70&&a.delivered==3);
  // Observer budget stops at one genuine occurrence; a later scan posts the
  // other. Duplicate notice and repeated scan do not add another occurrence.
  CHECK(!a.produce(1)&&a.last_scan.outcome==sc::Outcome::stopped&&a.accepted==4);
  CHECK(!a.produce(1)&&a.accepted==5&&a.provider.status().pending==2);
  auto s=a.provider.status();
  CHECK(a.provider.post({owner,q1,s.producer_sequence},{})==37);
  const auto& already=a.source.front();
  std::array<ep::Descriptor,1> repeated{{{identity(already.note.source),already.occurrence,false}}};
  CHECK(a.provider.post({owner,q1,s.producer_sequence+1},repeated)==70);
  CHECK(!a.produce()&&a.accepted==5&&a.provider.status().latest_wake==s.latest_wake);
  CHECK(a.last_scan.ready==5); // readiness samples are not five new occurrences
  CHECK(c.notify()==4);
  r=c.finish_return();CHECK(!r.err&&r.phase==wr::Phase::restart_ready&&r.events==2);
  CHECK(query(pool,w1).layout==alayout&&query(pool,w1).context.reuse);
  CHECK(!c.machine->activate_restart(w1,r.ticket).err&&a.delivered==5);
  // Q2's independent notice prepares real fixture occurrences, then failure
  // in cancelling the ready state must conserve the held batch and layout.
  b.timer();b.user(77,8);CHECK(!b.produce()&&b.accepted==3&&d.notify()==2);
  r=d.machine->poll_parked(w2,park2.ticket);CHECK(!r.err&&r.events==2&&b.provider.status().held==2);
  d.fail_retirement=true;
  CHECK(d.machine->cancel(w2,wr::CancelReason::worker_exit).err==12&&b.provider.status().held==2&&query(pool,w2).phase==wp::Phase::ready);
  d.fail_retirement=false;
  auto retiring=d.machine->cancel(w2,wr::CancelReason::worker_exit);
  CHECK(!retiring.err&&retiring.phase==wr::Phase::retiring&&b.provider.status().pending==2&&!b.provider.status().held&&policy.requeues==1);
  CHECK(d.machine->activate_restart(w2,r.ticket).err==70&&b.delivered==1);
  CHECK(!d.machine->finish_retirement(w2,retiring.ticket).err&&pool.status().live==1&&policy.releases==1);
  // New self-owned worker generation, previously requeued occurrences remain
  // in original FIFO and each is consumed exactly once.
  b.worker=w2r;d.admit_initial();
  CHECK(b.delivered==2&&b.provider.status().pending==1&&pool.status().live==2&&policy.allocations==3);
  CHECK(query(pool,w2r).layout!=blayout&&d.notify()==3);
  r=d.finish_return();CHECK(!r.err&&r.events==1&&r.phase==wr::Phase::restart_ready);
  CHECK(!d.machine->activate_restart(w2r,r.ticket).err&&b.delivered==3);
  park1=c.finish_return();park2=d.finish_return();
  CHECK(park1.phase==wr::Phase::parked&&park2.phase==wr::Phase::parked);
  CHECK(!c.machine->poll_parked(w1,park1.ticket).events&&!d.machine->poll_parked(w2r,park2.ticket).events);
  c.retire();d.retire();CHECK(!pool.status().live&&!pool.status().layout_bytes&&policy.allocations==policy.releases&&policy.live.empty());
  pool_publish(pool,pool.reserve_teardown(owner));
  auto close1=a.provider.reserve_teardown(owner,q1),close2=b.provider.reserve_teardown(owner,q2);
  CHECK(!close1.err&&!close2.err&&!a.provider.publish(close1.transaction)&&!b.provider.publish(close2.transaction));
  a.invariant();b.invariant();CHECK(a.accepted==a.delivered&&b.accepted==b.delivered&&!a.provider.status().discarded&&!b.provider.status().discarded);
  CHECK(a.sampler.calls==0&&b.sampler.calls==0&&pool.status().closed);
  std::printf("fixture ledger: accepted=%zu delivered=%zu discarded=0 layouts=%u/%u released\n",a.accepted+b.accepted,a.delivered+b.delivered,policy.releases,policy.allocations);
}
} // namespace
int main(){run();std::printf("synthetic_event_pipeline: %u assertions passed\n",checks);}
