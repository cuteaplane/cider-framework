// SPDX-License-Identifier: GPL-3.0-or-later
// Pure virtual records and synthetic buffer/stack IDs; never real context.
#include "arch/arm64/threads/workloop_worker_pool.h"
#ifdef DEOWT_TEST_WORKLOOP_POOL_PAIR
#include "arch/arm64/threads/workloop_event_provider.h"
#endif
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <vector>
using namespace cider::unrosetta2::thread::workloop_pool;
namespace wr=cider::unrosetta2::thread::workloop_return;
namespace {
constexpr Identity OWNER{7,1,1},Q{7,101,1},Q2{7,102,1};
constexpr Worker W{OWNER,{7,11,1},101},W2{OWNER,{7,12,1},102};
unsigned checks{};
#define CHECK(x) do{++checks;if(!(x)){std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x);std::abort();}}while(false)
Layout layout(uint64_t n,uint64_t gen=1){
  return {{{7,n*10+1,gen},16384},{{7,n*10+2,gen},256},{{7,n*10+3,gen},256}};
}
Work item(uint64_t n,Identity q=Q,uint32_t count=2){
  return {q,{n,count,0},{{7,100000+n*2,1},uint64_t(count)*event_record_bytes},
          {{7,100001+n*2,1},1024},23};
}
struct Mock:Hooks {
  Worker next=W;Layout next_layout=layout(10);
  std::vector<Effect> staged,applied;
  std::vector<Worker> allocations;
  std::vector<Work> admitted;
  std::optional<Action> fail,deny;
  int allocate_error{};
  bool staged_alloc{},deny_work{};
  unsigned alloc_calls{},aborts{},freed{},activated{},requeued{};
  int authorize(Action a,const Identity& owner,const Worker&,const Identity& q)noexcept override{
    if(owner!=OWNER||(q!=Identity{}&&q.space!=OWNER.space))return 1;
    return deny==a?13:0;
  }
  int authorize_work(const Identity& owner,const Work& w)noexcept override{
    if(owner!=OWNER||deny_work)return 13;
    return std::find(admitted.begin(),admitted.end(),w)==admitted.end()?13:0;
  }
  int reserve_fresh(const Identity& o,const Identity&,Worker& w,Layout& l)noexcept override{
    CHECK(o==OWNER&&!staged_alloc);++alloc_calls;staged_alloc=true;w=next;l=next_layout;return allocate_error;
  }
  int reserve(const Effect& e)noexcept override{staged.push_back(e);return fail==e.action?12:0;}
  void publish()noexcept override{
    for(const auto& e:staged){
      if(e.action==Action::allocate){CHECK(staged_alloc);allocations.push_back(e.after.worker);staged_alloc=false;}
      if(e.action==Action::release_layout){
        auto it=std::find(allocations.begin(),allocations.end(),e.before.worker);CHECK(it!=allocations.end());
        allocations.erase(it);++freed;
      }
      if(e.action==Action::activate)++activated;
      if(e.action==Action::requeue_batch){CHECK(e.before.context.work.batch.count>0);++requeued;}
    }
    applied.insert(applied.end(),staged.begin(),staged.end());staged.clear();
    CHECK(!staged_alloc);
  }
  void abort()noexcept override{++aborts;staged_alloc=false;staged.clear();}
  Work grant(uint64_t n,Identity q=Q,uint32_t c=2){auto w=item(n,q,c);admitted.push_back(w);return w;}
  Record get(Pool& p,const Worker& w){Record r;CHECK(!p.query(w,r));return r;}
};
Record commit(Pool& p,const Reservation& r){CHECK(!r.err&&r.transaction&&!p.publish(r.transaction));return r.record;}
Record acquire(Pool& p,Mock& m,uint64_t n){return commit(p,p.reserve_acquire(m.grant(n)));}
Record activate(Pool& p,const Record& r){return commit(p,p.reserve_activate(r.worker,r.context.dispatch_ticket));}
void park(Pool& p,const Worker& w){commit(p,p.reserve_begin_return(w));commit(p,p.reserve_park(w));}
void retire(Pool& p,const Worker& w){commit(p,p.reserve_retire(w));commit(p,p.reserve_finish_retirement(w));}
void lifetimes(){
  Mock h;Limits l;l.workers=2;Pool p(OWNER,l,h);
  auto a=acquire(p,h,1);
  CHECK(a.worker==W&&!a.started&&!a.context.reuse&&a.phase==Phase::ready&&a.layout==layout(10)&&a.context.event_bytes==144);
  CHECK(p.status().live==1&&p.status().ready==1&&p.status().layout_bytes==16896);
  CHECK(p.reserve_activate(W,a.context.dispatch_ticket+1).err==70);
  auto running=activate(p,a);CHECK(running.started&&running.phase==Phase::running);
  CHECK(p.reserve_park(W).err==16&&p.reserve_restart(W,h.grant(2)).err==16);
  park(p,W);CHECK(p.status().parked==1&&h.get(p,W).layout==a.layout&&h.freed==0);
  commit(p,p.reserve_suspend_count(W,1));h.next=W2;h.next_layout=layout(11);
  auto b=acquire(p,h,3);CHECK(b.worker==W2&&!b.context.reuse&&h.alloc_calls==2);
  activate(p,b);park(p,W2);commit(p,p.reserve_suspend_count(W,0));
  auto reused=acquire(p,h,4);
  CHECK(reused.worker==W2&&reused.started&&reused.context.reuse&&reused.context.dispatch_ticket!=b.context.dispatch_ticket&&reused.layout==b.layout);
  CHECK(reused.context.work.event_list!=b.context.work.event_list&&reused.context.work.batch.id==4);
  activate(p,reused);auto another=acquire(p,h,5);CHECK(another.worker==W&&another.context.reuse&&another.layout==a.layout);
  activate(p,another);CHECK(p.reserve_acquire(h.grant(6)).err==28&&h.alloc_calls==2);
  commit(p,p.reserve_begin_return(W));auto rr=commit(p,p.reserve_restart(W,h.grant(7)));
  CHECK(rr.worker==W&&rr.context.reuse&&rr.context.work.batch.id==7&&rr.layout==a.layout);
  CHECK(p.reserve_activate(W,another.context.dispatch_ticket).err==70);
  activate(p,rr);park(p,W);park(p,W2);
  CHECK(p.status().parked==2&&p.status().layout_bytes==2*16896&&h.freed==0);
  CHECK(p.reserve_acquire(h.grant(7)).err==70);
  retire(p,W);CHECK(p.status().live==1&&h.freed==1);
  retire(p,W2);CHECK(p.status().live==0&&p.status().retired==2&&p.status().layout_bytes==0&&h.allocations.empty());
  CHECK(p.reserve_retire(W).err==70);
}
void stale_identity(){
  Mock h;Pool p(OWNER,{},h);
  auto a=acquire(p,h,1);activate(p,a);park(p,W);retire(p,W);
  h.next=W;h.next_layout=layout(20);
  CHECK(p.reserve_acquire(h.grant(2)).err==70&&p.status().live==0&&!h.staged_alloc);
  h.next.thread.generation++;h.next_layout=a.layout;
  CHECK(p.reserve_acquire(h.grant(2)).err==70&&p.status().live==0);
  h.next_layout=layout(10,2);
  auto b=acquire(p,h,2);CHECK(b.worker.port==W.port&&b.worker.thread.generation>W.thread.generation&&!b.context.reuse&&b.layout!=a.layout);
  CHECK(p.reserve_activate(W,b.context.dispatch_ticket).err==70&&p.reserve_activate(b.worker,a.context.dispatch_ticket).err==70);
  CHECK(p.reserve_retire(W).err==70);activate(p,b);park(p,b.worker);
  auto qnew=Q;qnew.generation++;
  CHECK(p.reserve_acquire(h.grant(3,qnew)).err==16);
  retire(p,b.worker);
  h.next=W2;h.next_layout=layout(12);auto c=commit(p,p.reserve_acquire(h.grant(3,qnew)));
  CHECK(c.affinity==qnew&&p.reserve_acquire(h.grant(4,Q)).err==70);
  retire(p,c.worker);
}
void transactions(){
  Mock h;Pool p(OWNER,{},h);auto one=h.grant(1);
  h.allocate_error=12;CHECK(p.reserve_acquire(one).err==12&&!p.status().live&&!h.staged_alloc&&h.aborts==1);
  h.allocate_error=0;
  for(auto a:{Action::allocate,Action::prepare_work}){
    h.fail=a;CHECK(p.reserve_acquire(one).err==12&&p.status().live==0&&h.allocations.empty()&&!h.staged_alloc);
  }
  h.fail.reset();auto r=p.reserve_acquire(one);CHECK(!r.err&&p.status().transaction_active&&p.status().live==0);
  CHECK(p.reserve_acquire(one).err==16&&p.abort(r.transaction+1)==70&&!p.abort(r.transaction)&&p.publish(r.transaction)==70);
  auto w=commit(p,p.reserve_acquire(one));CHECK(p.status().live==1&&h.allocations.size()==1);
  h.deny_work=true;CHECK(p.reserve_activate(W,w.context.dispatch_ticket).err==13);h.deny_work=false;
  h.fail=Action::activate;CHECK(p.reserve_activate(W,w.context.dispatch_ticket).err==12&&p.status().ready==1&&!h.activated);
  h.fail.reset();activate(p,w);
  h.fail=Action::begin_return;CHECK(p.reserve_begin_return(W).err==12&&p.status().running==1);
  h.fail.reset();commit(p,p.reserve_begin_return(W));
  auto two=h.grant(2);h.fail=Action::prepare_work;
  CHECK(p.reserve_restart(W,two).err==12&&p.status().returning==1);
  h.fail.reset();w=commit(p,p.reserve_restart(W,two));
  CHECK(w.context.reuse&&w.context.work==two);activate(p,w);commit(p,p.reserve_begin_return(W));
  h.fail=Action::park;CHECK(p.reserve_park(W).err==12&&p.status().returning==1);
  h.fail.reset();commit(p,p.reserve_park(W));
  h.fail=Action::suspend;CHECK(p.reserve_suspend_count(W,1).err==12&&!h.get(p,W).suspend_count);
  h.fail.reset();commit(p,p.reserve_suspend_count(W,1));commit(p,p.reserve_suspend_count(W,0));
  w=acquire(p,h,3);
  for(auto a:{Action::requeue_batch,Action::retire}){
    h.fail=a;CHECK(p.reserve_retire(W).err==12&&p.status().ready==1&&!h.requeued);
  }
  h.fail.reset();commit(p,p.reserve_retire(W));CHECK(p.status().retiring==1&&h.requeued==1&&h.freed==0);
  CHECK(p.reserve_retire(W).err==37);
  h.fail=Action::release_layout;CHECK(p.reserve_finish_retirement(W).err==12&&p.status().retiring==1&&!h.freed);
  h.fail.reset();commit(p,p.reserve_finish_retirement(W));CHECK(h.freed==1&&h.allocations.empty());
}
void invalid_layout_and_work(){
  Mock h;Limits l;l.workers=1;l.max_layout_bytes=32768;l.max_total_layout_bytes=32768;Pool p(OWNER,l,h);
  auto try_bad=[&](Work w,int expected){h.admitted.push_back(w);CHECK(p.reserve_acquire(w).err==expected&&!p.status().live);};
  auto w=item(1);w.batch.count=0;try_bad(w,22);
  w=item(1);w.batch.error_count=3;try_bad(w,22);
  w=item(1);w.event_list.capacity=143;try_bad(w,22);
  w=item(1);w.data_bytes=1025;try_bad(w,22);
  w=item(1);w.data.token=w.event_list.token;try_bad(w,22);
  w=item(1);w.data.token.space=8;try_bad(w,22);
  w=item(1);w.affinity.space=8;try_bad(w,1);
  CHECK(p.reserve_acquire(item(99)).err==13);
  w=h.grant(1);h.next.process.object++;
  CHECK(p.reserve_acquire(w).err==1);h.next=W;
  h.next_layout=layout(10);h.next_layout.stack_low.capacity=1;CHECK(p.reserve_acquire(w).err==22);
  h.next_layout=layout(10);h.next_layout.stack_low.capacity=UINT64_MAX-16383;CHECK(p.reserve_acquire(w).err==22);
  h.next_layout=layout(10);h.next_layout.pthread.token=h.next_layout.tsb.token;CHECK(p.reserve_acquire(w).err==22);
  h.next_layout=layout(10);h.next_layout.stack_low.token=w.event_list.token;CHECK(p.reserve_acquire(w).err==22);
  h.next_layout=layout(10);auto a=commit(p,p.reserve_acquire(w));
  commit(p,p.reserve_suspend_count(W,1));CHECK(p.reserve_activate(W,a.context.dispatch_ticket).err==16);
  CHECK(p.reserve_suspend_count(W,65536).err==22);
  commit(p,p.reserve_suspend_count(W,0));activate(p,a);
  CHECK(p.reserve_suspend_count(W,0).err==16&&p.reserve_teardown(OWNER).err==16);
  retire(p,W);CHECK(h.freed==1);
}
void alias_bounds(){
  Mock h;Limits l;l.workers=2;l.max_layout_bytes=32768;l.max_total_layout_bytes=32768;
  Pool p(OWNER,l,h);auto a=acquire(p,h,1);activate(p,a);
  Work bad=h.grant(2);bad.event_list.token=a.context.work.event_list.token;h.admitted.push_back(bad);
  CHECK(p.reserve_acquire(bad).err==16&&h.alloc_calls==1);
  h.next=W2;h.next_layout=a.layout;
  CHECK(p.reserve_acquire(h.grant(2)).err==12); // total layout quota checked first
  h.next_layout=layout(12);
  CHECK(p.reserve_acquire(h.grant(2)).err==12&&p.status().layout_bytes==16896&&h.allocations.size()==1);
  retire(p,W);
  auto b=acquire(p,h,2);CHECK(b.worker==W2);retire(p,W2);
  Mock other;Limits roomy;roomy.workers=2;Pool alias(OWNER,roomy,other);
  a=acquire(alias,other,1);activate(alias,a);
  other.next=W2;other.next.port=W.port;other.next_layout=layout(13);
  CHECK(alias.reserve_acquire(other.grant(2)).err==16&&alias.status().live==1&&!other.staged_alloc);
  other.next=W2;other.next_layout=a.layout;
  CHECK(alias.reserve_acquire(other.grant(2)).err==16&&alias.status().live==1&&!other.staged_alloc);
  other.next_layout=layout(13);b=acquire(alias,other,2);retire(alias,b.worker);retire(alias,W);
  Mock cap;Limits bounded;bounded.workers=1;bounded.history=1;Pool history(OWNER,bounded,cap);
  a=acquire(history,cap,1);retire(history,a.worker);cap.next=W2;cap.next_layout=layout(14);
  CHECK(history.reserve_acquire(cap.grant(2)).err==28&&history.status().retired==1);
  commit(history,history.reserve_teardown(OWNER));
  Mock queues;bounded.history=4;bounded.affinities=1;Pool affinities(OWNER,bounded,queues);
  a=acquire(affinities,queues,1);retire(affinities,a.worker);queues.next=W2;queues.next_layout=layout(15);
  CHECK(affinities.reserve_acquire(queues.grant(2,Q2)).err==28&&!affinities.status().live&&!queues.staged_alloc);
  commit(affinities,affinities.reserve_teardown(OWNER));
}
void teardown(){
  Mock h;Pool p(OWNER,{},h);
  auto a=acquire(p,h,1);activate(p,a);park(p,W);
  h.next=W2;h.next_layout=layout(11);
  auto b=commit(p,p.reserve_acquire(h.grant(2,Q2)));
  CHECK(p.status().ready==1&&p.status().parked==1);
  CHECK(b.worker==W2);
  auto bad=OWNER;bad.generation++;CHECK(p.reserve_teardown(bad).err==1);
  h.fail=Action::release_layout;
  CHECK(p.reserve_teardown(OWNER).err==12&&p.status().live==2&&p.status().layout_bytes==33792&&!h.freed&&!h.requeued);
  h.fail.reset();auto r=p.reserve_teardown(OWNER);CHECK(!r.err);
  CHECK(!p.abort(r.transaction)&&p.status().live==2&&!h.freed);
  commit(p,p.reserve_teardown(OWNER));
  CHECK(p.status().closed&&p.status().live==0&&p.status().layout_bytes==0&&p.status().retired==2&&h.freed==2&&h.requeued==1&&h.allocations.empty());
  CHECK(p.reserve_teardown(OWNER).err==70&&p.reserve_finish_retirement(W2).err==70);
}
#ifdef DEOWT_TEST_WORKLOOP_POOL_PAIR
namespace evs=cider::unrosetta2::thread::workloop_events;
constexpr Identity SOURCE{7,200,1};
struct EventPolicy final:evs::Hooks {
  int authorize(evs::Action,const Identity& o,const Identity& q,const Worker& w)noexcept override{
    return o==OWNER&&q==Q&&(!w.port||w==W)?0:1;
  }
  int authorize_event(const evs::Notice& n,const evs::Descriptor& d)noexcept override{
    return n.owner==OWNER&&n.queue==Q&&d.source==SOURCE?0:1;
  }
};
struct Coordinator final:wr::Hooks {
  EventPolicy ep;
  evs::Provider provider{OWNER,Q,{16,4,8},ep};
  Mock ph;
  Pool pool{OWNER,{},ph};
  wr::Binding binding{};
  uint64_t pool_tx{},provider_tx{};
  uint64_t dispatch_ticket{},next_occurrence{};
  std::vector<wr::Effect> effects;
  bool late{},fail_activate{};
  Worker current()const noexcept override{return W;}
  int authorize(wr::Action a,const Worker& w,const Identity& q,const wr::Binding& b)noexcept override{
    if(w!=W||q!=Q)return 1;
    if(a==wr::Action::bind)return binding==wr::Binding{}&&b.loop==Q&&b.servicer_token==8?0:70;
    if(a==wr::Action::prepare_restart||a==wr::Action::admit)return b.loop==Q?0:70;
    if(b!=wr::Binding{}&&b!=binding)return 70;
    return 0;
  }
  int post(){
    ++next_occurrence;std::array<evs::Descriptor,1> a{{{SOURCE,next_occurrence,false}}};
    return provider.post({OWNER,Q,next_occurrence},a);
  }
  Work actual(Batch b){
    // Fixed synthetic ID space unrelated to addresses. The batch was actually
    // reserved by task27; authorize_work accepts only this recorded fixture.
    std::array<evs::Descriptor,4> descriptors{};
    CHECK(!provider.copy_batch(W,Q,b,descriptors));
    Work w{Q,b,{{7,1000+b.count,1},uint64_t(b.count)*event_record_bytes},{},0};
    ph.admitted.push_back(w);return w;
  }
  int collect(const wr::CollectionRequest& req,wr::Collection& out)noexcept override {
    if(req.changes)return 45;
    auto r=provider.reserve_collect({req.worker,req.affinity,req.ticket,req.wake_upper_bound,req.wake_already_acknowledged,4});
    if(r.err)return r.err;
    CHECK(!provider_tx);provider_tx=r.transaction;out.batch=r.batch;out.drained_through=r.drained_through;
    if(out.batch.count)out.binding=req.parked?wr::Binding{Q,8,2}:req.binding;
    if(late){late=false;CHECK(!post());}
    return 0;
  }
  int prepare_pool(Reservation r){
    if(r.err)return r.err;
    CHECK(!pool_tx);pool_tx=r.transaction;return 0;
  }
  int reserve(const wr::Effect& x)noexcept override{
    effects.push_back(x);
    switch(x.action){
      case wr::Action::park:return prepare_pool(pool.reserve_park(W));
      case wr::Action::prepare_restart:{
        auto work=actual(x.after.batch);
        auto r=x.before.phase==wr::Phase::parked?pool.reserve_acquire(work):pool.reserve_restart(W,work);
        if(r.err)return r.err;
        CHECK(r.record.worker==W&&r.record.context.reuse);dispatch_ticket=r.record.context.dispatch_ticket;
        return prepare_pool(r);
      }
      case wr::Action::activate_restart:{
        if(int e=prepare_pool(pool.reserve_activate(W,dispatch_ticket)))return e;
        auto r=provider.reserve_consume(W,Q,x.before.batch);if(r.err)return r.err;
        CHECK(!provider_tx);provider_tx=r.transaction;return fail_activate?12:0;
      }
      case wr::Action::retire:{
        if(int e=prepare_pool(pool.reserve_retire(W)))return e;
        auto r=provider.reserve_retire(W,Q);if(r.err)return r.err;
        CHECK(!provider_tx);provider_tx=r.transaction;return 0;
      }
      case wr::Action::invalidate:return prepare_pool(pool.reserve_finish_retirement(W));
      default:return 0;
    }
  }
  void publish()noexcept override{
    if(provider_tx){CHECK(!provider.publish(provider_tx));provider_tx=0;}
    if(pool_tx){CHECK(!pool.publish(pool_tx));pool_tx=0;}
    for(const auto& x:effects){
      if(x.action==wr::Action::admit||x.action==wr::Action::bind)binding=x.after.binding;
      if(x.action==wr::Action::release_binding)binding={};
    }
    effects.clear();
  }
  void abort()noexcept override{
    if(provider_tx){CHECK(!provider.abort(provider_tx));provider_tx=0;}
    if(pool_tx){CHECK(!pool.abort(pool_tx));pool_tx=0;}
    effects.clear();
  }
  uint64_t notify(wr::Machine& m){
    auto n=provider.offer_notice(W,Q);CHECK(!n.err);
    if(n.sequence){CHECK(!m.notify(W,Q,n.sequence).err);CHECK(!provider.ack_notice(W,Q,n.sequence));}
    return n.sequence;
  }
  uint64_t begin(wr::Machine& m){
    auto r=m.begin_return(0);CHECK(!r.err);
    commit(pool,pool.reserve_begin_return(W));return r.ticket;
  }
};
void paired(){
  Coordinator h;CHECK(!h.provider.attach_worker(W,Q)&&!h.post());
  auto first=h.provider.reserve_collect({W,Q,99,0,0,1});CHECK(!first.err&&first.batch.count==1);
  auto work=h.actual(first.batch);auto got=commit(h.pool,h.pool.reserve_acquire(work));
  CHECK(!h.provider.publish(first.transaction));
  auto c=h.provider.reserve_consume(W,Q,first.batch);CHECK(!c.err);
  auto a=h.pool.reserve_activate(W,got.context.dispatch_ticket);
  CHECK(!a.err&&!h.provider.publish(c.transaction));commit(h.pool,a);
  wr::Machine m(W,Q,h);CHECK(!m.admit(W,{Q,7,1},1).err&&h.notify(m)==1);
  auto t=h.begin(m);h.late=true;
  auto parked=m.finish_return(t);
  CHECK(!parked.err&&parked.phase==wr::Phase::parked&&h.pool.status().parked==1&&h.provider.status().pending==1);
  CHECK(h.ph.get(h.pool,W).layout==got.layout&&h.notify(m)==2);
  auto r=m.poll_parked(W,parked.ticket);CHECK(!r.err&&r.phase==wr::Phase::restart_ready&&h.pool.status().ready==1&&h.provider.status().held==1);
  CHECK(h.ph.get(h.pool,W).worker==W&&h.ph.get(h.pool,W).context.reuse&&h.ph.alloc_calls==1);
  h.fail_activate=true;CHECK(m.activate_restart(W,r.ticket).err==12&&h.pool.status().ready==1&&h.provider.status().held==1&&h.provider.status().delivered==1);
  h.fail_activate=false;CHECK(!m.activate_restart(W,r.ticket).err&&h.pool.status().running==1&&h.provider.status().delivered==2);
  CHECK(!h.post()&&h.notify(m)==3);
  t=h.begin(m);r=m.finish_return(t);
  CHECK(!r.err&&r.phase==wr::Phase::restart_ready&&h.pool.status().ready==1&&h.ph.get(h.pool,W).context.reuse);
  auto retire=m.cancel(W,wr::CancelReason::process_exit);
  CHECK(!retire.err&&h.pool.status().retiring==1&&h.provider.status().pending==1&&!h.provider.status().attached&&h.ph.requeued==1);
  CHECK(!m.finish_retirement(W,retire.ticket).err&&h.pool.status().live==0&&h.ph.freed==1&&h.pool.status().layout_bytes==0&&h.provider.status().delivered==2);
}
#endif
} // namespace
int main(){
  lifetimes();stale_identity();transactions();invalid_layout_and_work();alias_bounds();teardown();
#ifdef DEOWT_TEST_WORKLOOP_POOL_PAIR
  paired();
#endif
  std::printf("workloop_worker_pool: %u synthetic assertions passed\n",checks);
}
