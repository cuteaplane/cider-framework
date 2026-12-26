// SPDX-License-Identifier: GPL-3.0-or-later
// Pure synthetic occurrence IDs, no event payload, real scheduler or OS.
#include "arch/arm64/threads/workloop_event_provider.h"
#include <array>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <vector>
using namespace cider::unrosetta2::thread::workloop_events;
namespace wr=cider::unrosetta2::thread::workloop_return;
namespace {
constexpr Identity OWNER{7,1,2},QUEUE{7,55,6},SOURCE{7,99,3};
constexpr Worker W{OWNER,{7,12,9},0x104}, W2{OWNER,{7,12,10},0x104};
unsigned checks{};
#define CHECK(x) do{++checks;if(!(x)){std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x);std::abort();}}while(false)
struct Policy:Hooks{
  std::optional<Action> deny;
  uint64_t deny_occurrence{};
  Identity expected_queue=QUEUE;
  std::vector<Worker> accepted{W,W2};
  int authorize(Action a,const Identity& owner,const Identity& q,const Worker& w)noexcept override{
    if(owner!=OWNER||q!=expected_queue)return 1;
    if(deny==a)return 13;
    if(w.port){bool found=false;for(auto x:accepted)if(x==w)found=true;if(!found)return 1;}
    return 0;
  }
  int authorize_event(const Notice& n,const Descriptor& d)noexcept override{
    return n.owner!=OWNER||n.queue!=expected_queue||d.source!=SOURCE||d.occurrence==deny_occurrence?13:0;
  }
};
Descriptor e(uint64_t n,bool err=false){return {SOURCE,n,err};}
int post(Provider& p,uint64_t seq,std::initializer_list<Descriptor> d){
  return p.post({OWNER,QUEUE,seq},d);
}
uint64_t announce(Provider& p,const Worker& w=W){
  auto x=p.offer_notice(w,QUEUE);CHECK(!x.err);
  if(x.sequence)CHECK(!p.ack_notice(w,QUEUE,x.sequence));
  return x.sequence;
}
Reservation reserve(Provider& p,uint64_t max,uint64_t ack,uint32_t n,const Worker& w=W){
  return p.reserve_collect({w,QUEUE,123,max,ack,n});
}
void commit(Provider& p,const Reservation& r){CHECK(!r.err&&r.transaction&&!p.publish(r.transaction));}
void consume(Provider& p,Batch b,const Worker& w=W){commit(p,p.reserve_consume(w,QUEUE,b));}
void independent(){
  Policy policy;Provider p(OWNER,QUEUE,{4,2,8},policy);CHECK(!p.attach_worker(W,QUEUE));
  CHECK(p.attach_worker(W,QUEUE)==37&&p.attach_worker(W2,QUEUE)==16);
  auto z=reserve(p,0,0,1);CHECK(!z.err&&z.batch==Batch{}&&z.drained_through==0&&z.transaction);
  commit(p,z);CHECK(p.publish(z.transaction)==70&&p.abort(z.transaction)==70&&p.status().latest_wake==0&&!p.status().delivered);
  CHECK(!post(p,1,{e(1),e(2,true)}));
  auto first=p.offer_notice(W,QUEUE);CHECK(!first.err&&first.sequence==1);
  CHECK(!post(p,2,{e(3)})&&p.offer_notice(W,QUEUE).sequence==1);
  CHECK(p.ack_notice(W,QUEUE,2)==70&&!p.ack_notice(W,QUEUE,1)&&p.ack_notice(W,QUEUE,1)==37);
  CHECK(announce(p)==2);
  auto r=reserve(p,2,0,1);
  CHECK(!r.err&&r.batch.count==1&&!r.batch.error_count&&!r.drained_through);
  CHECK(reserve(p,2,0,1).err==16&&p.status().pending==3&&p.status().held==0);
  std::array<Descriptor,2> buf{e(999),e(888)};
  CHECK(p.copy_batch(W,QUEUE,r.batch,std::span{buf}.first(0))==12&&buf[0]==e(999));
  CHECK(!p.copy_batch(W,QUEUE,r.batch,buf)&&buf[0]==e(1)&&buf[1]==e(888));
  CHECK(!post(p,3,{e(4)})&&p.status().pending==4&&p.status().latest_wake==3);
  commit(p,r);CHECK(p.status().pending==3&&p.status().held==1&&p.status().drained_through==0);
  CHECK(!p.copy_batch(W,QUEUE,r.batch,buf)&&buf[0]==e(1));
  auto c=p.reserve_consume(W,QUEUE,r.batch);CHECK(!c.err&&p.status().delivered==0);
  CHECK(!p.abort(c.transaction)&&p.publish(c.transaction)==70&&p.status().held==1);
  consume(p,r.batch);CHECK(p.status().delivered==1&&p.status().held==0&&p.reserve_consume(W,QUEUE,r.batch).err==70);
  CHECK(announce(p)==3);
  auto q=reserve(p,3,0,2);
  CHECK(!q.err&&q.batch.count==2&&q.batch.error_count==1&&q.drained_through==2);
  CHECK(!p.copy_batch(W,QUEUE,q.batch,buf)&&buf[0]==e(2,true)&&buf[1]==e(3));
  commit(p,q);consume(p,q.batch);
  auto end=reserve(p,3,2,1);CHECK(!end.err&&end.drained_through==3&&end.batch.count==1);commit(p,end);consume(p,end.batch);
  CHECK(p.status().pending==0&&p.status().held==0&&p.status().delivered==4);
  z=reserve(p,3,3,2);CHECK(!z.err&&!z.batch.id&&!z.batch.count&&z.drained_through==3);commit(p,z);
  CHECK(p.status().latest_wake==3&&p.status().producer_sequence==3&&p.status().delivered==4&&!p.offer_notice(W,QUEUE).sequence);
}
void abort_late_and_requeue(){
  Policy policy;Provider p(OWNER,QUEUE,{3,3,8},policy);CHECK(!p.attach_worker(W,QUEUE));
  CHECK(!post(p,1,{e(1),e(2)})&&announce(p)==1);
  auto a=reserve(p,1,0,1);CHECK(a.batch.count==1&&a.drained_through==0);
  CHECK(!post(p,2,{e(3,true)})&&!p.abort(a.transaction)&&p.publish(a.transaction)==70);
  CHECK(p.status().pending==3&&p.status().held==0&&announce(p)==2);
  a=reserve(p,2,0,3);CHECK(a.batch.count==3&&a.batch.error_count==1&&a.drained_through==2);commit(p,a);
  CHECK(p.status().pending==0&&p.status().held==3&&p.status().delivered==0);
  CHECK(post(p,3,{e(4)})==28&&p.status().producer_sequence==2&&p.status().latest_wake==2);
  auto r=p.reserve_requeue(W,QUEUE,a.batch);CHECK(!r.err);
  CHECK(post(p,3,{e(4)})==28);
  CHECK(!p.abort(r.transaction)&&p.status().held==3&&p.status().latest_wake==2);
  r=p.reserve_requeue(W,QUEUE,a.batch);commit(p,r);
  CHECK(p.status().held==0&&p.status().pending==3&&p.status().latest_wake==3&&p.status().delivered==0);
  CHECK(p.reserve_requeue(W,QUEUE,a.batch).err==70&&p.publish(r.transaction)==70&&announce(p)==3);
  std::array<Descriptor,3> buf{};
  CHECK(!p.copy_pending(OWNER,QUEUE,buf)&&buf[0]==e(1)&&buf[2]==e(3,true));
  auto b=reserve(p,3,2,1);CHECK(!b.err&&b.batch.count==1&&b.drained_through==2);commit(p,b);consume(p,b.batch);
  CHECK(!post(p,3,{e(4)})&&announce(p)==4);
  auto final=reserve(p,4,2,3);CHECK(!final.err&&final.batch.count==3&&final.drained_through==4);
  CHECK(!p.copy_batch(W,QUEUE,final.batch,buf)&&buf[0]==e(2)&&buf[1]==e(3,true)&&buf[2]==e(4));
  commit(p,final);consume(p,final.batch);
  CHECK(p.status().delivered==4&&post(p,4,{e(1)})==70);
}
void retirement(){
  Policy policy;Provider p(OWNER,QUEUE,{5,3,2},policy);CHECK(!p.attach_worker(W,QUEUE));
  CHECK(!post(p,1,{e(1),e(2),e(3)})&&announce(p)==1);
  auto a=reserve(p,1,0,2);CHECK(a.batch.count==2);commit(p,a);
  CHECK(!post(p,2,{e(4)}));
  auto cancel=p.reserve_retire(W,QUEUE);CHECK(!cancel.err&&cancel.batch==a.batch&&p.status().attached);
  CHECK(!post(p,3,{e(5)})&&!p.abort(cancel.transaction)&&p.status().held==2&&p.status().pending==3);
  cancel=p.reserve_retire(W,QUEUE);commit(p,cancel);
  CHECK(!p.status().attached&&!p.status().held&&p.status().pending==5&&p.status().delivered==0&&p.status().latest_wake==4);
  CHECK(p.reserve_requeue(W,QUEUE,a.batch).err==3&&p.attach_worker(W,QUEUE)==70);
  CHECK(!p.attach_worker(W2,QUEUE)&&p.offer_notice(W,QUEUE).err==70&&announce(p,W2)==4);
  std::array<Descriptor,5> buf{};
  CHECK(!p.copy_pending(OWNER,QUEUE,buf));for(size_t k=0;k<5;++k)CHECK(buf[k]==e(k+1));
  auto b=reserve(p,4,0,3,W2);CHECK(b.batch.count==3);commit(p,b);consume(p,b.batch,W2);
  auto c=reserve(p,4,b.drained_through,2,W2);CHECK(c.batch.count==2);commit(p,c);consume(p,c.batch,W2);
  CHECK(p.status().delivered==5&&!p.status().pending);
  commit(p,p.reserve_retire(W2,QUEUE));CHECK(!p.status().attached);
  Worker third=W2;third.thread.generation++;policy.accepted.push_back(third);
  CHECK(p.attach_worker(third,QUEUE)==28); // bounded tombstones
}
void denied(){
  Policy policy;Provider p(OWNER,QUEUE,{2,1,4},policy);
  Worker foreign=W;foreign.process.object++;CHECK(p.attach_worker(foreign,QUEUE)==1);
  Identity wrong=QUEUE;wrong.generation++;CHECK(p.attach_worker(W,wrong)==70);
  CHECK(!p.attach_worker(W,QUEUE));
  policy.deny=Action::post;CHECK(post(p,1,{e(1)})==13);
  policy.deny.reset();policy.deny_occurrence=2;
  CHECK(post(p,1,{e(1),e(2)})==13&&p.status().pending==0&&p.status().producer_sequence==0);
  policy.deny_occurrence=0;
  auto cross=e(1);cross.source.space++;
  CHECK(post(p,1,{cross})==1&&post(p,2,{e(1)})==70);
  CHECK(p.post({foreign.process,QUEUE,1},{})==1&&p.post({OWNER,wrong,1},{})==70);
  CHECK(!post(p,1,{e(1)})&&post(p,1,{e(1)})==37&&post(p,2,{e(1)})==70);
  CHECK(p.ack_notice(W,QUEUE,1)==70&&reserve(p,1,0,1).err==70);
  CHECK(announce(p)==1&&reserve(p,1,1,1).err==70&&reserve(p,1,0,0).err==22&&reserve(p,1,0,2).err==22);
  policy.deny=Action::collect;CHECK(reserve(p,1,0,1).err==13&&!p.status().transaction_active);
  policy.deny.reset();auto a=reserve(p,1,0,1);CHECK(!a.err);
  auto bad=a.batch;bad.error_count=1;
  std::array<Descriptor,1> b{e(555)};
  CHECK(p.copy_batch(W,QUEUE,bad,b)==70&&p.copy_batch(W2,QUEUE,a.batch,b)==70&&b[0]==e(555));
  policy.deny=Action::inspect_batch;CHECK(p.copy_batch(W,QUEUE,a.batch,b)==13&&b[0]==e(555));policy.deny.reset();
  CHECK(p.reserve_retire(W,QUEUE).err==16&&p.reserve_teardown(OWNER,QUEUE).err==16);
  CHECK(p.abort(a.transaction+1)==70&&p.status().transaction_active);
  CHECK(!p.abort(a.transaction)&&p.publish(a.transaction)==70&&p.status().pending==1);
  CHECK(p.copy_pending(foreign.process,QUEUE,b)==1&&b[0]==e(555));
  Provider invalid(OWNER,QUEUE,{0,1,1},policy);CHECK(invalid.attach_worker(W,QUEUE)==22);
}
void exhaustion_and_teardown(){
  Policy policy;Limits lim{2,2,4,2};
  Provider p(OWNER,QUEUE,lim,policy);CHECK(!p.attach_worker(W,QUEUE));
  CHECK(!post(p,1,{e(1)})&&announce(p)==1);
  auto a=reserve(p,1,0,2);commit(p,a);
  auto rq=p.reserve_requeue(W,QUEUE,a.batch);CHECK(!rq.err);
  CHECK(post(p,2,{e(2)})==84&&p.status().producer_sequence==1);commit(p,rq);
  CHECK(p.status().latest_wake==2&&announce(p)==2&&post(p,2,{})==84);
  a=reserve(p,2,1,2);commit(p,a);
  CHECK(p.reserve_requeue(W,QUEUE,a.batch).err==84);
  // Cancellation must remain possible even when no fresh wake serial can be
  // allocated; next worker sees the existing highest real wake.
  commit(p,p.reserve_retire(W,QUEUE));
  CHECK(p.status().pending==1&&!p.status().attached&&p.status().latest_wake==2);
  CHECK(!p.attach_worker(W2,QUEUE)&&announce(p,W2)==2);
  a=reserve(p,2,0,2,W2);commit(p,a);consume(p,a.batch,W2);CHECK(p.status().delivered==1);

  Provider q(OWNER,QUEUE,{4,2,4},policy);CHECK(!q.attach_worker(W,QUEUE));
  CHECK(!post(q,1,{e(1),e(2),e(3)})&&announce(q)==1);
  a=reserve(q,1,0,1);commit(q,a);CHECK(q.status().pending==2&&q.status().held==1);
  auto close=q.reserve_teardown(OWNER,QUEUE);CHECK(!close.err&&post(q,2,{e(4)})==16&&q.offer_notice(W,QUEUE).err==16);
  CHECK(!q.abort(close.transaction)&&!post(q,2,{e(4)}));
  close=q.reserve_teardown(OWNER,QUEUE);commit(q,close);
  CHECK(q.status().closed&&!q.status().attached&&!q.status().held&&!q.status().pending&&q.status().discarded==4&&q.status().delivered==0);
  CHECK(q.publish(close.transaction)==70&&post(q,3,{e(5)})==70&&q.attach_worker(W2,QUEUE)==70);
}
void empty_notices_and_generation(){
  Policy policy;Provider p(OWNER,QUEUE,{2,1,4},policy);
  CHECK(!p.attach_worker(W,QUEUE)&&!post(p,1,{})&&announce(p)==1);
  auto r=reserve(p,1,0,1);
  CHECK(!r.err&&!r.batch.count&&r.drained_through==1);commit(p,r);
  CHECK(!p.status().delivered&&!p.status().pending&&p.status().latest_wake==1);
  CHECK(!p.offer_notice(W,QUEUE).sequence);
  CHECK(!post(p,2,{e(1)})&&announce(p)==2);
  auto old=reserve(p,2,1,1);CHECK(!old.err&&old.batch.count==1);
  CHECK(!p.abort(old.transaction));
  auto old_close=p.reserve_teardown(OWNER,QUEUE);commit(p,old_close);
  auto next_queue=QUEUE;++next_queue.generation;Policy p2;p2.expected_queue=next_queue;
  Provider next(OWNER,next_queue,{2,1,4},p2);CHECK(!next.attach_worker(W2,next_queue));
  CHECK(next.post({OWNER,QUEUE,1},{})==70);
  std::array<Descriptor,1> arr{e(2)};
  CHECK(!next.post({OWNER,next_queue,1},arr));
  auto offered=next.offer_notice(W2,next_queue);CHECK(!offered.err&&offered.sequence==1&&!next.ack_notice(W2,next_queue,1));
  auto fresh=next.reserve_collect({W2,next_queue,123,1,0,1});
  CHECK(!fresh.err&&fresh.transaction!=old.transaction&&next.publish(old.transaction)==70&&fresh.batch.id!=old.batch.id);
  CHECK(next.copy_batch(W2,next_queue,old.batch,arr)==70);
  commit(next,fresh);commit(next,next.reserve_consume(W2,next_queue,fresh.batch));
  CHECK(next.status().delivered==1);
}
#ifdef DEOWT_TEST_WORKLOOP_RETURN_PAIR
// Actual task9 Machine, only our own virtual fixtures supplied to hooks.
// No production runtime or live system. All returned change counts zero;
// event provider cannot claim it applied changes.
struct Pair final:wr::Hooks,Policy {
  using Policy::authorize;
  Provider p;
  Worker current_worker=W;
  wr::Binding lease{};
  wr::Binding next_lease{QUEUE,700,8};
  uint64_t transaction{};
  bool late{},fail_retire{};
  std::vector<wr::Effect> plan;
  Pair():p(OWNER,QUEUE,{8,3,4},*this){}
  Worker current()const noexcept override{return current_worker;}
  int authorize(wr::Action a,const Worker& w,const Identity& q,const wr::Binding& b)noexcept override{
    if(w!=current_worker||q!=QUEUE)return 1;
    if(a==wr::Action::bind)return lease==wr::Binding{}&&b==next_lease?0:70;
    if(a==wr::Action::admit||a==wr::Action::prepare_restart)return b.loop==QUEUE?0:70;
    if(b!=wr::Binding{}&&b!=lease)return 70;
    return 0;
  }
  int collect(const wr::CollectionRequest& req,wr::Collection& result)noexcept override {
    if(req.changes)return 45; // this adapter only covers event side
    auto r=p.reserve_collect({req.worker,req.affinity,req.ticket,req.wake_upper_bound,
                             req.wake_already_acknowledged,3});
    if(r.err)return r.err;
    CHECK(!transaction);transaction=r.transaction;
    result.batch=r.batch;result.drained_through=r.drained_through;
    if(r.batch.count)result.binding=req.parked?next_lease:req.binding;
    if(late){
      late=false;
      CHECK(!post(p,1,{e(1,true)})); // later notice, while collect is reserved
    }
    return 0;
  }
  int reserve(const wr::Effect& effect)noexcept override{
    plan.push_back(effect);
    Reservation r;
    if(effect.action==wr::Action::activate_restart){
      r=p.reserve_consume(effect.before.worker,QUEUE,effect.before.batch);
    }else if(effect.action==wr::Action::requeue_batch){
      // retire in this same transaction will perform one atomic requeue+detach.
      CHECK(p.status().held_batch==effect.before.batch);return 0;
    }else if(effect.action==wr::Action::retire){
      r=p.reserve_retire(effect.before.worker,QUEUE);
    }else return 0;
    if(r.err)return r.err;
    CHECK(!transaction&&r.transaction);transaction=r.transaction;
    return effect.action==wr::Action::retire&&fail_retire?12:0;
  }
  void publish()noexcept override{
    if(transaction){CHECK(!p.publish(transaction));transaction=0;}
    for(const auto& x:plan){
      if(x.action==wr::Action::admit||x.action==wr::Action::bind)lease=x.after.binding;
      if(x.action==wr::Action::release_binding)lease={};
    }
    plan.clear();
  }
  void abort()noexcept override{
    if(transaction){CHECK(!p.abort(transaction));transaction=0;}plan.clear();
  }
  uint64_t send_notice(wr::Machine& m){
    auto offered=p.offer_notice(current_worker,QUEUE);CHECK(!offered.err);
    if(offered.sequence){CHECK(!m.notify(current_worker,QUEUE,offered.sequence).err);CHECK(!p.ack_notice(current_worker,QUEUE,offered.sequence));}
    return offered.sequence;
  }
};
void pair(){
  Pair h;CHECK(!h.p.attach_worker(W,QUEUE));wr::Machine m(W,QUEUE,h);
  const wr::Binding initial{QUEUE,699,7};CHECK(!m.admit(W,initial).err);
  h.late=true;auto start=m.begin_return(0);auto park=m.finish_return(start.ticket);
  CHECK(!park.err&&park.phase==wr::Phase::parked&&!park.poll_queued&&h.p.status().pending==1&&!h.p.status().held&&h.lease==wr::Binding{});
  CHECK(h.send_notice(m)==1&&m.status().poll_queued&&!h.send_notice(m));
  auto restart=m.poll_parked(W,park.ticket);
  CHECK(!restart.err&&restart.phase==wr::Phase::restart_ready&&restart.events==1&&h.p.status().held==1&&h.p.status().delivered==0);
  h.fail_retire=true;CHECK(m.cancel(W,wr::CancelReason::worker_exit).err==12&&h.p.status().held==1&&h.p.status().attached&&!h.p.status().pending);
  h.fail_retire=false;auto retire=m.cancel(W,wr::CancelReason::worker_exit);
  CHECK(!retire.err&&h.p.status().pending==1&&!h.p.status().held&&!h.p.status().attached&&h.p.status().latest_wake==2);
  CHECK(m.activate_restart(W,restart.ticket).err==70&&!m.finish_retirement(W,retire.ticket).err);
  h.current_worker=W2;CHECK(!h.p.attach_worker(W2,QUEUE));wr::Machine m2(W2,QUEUE,h);
  CHECK(!m2.admit(W2,initial).err&&h.send_notice(m2)==2);
  start=m2.begin_return(0);restart=m2.finish_return(start.ticket);
  CHECK(!restart.err&&restart.events==1&&m2.status().batch.error_count==1);
  CHECK(!m2.activate_restart(W2,restart.ticket).err&&h.p.status().delivered==1&&!h.p.status().held&&!h.p.status().pending);
  start=m2.begin_return(0);park=m2.finish_return(start.ticket);
  CHECK(!park.err&&park.phase==wr::Phase::parked);
  auto spurious=m2.poll_parked(W2,park.ticket);
  CHECK(!spurious.err&&spurious.phase==wr::Phase::parked&&!spurious.events&&h.p.status().delivered==1&&h.p.status().latest_wake==2);
  retire=m2.cancel(W2,wr::CancelReason::process_exit);
  CHECK(!retire.err&&!m2.finish_retirement(W2,retire.ticket).err);
}
#endif
} // namespace
int main(){
  independent();abort_late_and_requeue();retirement();denied();exhaustion_and_teardown();empty_notices_and_generation();
#ifdef DEOWT_TEST_WORKLOOP_RETURN_PAIR
  pair();
#endif
  std::printf("workloop_event_provider: %u synthetic assertions passed\n",checks);
}
