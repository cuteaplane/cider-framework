// SPDX-License-Identifier: GPL-3.0-or-later
// Mock-only worker/event provider. No real scheduler, guest memory or OS image.
#include "arch/arm64/threads/workloop_return_state.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <vector>

using namespace cider::unrosetta2::thread::workloop_return;
namespace {
constexpr Worker W{{7,10,2},{7,20,3},0x104};
constexpr Identity LOOP{7,101,4};
constexpr Binding B{LOOP,501,77}, B2{LOOP,502,78};
unsigned checks{};
#define CHECK(x) do{++checks;if(!(x)){std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x);std::abort();}}while(false)
struct Mock final:Hooks {
  Worker who=W,accepted=W;
  Identity loop=LOOP;
  Binding leased{};
  Collection answer{};
  std::optional<CollectionRequest> staged_collection;
  std::vector<Effect> staged,applied;
  std::optional<Action> fail,deny;
  Batch reserved_batch{};
  bool parked{},retiring{},dead{},confirm_retired=true;
  uint64_t available{},delivered{},applied_changes{},last_batch{},requeued{};
  unsigned aborts{},collects{};
  int collect_error{};
  Worker current()const noexcept override{return who;}
  int authorize(Action a,const Worker& w,const Identity& q,const Binding& b)noexcept override{
    if(w!=accepted||q!=loop||dead)return 1;
    if(deny==a)return 13;
    if(a==Action::invalidate&&!confirm_retired)return 16;
    if(b!=Binding{}&&b.loop!=loop)return 1;
    if((a==Action::collect_return||a==Action::begin_return||a==Action::abandon_return||
        a==Action::activate_restart||a==Action::release_binding)&&b!=leased)return 70;
    if(a==Action::bind&&leased!=Binding{})return 16;
    return 0;
  }
  int collect(const CollectionRequest& req,Collection& out)noexcept override{
    ++collects;CHECK(req.worker==accepted&&req.affinity==loop);
    CHECK(req.binding==leased&&(!req.parked||(!req.changes&&parked)));
    CHECK(!staged_collection);staged_collection=req;out=answer;
    return collect_error; // may fail after reserving changes
  }
  int reserve(const Effect& e)noexcept override{
    staged.push_back(e);return fail==e.action?12:0; // fail after staging
  }
  void publish()noexcept override{
    if(staged_collection){
      CHECK(available>=answer.batch.count);
      available-=answer.batch.count;applied_changes+=staged_collection->changes;
      staged_collection.reset();
    }
    for(const auto& e:staged){
      CHECK(e.before.worker==accepted&&e.after.worker==accepted);
      switch(e.action){
        case Action::admit: CHECK(leased==Binding{}&&!parked);leased=e.after.binding;break;
        case Action::release_binding: CHECK(leased==e.before.binding);leased={};break;
        case Action::bind: CHECK(leased==Binding{}&&parked);leased=e.after.binding;break;
        case Action::park: CHECK(leased==Binding{}&&!parked);parked=true;break;
        case Action::wake: CHECK(parked&&e.after.poll_queued);break;
        case Action::prepare_restart:
          CHECK(!reserved_batch.id&&e.after.batch.id&&e.after.binding==leased);
          reserved_batch=e.after.batch;last_batch=reserved_batch.id;parked=false;break;
        case Action::activate_restart:
          CHECK(reserved_batch==e.before.batch&&leased==e.before.binding);
          delivered+=reserved_batch.count;reserved_batch={};break;
        case Action::requeue_batch:
          CHECK(reserved_batch==e.before.batch);available+=reserved_batch.count;requeued+=reserved_batch.count;reserved_batch={};break;
        case Action::cancel_park: CHECK(parked);parked=false;break;
        case Action::retire: CHECK(!parked&&leased==Binding{}&&!reserved_batch.id);retiring=true;break;
        case Action::invalidate: CHECK(retiring&&confirm_retired);dead=true;retiring=false;break;
        default: CHECK(false);
      }
    }
    applied.insert(applied.end(),staged.begin(),staged.end());staged.clear();
  }
  void abort()noexcept override{++aborts;staged_collection.reset();staged.clear();}
  void empty(uint64_t seq=0){answer=Collection{};answer.drained_through=seq;collect_error=0;}
  void events(uint32_t count,Binding b=B,uint64_t seq=0,uint32_t errors=0){
    available+=count;answer={{100+collects,count,errors},b,seq};collect_error=0;
  }
  size_t n(Action a)const{return std::count_if(applied.begin(),applied.end(),[a](const auto& e){return e.action==a;});}
};
void admit(Machine& m,Mock& h){
  auto r=m.admit(h.accepted,B,3);CHECK(!r.err&&r.phase==Phase::running&&r.events==3&&h.leased==B);
}
uint64_t returning(Machine& m,uint32_t n=0){
  auto r=m.begin_return(n);CHECK(!r.err&&r.phase==Phase::returning&&r.ticket);return r.ticket;
}
uint64_t park(Machine& m,Mock& h,uint32_t changes=0){
  auto t=returning(m,changes);h.empty(m.status().latest_wake);
  auto r=m.finish_return(t);CHECK(!r.err&&r.phase==Phase::parked&&r.ticket&&r.ticket!=t&&h.parked&&h.leased==Binding{});
  return r.ticket;
}
void direct_restart(){
  Mock h;Machine m(W,LOOP,h);admit(m,h);
  CHECK(m.admit(W,B).err==37&&m.begin_return(uint64_t(Machine::max_records)+1).err==22);
  auto t=returning(m,7);CHECK(m.begin_return(1).err==16);
  h.events(4,B,0,1);CHECK(m.finish_return(t+1).err==70&&h.collects==0);
  auto r=m.finish_return(t);
  CHECK(!r.err&&r.phase==Phase::restart_ready&&r.events==4&&r.ticket!=t&&r.ticket);
  CHECK(m.status().worker==W&&m.status().binding==B&&m.status().batch.error_count==1);
  CHECK(h.applied_changes==7&&h.available==0&&h.reserved_batch.count==4&&h.delivered==0&&h.n(Action::release_binding)==0);
  CHECK(m.finish_return(t).err==70&&m.activate_restart(W,t).err==70);
  h.fail=Action::activate_restart;
  CHECK(m.activate_restart(W,r.ticket).err==12&&m.status().phase==Phase::restart_ready&&h.delivered==0);
  h.fail.reset();CHECK(!m.activate_restart(W,r.ticket).err&&m.status().phase==Phase::running);
  CHECK(m.status().running_events==4&&h.delivered==4&&!h.reserved_batch.id&&m.activate_restart(W,r.ticket).err==70);
  auto c=m.cancel(W,CancelReason::worker_exit);
  CHECK(!c.err&&c.phase==Phase::retiring&&h.retiring&&!h.dead);
  CHECK(m.cancel(W,CancelReason::cancelled).ticket==c.ticket&&h.n(Action::retire)==1);
  CHECK(!m.finish_retirement(W,c.ticket).err&&h.dead&&m.status().phase==Phase::invalidated);
}
void idle_and_wake(){
  Mock h;Machine m(W,LOOP,h);admit(m,h);
  CHECK(!m.notify(W,LOOP,1).err&&h.n(Action::wake)==0);
  auto t=returning(m,2);CHECK(!m.notify(W,LOOP,2).err);
  h.empty(1);auto p=m.finish_return(t);
  CHECK(!p.err&&p.phase==Phase::parked&&p.poll_queued&&p.ticket&&p.ticket!=t);
  CHECK(m.status().latest_wake==2&&m.status().acknowledged_wake==1&&m.status().binding==Binding{});
  CHECK(m.status().worker==W&&m.status().affinity==LOOP&&h.parked&&h.n(Action::park)==1&&h.n(Action::retire)==0&&h.n(Action::wake)==1);
  CHECK(!m.notify(W,LOOP,2).err&&h.n(Action::wake)==1&&m.notify(W,LOOP,1).err==70);
  CHECK(!m.notify(W,LOOP,3).err&&h.n(Action::wake)==1);
  h.empty(3);auto p2=m.poll_parked(W,p.ticket);
  CHECK(!p2.err&&p2.phase==Phase::parked&&!p2.poll_queued&&p2.ticket==p.ticket&&h.n(Action::park)==1&&h.applied_changes==2);
  CHECK(!m.poll_parked(W,p.ticket).err&&m.status().phase==Phase::parked&&h.n(Action::retire)==0);
  h.fail=Action::wake;CHECK(m.notify(W,LOOP,4).err==12&&m.status().latest_wake==3&&!m.status().poll_queued);
  h.fail.reset();CHECK(!m.notify(W,LOOP,4).err&&m.status().poll_queued&&h.n(Action::wake)==2);
  h.events(3,B2,4);h.deny=Action::bind;
  CHECK(m.poll_parked(W,p.ticket).err==13&&m.status().phase==Phase::parked&&h.available==3&&!h.reserved_batch.id);
  h.deny.reset();
  auto r=m.poll_parked(W,p.ticket);
  CHECK(!r.err&&r.phase==Phase::restart_ready&&r.events==3&&r.ticket!=p.ticket&&m.status().worker==W&&m.status().binding==B2&&h.leased==B2&&h.n(Action::bind)==1);
  CHECK(m.poll_parked(W,p.ticket).err==70&&h.applied_changes==2);
  CHECK(!m.notify(W,LOOP,5).err&&h.n(Action::wake)==2);
  CHECK(!m.activate_restart(W,r.ticket).err&&m.status().latest_wake==5&&m.status().acknowledged_wake==4&&h.delivered==3);
  t=returning(m);h.empty(5);CHECK(m.finish_return(t).phase==Phase::parked&&h.n(Action::retire)==0);
}
void stale_and_bad_collection(){
  Mock h;Machine m(W,LOOP,h);admit(m,h);
  auto t=returning(m,9);h.collect_error=70;
  CHECK(m.finish_return(t).err==70&&m.status().phase==Phase::running&&m.status().binding==B&&h.applied_changes==0&&h.aborts==1);
  CHECK(m.finish_return(t).err==70);
  t=returning(m,5);h.collect_error=14;
  CHECK(m.finish_return(t).err==14&&m.status().phase==Phase::returning&&m.status().ticket==t&&h.applied_changes==0);
  CHECK(!m.abandon_return(t).err&&m.status().phase==Phase::running&&m.status().binding==B);
  t=returning(m,6);h.empty(1);
  CHECK(m.finish_return(t).err==22&&m.status().phase==Phase::returning&&h.applied_changes==0);
  h.answer={{0,1,0},B,0};CHECK(m.finish_return(t).err==22);
  h.answer={{1,0,0},Binding{},0};CHECK(m.finish_return(t).err==22);
  h.answer={{1,Machine::max_records+1,0},B,0};CHECK(m.finish_return(t).err==22);
  h.answer={{1,1,2},B,0};CHECK(m.finish_return(t).err==22);
  h.events(2,B2);CHECK(m.finish_return(t).err==70&&m.status().phase==Phase::running&&m.status().binding==B&&h.available==2&&h.applied_changes==0);
  t=returning(m,1);h.answer={{77,2,1},B,0};
  auto r=m.finish_return(t);CHECK(!r.err&&r.events==2&&m.status().batch.error_count==1&&h.applied_changes==1);
  CHECK(!m.activate_restart(W,r.ticket).err&&h.delivered==2);
}
void reservation_failures(){
  {
    Mock h;Machine m(W,LOOP,h);h.fail=Action::admit;
    CHECK(m.admit(W,B).err==12&&m.status().phase==Phase::uninitialized&&h.leased==Binding{});
    h.fail.reset();admit(m,h);
  }
  for(auto a:{Action::release_binding,Action::park,Action::wake}){
    Mock h;Machine m(W,LOOP,h);admit(m,h);auto t=returning(m,6);CHECK(!m.notify(W,LOOP,1).err);
    h.empty(0);h.fail=a;size_t before=h.applied.size();
    CHECK(m.finish_return(t).err==12&&m.status().phase==Phase::returning&&m.status().ticket==t&&m.status().binding==B&&h.leased==B&&h.applied_changes==0&&h.applied.size()==before);
    h.fail.reset();CHECK(m.finish_return(t).phase==Phase::parked&&h.applied_changes==6&&h.n(Action::wake)==1);
  }
  {
    Mock h;Machine m(W,LOOP,h);admit(m,h);auto t=returning(m,1);h.events(2);
    h.fail=Action::prepare_restart;
    CHECK(m.finish_return(t).err==12&&m.status().phase==Phase::returning&&h.available==2&&!h.reserved_batch.id&&h.applied_changes==0);
    h.fail.reset();auto r=m.finish_return(t);CHECK(!r.err&&h.available==0&&h.applied_changes==1);
  }
  for(auto a:{Action::bind,Action::prepare_restart}){
    Mock h;Machine m(W,LOOP,h);admit(m,h);auto p=park(m,h,3);
    CHECK(!m.notify(W,LOOP,1).err);h.events(7,B2,1);h.fail=a;
    CHECK(m.poll_parked(W,p).err==12&&m.status().phase==Phase::parked&&m.status().ticket==p&&m.status().poll_queued&&h.available==7&&h.parked&&h.leased==Binding{}&&h.applied_changes==3);
    h.fail.reset();auto r=m.poll_parked(W,p);CHECK(!r.err&&r.events==7&&h.applied_changes==3);
    CHECK(!m.activate_restart(W,r.ticket).err&&h.delivered==7);
  }
}
void cancellation_races(){
  for(auto a:{Action::requeue_batch,Action::release_binding,Action::retire}){
    Mock h;Machine m(W,LOOP,h);admit(m,h);
    auto t=returning(m,1);h.events(4);auto r=m.finish_return(t);CHECK(!r.err&&r.events==4);
    h.fail=a;CHECK(m.cancel(W,CancelReason::process_exit).err==12&&m.status().phase==Phase::restart_ready&&m.status().ticket==r.ticket&&h.reserved_batch.count==4&&h.available==0&&h.requeued==0);
    h.fail.reset();auto c=m.cancel(W,CancelReason::process_exit);
    CHECK(!c.err&&c.phase==Phase::retiring&&c.ticket!=r.ticket&&h.available==4&&h.requeued==4&&!h.reserved_batch.id);
    CHECK(m.activate_restart(W,r.ticket).err==70&&m.notify(W,LOOP,1).err==70&&m.cancel(W,CancelReason::cancelled).ticket==c.ticket&&h.requeued==4);
    h.confirm_retired=false;CHECK(m.finish_retirement(W,c.ticket).err==16&&m.status().phase==Phase::retiring);
    h.confirm_retired=true;h.fail=Action::invalidate;CHECK(m.finish_retirement(W,c.ticket).err==12&&!h.dead);
    h.fail.reset();CHECK(!m.finish_retirement(W,c.ticket).err&&h.dead&&m.status().phase==Phase::invalidated);
  }
  {
    Mock h;Machine m(W,LOOP,h);admit(m,h);auto p=park(m,h);
    CHECK(!m.notify(W,LOOP,1).err);
    h.fail=Action::cancel_park;CHECK(m.cancel(W,CancelReason::workloop_destroyed).err==12&&m.status().ticket==p&&h.parked);
    h.fail.reset();auto c=m.cancel(W,CancelReason::workloop_destroyed);
    CHECK(!c.err&&!h.parked&&m.poll_parked(W,p).err==70&&h.n(Action::cancel_park)==1&&h.requeued==0);
    CHECK(!m.finish_retirement(W,c.ticket).err);
  }
  {
    Mock h;Machine m(W,LOOP,h);admit(m,h);auto t=returning(m,7);
    auto c=m.cancel(W,CancelReason::process_exit);CHECK(!c.err&&m.finish_return(t).err==70&&h.applied_changes==0&&h.collects==0);
    CHECK(!m.finish_retirement(W,c.ticket).err);
  }
}
void identity_reuse(){
  Mock h;Machine m(W,LOOP,h);admit(m,h);Worker old=W;old.thread.generation++;
  Worker other=W;other.process.object++;
  CHECK(m.notify(old,LOOP,1).err==70&&m.cancel(other,CancelReason::cancelled).err==1);
  Identity stale_loop=LOOP;stale_loop.generation++;CHECK(m.notify(W,stale_loop,1).err==70);
  CHECK(m.notify(W,LOOP,0).err==22);
  h.who=old;CHECK(m.begin_return(0).err==70);h.who=other;CHECK(m.begin_return(0).err==1);h.who=W;
  auto p=park(m,h);CHECK(m.poll_parked(old,p).err==70);
  CHECK(!m.notify(W,LOOP,UINT64_MAX).err&&m.notify(W,LOOP,1).err==70);
  auto c=m.cancel(W,CancelReason::worker_exit);CHECK(!c.err&&!m.finish_retirement(W,c.ticket).err);
  Mock h2;h2.accepted=old;h2.who=old;
  Machine next(old,LOOP,h2);admit(next,h2);auto p2=park(next,h2);
  CHECK(p2!=p&&m.status().worker.port==next.status().worker.port);
  CHECK(next.notify(W,LOOP,1).err==70&&next.poll_parked(old,p).err==70&&next.finish_retirement(W,c.ticket).err==70);
}
} // namespace
int main(){
  direct_restart();idle_and_wake();stale_and_bad_collection();reservation_failures();cancellation_races();identity_reuse();
  std::printf("workloop_return_state: %u synthetic assertions passed\n",checks);
}
