// SPDX-License-Identifier: GPL-3.0-or-later
#include "workloop_return_state.h"

#include <array>
#include <atomic>
#include <initializer_list>

namespace cider::unrosetta2::thread::workloop_return {
namespace {
constexpr int denied=1,invalid=22,busy=16,stale=70,overflow=84,already=37;
constexpr bool valid(const Identity& i){return i.space&&i.object&&i.generation;}
constexpr bool valid(const Worker& w){
  return valid(w.process)&&valid(w.thread)&&w.process.space==w.thread.space&&w.port;
}
constexpr bool valid_binding(const Binding& b,const Identity& affinity){
  return valid(b.loop)&&b.loop==affinity&&b.servicer_token;
}
uint32_t allocate_epoch(){
  static std::atomic<uint32_t> seq{};
  auto n=seq.load(std::memory_order_relaxed);
  while(n!=UINT32_MAX)if(seq.compare_exchange_weak(n,n+1,std::memory_order_relaxed))return n+1;
  return 0;
}
struct Plan {
  std::array<Action,5> actions{};
  size_t n{};
  void push(Action a){actions[n++]=a;}
};
} // namespace

struct Machine::Impl {
  Hooks& h;Snapshot s;uint32_t epoch,serial{};
  uint64_t fresh(){
    if(!epoch||serial==UINT32_MAX)return 0;
    return (uint64_t(epoch)<<32)|++serial;
  }
  int same_worker(const Worker& who)const{
    if(!valid(who)||who.process.space!=s.worker.process.space||
       who.process!=s.worker.process)return denied;
    if(who!=s.worker)return stale;
    return 0;
  }
  int authorize(Action a,const Binding& b)const{
    if(!valid(s.worker)||!valid(s.affinity)||s.worker.process.space!=s.affinity.space)return denied;
    return h.authorize(a,s.worker,s.affinity,b);
  }
  Result result()const{
    return {0,s.phase,s.ticket,s.phase==Phase::restart_ready?s.batch.count:s.running_events,s.poll_queued};
  }
  Result commit(const Snapshot& next,const Plan& p,
                CancelReason reason=CancelReason::cancelled){
    for(size_t i=0;i<p.n;++i){
      if(int e=h.reserve({p.actions[i],s,next,reason})){h.abort();return {e};}
    }
    s=next;h.publish();return result();
  }
  Result fail_collect(int error,bool semantic_stale=false){
    h.abort();
    if(semantic_stale&&s.phase==Phase::returning){
      // No collector changes have escaped the transaction. Syscall returns
      // ESTALE to the same running thread; any newer wake hint is retained.
      s.phase=Phase::running;s.ticket=0;s.changes=0;
    }
    return {error};
  }
  Result collection(bool parked,uint64_t ticket){
    if(s.phase!=(parked?Phase::parked:Phase::returning)||s.ticket!=ticket||!ticket)
      return {stale};
    if(int rc=authorize(parked?Action::collect_parked:Action::collect_return,s.binding))return {rc};
    Collection out;
    CollectionRequest req{s.worker,s.affinity,s.binding,ticket,s.latest_wake,
                          s.acknowledged_wake,parked?0u:s.changes,parked};
    if(int rc=h.collect(req,out))return fail_collect(rc,rc==stale);
    if(out.drained_through<s.acknowledged_wake||out.drained_through>s.latest_wake||
       out.batch.count>Machine::max_records||out.batch.error_count>out.batch.count)
      return fail_collect(invalid);
    Snapshot next=s;Plan p;
    next.changes=0;next.acknowledged_wake=out.drained_through;next.running_events=0;
    next.poll_queued=false;
    if(out.batch.count){
      if(!out.batch.id||!valid_binding(out.binding,s.affinity))return fail_collect(invalid);
      if(!parked&&out.binding!=s.binding)
        // Direct continuation is only supported for its still-owned service
        // lease. Owner changes require a separate verified workloop adapter.
        return fail_collect(stale,true);
      if(parked){
        if(int rc=authorize(Action::bind,out.binding))return fail_collect(rc);
        p.push(Action::bind);
      }
      if(int rc=authorize(Action::prepare_restart,out.binding))return fail_collect(rc);
      if(!(next.ticket=fresh()))return fail_collect(overflow);
      next.phase=Phase::restart_ready;next.binding=out.binding;next.batch=out.batch;
      p.push(Action::prepare_restart);return commit(next,p);
    }
    if(out.batch.id||out.batch.error_count||out.binding!=Binding{})
      return fail_collect(invalid);
    next.phase=Phase::parked;next.batch={};next.binding={};
    if(!parked){
      // The returning worker remains a live thread, but its active servicing
      // request is unbound before joining the idle pool; never park as owner.
      if(int rc=authorize(Action::release_binding,s.binding))return fail_collect(rc);
      if(int rc=authorize(Action::park,s.binding))return fail_collect(rc);
      if(!(next.ticket=fresh()))return fail_collect(overflow);
      p.push(Action::release_binding);p.push(Action::park);
    }
    // Wake-before-park: a notification not yet covered by the collector's
    // watermark must queue a poll atomically with entering the parked state.
    if(next.latest_wake>next.acknowledged_wake){
      if(int rc=authorize(Action::wake,Binding{}))return fail_collect(rc);
      next.poll_queued=true;p.push(Action::wake);
    }
    return commit(next,p);
  }
};

Machine::Machine(Worker w,Identity affinity,Hooks& h):impl_(new Impl{h,Snapshot{},allocate_epoch(),0}){
  impl_->s.worker=w;impl_->s.affinity=affinity;
}
Machine::~Machine()=default;
Result Machine::admit(const Worker& w,const Binding& b,uint32_t active_events){
  auto& i=*impl_;
  if(int rc=i.same_worker(w))return {rc};
  if(i.s.phase!=Phase::uninitialized)return {already};
  if(!i.epoch)return {overflow};
  if(!valid_binding(b,i.s.affinity)||active_events>max_records)return {invalid};
  if(int rc=i.authorize(Action::admit,b))return {rc};
  Snapshot n=i.s;n.phase=Phase::running;n.binding=b;n.running_events=active_events;
  Plan p;p.push(Action::admit);return i.commit(n,p);
}
Result Machine::begin_return(uint64_t changes){
  auto& i=*impl_;
  if(int e=i.same_worker(i.h.current()))return {e};
  if(i.s.phase!=Phase::running)return {i.s.phase==Phase::returning?busy:invalid};
  if(changes>max_records)return {invalid};
  if(int e=i.authorize(Action::begin_return,i.s.binding))return {e};
  uint64_t ticket=i.fresh();if(!ticket)return {overflow};
  // Internal-only intent; collector hasn't touched any events or changes.
  i.s.phase=Phase::returning;i.s.ticket=ticket;i.s.changes=static_cast<uint32_t>(changes);
  return i.result();
}
Result Machine::finish_return(uint64_t ticket){
  auto& i=*impl_;
  if(int e=i.same_worker(i.h.current()))return {e};
  return i.collection(false,ticket);
}
Result Machine::abandon_return(uint64_t ticket){
  auto& i=*impl_;
  if(int e=i.same_worker(i.h.current()))return {e};
  if(i.s.phase!=Phase::returning||!ticket||i.s.ticket!=ticket)return {stale};
  if(int e=i.authorize(Action::abandon_return,i.s.binding))return {e};
  i.s.phase=Phase::running;i.s.ticket=0;i.s.changes=0;return i.result();
}
Result Machine::notify(const Worker& worker,const Identity& affinity,uint64_t sequence){
  auto& i=*impl_;
  if(int e=i.same_worker(worker))return {e};
  if(affinity!=i.s.affinity)return {stale};
  if(i.s.phase==Phase::uninitialized||i.s.phase==Phase::retiring||i.s.phase==Phase::invalidated)return {stale};
  if(!sequence)return {invalid};
  if(int e=i.authorize(Action::wake,i.s.binding))return {e};
  if(sequence<i.s.latest_wake)return {stale};
  if(sequence==i.s.latest_wake)return i.result();
  Snapshot n=i.s;n.latest_wake=sequence;Plan p;
  if(n.phase==Phase::parked&&!n.poll_queued){
    p.push(Action::wake);n.poll_queued=true;
  }
  return i.commit(n,p);
}
Result Machine::poll_parked(const Worker& w,uint64_t ticket){
  auto& i=*impl_;if(int e=i.same_worker(w))return {e};
  // Spurious calls are harmless: the collector, not the notification, decides
  // whether there is an event ready for a new upcall.
  return i.collection(true,ticket);
}
Result Machine::activate_restart(const Worker& w,uint64_t ticket){
  auto& i=*impl_;if(int e=i.same_worker(w))return {e};
  if(i.s.phase!=Phase::restart_ready||!ticket||i.s.ticket!=ticket)return {stale};
  if(int e=i.authorize(Action::activate_restart,i.s.binding))return {e};
  Snapshot n=i.s;n.phase=Phase::running;n.running_events=n.batch.count;n.batch={};n.ticket=0;
  Plan p;p.push(Action::activate_restart);return i.commit(n,p);
}
Result Machine::cancel(const Worker& w,CancelReason reason){
  auto& i=*impl_;
  if(int e=i.same_worker(w))return {e};
  switch(reason){
    case CancelReason::cancelled:case CancelReason::process_exit:
    case CancelReason::worker_exit:case CancelReason::workloop_destroyed:break;
    default:return {invalid};
  }
  if(i.s.phase==Phase::invalidated||i.s.phase==Phase::uninitialized)return {stale};
  if(int e=i.authorize(Action::retire,i.s.binding))return {e};
  if(i.s.phase==Phase::retiring)return i.result();
  Snapshot n=i.s;Plan p;
  if(i.s.phase==Phase::parked)p.push(Action::cancel_park);
  if(i.s.phase==Phase::restart_ready)p.push(Action::requeue_batch);
  if(i.s.binding!=Binding{})p.push(Action::release_binding);
  p.push(Action::retire);
  if(!(n.ticket=i.fresh()))return {overflow};
  n.phase=Phase::retiring;n.binding={};n.batch={};n.changes=0;n.running_events=0;n.poll_queued=false;
  return i.commit(n,p,reason);
}
Result Machine::finish_retirement(const Worker& w,uint64_t ticket){
  auto& i=*impl_;if(int e=i.same_worker(w))return {e};
  if(i.s.phase!=Phase::retiring||!ticket||i.s.ticket!=ticket)return {stale};
  if(int e=i.authorize(Action::invalidate,i.s.binding))return {e};
  Snapshot n=i.s;n.phase=Phase::invalidated;n.ticket=0;Plan p;p.push(Action::invalidate);
  return i.commit(n,p);
}
Snapshot Machine::status()const noexcept{return impl_->s;}
} // namespace cider::unrosetta2::thread::workloop_return
