// SPDX-License-Identifier: GPL-3.0-or-later
#include "workloop_event_provider.h"

#include <algorithm>
#include <atomic>
#include <new>
#include <type_traits>
#include <vector>

namespace cider::unrosetta2::thread::workloop_events {
namespace {
constexpr int denied=1,esrch=3,nomem=12,busy=16,invalid=22,no_space=28,
              already=37,stale=70,overflow=84;
constexpr bool valid(const Identity& i){return i.space&&i.object&&i.generation;}
constexpr bool valid(const Worker& w){
  return valid(w.process)&&valid(w.thread)&&w.process.space==w.thread.space&&w.port;
}
uint32_t epoch(){
  static std::atomic<uint32_t> seq{};
  auto n=seq.load(std::memory_order_relaxed);
  while(n!=UINT32_MAX)if(seq.compare_exchange_weak(n,n+1,std::memory_order_relaxed))return n+1;
  return 0;
}
struct Entry {Descriptor d;uint64_t wake;};
static_assert(std::is_trivially_copyable_v<Entry>);
enum class Kind { none,collect,consume,requeue,retire,teardown };
struct Stage {
  Kind kind{};
  uint64_t ticket{};
  Batch batch{};
  uint64_t watermark{};
};
} // namespace

struct Provider::Impl {
  Identity owner,queue;
  Limits lim;Hooks& h;
  std::vector<Entry> pending,held;
  std::vector<Worker> retired;
  Worker worker{};
  Stage stage;
  Batch held_batch{};
  uint64_t producer{},last_occurrence{},wake{},offered{},announced{},drained{};
  uint64_t delivered{},discarded{};
  uint32_t prefix{},serial{};
  bool closed{};
  int init_error{};
  Impl(Identity o,Identity q,Limits l,Hooks& hooks):owner(o),queue(q),lim(l),h(hooks),prefix(epoch()){
    if(!valid(o)||!valid(q)||o.space!=q.space||!l.capacity||l.capacity>65536||
       !l.batch_limit||l.batch_limit>l.capacity||!l.worker_history||l.worker_history>65536||
       !l.max_wake_sequence){init_error=invalid;return;}
    if(!prefix){init_error=overflow;return;}
    try{
      pending.reserve(l.capacity);held.reserve(l.capacity);retired.reserve(l.worker_history);
    }catch(const std::bad_alloc&){init_error=nomem;}
  }
  int ready()const noexcept {return init_error?init_error:closed?stale:0;}
  int queue_ok(const Identity& q)const noexcept{
    if(int e=ready())return e;
    if(q.space!=owner.space)return denied;
    return q!=queue?stale:0;
  }
  int owner_ok(const Identity& o,const Identity& q)const noexcept{
    if(o!=owner)return denied;
    return queue_ok(q);
  }
  int worker_ok(const Worker& w,const Identity& q,Action a)const noexcept{
    if(int e=queue_ok(q))return e;
    if(!valid(w)||w.process!=owner)return denied;
    if(!valid(worker))return esrch;
    if(w!=worker)return stale;
    return h.authorize(a,owner,queue,w);
  }
  uint64_t fresh() noexcept{
    return serial==UINT32_MAX?0:(uint64_t(prefix)<<32)|++serial;
  }
  bool active()const noexcept{return stage.kind!=Kind::none;}
  bool pending_requeue()const noexcept{
    return !held.empty()&&(stage.kind==Kind::requeue||stage.kind==Kind::retire);
  }
  bool wake_room(bool requeue=false)const noexcept{
    // A staged requeue has reserved the right to advance one wake serial.
    // Posting late must not consume the final serial needed by that publish.
    if(wake>=lim.max_wake_sequence)return false;
    return requeue||!pending_requeue()||lim.max_wake_sequence-wake>=2;
  }
  void restore_held(bool detaching=false) noexcept{
    if(held.empty())return;
    // Retiring the observer is still possible at sequence exhaustion:
    // a new observer starts with no announcements and sees the old highest
    // real wake for the requeued work. Same-observer requeue always needs a
    // fresh wake, pre-reserved by reserve_requeue.
    if(!detaching||wake<lim.max_wake_sequence)++wake;
    // Held data was the oldest prefix at collection. Only monotonically
    // newer occurrences may append while it is held. Prepend, preserving
    // FIFO without sorting, merging, or allocating any scratch memory.
    for(auto& e:held)e.wake=wake;
    pending.insert(pending.begin(),held.begin(),held.end());
    held.clear();held_batch={};
  }
  Reservation stage_simple(Kind kind,Batch batch={}) noexcept{
    if(active())return {busy};
    const bool rq=kind==Kind::requeue&&!held.empty();
    if(rq&&!wake_room(true))return {overflow};
    uint64_t t=fresh();if(!t)return {overflow};
    stage={kind,t,batch,drained};
    return {0,t,batch,drained};
  }
};

Provider::Provider(Identity owner,Identity queue,Limits lim,Hooks& h):impl_(new Impl{owner,queue,lim,h}){}
Provider::~Provider()=default;
int Provider::attach_worker(const Worker& w,const Identity& q){
  auto& i=*impl_;
  if(int e=i.queue_ok(q))return e;
  if(!valid(w)||w.process!=i.owner)return denied;
  if(i.active())return busy;
  if(valid(i.worker))return i.worker==w?already:busy;
  if(i.retired.size()>=i.lim.worker_history)return no_space;
  for(const auto& retired:i.retired)
    if(retired.thread.object==w.thread.object&&retired.thread.generation>=w.thread.generation)return stale;
  if(int e=i.h.authorize(Action::attach_worker,i.owner,i.queue,w))return e;
  i.worker=w;i.drained=0;
  // New observer sees real pending work. No synthetic wake for empty history.
  i.offered=i.announced=i.pending.empty()?i.wake:0;
  return 0;
}
int Provider::post(const Notice& notice,std::span<const Descriptor> descriptors){
  auto& i=*impl_;
  if(int e=i.owner_ok(notice.owner,notice.queue))return e;
  if(i.stage.kind==Kind::teardown)return busy;
  if(int e=i.h.authorize(Action::post,i.owner,i.queue,{}))return e;
  if(!notice.producer_sequence)return invalid;
  if(notice.producer_sequence==i.producer)return already;
  if(notice.producer_sequence<i.producer)return stale;
  if(i.producer==UINT64_MAX)return overflow;
  if(notice.producer_sequence!=i.producer+1)return stale;
  if(descriptors.size()>i.lim.capacity-i.pending.size()-i.held.size())return no_space;
  if(!i.wake_room())return overflow;
  uint64_t last=i.last_occurrence;
  for(const auto& d:descriptors){
    if(!valid(d.source)||d.source.space!=i.owner.space)return denied;
    if(!d.occurrence||d.occurrence<=last)return stale;
    if(int e=i.h.authorize_event(notice,d))return e;
    last=d.occurrence;
  }
  // Every descriptor has been validated. Capacity is reserved upfront, so
  // publication here can't allocate or partially append a notice.
  ++i.wake;
  for(const auto& d:descriptors)i.pending.push_back({d,i.wake});
  i.producer=notice.producer_sequence;i.last_occurrence=last;
  return 0;
}
Offered Provider::offer_notice(const Worker& w,const Identity& q){
  auto& i=*impl_;if(int e=i.worker_ok(w,q,Action::offer_notice))return {e};
  if(i.stage.kind==Kind::teardown)return {busy};
  // Stable outstanding offer until ack. Later notices coalesce into the next
  // offer, not into an already delivered but unacknowledged ticket.
  if(i.offered>i.announced)return {0,i.offered};
  if(i.wake>i.announced){i.offered=i.wake;return {0,i.offered};}
  return {};
}
int Provider::ack_notice(const Worker& w,const Identity& q,uint64_t seq){
  auto& i=*impl_;if(int e=i.worker_ok(w,q,Action::ack_notice))return e;
  if(i.stage.kind==Kind::teardown)return busy;
  if(!seq)return invalid;
  if(seq==i.announced)return already;
  if(seq<i.announced||seq!=i.offered)return stale;
  i.announced=seq;return 0;
}
Reservation Provider::reserve_collect(const PollRequest& req){
  auto& i=*impl_;if(int e=i.worker_ok(req.worker,req.queue,Action::collect))return {e};
  if(i.active()||!i.held.empty())return {busy};
  if(!req.continuation_ticket||!req.max_events||req.max_events>i.lim.batch_limit)return {invalid};
  if(req.wake_already_acknowledged!=i.drained||req.wake_upper_bound<i.drained||
     req.wake_upper_bound>i.announced)return {stale};
  size_t count=std::min<size_t>(req.max_events,i.pending.size());
  uint64_t through=req.wake_upper_bound;
  // A bounded batch must not acknowledge a wake that still has uncollected
  // descriptors. A late append has a strictly newer wake and cannot corrupt
  // the watermark or the reserved prefix.
  for(size_t k=count;k<i.pending.size();++k){
    uint64_t seq=i.pending[k].wake;
    if(seq<=through)through=seq-1;
  }
  if(through<i.drained)return {invalid}; // invariant of retained/requeued events
  uint64_t t=i.fresh();if(!t)return {overflow};
  Batch batch{};
  if(count){
    batch.id=t;batch.count=static_cast<uint32_t>(count);
    for(size_t k=0;k<count;++k)if(i.pending[k].d.error)++batch.error_count;
  }
  i.stage={Kind::collect,t,batch,through};
  return {0,t,batch,through};
}
int Provider::copy_batch(const Worker& w,const Identity& q,Batch b,std::span<Descriptor> out){
  auto& i=*impl_;if(int e=i.worker_ok(w,q,Action::inspect_batch))return e;
  if(!b.id||!b.count)return invalid;
  const std::vector<Entry>* source=nullptr;
  if(i.stage.kind==Kind::collect&&i.stage.batch==b)source=&i.pending;
  else if(i.held_batch==b)source=&i.held;
  else return stale;
  if(out.size()<b.count)return nomem;
  for(size_t k=0;k<b.count;++k)out[k]=(*source)[k].d;
  return 0;
}
int Provider::copy_pending(const Identity& owner,const Identity& q,std::span<Descriptor> out){
  auto& i=*impl_;if(int e=i.owner_ok(owner,q))return e;
  if(int e=i.h.authorize(Action::inspect_pending,i.owner,i.queue,{}))return e;
  if(out.size()<i.pending.size())return nomem;
  for(size_t k=0;k<i.pending.size();++k)out[k]=i.pending[k].d;
  return 0;
}
Reservation Provider::reserve_consume(const Worker& w,const Identity& q,Batch b){
  auto& i=*impl_;if(int e=i.worker_ok(w,q,Action::consume))return {e};
  if(!b.id||!b.count||i.held_batch!=b)return {stale};
  return i.stage_simple(Kind::consume,b);
}
Reservation Provider::reserve_requeue(const Worker& w,const Identity& q,Batch b){
  auto& i=*impl_;if(int e=i.worker_ok(w,q,Action::requeue))return {e};
  if(!b.id||!b.count||i.held_batch!=b)return {stale};
  return i.stage_simple(Kind::requeue,b);
}
Reservation Provider::reserve_retire(const Worker& w,const Identity& q){
  auto& i=*impl_;if(int e=i.worker_ok(w,q,Action::retire_worker))return {e};
  // A history slot was guaranteed at attach; no allocation on publication.
  return i.stage_simple(Kind::retire,i.held_batch);
}
Reservation Provider::reserve_teardown(const Identity& owner,const Identity& q){
  auto& i=*impl_;if(int e=i.owner_ok(owner,q))return {e};
  if(int e=i.h.authorize(Action::teardown,i.owner,i.queue,{}))return {e};
  return i.stage_simple(Kind::teardown,i.held_batch);
}
int Provider::publish(uint64_t transaction) noexcept{
  auto& i=*impl_;
  if(!transaction||!i.active()||i.stage.ticket!=transaction)return stale;
  const Stage s=i.stage;
  switch(s.kind){
    case Kind::collect:
      if(s.batch.count){
        auto end=i.pending.begin()+s.batch.count;
        for(auto it=i.pending.begin();it!=end;++it)i.held.push_back(*it);
        i.pending.erase(i.pending.begin(),end);
        i.held_batch=s.batch;
      }
      i.drained=s.watermark;
      break;
    case Kind::consume:
      i.delivered+=i.held.size();i.held.clear();i.held_batch={};
      break;
    case Kind::requeue:
      i.restore_held();break;
    case Kind::retire:
      i.restore_held(true);i.retired.push_back(i.worker);i.worker={};
      i.offered=i.announced=i.drained=0;
      break;
    case Kind::teardown:
      // Per-queue explicit discard, not delivered/progress. Provider's
      // external payload owner releases the inspected IDs in the same txn.
      i.discarded+=i.pending.size()+i.held.size();i.pending.clear();i.held.clear();
      i.held_batch={};i.worker={};i.closed=true;i.offered=i.announced=i.drained=0;
      break;
    case Kind::none:return stale;
  }
  i.stage={};return 0;
}
int Provider::abort(uint64_t transaction) noexcept{
  auto& i=*impl_;
  if(!transaction||!i.active()||i.stage.ticket!=transaction)return stale;
  // Nothing has removed pending descriptors, changed held batch ownership,
  // advanced acknowledgement or discarded data. Keep any late posts.
  i.stage={};return 0;
}
Status Provider::status()const noexcept{
  const auto& i=*impl_;
  return {i.closed,valid(i.worker),i.active(),static_cast<uint32_t>(i.pending.size()),
          static_cast<uint32_t>(i.held.size()),i.producer,i.wake,i.offered,
          i.announced,i.drained,i.delivered,i.discarded,i.held_batch};
}
} // namespace cider::unrosetta2::thread::workloop_events
