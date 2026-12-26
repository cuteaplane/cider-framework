// SPDX-License-Identifier: GPL-3.0-or-later
#include "workloop_sync.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <limits>
#include <map>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

namespace cider::unrosetta2::thread::workloop {
namespace {
static_assert(std::endian::native == std::endian::little);
constexpr int perm=1, missing=2, interrupted=4, no_memory=12, fault=14,
              busy=16, cross_device=18, invalid=22, range=34, already=37, unsupported=45,
              stale=70, overflow=84, owner_dead=105, too_big=7;
constexpr bool guest_range(uint64_t a, size_t n) {
  return n==0 || (a && !(a&7) && n-1<=std::numeric_limits<uint64_t>::max()-a);
}
// Basic pthread priorities only, not workqueue event-manager/scheduler priority.
// Darwin encodes QoS as one bit above the signed relative-priority byte.
int qos_class(int32_t raw, unsigned& out) {
  uint32_t v=static_cast<uint32_t>(raw);
  if (v & 0xffffc000u) return unsupported;
  unsigned q=(v>>8)&63u;
  if (!q) { out=0; return v ? range : 0; }
  if (!std::has_single_bit(q)) return range;
  out=std::bit_width(q);
  return 0;
}
// Isolate continuations even if the same numeric workloop id is destroyed and recreated.
uint32_t new_epoch() noexcept {
  static std::atomic<uint32_t> last{};
  auto v=last.load(std::memory_order_relaxed);
  while (v!=UINT32_MAX) if (last.compare_exchange_weak(v,v+1,std::memory_order_relaxed)) return v+1;
  return 0;
}
struct Note { uint64_t ticket{}; Thread actor{}; unsigned qos{}; bool woken{}; };
struct Continuation { Thread actor{}; bool ready{}; };
struct Data {
  std::map<uint64_t,Note> notes;
  std::map<uint64_t,Continuation> continuations;
  std::optional<Event> req;
  bool active{}, closed{};
  Thread owner{}, servicer{};
  unsigned owner_flags{}, qos{}, boost{};
  uint64_t serial{}, worker{};
};
struct Plan {
  std::vector<Effect> effects;
  uint64_t output{};
  Event event{};
  bool end_on_stale{};
};
}  // namespace

struct Machine::Impl {
  uint64_t id; Hooks& h; Data state; uint32_t epoch;
  uint64_t fresh(Data& d) const { return d.serial==UINT32_MAX?0:(uint64_t{epoch}<<32)|++d.serial; }
  void effect(Plan& p,Action a,uint64_t ident,Thread t=0,uint64_t ticket=0,unsigned qos=0) {
    p.effects.push_back({a,id,ident,t,ticket,qos});
  }
  int synchronize(Data& d, Plan& p) {
    bool need=!d.closed && d.active && !d.owner && !d.servicer;
    // Queued requests are capability-like: losing ownership of a serial makes
    // a delayed worker callback harmless even if the ident is immediately reused.
    if (d.worker && (!need || d.qos!=state.qos)) {
      effect(p,Action::cancel_worker,id,0,d.worker); d.worker=0;
    }
    if (need && !d.worker) {
      if (!(d.worker=fresh(d))) return overflow;
      effect(p,Action::request_worker,id,0,d.worker,d.qos);
    }
    Thread old_target=state.owner?state.owner:state.servicer;
    Thread target=d.owner?d.owner:d.servicer;
    unsigned boost=0;
    if (target) {
      if (d.active) boost=d.qos;
      for (const auto& [ident,n]:d.notes) if (n.ticket&&!n.woken) boost=std::max(boost,n.qos);
    }
    if (old_target && old_target!=target && state.boost)
      effect(p,Action::set_override,id,old_target);
    if (target && (target!=old_target ? boost!=0 : boost!=state.boost))
      effect(p,Action::set_override,id,target,0,boost);
    d.boost=boost;
    return 0;
  }
  template<class F> Result run(F f) {
    if (!id || id==UINT64_MAX) return {invalid};
    if (!epoch) return {overflow};
    try {
      Data d=state; Plan p;
      Result r=f(d,p);
      if (r.err) {
        if (r.err!=stale || !p.end_on_stale || !state.owner || state.owner!=h.current()) return r;
        // Stale END is the only semantic error that may terminate ownership.
        // Discard all prior changes in this batch before honoring that exception.
        d=state; p=Plan{}; d.owner=0; d.owner_flags=0;
      }
      if (int e=synchronize(d,p)) return {e};
      for (const auto& a:p.effects) if (int e=h.reserve(a)) { h.abort(); return {e}; }
      if (p.output) {
        auto bytes=std::as_bytes(std::span{&p.event,size_t{1}});
        if (int e=h.stage_write(p.output,bytes)) { h.abort(); return {e}; }
      }
      static_assert(std::is_nothrow_swappable_v<Data>);
      std::swap(state,d); h.publish(); return r;
    } catch (const std::bad_alloc&) { return {no_memory}; }
  }
  void mark_ready(Data& d, Plan& p, uint64_t ident, Note& n) {
    if (n.ticket && !n.woken) {
      d.continuations.at(n.ticket).ready=true;
      effect(p,Action::resume,ident,n.actor,n.ticket);
    }
    n.woken=true;
  }
  Result change(Data& d, Plan& p, Event e, Thread caller) {
    if (e.filter!=-17 || e.xflags || (e.flags&~(add|del|enable|disable)) ||
        (e.fflags&~(request|wait|wake|update_qos|end_owner|discover_owner|ignore_stale))) return {unsupported};
    unsigned op=e.fflags&(request|wait|wake);
    if (!std::has_single_bit(op) || !e.ident ||
        ((op==request)!=(e.ident==id)))
      return {invalid};
    bool dropping=e.flags&del, soft= dropping && (e.flags&add), rq=op==request;
    if (dropping) e.flags&=~add;
    if (e.flags&disable) e.flags&=~enable;
    auto it=d.notes.find(e.ident);
    bool exists=rq?d.req.has_value():it!=d.notes.end();
    if (!exists && (dropping || !(e.flags&add))) return {soft?0:missing};
    if ((e.fflags&discover_owner) && (dropping || !e.ext[1])) return {invalid};
    if ((e.fflags&update_qos) && (dropping || !rq || !(e.flags&add))) return {invalid};
    if (!rq && ((op==wait && (e.fflags&end_owner)) ||
                (!exists && ((e.fflags&end_owner) || !(e.flags&disable))) ||
                (!dropping && (e.flags&enable)))) return {invalid};
    if (rq && (e.flags&disable)) return {unsupported};
    unsigned q=0;
    if (!dropping) {
      if (int rc=qos_class(e.qos,q)) return {rc};
      if (rq && (!exists || (e.fflags&update_qos)) && !q) return {range};
    }
    if (e.ext[1]) {
      uint64_t word{};
      if (!guest_range(e.ext[1],sizeof(word))) return {fault};
      if (int rc=h.read(e.ext[1],std::as_writable_bytes(std::span{&word,size_t{1}}))) return {rc};
      if (((word^e.ext[3])&e.ext[2])!=0) {
        if (e.fflags&end_owner) {
          p.end_on_stale=true;
          if (d.owner==caller) { d.owner=0; d.owner_flags=0; }
        }
        if (!(e.fflags&ignore_stale)) { p.end_on_stale=(e.fflags&end_owner)!=0; return {stale}; }
        return {};
      }
      e.ext[3]=word;
      if (e.fflags&discover_owner) {
        uint32_t name=static_cast<uint32_t>(word)&~3u;
        if (name) {
          Thread t=h.resolve_owner(name);
          if (!t) return {owner_dead};
          d.owner=t==d.servicer?0:t;
          d.owner_flags=d.owner?unsigned(word&3):0;
        }
      }
    }
    if ((e.fflags&end_owner) && d.owner==caller) { d.owner=0; d.owner_flags=0; }
    if (dropping) {
      if (rq) { d.req.reset(); d.qos=0; d.active=false; }
      else { mark_ready(d,p,e.ident,it->second); d.notes.erase(it); }
      effect(p,Action::detach,e.ident); return {};
    }
    if (rq) {
      if (!exists) effect(p,Action::attach,e.ident);
      if (!exists || (e.fflags&update_qos)) d.qos=q;
      else e.qos=d.req->qos;
      e.flags=exists?d.req->flags:static_cast<uint16_t>(e.flags|0x20); // XNU sets EV_CLEAR on attach
      e.data=0; d.req=e; d.active=true; return {};
    }
    if (!exists) {
      if (d.notes.size()>=Machine::max_waiters) return {no_memory};
      it=d.notes.emplace(e.ident,Note{}).first;
      effect(p,Action::attach,e.ident);
    }
    Note& n=it->second;
    if (op==wake) {
      if (n.woken) return {already};
      mark_ready(d,p,e.ident,n); return {};
    }
    if (n.woken) return {};
    // XNU kevent_register_wait_prepare rejects another thread on the same knote.
    // Retrying the same pending syscall must use resume(), not register twice.
    if (n.ticket) return {n.actor==caller?busy:cross_device};
    if (std::any_of(d.continuations.begin(),d.continuations.end(),
        [caller](const auto& item){return item.second.actor==caller;})) return {busy};
    if (d.continuations.size()>=Machine::max_waiters) return {no_memory};
    if (!(n.ticket=fresh(d))) return {overflow};
    n.actor=caller; n.qos=q;
    d.continuations.emplace(n.ticket,Continuation{caller,false});
    effect(p,Action::park,e.ident,caller,n.ticket,q);
    return {0,n.ticket};
  }
};

Machine::Machine(uint64_t id,Hooks& h):impl_(new Impl{id,h,{},new_epoch()}) {}
Machine::~Machine()=default;
Result Machine::apply(uint64_t address,size_t count) {
  auto& i=*impl_;
  return i.run([&](Data& d,Plan& p)->Result {
    if (d.closed) return {missing};
    Thread who=i.h.current(); if (!who) return {perm};
    if (count>max_changes) return {too_big};
    if (!guest_range(address,count*sizeof(Event))) return {fault};
    std::vector<Event> changes(count);
    if (count) if (int e=i.h.read(address,std::as_writable_bytes(std::span{changes}))) return {e};
    uint64_t pending=0;
    for (auto e:changes) {
      auto r=i.change(d,p,e,who); if (r.err) return r;
      if (r.pending) pending=r.pending;
    }
    if (pending && d.continuations.at(pending).ready) {
      // A later change in this atomic submission woke the same continuation.
      // The scheduler must not observe a transient park/resume pair.
      std::erase_if(p.effects,[pending](const Effect& a) {
        return a.ticket==pending && (a.action==Action::park || a.action==Action::resume);
      });
      d.continuations.erase(pending);
      for (auto& [ident,n]:d.notes) if (n.ticket==pending) { n.ticket=0; n.actor=0; }
      pending=0;
    }
    return {0,pending};
  });
}
Result Machine::resume(uint64_t ticket) {
  auto& i=*impl_; return i.run([&](Data& d,Plan&)->Result{
    if (d.closed) return {interrupted};
    auto it=d.continuations.find(ticket);
    if (it==d.continuations.end()) return {missing};
    if (it->second.actor!=i.h.current()) return {perm};
    if (!it->second.ready) return {0,ticket};
    d.continuations.erase(it);
    for (auto& [ident,n]:d.notes) if (n.ticket==ticket) { n.ticket=0; n.actor=0; }
    return {};
  });
}
Result Machine::claim(uint64_t ticket) {
  auto& i=*impl_; return i.run([&](Data& d,Plan& p)->Result {
    Thread t=i.h.current();
    if (!t || !ticket || d.closed || d.worker!=ticket || !i.h.assigned_worker(i.id,ticket,t)) return {perm};
    i.effect(p,Action::bind_worker,i.id,t,ticket); d.worker=0; d.servicer=t; return {};
  });
}
Result Machine::drain(uint64_t address) {
  auto& i=*impl_; return i.run([&](Data& d,Plan& p)->Result {
    if (!d.servicer || i.h.current()!=d.servicer) return {perm};
    if (!d.active || d.owner) return {};
    if (!guest_range(address,sizeof(Event))) return {fault};
    p.event=*d.req; p.output=address; d.active=false;
    return {0,0,1};
  });
}
Result Machine::relinquish() {
  auto& i=*impl_; return i.run([&](Data& d,Plan& p)->Result {
    if (!d.servicer || d.servicer!=i.h.current()) return {perm};
    i.effect(p,Action::end_service,i.id,d.servicer); d.servicer=0; return {};
  });
}
Result Machine::retire(Thread who) {
  auto& i=*impl_; return i.run([&](Data& d,Plan& p)->Result {
    if (!who || d.closed) return {invalid};
    if (d.owner==who) { d.owner=0; d.owner_flags=0; }
    if (d.servicer==who) { i.effect(p,Action::end_service,i.id,who); d.servicer=0; }
    std::erase_if(d.notes,[&](const auto& item){
      if (item.second.actor!=who) return false;
      if (item.second.ticket && !item.second.woken) i.effect(p,Action::cancel_park,item.first,who,item.second.ticket);
      i.effect(p,Action::detach,item.first); return true;
    });
    std::erase_if(d.continuations,[who](const auto& item){return item.second.actor==who;});
    return {};
  });
}
Result Machine::shutdown() {
  auto& i=*impl_; return i.run([&](Data& d,Plan& p)->Result {
    if (d.closed) return {};
    for (auto& [ident,n]:d.notes) {
      i.mark_ready(d,p,ident,n); i.effect(p,Action::detach,ident);
    }
    if (d.req) i.effect(p,Action::detach,i.id);
    if (d.servicer) i.effect(p,Action::end_service,i.id,d.servicer);
    d.req.reset(); d.notes.clear(); d.continuations.clear(); d.active=false;
    d.owner=0; d.owner_flags=0; d.servicer=0; d.qos=0; d.closed=true; return {};
  });
}
Status Machine::status() const noexcept {
  const auto& d=impl_->state;
  return {d.owner,d.servicer,d.worker,d.owner_flags,d.qos,d.boost,d.notes.size(),
          d.continuations.size(),d.req.has_value(),d.active};
}
}  // namespace cider::unrosetta2::thread::workloop
