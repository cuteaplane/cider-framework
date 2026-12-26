// SPDX-License-Identifier: GPL-3.0-or-later
#include "kevent_compat.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <limits>
#include <map>
#include <new>
#include <optional>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace cider::unrosetta2::thread::kevent_compat {
namespace {
constexpr int perm=1,missing=2,esrch=3,ebadf=9,nomem=12,fault=14,busy=16,
    invalid=22,erange=34,already=37,unsupported=45,overflow=84;
template<class T> T get(std::span<const std::byte> b,size_t off) {
  using U=std::make_unsigned_t<T>;
  U v{};
  for(size_t i=0;i<sizeof(T);++i) v=static_cast<U>(v|(uint64_t(std::to_integer<uint8_t>(b[off+i]))<<(8*i)));
  return std::bit_cast<T>(v);
}
template<class T> void put(std::span<std::byte> b,size_t off,T x) {
  using U=std::make_unsigned_t<T>;
  U v=static_cast<U>(x);
  for(size_t i=0;i<sizeof(T);++i) b[off+i]=std::byte((v>>(8*i))&0xff);
}
bool valid(const Identity& i){return i.space&&i.object&&i.generation;}
bool valid(const Caller& c){return valid(c.process)&&c.thread;}
bool fd_filter(int16_t f){return f==read_filter||f==write_filter;}
bool supported_filter(int16_t f){return fd_filter(f)||f==proc_filter||f==signal_filter||f==timer_filter||f==user_filter;}
bool backed(int16_t f){return fd_filter(f)||f==proc_filter||f==signal_filter;}
bool range(uint64_t address,size_t n){return !n||(address&&n-1<=UINT64_MAX-address);}
bool add_time(uint64_t a,uint64_t b,uint64_t& result){if(b>UINT64_MAX-a)return false;result=a+b;return true;}
uint32_t alloc_epoch(){
  static std::atomic<uint32_t> seq{};
  auto n=seq.load(std::memory_order_relaxed);
  while(n!=UINT32_MAX) if(seq.compare_exchange_weak(n,n+1,std::memory_order_relaxed))return n+1;
  return 0;
}
constexpr uint32_t proc_mask=note_exit|note_exec|note_fork|note_exitstatus;
constexpr uint32_t user_bits=0x00ffffff, user_control=0xc0000000;
constexpr uint16_t behavior=oneshot|clear|dispatch;
constexpr uint16_t input_flags=add|del|enable|disable|behavior|receipt;
struct Key {
  int16_t filter; uint64_t ident;
  auto operator<=>(const Key&)const=default;
};
struct Note {
  Event e;
  Identity source{};
  uint64_t ticket{},deadline{},interval{},last_readiness{};
  uint64_t signal_count{};
  uint32_t proc_bits{},proc_status{},user_flags{};
  bool enabled{},attached{},terminal{},active{},timer_armed{},readiness_seen{};
};
struct Pending {
  Caller caller;
  Submission sub;
  std::optional<uint64_t> expires;
};
struct State {
  std::map<Key,Note> notes;
  std::map<uint64_t,Pending> waits;
  uint32_t serial{};
  bool closed{};
  std::optional<uint64_t> last_mono;
  std::optional<Key> cursor;
  std::optional<Identity> owner; // single virtual process queue scope
};
struct Plan {
  std::vector<Effect> effects;
  std::vector<Event> output;
  Format format{};
  uint64_t out_addr{};
};
}  // namespace

int decode(Format f,std::span<const std::byte> b,Event& e) noexcept {
  size_t n=stride(f); if(!n||b.size()!=n)return invalid;
  e={}; e.ident=get<uint64_t>(b,0); e.filter=get<int16_t>(b,8); e.flags=get<uint16_t>(b,10);
  if(f==Format::qos72){
    e.qos=get<int32_t>(b,12); e.udata=get<uint64_t>(b,16); e.fflags=get<uint32_t>(b,24);
    e.xflags=get<uint32_t>(b,28); e.data=get<int64_t>(b,32);
    for(size_t i=0;i<4;++i)e.ext[i]=get<uint64_t>(b,40+i*8);
  }else{
    e.fflags=get<uint32_t>(b,12);e.data=get<int64_t>(b,16);e.udata=get<uint64_t>(b,24);
    if(f==Format::kevent64)for(size_t i=0;i<2;++i)e.ext[i]=get<uint64_t>(b,32+i*8);
  }
  return 0;
}
int encode(Format f,const Event& e,std::span<std::byte> b) noexcept {
  size_t n=stride(f);if(!n||b.size()!=n)return invalid;
  std::fill(b.begin(),b.end(),std::byte{});
  put(b,0,e.ident);put(b,8,e.filter);put(b,10,e.flags);
  if(f==Format::qos72){
    put(b,12,e.qos);put(b,16,e.udata);put(b,24,e.fflags);put(b,28,e.xflags);put(b,32,e.data);
    for(size_t i=0;i<4;++i)put(b,40+i*8,e.ext[i]);
  }else{
    put(b,12,e.fflags);put(b,16,e.data);put(b,24,e.udata);
    if(f==Format::kevent64)for(size_t i=0;i<2;++i)put(b,32+i*8,e.ext[i]);
  }
  return 0;
}

struct Queue::Impl {
  Identity queue;
  Hooks& h;
  State state;
  uint32_t epoch;
  uint64_t fresh(State& s) const{return s.serial==UINT32_MAX?0:(uint64_t(epoch)<<32)|++s.serial;}
  int check(State& s,const Caller& c) const {
    if(!valid(queue)||!valid(c)||queue.space!=c.process.space||(s.owner&&*s.owner!=c.process))return perm;
    if(int e=h.authorize_queue(c,queue))return e;
    s.owner=c.process;return 0;
  }
  void effect(Plan& p,Action a,const Note& n){
    p.effects.push_back({a,queue,n.source,n.ticket,n.e});
  }
  void detach(Plan& p,Note& n){
    if(n.attached){effect(p,Action::detach,n);n.attached=false;}
  }
  template<class F> Result tx(F fn){
    if(!epoch)return {overflow};
    if(state.closed)return {ebadf};
    try{
      State s=state;Plan p;
      Result r=fn(s,p);if(r.err)return r;
      std::vector<std::byte> bytes(p.output.size()*stride(p.format));
      for(size_t i=0;i<p.output.size();++i){
        if(int e=encode(p.format,p.output[i],std::span{bytes}.subspan(i*stride(p.format),stride(p.format))))return {e};
      }
      for(const auto& e:p.effects)if(int rc=h.reserve(e)){h.abort();return {rc};}
      if(!bytes.empty())if(int e=h.stage_write(p.out_addr,bytes)){h.abort();return {e};}
      static_assert(std::is_nothrow_swappable_v<State>);
      std::swap(state,s);h.publish();return r;
    }catch(const std::bad_alloc&){return {nomem};}
  }
  int clock(State& s,Clock& t){
    if(int rc=h.clock(t))return rc;
    if(s.last_mono&&t.mono_ns<*s.last_mono)return invalid;
    s.last_mono=t.mono_ns;return 0;
  }
  static int set_timer(Note& n,const Event& e,const Clock& t){
    if(e.fflags&~0xfu)return unsupported;
    uint32_t unit=e.fflags&7;
    if(unit&&!std::has_single_bit(unit))return invalid;
    uint64_t scale=unit==timer_seconds?1000000000:unit==timer_usec?1000:unit==timer_nsec?1:1000000;
    bool abs=e.fflags&timer_absolute;
    if(abs&&e.data<0)return erange;
    uint64_t duration=0;
    if(e.data>0){
      if(uint64_t(e.data)>UINT64_MAX/scale)return erange;
      duration=uint64_t(e.data)*scale;
    }
    uint64_t delta=abs?(duration>t.wall_ns?duration-t.wall_ns:0):duration;
    if(!add_time(t.mono_ns,delta,n.deadline))return erange;
    n.interval=abs?0:duration;n.timer_armed=true;
    n.e.flags|=clear;if(abs)n.e.flags|=oneshot;
    return 0;
  }
  int change(State& s,Plan& p,Event e,const Caller& c,const Clock& t){
    if(!supported_filter(e.filter))return unsupported;
    if(e.flags&~input_flags)return unsupported;
    Key k{e.filter,e.ident};auto it=s.notes.find(k);bool exists=it!=s.notes.end();
    bool drop=e.flags&del;
    if(drop){if(!exists)return missing;detach(p,it->second);s.notes.erase(it);return 0;}
    if(!exists&&!(e.flags&add))return missing;
    // A terminal process note has detached from its source but may hold an
    // undelivered exit event from when it was disabled. Enable/disable that
    // existing note without requiring or granting new access to the dead pid.
    if(exists&&it->second.terminal){
      if((e.flags&~(enable|disable|receipt))||(e.fflags&&e.fflags!=it->second.e.fflags))
        return esrch;
      if(e.flags&enable)it->second.enabled=true;
      if(e.flags&disable)it->second.enabled=false;
      return 0;
    }
    // Opaque guest cookie udata is allowed, but filter-dependent extension
    // semantics are not inferred. No host pointer is written into ext.
    if(e.xflags||std::any_of(std::begin(e.ext),std::end(e.ext),[](uint64_t x){return x!=0;}))return unsupported;
    if(e.qos){
      uint32_t raw=uint32_t(e.qos),q=(raw>>8)&63;
      if((raw&0xffffc000u)||!std::has_single_bit(q))return unsupported;
    }
    if(fd_filter(e.filter)&&e.ident>INT32_MAX)return ebadf;
    if(e.filter==proc_filter&&(!e.ident||e.ident>INT32_MAX))return esrch;
    if(e.filter==signal_filter&&(!e.ident||e.ident>=32))return invalid;
    if(fd_filter(e.filter)){
      if(e.fflags&~note_lowat)return unsupported;
      // NOTE_LOWAT can be used for both socket read/write and pipes.
    }else if(e.filter==proc_filter){
      if(e.fflags&~proc_mask)return unsupported;
      if((e.fflags&note_exitstatus)&&!(e.fflags&note_exit))return invalid;
    }else if(e.filter==signal_filter){
      if(e.fflags)return unsupported;
    }else if(e.filter==user_filter){
      if(e.fflags&~(user_bits|user_control|trigger))return unsupported;
    }
    Identity source=queue;
    if(backed(e.filter)){
      if(int rc=h.authorize_source(c,e,source))return rc;
      if(!valid(source)||source.space!=c.process.space)return perm;
      if(e.filter==signal_filter&&source!=c.process)return perm;
    }
    Note n=exists?it->second:Note{};
    if(exists&&n.source!=source)return esrch; // object generation changed; close old registration first
    if(exists&&n.terminal)return esrch;
    if(!exists){
      if(s.notes.size()>=Queue::max_entries)return nomem;
      n.e=e;n.source=source;n.enabled=true;n.attached=true;
      n.e.flags=e.flags&behavior;
    }else{
      n.e.udata=e.udata;n.e.fflags=e.fflags;n.e.data=e.data;
      if(e.flags&add){n.enabled=true;n.e.flags=e.flags&behavior;}
    }
    if(e.flags&enable)n.enabled=true;
    if(e.flags&disable)n.enabled=false;
    switch(e.filter){
      case proc_filter:case signal_filter:
        n.e.flags|=clear;n.e.data=0;break;
      case user_filter:{
        auto bits=e.fflags&user_bits;
        if(!exists)n.user_flags=bits;
        else switch(e.fflags&user_control){
          case ffand:n.user_flags&=bits;break;
          case ffor:n.user_flags|=bits;break;
          case ffcopy:n.user_flags=bits;break;
          default:break;
        }
        if(e.fflags&trigger)n.active=true;
        break;
      }
      case timer_filter:
        if(exists&&((it->second.e.fflags^e.fflags)&timer_absolute))return invalid;
        if(int rc=set_timer(n,e,t))return rc;
        break;
      case read_filter:case write_filter:
        // A touch is a fresh registration interest. Reevaluate readiness.
        n.readiness_seen=false;break;
    }
    if(!exists&&!(n.ticket=fresh(s)))return overflow;
    effect(p,exists?Action::update:Action::attach,n);
    if(exists)it->second=n;else s.notes.emplace(k,n);
    return 0;
  }

  Result collect(State& s,Plan& p,const Submission& sub,const Clock& t,
                 const std::optional<uint64_t>& expires,const Caller& c,uint64_t pending){
    p.format=sub.format;p.out_addr=sub.events;
    auto finish=[&](){if(pending)s.waits.erase(pending);return Result{0,p.output.size()};};
    if(!p.output.empty()||!sub.nevents||sub.error_events_only)return finish();
    // Visit each registration once, round-robin after the last delivered
    // key, so a level-triggered fd cannot starve later ready registrations.
    std::optional<uint64_t> next;
    size_t left=s.notes.size();
    auto it=s.cursor?s.notes.upper_bound(*s.cursor):s.notes.begin();
    while(left-- && !s.notes.empty()){
      if(it==s.notes.end())it=s.notes.begin();
      auto& n=it->second;
      if(!n.enabled){++it;continue;}
      Event e=n.e;e.fflags=0;e.data=0;
      bool ready=false;
      if(fd_filter(n.e.filter)){
        Readiness r;
        if(int rc=h.sample(n.source,n.e,r))return {rc};
        if(r.data<0)return {invalid};
        ready=r.ready||r.eof;
        if(!ready)n.readiness_seen=false;
        else if(n.e.flags&clear){
          if(!r.generation)return {invalid};
          if(n.readiness_seen&&n.last_readiness==r.generation)ready=false;
        }
        if(ready){n.readiness_seen=true;n.last_readiness=r.generation;e.data=r.data;e.fflags=r.fflags;if(r.eof)e.flags|=eof;}
      }else if(n.e.filter==proc_filter){
        ready=n.proc_bits!=0;e.fflags=n.proc_bits;e.data=n.proc_status;
        if(n.terminal)e.flags|=eof|oneshot;
        if(ready){n.proc_bits=0;n.proc_status=0;}
      }else if(n.e.filter==signal_filter){
        ready=n.signal_count!=0;e.data=int64_t(n.signal_count);if(ready)n.signal_count=0;
      }else if(n.e.filter==user_filter){
        ready=n.active;e.fflags=n.user_flags;e.data=n.e.data;
        if(ready&&(n.e.flags&clear))n.active=false;
      }else{
        if(n.timer_armed&&t.mono_ns>=n.deadline){
          ready=true;uint64_t count=1;
          if(n.interval){
            uint64_t elapsed=t.mono_ns-n.deadline;
            uint64_t passed=elapsed/n.interval;
            count=passed>=uint64_t(INT64_MAX)?uint64_t(INT64_MAX):passed+1;
            uint64_t delta=n.interval-elapsed%n.interval;
            if(!add_time(t.mono_ns,delta,n.deadline))n.timer_armed=false;
          }else n.timer_armed=false;
          e.data=int64_t(count);
        }
        if(n.timer_armed)next=next?std::min(*next,n.deadline):n.deadline;
      }
      if(!ready){++it;continue;}
      p.output.push_back(e);s.cursor=it->first;
      if(e.flags&oneshot){detach(p,n);it=s.notes.erase(it);}
      else{
        if(e.flags&dispatch)n.enabled=false;
        ++it;
      }
      if(p.output.size()>=sub.nevents)break;
    }
    if(!p.output.empty()||(expires&&t.mono_ns>=*expires))return finish();
    if(expires)next=next?std::min(*expires,*next):*expires;
    if(!pending){
      if(s.waits.size()>=Queue::max_pending)return {nomem};
      if(!(pending=fresh(s)))return {overflow};
      Pending w{c,sub,expires};w.sub.nchanges=0;w.sub.changes=0;
      s.waits.emplace(pending,w);
    }
    return {0,0,pending,next.value_or(0),next.has_value()};
  }
};
Queue::Queue(Identity q,Hooks& h):impl_(new Impl{q,h,{},alloc_epoch()}){}
Queue::~Queue()=default;

Result Queue::submit(const Submission& sub){
  auto& i=*impl_;
  return i.tx([&](State& s,Plan& p)->Result{
    Caller c=i.h.caller();if(int e=i.check(s,c))return {e};
    if(std::any_of(s.waits.begin(),s.waits.end(),[&](const auto& a){return a.second.caller==c;}))return {busy};
    size_t n=stride(sub.format);
    if(!n||sub.nchanges>max_entries||sub.nevents>max_entries)return {invalid};
    if(!range(sub.changes,sub.nchanges*n)||!range(sub.events,sub.nevents*n))return {fault};
    if(sub.nevents)if(int e=i.h.validate_write(sub.events,sub.nevents*n))return {e};
    Clock t;if(int e=i.clock(s,t))return {e};
    std::optional<uint64_t> expires;
    switch(sub.timeout.kind){
      case TimeoutKind::relative:{uint64_t deadline;if(!add_time(t.mono_ns,sub.timeout.ns,deadline))return {erange};expires=deadline;break;}
      case TimeoutKind::absolute_mono:expires=sub.timeout.ns;break;
      case TimeoutKind::forever:break;
      default:return {invalid};
    }
    std::vector<std::byte> bytes(sub.nchanges*n);
    if(!bytes.empty())if(int e=i.h.read(sub.changes,bytes))return {e};
    for(size_t k=0;k<sub.nchanges;++k){
      Event e;if(int rc=decode(sub.format,std::span<const std::byte>{bytes}.subspan(k*n,n),e))return {rc};
      e.flags&=~0xf000u; // XNU strips EV_SYSFLAGS on copyin; no guest-forged EOF/error.
      int rc=i.change(s,p,e,c,t);
      if(rc||(e.flags&receipt)){
        if(p.output.size()<sub.nevents){e.flags|=error;e.data=rc;p.output.push_back(e);}
        else if(rc)return {rc}; // failed change with no room for EV_ERROR: fail atomically
      }
    }
    return i.collect(s,p,sub,t,expires,c,0);
  });
}
Result Queue::resume(uint64_t pending){
  auto& i=*impl_;
  return i.tx([&](State& s,Plan& p)->Result{
    Caller c=i.h.caller();if(int e=i.check(s,c))return {e};
    auto it=s.waits.find(pending);
    if(it==s.waits.end())return {missing};
    const Pending w=it->second;
    if(w.caller!=c)return {perm};
    if(w.sub.nevents)if(int e=i.h.validate_write(w.sub.events,w.sub.nevents*stride(w.sub.format)))return {e};
    Clock t;if(int rc=i.clock(s,t))return {rc};
    return i.collect(s,p,w.sub,t,w.expires,c,pending);
  });
}
int Queue::cancel_wait(uint64_t pending){
  auto& i=*impl_;return i.tx([&](State& s,Plan&)->Result{
    Caller c=i.h.caller();if(int e=i.check(s,c))return {e};
    auto it=s.waits.find(pending);
    if(it==s.waits.end())return {missing};
    if(it->second.caller!=c)return {perm};
    s.waits.erase(it);return {};
  }).err;
}
int Queue::notify(const Notice& notice){
  auto& i=*impl_;return i.tx([&](State& s,Plan& p)->Result{
    if(!notice.ticket||!valid(notice.source)||notice.source.space!=i.queue.space)return {perm};
    for(auto it=s.notes.begin();it!=s.notes.end();++it){
      auto& n=it->second;
      if(n.ticket!=notice.ticket)continue;
      if(n.source!=notice.source)return {perm};
      if(n.terminal)return {already};
      if(n.e.filter==signal_filter){
        if(notice.flags||!notice.count)return {invalid};
        if(notice.count>uint64_t(INT64_MAX)-n.signal_count)return {overflow};
        n.signal_count+=notice.count;return {};
      }
      if(n.e.filter!=proc_filter)return {unsupported};
      uint32_t bit=notice.flags;
      if(!std::has_single_bit(bit)||(bit&~(note_exit|note_exec|note_fork)))return {invalid};
      if(bit==note_exit&&(n.e.fflags&note_exitstatus)){
        if(!notice.has_exit_status)return {invalid};
        // Return real guest status only to notes with specifically authorized interest.
        n.proc_bits|=note_exitstatus;n.proc_status=notice.exit_status&0x000fffffu;
      }
      n.proc_bits|=bit&n.e.fflags;
      if(bit==note_exit){
        n.terminal=true; i.detach(p,n);
        // A process vanished without an interested event: no registration remains.
        if(!n.proc_bits)s.notes.erase(it);
      }
      return {};
    }
    return {esrch};
  }).err;
}
int Queue::retire_source(const Identity& src){
  auto& i=*impl_;return i.tx([&](State& s,Plan& p)->Result{
    if(!valid(src)||src.space!=i.queue.space)return {perm};
    for(auto it=s.notes.begin();it!=s.notes.end();){
      auto& n=it->second;
      if(n.source==src&&backed(n.e.filter)&&!n.terminal){i.detach(p,n);it=s.notes.erase(it);}
      else ++it;
    }
    return {};
  }).err;
}
int Queue::retire_caller(const Caller& c){
  auto& i=*impl_;return i.tx([&](State& s,Plan&)->Result{
    if(!valid(c)||c.process.space!=i.queue.space)return {perm};
    std::erase_if(s.waits,[&](const auto& item){return item.second.caller==c;});return {};
  }).err;
}
int Queue::shutdown(){
  auto& i=*impl_;if(i.state.closed)return 0;
  return i.tx([&](State& s,Plan& p)->Result{
    for(auto& [key,n]:s.notes)i.detach(p,n);
    s.notes.clear();s.waits.clear();s.closed=true;return {};
  }).err;
}
size_t Queue::registrations()const noexcept{return impl_->state.notes.size();}
size_t Queue::continuations()const noexcept{return impl_->state.waits.size();}
} // namespace cider::unrosetta2::thread::kevent_compat
