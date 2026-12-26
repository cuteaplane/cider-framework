// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone synthetic test: no guest image, kernel, scheduler thread or device.
#include "arch/arm64/threads/workloop_sync.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <optional>
#include <vector>
using namespace cider::unrosetta2::thread::workloop;

namespace {
constexpr uint64_t wl=0xddee, base=0x1000, boundary=base+64, word=base+1280, output=base+1400;
constexpr int32_t utility=0x0400, interactive=0x2000;
constexpr Thread A=111, B=222, W=333;
unsigned checks=0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x); std::abort(); } } while(0)
struct Mock final: Hooks {
  std::array<std::byte,4096> mem{};
  std::array<uint8_t,64> perm{}; // 64-byte discontiguous guest pages
  Thread me=A; bool know=true, can_bind=true, fail_write=false;
  int read_fail_nr{}, reads{};
  uint64_t assigned{};
  std::optional<Action> fail;
  std::vector<Effect> staged, published;
  uint64_t dest{}; std::vector<std::byte> shadow;
  unsigned aborts{};
  Mock() { perm.fill(3); }
  Thread current() const noexcept override { return me; }
  Thread resolve_owner(uint32_t port) const noexcept override {
    if (!know) return 0;
    return port==0x100?A:port==0x200?B:port==0x300?W:0;
  }
  bool assigned_worker(uint64_t id,uint64_t t,Thread who) const noexcept override {
    return can_bind && id==wl && t==assigned && who==W;
  }
  bool valid(uint64_t addr,size_t size,uint8_t mask) {
    if (addr<base || addr-base>mem.size() || size>mem.size()-(addr-base)) return false;
    for (size_t k=0;k<size;++k) if (!(perm[(addr-base+k)/64]&mask)) return false;
    return true;
  }
  int read(uint64_t addr,std::span<std::byte> bytes) noexcept override {
    if (++reads==read_fail_nr || !valid(addr,bytes.size(),1)) return 14;
    std::memcpy(bytes.data(),mem.data()+addr-base,bytes.size()); return 0;
  }
  int reserve(const Effect& a) noexcept override {
    staged.push_back(a); return fail==a.action?12:0; // may reserve and then fail
  }
  int stage_write(uint64_t addr,std::span<const std::byte> bytes) noexcept override {
    if (!valid(addr,bytes.size(),2)) return 14;
    dest=addr; shadow.assign(bytes.begin(),bytes.end()); return fail_write?14:0;
  }
  void publish() noexcept override {
    for (auto& a:staged) {
      if (a.action==Action::request_worker) assigned=a.ticket;
      if (a.action==Action::cancel_worker || a.action==Action::bind_worker) assigned=0;
    }
    published.insert(published.end(),staged.begin(),staged.end()); staged.clear();
    if (dest) std::memcpy(mem.data()+dest-base,shadow.data(),shadow.size());
    dest=0; shadow.clear();
  }
  void abort() noexcept override { ++aborts; staged.clear(); shadow.clear(); dest=0; }
  unsigned n(Action a) const {
    return static_cast<unsigned>(std::count_if(published.begin(),published.end(),
                                    [a](const Effect& x){return x.action==a;}));
  }
  void mirror(uint64_t value) { std::memcpy(mem.data()+word-base,&value,8); }
  Result send(Machine& m,std::initializer_list<Event> ev) {
    // Event at boundary-8 spans at least two distinct guest pages.
    std::memcpy(mem.data()+boundary-8-base,ev.begin(),ev.size()*sizeof(Event));
    return m.apply(boundary-8,ev.size());
  }
};
Event ev(uint64_t ident,uint32_t op,uint16_t flags,int qos=0) {
  Event e{}; e.ident=ident; e.fflags=op; e.flags=flags; e.qos=qos;
  return e;
}
Event discover(Event e,uint64_t mask=0,uint64_t expected=0) {
  e.fflags|=discover_owner; e.ext[1]=word; e.ext[2]=mask; e.ext[3]=expected; return e;
}
void request_and_output() {
  Mock h; Machine m(wl,h);
  CHECK(h.send(m,{ev(wl,request,add)}).err==34);
  CHECK(!m.status().registered && h.published.empty());
  auto req=ev(wl,request,add,utility); req.udata=UINT64_MAX-7; req.data=567;
  CHECK(h.send(m,{req}).err==0);
  auto ticket=m.status().worker_ticket; CHECK(ticket && m.status().active && h.n(Action::request_worker)==1);
  auto touch=ev(wl,request,0); touch.udata=0x1234567812345678;
  CHECK(h.send(m,{touch}).err==0 && m.status().qos==3 && h.n(Action::request_worker)==1);
  CHECK(m.claim(ticket).err==1); h.me=W;
  h.can_bind=false; CHECK(m.claim(ticket).err==1);
  h.can_bind=true; h.fail=Action::bind_worker; CHECK(m.claim(ticket).err==12 && m.status().worker_ticket==ticket);
  h.fail.reset(); CHECK(!m.claim(ticket).err && m.status().servicer==W);
  h.me=B; CHECK(m.drain(output).err==1 && m.status().active); h.me=W;
  auto pre=h.mem; h.fail_write=true; CHECK(m.drain(output).err==14 && m.status().active && pre==h.mem);
  h.fail_write=false; size_t last=(output-base+sizeof(Event)-1)/64; h.perm[last]=1;
  CHECK(m.drain(output).err==14 && pre==h.mem && m.status().active);
  h.perm[last]=3; CHECK(m.drain(output).events==1 && !m.status().active);
  Event got; std::memcpy(&got,h.mem.data()+output-base,sizeof(got));
  CHECK(got.ident==wl && got.udata==touch.udata && got.qos==utility && got.data==0 && (got.flags&32));
  CHECK(!m.drain(output).events && !m.status().active);
  h.fail=Action::end_service; CHECK(m.relinquish().err==12 && m.status().servicer==W);
  h.fail.reset(); CHECK(!m.relinquish().err && !m.status().servicer);
}
void wait_and_wake() {
  Mock h; Machine m(wl,h);
  auto w1=ev(1,wait,add|disable,utility), w2=ev(2,wait,add|disable,interactive), k1=ev(1,wake,0), k2=ev(2,wake,del);
  CHECK(h.send(m,{ev(1,wait,add)}).err==22 && !m.status().sync_notes);
  CHECK(h.send(m,{ev(wl,wait,add|disable)}).err==22);
  auto a=h.send(m,{w1}).pending; CHECK(a && m.status().continuations==1);
  CHECK(m.resume(a).pending==a); CHECK(h.send(m,{w1}).err==16);
  h.me=B; CHECK(m.resume(a).err==1); CHECK(h.send(m,{w1}).err==18);
  auto b=h.send(m,{w2}).pending; CHECK(b && b!=a && m.status().continuations==2 && m.status().sync_notes==2);
  CHECK(!h.send(m,{k1}).err && h.n(Action::resume)==1);
  CHECK(h.send(m,{k1}).err==37);
  CHECK(m.resume(b).pending==b); h.me=A; CHECK(!m.resume(a).pending && m.resume(a).err==2);
  CHECK(!h.send(m,{k2}).err && m.status().sync_notes==1);
  h.me=B; CHECK(!m.resume(b).err && m.status().continuations==0);
  auto early=ev(3,wake,add|disable); CHECK(!h.send(m,{early}).err);
  CHECK(!h.send(m,{ev(3,wait,add|disable)}).pending && !m.status().continuations && h.n(Action::park)==2);
  CHECK(!h.send(m,{ev(3,wake,add|del)}).err && !h.send(m,{ev(3,wake,add|del)}).err);
  CHECK(!h.send(m,{ev(1,wake,del)}).err);
  auto c=h.send(m,{w1,k1}); CHECK(!c.err && !c.pending && !m.status().continuations);
  CHECK(h.n(Action::park)==2 && h.n(Action::resume)==2);
  CHECK(!h.send(m,{ev(1,wake,del)}).err);
  auto old=h.send(m,{w1}).pending; CHECK(old && old!=a);
  CHECK(!h.send(m,{ev(1,wake,del)}).err);
  h.me=A; auto replacement=h.send(m,{w1}).pending; CHECK(replacement && replacement!=old);
  h.me=B; CHECK(!m.resume(old).err); h.me=A; CHECK(m.resume(replacement).pending==replacement);
  CHECK(!m.shutdown().err && m.resume(replacement).err==4 && m.status().sync_notes==0);
}
void ownership_and_stale() {
  Mock h; Machine m(wl,h); auto d=discover(ev(wl,request,add,utility));
  h.mirror(0x101); CHECK(!h.send(m,{d}).err);
  CHECK(m.status().owner==A && m.status().owner_flags==1 && m.status().inherited_qos==3 && !m.status().worker_ticket);
  h.me=B; auto pause=h.send(m,{ev(3,wait,add|disable,interactive)}).pending;
  CHECK(pause && m.status().inherited_qos==6);
  auto end=ev(wl,request|end_owner,0); CHECK(!h.send(m,{end}).err && m.status().owner==A);
  h.me=A; auto bad=discover(ev(wl,request|end_owner,0),0xff,0xad);
  CHECK(h.send(m,{bad}).err==70 && !m.status().owner && m.status().worker_ticket);
  auto cancelled=m.status().worker_ticket;
  h.mirror(0x202); CHECK(!h.send(m,{d}).err && m.status().owner==B && !m.status().worker_ticket);
  h.me=W; CHECK(m.claim(cancelled).err==1);
  h.me=B; auto ignored=bad; ignored.fflags|=ignore_stale;
  CHECK(!h.send(m,{ignored}).err && !m.status().owner && m.status().worker_ticket);
  CHECK(m.status().continuations==1); // ending ownership does not wake unrelated waiters
  h.me=A; h.mirror(0x404); CHECK(h.send(m,{d}).err==105 && !m.status().owner);
  h.mirror(0x101); CHECK(!h.send(m,{d}).err && m.status().owner==A);
  auto z=ev(7,wake|ignore_stale,add|disable); z.ext[1]=word; z.ext[2]=1; z.ext[3]=0;
  CHECK(!h.send(m,{z}).err && m.status().sync_notes==1);
  auto ext=z; ext.fflags|=intermediate|discover_owner;
  CHECK(h.send(m,{ext}).err==45 && m.status().owner==A && m.status().sync_notes==1);
  CHECK(!m.retire(A).err && !m.status().owner && m.status().worker_ticket);
  h.me=W; CHECK(!m.claim(m.status().worker_ticket).err); h.mirror(0x301);
  CHECK(!h.send(m,{d}).err && !m.status().owner && m.status().servicer==W);
  CHECK(!m.retire(B).err && h.n(Action::cancel_park)==1 && !m.status().continuations);
}
void failures() {
  auto req=ev(wl,request,add,utility); auto w=ev(7,wait,add|disable,utility);
  for (auto a:{Action::attach,Action::park,Action::request_worker}) {
    Mock h; Machine m(wl,h); h.fail=a;
    CHECK(h.send(m,{w,req}).err==12 && h.aborts==1 && h.staged.empty() && h.published.empty());
    CHECK(!m.status().registered && !m.status().sync_notes && !m.status().continuations);
    h.fail.reset(); CHECK(h.send(m,{w,req}).pending && m.status().registered);
  }
  for (auto a:{Action::resume,Action::detach}) {
    Mock h; Machine m(wl,h); auto t=h.send(m,{w}).pending; auto total=h.published.size();
    h.fail=a; CHECK(h.send(m,{ev(7,wake,del)}).err==12 && h.published.size()==total && m.resume(t).pending==t);
    h.fail.reset(); CHECK(!h.send(m,{ev(7,wake,del)}).err && !m.resume(t).err && m.status().sync_notes==0);
  }
  for (auto a:{Action::set_override,Action::cancel_worker}) {
    Mock h; Machine m(wl,h); CHECK(!h.send(m,{req}).err); auto ticket=m.status().worker_ticket;
    auto d=discover(req); h.mirror(0x101); h.fail=a; auto total=h.published.size();
    CHECK(h.send(m,{d}).err==12 && h.published.size()==total && !m.status().owner && m.status().worker_ticket==ticket);
    h.fail.reset(); CHECK(!h.send(m,{d}).err && m.status().owner==A && !m.status().worker_ticket);
  }
  Mock h; Machine m(wl,h); auto t=h.send(m,{w}).pending;
  h.fail=Action::cancel_park; CHECK(m.retire(A).err==12 && m.resume(t).pending==t);
  h.fail.reset(); CHECK(!m.retire(A).err && m.resume(t).err==2);
  CHECK(h.send(m,{req,ev(wl,request|update_qos,add)}).err==34 && !m.status().registered);
  CHECK(!h.send(m,{req}).err); auto old=m.status().worker_ticket;
  CHECK(!h.send(m,{ev(wl,request|update_qos,add,interactive)}).err && m.status().worker_ticket!=old && m.status().qos==6);
}
void bad_inputs() {
  Mock h; Machine m(wl,h); auto r=ev(wl,request,add,utility);
  CHECK(!m.apply(0,0).err && m.apply(0,1).err==14 && m.apply(UINT64_MAX-7,1).err==14);
  CHECK(m.apply(base+1,1).err==14 && m.apply(0,SIZE_MAX).err==7);
  auto bad=discover(r); bad.ext[1]=word+3; CHECK(h.send(m,{r,bad}).err==14 && !m.status().registered);
  h.perm[1]=0; CHECK(h.send(m,{r}).err==14 && !m.status().registered); h.perm[1]=3;
  h.mirror(0x101); h.read_fail_nr=h.reads+2;
  CHECK(h.send(m,{r,discover(r)}).err==14 && !m.status().registered && h.published.empty());
  h.read_fail_nr=0; CHECK(!h.send(m,{r,discover(r)}).err && m.status().owner==A);
  auto uq=r; uq.xflags=1; CHECK(h.send(m,{uq}).err==45);
  uq=r; uq.fflags=request|wait; CHECK(h.send(m,{uq}).err==22);
  uq=r; uq.filter=-1; CHECK(h.send(m,{uq}).err==45);
  h.me=0; CHECK(h.send(m,{r}).err==1);
  h.me=A; CHECK(!m.shutdown().err); CHECK(h.send(m,{r}).err==2);
  Mock g; Machine second(wl,g); CHECK(!g.send(second,{r}).err); auto previous=second.status().worker_ticket;
  CHECK(!second.shutdown().err); Machine third(wl,g); CHECK(!g.send(third,{r}).err);
  CHECK(previous!=third.status().worker_ticket);
}
}  // namespace
int main() {
  request_and_output(); wait_and_wake(); ownership_and_stale(); failures(); bad_inputs();
  std::printf("workloop_sync: %u synthetic assertions passed\n",checks);
}
