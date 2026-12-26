// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone deterministic tests with no system clock, actual fd, pid or signal.
#include "arch/arm64/threads/kevent_compat.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>
#include <vector>
using namespace cider::unrosetta2::thread::kevent_compat;
namespace {
constexpr Identity Q{7,999,1}, FD{7,11,2}, PROC{7,333,3}, SELF{7,55,4};
constexpr uint64_t base=0x1000,chg=base+55,out=base+4003;
constexpr Timeout now{TimeoutKind::relative,0};
constexpr std::byte poison{0xa5};
unsigned checks{};
#define CHECK(x) do{++checks;if(!(x)){std::fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x);std::abort();}}while(false)
struct Mock final:Hooks{
  Caller me{SELF,11};Clock time{100,1000};
  Identity fd=FD,proc=PROC;
  std::array<std::byte,16384> mem{};
  std::array<uint8_t,256> page{};
  std::vector<Effect> pending,published;
  std::vector<std::byte> shadow;
  uint64_t staged_addr{};
  std::map<int16_t,Readiness> readiness;
  int queue_err{},source_err{},sample_err{},clock_err{},read_err{},write_err{};
  bool wrong_space{},bad_signal{},allow_status=true,fail_after_stage{};
  std::optional<Action> fail;
  unsigned aborts{},sample_calls{};
  Mock(){page.fill(3);mem.fill(poison);}
  Caller caller()const noexcept override{return me;}
  int authorize_queue(const Caller& c,const Identity& q)noexcept override{
    CHECK(c==me);return q!=Q?1:queue_err;
  }
  int authorize_source(const Caller& c,const Event& e,Identity& result)noexcept override{
    CHECK(c==me);
    if(source_err)return source_err;
    if(e.filter==read_filter||e.filter==write_filter){if(e.ident!=5)return 9;result=fd;}
    else if(e.filter==proc_filter){if(e.ident!=44)return 3;if((e.fflags&note_exitstatus)&&!allow_status)return 13;result=proc;}
    else if(e.filter==signal_filter)result=bad_signal?PROC:c.process;
    else return 22;
    if(wrong_space)result.space++;
    return 0;
  }
  int sample(const Identity& s,const Event& e,Readiness& r)noexcept override{
    ++sample_calls;if(sample_err)return sample_err;
    if(s!=fd)return 9;
    r=readiness[e.filter];
    if((e.fflags&note_lowat)&&r.data<e.data&&!r.eof)r.ready=false;
    return 0;
  }
  int clock(Clock& t)noexcept override{if(clock_err)return clock_err;t=time;return 0;}
  bool valid(uint64_t a,size_t n,unsigned perm)noexcept{
    if(a<base||a-base>mem.size()||n>mem.size()-(a-base))return false;
    for(size_t k=0;k<n;k++)if(!(page[(a-base+k)/64]&perm))return false;
    return true;
  }
  int read(uint64_t a,std::span<std::byte> b)noexcept override{
    if(read_err)return read_err;
    if(!valid(a,b.size(),1))return 14;
    std::copy_n(mem.begin()+ptrdiff_t(a-base),b.size(),b.begin());return 0;
  }
  int validate_write(uint64_t a,size_t n)noexcept override{return valid(a,n,2)?0:14;}
  int reserve(const Effect& e)noexcept override{pending.push_back(e);return fail==e.action?12:0;}
  int stage_write(uint64_t a,std::span<const std::byte> b)noexcept override{
    if(!valid(a,b.size(),2))return 14;
    if(write_err)return write_err;
    staged_addr=a;shadow.assign(b.begin(),b.end());return fail_after_stage?14:0;
  }
  void publish()noexcept override{
    published.insert(published.end(),pending.begin(),pending.end());pending.clear();
    if(staged_addr)std::copy(shadow.begin(),shadow.end(),mem.begin()+ptrdiff_t(staged_addr-base));
    staged_addr=0;shadow.clear();
  }
  void abort()noexcept override{++aborts;pending.clear();staged_addr=0;shadow.clear();}
  Result send(Queue& q,std::initializer_list<Event> ev,size_t count=8,Timeout t=now,Format fmt=Format::qos72,bool errors=false){
    size_t idx=0,n=stride(fmt);
    for(const auto& e:ev)CHECK(!encode(fmt,e,std::span{mem}.subspan(chg-base+idx++*n,n)));
    return q.submit({fmt,chg,ev.size(),out,count,t,errors});
  }
  Event at(size_t idx=0,Format fmt=Format::qos72){
    Event e;size_t n=stride(fmt);CHECK(!decode(fmt,std::span<const std::byte>{mem}.subspan(out-base+idx*n,n),e));return e;
  }
  uint64_t ticket(int16_t f,uint64_t ident){
    for(auto it=published.rbegin();it!=published.rend();++it)
      if(it->action==Action::attach&&it->event.filter==f&&it->event.ident==ident)return it->ticket;
    return 0;
  }
  size_t effects(Action a)const{return std::count_if(published.begin(),published.end(),[a](const Effect& e){return a==e.action;});}
  void erase_output(){std::fill(mem.begin()+ptrdiff_t(out-base),mem.end(),poison);}
  bool output_untouched()const{return std::all_of(mem.begin()+ptrdiff_t(out-base),mem.end(),[](auto b){return b==poison;});}
};
Event ev(int16_t filter,uint64_t ident,uint16_t flags=add,uint32_t fflags=0,int64_t data=0){
  Event e;e.ident=ident;e.filter=filter;e.flags=flags;e.fflags=fflags;e.data=data;e.udata=0xdeadbeef12345678ULL;return e;
}
void codec(){
  for(auto f:{Format::legacy32,Format::kevent64,Format::qos72}){
    std::array<std::byte,80> b;b.fill(poison);
    Event e=ev(read_filter,0x1122334455667788,clear,0x76543210,-12345);
    e.qos=0x0400;e.ext[0]=11;e.ext[1]=22;e.ext[2]=33;e.ext[3]=44;e.xflags=0xaabbccdd;
    size_t n=stride(f);CHECK(!encode(f,e,std::span{b}.first(n)));
    CHECK(b[0]==std::byte{0x88}&&b[7]==std::byte{0x11}&&b[8]==std::byte{0xff}&&b[9]==std::byte{0xff});
    size_t off=f==Format::qos72?16:24;
    CHECK(b[off]==std::byte{0x78}&&b[off+7]==std::byte{0xde}&&b[n]==poison);
    if(f==Format::qos72)CHECK(b[13]==std::byte{4}&&b[24]==std::byte{0x10}&&b[28]==std::byte{0xdd}&&b[40]==std::byte{11}&&b[64]==std::byte{44});
    else CHECK(b[12]==std::byte{0x10}&&b[16]==std::byte{0xc7});
    Event d;CHECK(!decode(f,std::span<const std::byte>{b}.first(n),d));
    CHECK(d.ident==e.ident&&d.filter==e.filter&&d.flags==e.flags&&d.fflags==e.fflags&&d.data==-12345&&d.udata==e.udata);
    CHECK(d.ext[0]==(f==Format::legacy32?0:11)&&d.ext[3]==(f==Format::qos72?44:0));
    CHECK(decode(f,std::span<const std::byte>{b}.first(n-1),d)==22);
    Mock h;Queue q(Q,h);auto r=h.send(q,{ev(user_filter,1,add|oneshot,trigger|ffcopy|15,-99)},1,now,f);
    CHECK(!r.err&&r.events==1&&h.at(0,f).data==-99&&h.at(0,f).fflags==15&&q.registrations()==0);
  }
}
void fd_and_user(){
  Mock h;Queue q(Q,h);h.readiness[read_filter]={true,false,4,0,1};
  auto r=h.send(q,{ev(read_filter,5,add|clear,note_lowat,5),ev(write_filter,5,add,note_lowat,20)});
  CHECK(!r.err&&!r.events&&q.registrations()==2&&h.effects(Action::attach)==2);
  CHECK(h.published[0].source==FD&&h.published[1].source==FD);
  h.readiness[read_filter].data=7;h.readiness[write_filter]={true,false,901,0,1};
  CHECK(h.send(q,{},1).events==1);auto first=h.at();CHECK(first.ident==5);
  CHECK(h.send(q,{},1).events==1&&h.at().filter!=first.filter);
  CHECK(h.send(q,{},2).events==1&&h.at().filter==write_filter);
  h.readiness[read_filter].generation++;h.readiness[read_filter].eof=true;
  CHECK(h.send(q,{},4).events==2);
  bool saw=false;for(size_t k=0;k<2;k++)if(h.at(k).filter==read_filter)saw=(h.at(k).flags&eof)!=0;CHECK(saw);
  CHECK(!h.send(q,{ev(read_filter,5,del),ev(write_filter,5,del)},0).err&&q.registrations()==0);
  auto user=ev(user_filter,7,add|clear,ffcopy|trigger|3,17);
  CHECK(h.send(q,{user}).events==1&&h.at().fflags==3&&h.at().data==17);
  CHECK(!h.send(q,{}).events);
  CHECK(h.send(q,{ev(user_filter,7,0,ffor|trigger|8,-2)}).events==1&&h.at().fflags==11&&h.at().data==-2);
  CHECK(h.send(q,{ev(user_filter,7,disable,ffand|trigger|10,42)}).events==0);
  CHECK(h.send(q,{ev(user_filter,7,enable,0,42)}).events==1&&h.at().fflags==10);
  CHECK(!h.send(q,{ev(user_filter,7,del)},0).err);
  CHECK(!h.send(q,{ev(user_filter,99,add|eof|error)},1).events); // input cannot forge output EOF/error
  CHECK(!h.send(q,{ev(user_filter,99,del)},0).err);
  CHECK(h.send(q,{ev(user_filter,8,add|dispatch,trigger,1)}).events==1);
  CHECK(!h.send(q,{}).events);
  CHECK(h.send(q,{ev(user_filter,8,enable,0,1)}).events==1);
}
void proc_signal(){
  Mock h;Queue q(Q,h);
  auto r=h.send(q,{ev(proc_filter,44,add,note_fork|note_exec|note_exit|note_exitstatus),ev(signal_filter,2,add)},0);
  CHECK(!r.err&&q.registrations()==2);
  uint64_t p=h.ticket(proc_filter,44),s=h.ticket(signal_filter,2);CHECK(p&&s&&s!=p);
  CHECK(q.notify({PROC,p,note_fork})==0&&q.notify({PROC,p,note_exec})==0);
  CHECK(q.notify({SELF,s,0,4})==0&&q.notify({SELF,s,0,2})==0);
  CHECK(h.send(q,{}).events==2);
  for(size_t k=0;k<2;++k){auto e=h.at(k);if(e.filter==proc_filter)CHECK(e.fflags==(note_fork|note_exec)&&e.data==0);else CHECK(e.filter==signal_filter&&e.data==6);}
  CHECK(h.send(q,{}).events==0);
  CHECK(q.notify({PROC,p,note_exit})==22); // missing status is not a fabricated zero
  CHECK(q.notify({SELF,p,note_exit,0,true,512})==1);
  CHECK(q.notify({PROC,p,note_exit,0,true,512})==0);
  CHECK(q.notify({PROC,p,note_exit,0,true,512})==37);
  CHECK(h.send(q,{}).events==1&&h.at().fflags==(note_exit|note_exitstatus)&&(h.at().flags&eof)&&h.at().data==512);
  CHECK(q.registrations()==1&&q.notify({PROC,p,note_exec})==3);
  CHECK(!h.send(q,{ev(proc_filter,44,add|disable,note_exit)},0).err);
  uint64_t second=h.ticket(proc_filter,44);CHECK(second&&second!=p&&q.notify({PROC,p,note_exit})==3);
  CHECK(!q.notify({PROC,second,note_exit,0,false,0}));
  CHECK(!h.send(q,{}).events);
  h.source_err=3;CHECK(h.send(q,{ev(proc_filter,44,enable)}).events==1&&(h.at().flags&eof));
  h.source_err=0;
  CHECK(!q.retire_source(SELF)&&q.registrations()==0);
  h.allow_status=false;CHECK(h.send(q,{ev(proc_filter,44,add,note_exit|note_exitstatus)},0).err==13);
  CHECK(h.send(q,{ev(proc_filter,44,add,1)},0).err==45);
  CHECK(h.send(q,{ev(proc_filter,44,add,2)},0).err==45);
  CHECK(h.send(q,{ev(proc_filter,44,add,4)},0).err==45);
  h.bad_signal=true;CHECK(h.send(q,{ev(signal_filter,2)},0).err==1);
}
void timer_and_waits(){
  Mock h;Queue q(Q,h);auto timer=ev(timer_filter,1,add,timer_nsec,10);
  auto r=h.send(q,{timer},1,Timeout{TimeoutKind::relative,70});
  CHECK(r.pending&&r.has_wake_deadline&&r.next_wake_ns==110&&q.continuations()==1&&q.registrations()==1);
  auto ticket=r.pending;
  CHECK(q.resume(ticket).pending==ticket&&h.send(q,{}).err==16);
  h.me.thread++;CHECK(q.resume(ticket).err==1&&q.cancel_wait(ticket)==1);h.me.thread--;
  h.time.mono_ns=139;CHECK(q.resume(ticket).events==1&&h.at().data==3&&!q.continuations());
  CHECK(q.resume(ticket).err==2);
  h.time.mono_ns=140;CHECK(h.send(q,{}).events==1&&h.at().data==1);
  CHECK(!h.send(q,{ev(timer_filter,1,del)},0).err);
  h.time={500,1000};
  CHECK(h.send(q,{ev(timer_filter,2,add,timer_nsec|timer_absolute,900)}).events==1&&q.registrations()==0);
  r=h.send(q,{ev(timer_filter,3,add,timer_nsec|timer_absolute,2000)},1,Timeout{TimeoutKind::absolute_mono,700});
  CHECK(r.pending&&r.next_wake_ns==700);
  h.time.mono_ns=700;CHECK(!q.resume(r.pending).pending&&q.registrations()==1&&q.continuations()==0);
  h.time.mono_ns=1500;CHECK(h.send(q,{}).events==1&&q.registrations()==0);
  CHECK(h.send(q,{ev(timer_filter,4,add|oneshot,timer_nsec,-1)}).events==1&&q.registrations()==0);
  CHECK(h.send(q,{ev(timer_filter,4,add,3,5)},0).err==22);
  CHECK(h.send(q,{ev(timer_filter,4,add,0x100,5)},0).err==45);
  CHECK(h.send(q,{ev(timer_filter,4,add,timer_seconds,INT64_MAX)},0).err==34);
  CHECK(h.send(q,{ev(timer_filter,4,add,timer_absolute,-1)},0).err==34);
  r=h.send(q,{},1,{TimeoutKind::forever,0});CHECK(r.pending&&!r.has_wake_deadline);
  CHECK(q.cancel_wait(r.pending)==0&&q.continuations()==0);
  r=h.send(q,{},1,{TimeoutKind::absolute_mono,1200});CHECK(!r.err&&!r.pending&&!r.events);
  r=h.send(q,{},1,{TimeoutKind::relative,UINT64_MAX});CHECK(r.err==34);
  r=h.send(q,{},1,{TimeoutKind::forever,0});CHECK(r.pending);
  CHECK(!q.retire_caller(h.me)&&!q.continuations()&&q.resume(r.pending).err==2);
}
void receipts_and_failures(){
  Mock h;Queue q(Q,h); auto u=ev(user_filter,1,add|receipt|oneshot,trigger,3);
  auto r=h.send(q,{u,ev(-99,2)},2);
  CHECK(!r.err&&r.events==2&&(h.at(0).flags&error)&&h.at(0).data==0&&(h.at(1).flags&error)&&h.at(1).data==45);
  CHECK(q.registrations()==1&&h.send(q,{}).events==1&&q.registrations()==0);
  h.erase_output();auto before=h.published.size();
  CHECK(h.send(q,{ev(user_filter,1),ev(-99,2)},0).err==45&&q.registrations()==0&&h.published.size()==before&&h.output_untouched());
  h.fail=Action::attach;
  CHECK(h.send(q,{u},1).err==12&&q.registrations()==0&&h.output_untouched()&&h.aborts==1);
  h.fail.reset();h.fail_after_stage=true;
  CHECK(h.send(q,{u},1).err==14&&q.registrations()==0&&h.output_untouched()&&h.aborts==2&&h.pending.empty());
  h.fail_after_stage=false;CHECK(h.send(q,{u},1).events==1&&q.registrations()==1);
  h.erase_output();h.fail=Action::detach;
  CHECK(h.send(q,{}).err==12&&q.registrations()==1&&h.output_untouched());
  h.fail.reset();h.fail_after_stage=true;CHECK(h.send(q,{}).err==14&&q.registrations()==1&&h.output_untouched());
  h.fail_after_stage=false;CHECK(h.send(q,{}).events==1&&q.registrations()==0);
  CHECK(!h.send(q,{ev(user_filter,2)},0).err);
  h.fail=Action::update;CHECK(h.send(q,{ev(user_filter,2,0,trigger)},0).err==12);
  h.fail.reset();CHECK(!h.send(q,{}).events);
  h.sample_err=5;
  CHECK(h.send(q,{ev(read_filter,5)}).err==5&&q.registrations()==1);
  h.sample_err=0;CHECK(!h.send(q,{ev(read_filter,5)},0).err&&q.registrations()==2);
  before=h.published.size();h.fail=Action::detach;
  CHECK(q.retire_source(FD)==12&&q.registrations()==2&&h.published.size()==before);
  h.fail.reset();CHECK(!q.retire_source(FD)&&q.registrations()==1);
  h.fd.generation++;CHECK(!h.send(q,{ev(read_filter,5)},0).err);
  h.source_err=9;CHECK(h.send(q,{ev(write_filter,5)},0).err==9&&q.registrations()==2);
  h.source_err=0;h.fail=Action::detach;CHECK(q.shutdown()==12&&q.registrations()==2);
  h.fail.reset();CHECK(!q.shutdown()&&q.registrations()==0&&q.submit({}).err==9);
}
void invalid(){
  Mock h;Queue q(Q,h);Submission s;s.format=Format::qos72;
  s.changes=chg;s.nchanges=Queue::max_entries+1;CHECK(q.submit(s).err==22);
  s.nchanges=1;s.changes=UINT64_MAX-4;CHECK(q.submit(s).err==14);
  s.changes=0;CHECK(q.submit(s).err==14);
  s.changes=chg;s.nevents=1;CHECK(q.submit(s).err==14);
  s.events=out;h.page[(chg-base+72-1)/64]=0;
  CHECK(h.send(q,{ev(user_filter,3)},0).err==14);
  h.page.fill(3);h.page[(out-base+72-1)/64]=1;
  CHECK(h.send(q,{ev(user_filter,3)},1).err==14&&q.registrations()==0);
  h.page.fill(3);h.queue_err=1;CHECK(h.send(q,{ev(user_filter,3)},0).err==1);
  h.queue_err=0;h.wrong_space=true;CHECK(h.send(q,{ev(read_filter,5)},0).err==1);
  h.wrong_space=false;auto e=ev(user_filter,3); e.ext[3]=1;
  CHECK(h.send(q,{e},0).err==45);
  h.read_err=14;CHECK(h.send(q,{ev(user_filter,3)},0).err==14);
  h.read_err=0;h.clock_err=5;CHECK(h.send(q,{},0).err==5);
  h.clock_err=0;CHECK(!h.send(q,{ev(user_filter,3)},0).err);
  h.me.process.object++;CHECK(h.send(q,{},0).err==1);h.me.process=SELF;
  auto r=h.send(q,{},1,{TimeoutKind::forever,0});CHECK(r.pending);
  h.page[(out-base+72-1)/64]=1;
  CHECK(q.resume(r.pending).err==14&&q.continuations()==1);
  h.page.fill(3);CHECK(!q.cancel_wait(r.pending));
  // A new queue generation cannot accept tickets from an old object.
  uint64_t old=h.ticket(user_filter,3);CHECK(!q.shutdown());
  Queue next(Q,h);CHECK(!h.send(next,{ev(user_filter,3)},0).err&&h.ticket(user_filter,3)!=old);
}
} // namespace
int main(){codec();fd_and_user();proc_signal();timer_and_waits();receipts_and_failures();invalid();std::printf("kevent_compat: %u synthetic assertions passed\n",checks);}
