// SPDX-License-Identifier: GPL-3.0-or-later
// Plain local application event fixture. Uses the public host kevent API with
// its actual ordinary event engine and only self-owned file/pipe descriptors.
// No guest image, guest memory addressing, system/IPC/privileged APIs.
#include "kernel/kevent.h"
#include "kernel/commpage.h"
#include "kernel/ipc.h"
#include "kernel/log.h"
#include "kernel/proc.h"
#include "kernel/shm.h"
#include "kernel/signals.h"
#include "kernel/threads.h"

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <thread>
#include <unistd.h>

namespace {
[[noreturn]] void unavailable(const char* name){
  std::fprintf(stderr,"unexpected nonordinary fixture callback: %s\n",name);std::abort();
}
}

// Restrict external dependencies of the existing standalone host event API.
// Ordinary timer and epoll helpers run normally. Optional nonordinary
// services are not installed; accidental use is a hard fixture failure.
namespace idroid {
uint32_t g_log_mask=0;
void logf(const char*,...) {}
ThreadHost* current_thread(){return nullptr;}
bool thread_ending(){return false;}
int create_host_thread(pthread_t* t,const pthread_attr_t* attr,void*(*fn)(void*),void* arg){
  return pthread_create(t,attr,fn,arg);
}
namespace commpage {
uint64_t absolute_time(){
  static_assert(kTimebaseNumer==1&&kTimebaseDenom==1);
  timespec ts{};if(clock_gettime(CLOCK_MONOTONIC,&ts))std::abort();
  return uint64_t(ts.tv_sec)*1000000000ULL+uint64_t(ts.tv_nsec);
}
}
namespace ipc {
bool peek(uint32_t,uint32_t*,uint32_t*,uint64_t){unavailable("ipc peek");}
uint64_t receive_into(uint32_t,uint64_t,uint64_t,uint32_t,uint32_t*,uint32_t*,bool*,uint64_t){unavailable("ipc receive");}
uint64_t ready_hook_key(uint32_t){unavailable("ipc identity");}
uint64_t kobject_key(uint32_t,mig::Kobj){unavailable("ipc workloop owner lookup");}
uint64_t set_ready_hook(uint32_t,ReadyHook,uint64_t){unavailable("ipc observer");}
void set_ready_batch_hook(ReadyBatchHook){unavailable("ipc batch observer");}
void clear_ready_hook(uint32_t,uint64_t){unavailable("ipc observer teardown");}
}
namespace proc {
int32_t self_pid(){return static_cast<int32_t>(getpid());}
std::atomic<uint32_t>* events_word(){return nullptr;} // no process source installed
bool poll_children(){return false;} // this fixture creates no child
void unwatch_exit(ExitWatch*){unavailable("process observer teardown");}
bool event_state(int32_t,uint32_t*,uint32_t*,bool*,int32_t*,ExitWatch**){unavailable("process observation");}
void post_signal(int32_t,int){unavailable("signal post");}
uint32_t signal_posts(int32_t,int){unavailable("signal observation");}
void set_signal_watched(bool){unavailable("signal watch registration");}
uint32_t watch_signal(int32_t){unavailable("signal watch");}
bool watch_proc(int32_t,uint32_t*,uint32_t*,bool*,int32_t*,ExitWatch**){unavailable("process watch");}
void unwatch_proc(int32_t){unavailable("process watch removal");}
void event_states(EventState*,int){unavailable("process observation batch");}
void signal_posts_all(int32_t,uint32_t (&)[32]){unavailable("signal observation batch");}
}
namespace threads {
void kevent_request(bool){unavailable("workqueue request");}
void workloop_request(uint64_t,int32_t){unavailable("workloop request");}
}
namespace shm {
bool wait(std::atomic<uint32_t>*,uint32_t,int64_t,bool*){unavailable("shared process source wait");}
}
namespace trap {
bool necp_has_route_watch(){return false;} // no network source installed
void necp_route_event(){unavailable("network event");}
void necp_route_tick(){unavailable("network tick");}
bool icmp_poll_err_is_readable(int){return false;} // no ICMP socket in fixture
}
}

namespace {
using idroid::trap::Sys;
using namespace std::chrono;
constexpr int16_t READ=-1,WRITE=-2,TIMER=-7,USER=-10;
constexpr uint16_t ADD=1,DEL=2,ENABLE=4,DISABLE=8,ONESHOT=16,CLEAR=32,
                   RECEIPT=64,ERROR=0x4000;
constexpr uint32_t TRIGGER=0x01000000,FFOR=0x80000000;
struct Legacy {
  uint64_t ident{};int16_t filter{};uint16_t flags{};uint32_t fflags{};
  int64_t data{};uint64_t cookie{};
};
struct Event64 {
  uint64_t ident{};int16_t filter{};uint16_t flags{};uint32_t fflags{};
  int64_t data{};uint64_t cookie{};uint64_t ext[2]{};
};
struct Qos {
  uint64_t ident{};int16_t filter{};uint16_t flags{};int32_t qos{};
  uint64_t cookie{};uint32_t fflags{},xflags{};int64_t data{};uint64_t ext[4]{};
};
static_assert(sizeof(Legacy)==32&&sizeof(Event64)==48&&sizeof(Qos)==72);
unsigned passed{},failed{},skipped{};
void expect(bool ok,const char* name){
  std::printf("%s %s\n",ok?"PASS":"FAIL",name);ok?++passed:++failed;
}
void skip(const char* name){++skipped;std::printf("SKIP %s\n",name);}
bool one(Sys r){return !r.err&&r.v0==1;}
bool empty(Sys r){return !r.err&&!r.v0;}
template<class E> void sample(const char* label,Sys r,const E& out){
  std::printf("OBS %s: err=%d count=%llu",label,r.err,static_cast<unsigned long long>(r.v0));
  if(!r.err&&r.v0){
    std::printf(" ident=%llu filter=%d flags=0x%x fflags=0x%x data=%lld cookie=0x%llx",
      static_cast<unsigned long long>(out.ident),int(out.filter),unsigned(out.flags),unsigned(out.fflags),
      static_cast<long long>(out.data),static_cast<unsigned long long>(out.cookie));
    if constexpr(sizeof(E)==72)std::printf(" qos=0x%x",unsigned(out.qos));
  }
  std::puts("");
}
template<class E> Sys call(int q,const E* change,size_t nc,E* out,size_t ne,uint64_t timeout_ms=0){
  int64_t ts[]{static_cast<int64_t>(timeout_ms/1000),static_cast<int64_t>((timeout_ms%1000)*1000000)};
  uint64_t args[]={static_cast<uint64_t>(q),reinterpret_cast<uint64_t>(change),nc,
                   reinterpret_cast<uint64_t>(out),ne,0,0,0};
  int op=0;
  if constexpr(sizeof(E)==32){op=363;args[5]=reinterpret_cast<uint64_t>(ts);}
  else if constexpr(sizeof(E)==48){op=369;args[6]=reinterpret_cast<uint64_t>(ts);}
  else {op=374;args[7]=1;} // ordinary immediate poll; no workqueue flag
  idroid::trap::Ctx ctx{};return idroid::kevent::kevent(ctx,op,args);
}
template<class E> Sys poll(int q,E* out,size_t ne,uint64_t timeout_ms=0){
  return call<E>(q,nullptr,0,out,ne,timeout_ms);
}
int queue(){
  auto r=idroid::kevent::kqueue_create();
  if(r.err)std::abort();
  return static_cast<int>(r.v0);
}
bool close_owned(int fd){
  if(fd<0)return false;
  if(idroid::kevent::fd_closed(fd))return false;
  if(close(fd))return false;
  idroid::kevent::fd_gone(fd);
  errno=0;return fcntl(fd,F_GETFD)==-1&&errno==EBADF;
}
void user(){
  int q=queue();Legacy out{};
  Legacy e{55,USER,ADD|DISABLE|CLEAR|RECEIPT,TRIGGER|5,0,0x123456789ULL};
  auto receipt=call(q,&e,1,&out,1);
  expect(one(receipt)&&out.filter==USER&&(out.flags&ERROR)&&out.data==0,"legacy USER registration receipt, no error");
  expect(empty(poll(q,&out,1)),"disabled triggered USER remains quiet");
  e={55,USER,ENABLE,FFOR|2,0,0x123456789ULL};
  auto enable=call(q,&e,1,&out,1);sample("USER enable",enable,out);
  expect(one(enable)&&out.filter==USER&&out.ident==55&&out.fflags==7&&out.cookie==e.cookie,
         "USER enable emits accumulated flags and cookie");
  expect(empty(poll(q,&out,1)),"EV_CLEAR consumes USER trigger");
  e={55,USER,0,TRIGGER|FFOR|8,33,0x123456789ULL};
  auto repeat=call(q,&e,1,&out,1);sample("USER repeat",repeat,out);
  expect(one(repeat)&&out.fflags==15&&out.data==33,"explicit second USER trigger and new data");
  expect(empty(poll(q,&out,1)),"second clear is quiet");
  e={55,USER,DEL,0,0,0};
  expect(empty(call(q,&e,1,&out,1))&&empty(poll(q,&out,1)),"delete USER registration");
  e={56,USER,ADD|ONESHOT,TRIGGER,2,99};
  expect(one(call(q,&e,1,&out,1))&&out.ident==56&&out.cookie==99&&empty(poll(q,&out,1)),"one-shot USER delivered once");
  expect(close_owned(q)&&!idroid::kevent::is_kqueue(q),"close USER queue");
}
void timers(){
  int q=queue();Event64 out{};
  Event64 e{61,TIMER,ADD|ONESHOT,0,25,771,{}};
  auto start=steady_clock::now();
  auto r=call(q,&e,1,&out,1,1000);
  auto waited=duration_cast<microseconds>(steady_clock::now()-start).count();
  expect(one(r)&&out.ident==61&&out.filter==TIMER&&out.cookie==771&&out.data>=1&&waited>=20000,
         "64-bit one-shot timer expires naturally after delay");
  std::printf("one-shot timer measured %lld us (requested 25000 us)\n",static_cast<long long>(waited));
  expect(empty(poll(q,&out,1)),"one-shot timer does not repeat");
  start=steady_clock::now();r=poll(q,&out,1,20);
  waited=duration_cast<microseconds>(steady_clock::now()-start).count();
  expect(empty(r)&&waited>=15000,"empty queue timeout returns zero after wait");
  std::printf("empty wait measured %lld us (requested 20000 us)\n",static_cast<long long>(waited));
  e={62,TIMER,ADD|CLEAR,0,15,772,{}};
  expect(one(call(q,&e,1,&out,1,1000))&&out.ident==62&&out.data>=1,"repeating timer first natural expiration");
  expect(one(poll(q,&out,1,1000))&&out.ident==62&&out.data>=1,"repeating timer next natural expiration");
  e={62,TIMER,DEL,0,0,0,{}};
  expect(empty(call(q,&e,1,&out,1))&&empty(poll(q,&out,1,40)),"delete periodic timer and no further notifications");
  expect(close_owned(q),"close timer queue");
}
bool write_all(int fd,const char* data,size_t n){return write(fd,data,n)==static_cast<ssize_t>(n);}
Sys wait_qos(int q,Qos& out){
  for(int i=0;i<200;++i){
    auto r=poll(q,&out,1);
    if(r.err||r.v0)return r;
    std::this_thread::sleep_for(milliseconds(2));
  }
  return {};
}
void pipes(){
  int q=queue(),fds[2]{};
  if(pipe2(fds,O_NONBLOCK|O_CLOEXEC)){expect(false,"create anonymous local pipe");close_owned(q);return;}
  std::array<Qos,2> change{},out{};
  change[0].ident=static_cast<uint64_t>(fds[1]);change[0].filter=WRITE;change[0].flags=ADD|ONESHOT;
  change[0].qos=0x2100;change[0].cookie=401;
  change[1].ident=static_cast<uint64_t>(fds[0]);change[1].filter=READ;change[1].flags=ADD|CLEAR;
  change[1].qos=0x2100;change[1].cookie=402;
  auto r=call(q,change.data(),change.size(),out.data(),out.size());sample("pipe initial immediate QoS",r,out[0]);
  // Ordinary epoll readiness can arrive asynchronously after registration.
  // Keep immediate timing as an observation; wait for the first actual WRITE
  // before testing one-shot and the later READ event.
  if(empty(r))r=wait_qos(q,out[0]);
  sample("pipe genuine WRITE QoS",r,out[0]);
  expect(one(r)&&out[0].ident==change[0].ident&&out[0].filter==WRITE&&out[0].cookie==401&&out[0].qos==0x2100,
         "ordinary QoS pipe WRITE eventually ready; empty READ not ready");
  expect(empty(poll(q,out.data(),out.size())),"one-shot WRITE not delivered again");
  expect(write_all(fds[1],"abc",3),"write own pipe three bytes");
  auto ready=wait_qos(q,out[0]);sample("pipe READ QoS",ready,out[0]);
  expect(one(ready)&&out[0].ident==change[1].ident&&out[0].filter==READ&&out[0].data==3&&out[0].cookie==402&&out[0].qos==0x2100,
         "ordinary QoS READ delivers actual available bytes and cookie");
  char bytes[8]{};expect(read(fds[0],bytes,sizeof bytes)==3&&std::memcmp(bytes,"abc",3)==0,"read own pipe payload unchanged");
  expect(empty(poll(q,out.data(),out.size())),"drained pipe has no further READ");
  expect(write_all(fds[1],"z",1),"write own pipe second byte");
  ready=wait_qos(q,out[0]);expect(one(ready)&&out[0].filter==READ&&out[0].data==1,"READ naturally reactivates");
  expect(read(fds[0],bytes,sizeof bytes)==1&&bytes[0]=='z',"read second pipe payload");
  Qos level{};level.ident=change[1].ident;level.filter=READ;level.flags=DEL;
  expect(empty(call(q,&level,1,&out[0],1)),"remove clear-mode pipe READ");
  level.flags=ADD;level.qos=0x2100;level.cookie=403;
  expect(empty(call(q,&level,1,&out[0],1)),"register empty level-mode pipe READ");
  expect(write_all(fds[1],"L",1),"write own level-mode pipe");
  ready=wait_qos(q,out[0]);expect(one(ready)&&out[0].filter==READ&&out[0].data==1,"pipe level-mode READ is ready");
  auto level_repeat=poll(q,&out[0],1);sample("pipe level immediate repeat",level_repeat,out[0]);
  if(empty(level_repeat))level_repeat=wait_qos(q,out[0]);
  sample("pipe level bounded repeat",level_repeat,out[0]);
  expect(one(level_repeat)&&out[0].data==1,"pipe level-mode READ repeats while data remains");
  expect(read(fds[0],bytes,sizeof bytes)==1&&bytes[0]=='L',"consume level-mode pipe data");
  expect(close_owned(fds[0])&&close_owned(fds[1])&&empty(poll(q,out.data(),out.size())),"closing self-owned pipe removes registration");
  expect(close_owned(q),"close pipe event queue");
}
void regular_file(){
  int q=queue();char path[]="/tmp/cider-ordinary-file-XXXXXX";
  int file=mkstemp(path);
  if(file<0){expect(false,"create isolated regular file");close_owned(q);return;}
  if(unlink(path))std::abort();
  expect(write_all(file,"payload",7)&&lseek(file,0,SEEK_SET)==0,"write and rewind self-owned file");
  Qos e{},out{};e.ident=static_cast<uint64_t>(file);e.filter=READ;e.flags=ADD;e.qos=0x2100;e.cookie=0xabcde;
  auto r=call(q,&e,1,&out,1);sample("regular file initial QoS",r,out);
  if(empty(r))r=wait_qos(q,out);
  sample("regular file after bounded poll",r,out);
  bool file_ready=one(r)&&out.ident==e.ident&&out.filter==READ&&out.qos==e.qos&&out.cookie==e.cookie&&out.data==7;
  expect(file_ready,"ordinary regular-file READ reports actual unread bytes and QoS");
  if(file_ready){auto level=poll(q,&out,1);sample("regular file next poll",level,out);expect(one(level)&&out.data==7,"regular-file level-trigger remains ready");}
  else skip("regular-file level trigger (initial readiness unavailable)");
  const int duplicate=dup(q);
  if(duplicate<0)std::abort();
  idroid::kevent::fd_duplicated(q,duplicate);
  expect(close_owned(q)&&idroid::kevent::is_kqueue(duplicate),"ordinary queue alias survives original close");
  if(file_ready){
    auto alias_event=poll(duplicate,&out,1);sample("regular file through alias",alias_event,out);
    expect(one(alias_event)&&out.ident==e.ident&&out.data==7,"alias reads same ordinary file event");
  }else skip("regular-file readiness through alias (initial readiness unavailable)");
  Qos alias_user{};alias_user.ident=91;alias_user.filter=USER;alias_user.flags=ADD|ONESHOT;
  alias_user.fflags=TRIGGER;alias_user.cookie=0xee;
  auto alias_result=call(duplicate,&alias_user,1,&out,1);
  expect(one(alias_result)&&out.ident==91&&out.filter==USER&&out.cookie==0xee,"queue alias delivers separate genuine ordinary USER event");
  char payload[8]{};
  expect(read(file,payload,sizeof payload)==7&&std::memcmp(payload,"payload",7)==0,"native self-owned file payload verifies fixture");
  expect(close_owned(file)&&empty(poll(duplicate,&out,1)),"file close succeeds and alias queue stays quiet");
  char path2[]="/tmp/cider-ordinary-next-XXXXXX";int other=mkstemp(path2);
  if(other<0)std::abort();
  if(unlink(path2))std::abort();
  expect(write_all(other,"n",1)&&empty(poll(duplicate,&out,1)),"new ordinary file does not inherit previous registration");
  std::printf("file descriptor natural reuse: %s\n",other==file?"observed":"not observed");
  expect(close_owned(other)&&close_owned(duplicate),"all self-owned files and alias closed");
}
} // namespace
int main(){
  user();timers();pipes();regular_file();
  std::printf("ordinary event checks: %u passed, %u failed, %u prerequisite-skipped\n",passed,failed,skipped);
  return failed?1:0;
}
