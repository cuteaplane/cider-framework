// SPDX-License-Identifier: GPL-3.0-or-later
#include "darwin_proc_info.h"

#include <algorithm>
#include <climits>
#include <limits>
#include <new>
#include <set>
#include <string_view>
#include <type_traits>

namespace cider::unrosetta2::procinfo {
namespace {
constexpr int denied=1, absent=3, nomem=12, fault=14, invalid=22,
              no_space=28, unsupported=45, overflow=84;
using Bytes=std::vector<std::byte>;

// Byte serialization is deliberate: no host stat/uid_t/long, alignment,
// padding or native struct data leaks into the guest wire image.
struct Writer {
  std::span<std::byte> b;
  size_t at{};
  template<class T> void number(T value) {
    using U=std::make_unsigned_t<T>;
    U v=static_cast<U>(value);
    for (size_t k=0;k<sizeof(T);++k)
      b[at++]=std::byte((v>>(k*8))&0xff);
  }
  template<class... T> void nums(T... values) { (number(values),...); }
  void fixed_string(std::string_view s,size_t len) {
    size_t n=std::min(s.size(),s.find('\0'));
    n=std::min(n,len-1);
    for (size_t k=0;k<n;++k) b[at+k]=std::byte(static_cast<unsigned char>(s[k]));
    at+=len;
  }
};
constexpr bool valid_identity(const Identity& i) { return i.space && i.pid>0 && i.generation; }
constexpr bool range(uint64_t ptr,uint64_t cap) {
  return ptr && (!cap || cap-1<=UINT64_MAX-ptr);
}
bool valid_guest_path(std::string_view p) {
  return !p.empty() && p.front()=='/' && p.find('\0')==std::string_view::npos;
}
bool valid_nsec(Time t) { return t.nsec>=0 && t.nsec<1000000000; }
bool valid_vnode(const VnodeSnapshot& n) {
  return valid_guest_path(n.path) && valid_nsec(n.access) && valid_nsec(n.modified) &&
      valid_nsec(n.changed) && valid_nsec(n.birth);
}
void encode_bsd(Writer& w,const BsdSnapshot& b,int32_t pid) {
  // proc_bsdinfo: twelve u32s (including reserved), 16+32 char bytes,
  // six u32s (nice is signed), then two u64s.
  w.nums(b.flags,b.status,b.exit_status,uint32_t(pid),b.ppid,b.uid,b.gid,
         b.ruid,b.rgid,b.svuid,b.svgid,uint32_t(0));
  w.fixed_string(b.comm,16); w.fixed_string(b.name,32);
  w.nums(b.fd_table_slots,b.pgid,b.jobc,b.tty_dev,b.tty_pgid,b.nice,b.start_sec,b.start_usec);
}
void encode_task(Writer& w,const TaskSnapshot& t) {
  w.nums(t.virtual_size,t.resident_size,t.total_user,t.total_system,t.threads_user,t.threads_system,
         t.policy,t.faults,t.pageins,t.cow_faults,t.messages_sent,t.messages_received,t.syscalls_mach,
         t.syscalls_unix,t.context_switches,t.thread_count,t.running_threads,t.priority);
}
void encode_vnode(Writer& w,const std::optional<VnodeSnapshot>& n) {
  if (!n) { w.at+=vnode_path_size; return; }
  const auto& v=*n;
  w.nums(v.dev,v.mode,v.nlink,v.ino,v.uid,v.gid,v.access.sec,v.access.nsec,
         v.modified.sec,v.modified.nsec,v.changed.sec,v.changed.nsec,v.birth.sec,v.birth.nsec,
         v.size,v.blocks,v.block_size,v.flags,v.generation,v.rdev,uint64_t(0),uint64_t(0),
         v.type,uint32_t(0),v.fsid0,v.fsid1);
  // XNU build_path constructs the path backwards, preserving complete suffix
  // components on ENOSPC. proc_pidvnodepathinfo still outputs this suffix.
  std::string_view p=v.path;
  if (p.size()>=path_size) {
    auto start=p.find('/',p.size()-(path_size-1));
    p=start==std::string_view::npos?std::string_view{}:p.substr(start);
  }
  w.fixed_string(p,path_size);
}
constexpr size_t minimum(uint32_t f) {
  switch (f) {
    case list_fds: return fd_size;
    case task_all: return task_all_size;
    case bsd_info: return bsd_size;
    case task_info: return task_size;
    case list_threads: case list_thread_ids: return thread_size;
    case vnode_paths: return vnode_paths_size;
    case path_info: return path_size;
    case workqueue_info: return workqueue_size;
    default: return 0;
  }
}
Result publish(Hooks& h,uint64_t ptr,Bytes& result,uint64_t value) {
  if (!result.empty()) {
    if (int e=h.copyout_atomic(ptr,result)) return {e};
  }
  return {0,value,result.size()};
}
Result encode(Hooks& h,const Identity& target,const ProcessSnapshot& s,
              Flavor f,uint64_t ptr,size_t cap) {
  switch (f) {
    case task_all: case bsd_info: case task_info: {
      if ((f!=task_info&&!s.bsd)||(f!=bsd_info&&!s.task)) return {unsupported};
      if (f!=task_info && s.bsd->start_usec>=1000000) return {invalid};
      if (f!=bsd_info && (s.task->thread_count<0 || s.task->running_threads<0 ||
                          s.task->running_threads>s.task->thread_count)) return {invalid};
      Bytes b(minimum(f)); Writer w{b};
      if (f!=task_info) encode_bsd(w,*s.bsd,target.pid);
      if (f!=bsd_info) encode_task(w,*s.task);
      return publish(h,ptr,b,b.size());
    }
    case list_fds: {
      if (!s.fd_table_slots) return {unsupported};
      if (*s.fd_table_slots>uint32_t(INT_MAX/8)-20) return {overflow};
      if (!ptr) {
        // fd_nfiles measures allocated descriptor slots, not open handles;
        // follow the XNU sizing hint with twenty extra slots for table growth.
        return {0,(uint64_t(*s.fd_table_slots)+20)*fd_size};
      }
      if (!s.fds) return {unsupported};
      if (s.fds->size()>max_entries) return {overflow};
      std::set<int32_t> seen;
      for (auto fd:*s.fds) {
        if (fd.fd<0 || uint32_t(fd.fd)>=*s.fd_table_slots || !seen.insert(fd.fd).second)
          return {invalid};
      }
      auto n=std::min(s.fds->size(),cap/fd_size);
      // XNU scans open descriptors in ascending slot order. Never copy a
      // partial entry even when cap has trailing non-record bytes.
      auto sorted=*s.fds;
      std::sort(sorted.begin(),sorted.end(),[](auto a,auto b){return a.fd<b.fd;});
      Bytes b(n*fd_size); Writer w{b};
      for(size_t k=0;k<n;++k) w.nums(sorted[k].fd,sorted[k].type);
      return publish(h,ptr,b,b.size());
    }
    case list_threads: case list_thread_ids: {
      if (!s.threads) return {unsupported};
      if (s.threads->size()>max_entries) return {overflow};
      // LISTTHREADS contains cthread_self (guest virtual address), not
      // thread_id. The trusted guest scheduler owns both namespaces.
      std::set<uint64_t> ids;
      for (const auto& t:*s.threads) {
        if (!t.guest_thread_id || !ids.insert(t.guest_thread_id).second)
          return {invalid};
      }
      auto n=std::min(s.threads->size(),cap/thread_size);
      Bytes b(n*thread_size); Writer w{b};
      for(size_t k=0;k<n;++k) {
        const auto& t=(*s.threads)[k];
        w.number(f==list_thread_ids?t.guest_thread_id:t.guest_cthread_self);
      }
      return publish(h,ptr,b,b.size());
    }
    case vnode_paths: {
      if (!s.vnodes) return {unsupported};
      if ((s.vnodes->cwd && !valid_vnode(*s.vnodes->cwd)) ||
          (s.vnodes->root && !valid_vnode(*s.vnodes->root))) return {invalid};
      Bytes b(vnode_paths_size); Writer w{b};
      encode_vnode(w,s.vnodes->cwd); encode_vnode(w,s.vnodes->root);
      return publish(h,ptr,b,b.size());
    }
    case path_info: {
      if (!s.executable) return {absent}; // no guest executable vnode
      if (!valid_guest_path(*s.executable)) return {invalid};
      if (s.executable->size()>=cap) return {no_space};
      // proc_pidpathinfo copies the requested length from a zeroed buffer.
      // Its raw syscall retval remains zero; libproc computes strlen itself.
      Bytes b(cap); Writer w{b}; w.fixed_string(*s.executable,cap);
      return publish(h,ptr,b,0);
    }
    case workqueue_info: {
      if (!s.workqueue) return {absent};
      const auto& q=*s.workqueue;
      if (q.running>q.threads || q.blocked>q.threads) return {invalid};
      Bytes b(workqueue_size); Writer w{b};
      w.nums(q.threads,q.running,q.blocked,q.state);
      return publish(h,ptr,b,b.size());
    }
  }
  return {invalid};
}
}  // namespace

Result pidinfo(Hooks& h,int32_t pid,uint32_t flavor,uint64_t arg,
               uint64_t buffer,uint64_t capacity) {
  try {
    auto min=minimum(flavor);
    if (!min || pid<0 || (!pid&&flavor==workqueue_info)) return {invalid};
    if (!pid) return {absent}; // no guest kernel PID introspection
    if (capacity>INT_MAX) return {overflow};
    if (flavor==path_info && capacity>path_max) return {overflow};
    bool fd_size_query=flavor==list_fds && !buffer;
    if (!fd_size_query && capacity<min) return {nomem};
    if (!fd_size_query && !range(buffer,capacity)) return {fault};
    Identity caller=h.caller(),target{};
    if (!valid_identity(caller)) return {denied};
    Flavor f=static_cast<Flavor>(flavor);
    bool zombie_allowed=f==bsd_info && arg!=0;
    // Authorization precedes materializing target fields. In particular
    // executable paths, cwd/root and FD lists are not exempt.
    if (int e=h.authorize(caller,pid,f,zombie_allowed,target)) return {e};
    if (!valid_identity(target) || target.space!=caller.space || target.pid!=pid)
      return {denied};
    if (pid==caller.pid && caller!=target) return {absent};
    ProcessSnapshot s;
    if (int e=h.snapshot(caller,target,f,zombie_allowed,s)) return {e};
    if (s.identity!=target || (s.zombie&&!zombie_allowed)) return {absent};
    return encode(h,target,s,f,buffer,static_cast<size_t>(capacity));
  } catch (const std::bad_alloc&) { return {nomem}; }
}
}  // namespace cider::unrosetta2::procinfo
