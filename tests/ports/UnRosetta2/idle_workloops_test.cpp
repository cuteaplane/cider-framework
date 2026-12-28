// SPDX-License-Identifier: GPL-3.0-or-later
#include "ipc.h"
#include "kevent.h"
#include "proc.h"
#include "shm.h"
#include "threads.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "upstream/threads/threads_adapter.h"

#include <cassert>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <pthread.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace {
using cider::upstream::threads::WorkqueueWait;

timespec after_ms(long ms) {
  timespec ts{};
  assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  ts.tv_nsec += ms * 1000000;
  ts.tv_sec += ts.tv_nsec / 1000000000;
  ts.tv_nsec %= 1000000000;
  return ts;
}

void notifications() {
  using namespace idroid::threads;
  const auto before = cider::upstream::threads::workq_stats();
  // Publication between checking the queues and arming must win even
  // with an expired timeout. Exercise each producer independently.
  for (int kind : {0, 1, 2}) {
    WorkqueueWait wake;
    std::thread([kind] {
      if (kind == 2) workloop_request(77, 0x400);
      else kevent_request(kind == 1);
    }).join();
    assert(wake.wait_until({}) == 0);
  }
  {
    WorkqueueWait wake;
    workloop_request(77, 0x400);
    kevent_request(false);
    assert(wake.wait_until(after_ms(1)) == ETIMEDOUT);
  }
  {
    WorkqueueWait wake;
    const int task = idroid::ipc::task_create_for_spawn(101, idroid::ipc::current_task());
    assert(task >= 0);
    const pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
      idroid::ipc::become_task(task);
      reset_after_fork();
      kevent_request(true);
      WorkqueueWait fresh;
      std::thread([] { workloop_request(88, 0x400); }).join();
      _exit(fresh.wait_until({}) == 0 ? 0 : 1);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(wake.wait_until({}) == ETIMEDOUT);
    idroid::ipc::task_destroy(task, 101);
  }
  {
    WorkqueueWait wake;
    struct sigaction act{}, old{};
    act.sa_handler = [](int) {};
    sigemptyset(&act.sa_mask);
    assert(sigaction(SIGUSR1, &act, &old) == 0);
    std::thread producer([target = pthread_self()] {
      usleep(2000);
      assert(pthread_kill(target, SIGUSR1) == 0);
      usleep(2000);
      for (int i = 0; i < 64; ++i) kevent_request(i & 1);
    });
    const auto limit = after_ms(500);
    errno = EDOM;
    assert(wake.wait_until(limit) == 0 && errno == EDOM);
    producer.join();
    assert(sigaction(SIGUSR1, &old, nullptr) == 0);
  }
  // A burst leaves no sticky wake on the next collection.
  WorkqueueWait next;
  assert(next.wait_until({}) == ETIMEDOUT);
  const auto after = cider::upstream::threads::workq_stats();
  assert(after.workers_started == before.workers_started && !after.pending &&
         !after.kevent_requested_normal && !after.kevent_requested_manager);
}

void translated_replies() {
  namespace ipc = idroid::ipc;
  cider::unrosetta2::Guest guest;
  cider::unrosetta2::contract::ArmGuestMemoryProvider memory(guest);
  idroid::trap::Ctx ctx{};
  ipc::MsgArgs args{};
  args.options = 2;
  const auto port = ipc::port_allocate(1);
  const auto key = ipc::ready_hook_key(port);
  const auto set = ipc::port_allocate(3);
  assert(key && set && ipc::port_insert_member(port, set) == 0);
  ipc::DeferredReceive pending{};
  auto park = [&](uint32_t name) {
    const cider::api::ScopedGuestMemoryProvider scope(memory);
    args.rcv_name = name;
    pending = {};
    assert(ipc::mach_msg(ctx, args, &pending) == ipc::MACH_RCV_INTERRUPTED);
    assert(pending.unchanged());
  };
  auto drain = [&] {
    uint32_t msg[16]{}, size = 0;
    assert(ipc::receive_into(port, 2, reinterpret_cast<uint64_t>(msg),
                             sizeof msg, &size) == 0 && msg[5] == 201);
  };
  // A reply can beat the first idle snapshot. Preserve the notification
  // until the scheduler can recheck the saved continuation.
  park(port);
  assert(ipc::kernel_reply_once(key, 201, nullptr, 0));
  assert(WorkqueueWait{}.wait_until({}) == 0 && !pending.unchanged());
  drain();
  assert(WorkqueueWait{}.wait_until({}) == ETIMEDOUT);

  park(port);
  {
    WorkqueueWait wake;
    assert(ipc::kernel_reply_once(key, 201, nullptr, 0));
    assert(wake.wait_until({}) == 0 && !pending.unchanged());
  }
  drain();
  assert(WorkqueueWait{}.wait_until({}) == ETIMEDOUT);

  // A different process delivers a reply to a member while the parent is
  // asleep on the set. There must be no need for a kevent hook.
  park(set);
  auto* parent = ipc::translated_wake();
  const int task = ipc::task_create_for_spawn(102, ipc::current_task());
  assert(task >= 0 && parent);
  const pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    idroid::shm::clear_tid_cache();
    ipc::become_task(task);
    assert(ipc::translated_wake() != parent);
    for (int i = 0; i < 2000; ++i) {
      if (parent->word.load(std::memory_order_acquire) & ipc::TranslatedWake::armed) {
        usleep(2000);
        _exit(ipc::kernel_reply_once(key, 201, nullptr, 0) ? 0 : 1);
      }
      usleep(100);
    }
    _exit(2);
  }
  assert(WorkqueueWait{}.wait_until(after_ms(1000)) == 0 && !pending.unchanged());
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
  ipc::task_destroy(task, 102);
  drain();
  assert(WorkqueueWait{}.wait_until({}) == ETIMEDOUT);
  park(set);
  assert(ipc::port_destroy(ipc::current_task(), set) == 0);
  assert(WorkqueueWait{}.wait_until({}) == 0 && !pending.unchanged());
  assert(ipc::port_destroy(ipc::current_task(), port) == 0);
}

struct Event {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  int32_t qos;
  uint64_t udata;
  uint32_t fflags, xflags;
  int64_t data;
  uint64_t ext[4];
};
static_assert(sizeof(Event) == 72);
struct Batch {
  uint64_t id;
  Event events[16];
};

void change(uint64_t id, Event event) {
  idroid::trap::Ctx ctx{};
  const uint64_t args[8]{id, reinterpret_cast<uint64_t>(&event), 1};
  const auto result = idroid::kevent::kevent(ctx, 375, args);
  assert(!result.err && !result.v0);
}

int collect(uint64_t id, Batch& batch, bool returning = false) {
  uint64_t left{};
  return idroid::kevent::workloop_collect(id, 0, 0, reinterpret_cast<uint64_t>(batch.events),
                                         0, 0, &left, returning, 1);
}
}  // namespace

int main() {
  using idroid::kevent::idle_workloops_pending;
  idroid::shm::init();
  idroid::ipc::init(100);
  idroid::proc::init_first(100);
  cider::upstream::threads::set_host_workqueue_suspended(true);
  notifications();
  translated_replies();
  Batch batch{};
  assert(!idle_workloops_pending());
  for (uint64_t id = 1; id <= 256; ++id) assert(collect(id, batch) == 0);
  assert(!idle_workloops_pending());

  constexpr uint16_t add_once = 0x11;
  constexpr uint32_t trigger = 0x01000000;
  change(255, {42, -10, add_once, 0x400, 0, trigger, 0, 0, {}});
  assert(idle_workloops_pending() && idle_workloops_pending());
  const auto sparse = idle_workloops_pending();
  for (uint64_t id = 1; id <= 256; ++id)
    assert(sparse.may_have_work(id) == (id == 255));
  assert(collect(1, batch) == 0 && idle_workloops_pending());
  assert(collect(255, batch) == 1 && batch.id == 255 && batch.events[0].ident == 42);
  assert(collect(255, batch, true) == 0 && !idle_workloops_pending());

  // Removing a triggered knote leaves the request outstanding until an
  // empty collection consumes it. Otherwise the next trigger can be lost.
  change(3, {43, -10, add_once, 0x400, 0, trigger, 0, 0, {}});
  change(3, {43, -10, 2, 0x400, 0, 0, 0, 0, {}});
  assert(idle_workloops_pending().may_have_work(3));
  assert(collect(3, batch) == 0 && !idle_workloops_pending());

  // Late activations appear on the next snapshot. Overflow must fall
  // back to the full pass, including IDs outside the fixed buffer.
  constexpr unsigned capacity = idroid::kevent::IdleWorkloops::capacity;
  for (unsigned id = 1; id <= capacity; ++id)
    change(id, {id, -10, add_once, 0x400, 0, trigger, 0, 0, {}});
  const auto full = idle_workloops_pending();
  assert(!full.may_have_work(256));
  change(256, {256, -10, add_once, 0x400, 0, trigger, 0, 0, {}});
  const auto overflow = idle_workloops_pending();
  assert(overflow.may_have_work(256) && overflow.may_have_work(255));
  for (unsigned id = 1; id <= capacity; ++id) {
    assert(full.may_have_work(id) && overflow.may_have_work(id));
    assert(collect(id, batch) == 1 && batch.events[0].ident == id);
    assert(collect(id, batch, true) == 0);
  }
  assert(idle_workloops_pending().may_have_work(256));
  assert(collect(256, batch) == 1 && collect(256, batch, true) == 0);
  assert(!idle_workloops_pending());

  // An empty regular file has no epoll edge. A later write must be visible
  // even if no workloop has posted a new request.
  char path[] = "/tmp/cider-idle-file-XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0 && unlink(path) == 0);
  change(2, {static_cast<uint64_t>(fd), -1, add_once, 0x400, 0, 0, 0, 0, {}});
  assert(!idle_workloops_pending());
  assert(pwrite(fd, "abc", 3, 0) == 3 && idle_workloops_pending());
  assert(idle_workloops_pending().may_have_work(2));
  assert(collect(2, batch) == 1 && batch.id == 2 && batch.events[0].data == 3);
  assert(collect(2, batch, true) == 0 && !idle_workloops_pending());
  assert(close(fd) == 0);
}
