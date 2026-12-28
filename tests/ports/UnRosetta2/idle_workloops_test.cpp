// SPDX-License-Identifier: GPL-3.0-or-later
#include "ipc.h"
#include "kevent.h"
#include "proc.h"
#include "shm.h"
#include "upstream/threads/threads_adapter.h"

#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <unistd.h>

namespace {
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
  Batch batch{};
  assert(!idle_workloops_pending());
  for (uint64_t id = 1; id <= 256; ++id) assert(collect(id, batch) == 0);
  assert(!idle_workloops_pending());

  constexpr uint16_t add_once = 0x11;
  constexpr uint32_t trigger = 0x01000000;
  change(255, {42, -10, add_once, 0x400, 0, trigger, 0, 0, {}});
  assert(idle_workloops_pending() && idle_workloops_pending());
  assert(collect(1, batch) == 0 && idle_workloops_pending());
  assert(collect(255, batch) == 1 && batch.id == 255 && batch.events[0].ident == 42);
  assert(collect(255, batch, true) == 0 && !idle_workloops_pending());

  // Removing a triggered knote leaves the request outstanding until an
  // empty collection consumes it. Otherwise the next trigger can be lost.
  change(3, {43, -10, add_once, 0x400, 0, trigger, 0, 0, {}});
  change(3, {43, -10, 2, 0x400, 0, 0, 0, 0, {}});
  assert(idle_workloops_pending());
  assert(collect(3, batch) == 0 && !idle_workloops_pending());

  // An empty regular file has no epoll edge. A later write must be visible
  // even if no workloop has posted a new request.
  char path[] = "/tmp/cider-idle-file-XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0 && unlink(path) == 0);
  change(2, {static_cast<uint64_t>(fd), -1, add_once, 0x400, 0, 0, 0, 0, {}});
  assert(!idle_workloops_pending());
  assert(pwrite(fd, "abc", 3, 0) == 3 && idle_workloops_pending());
  assert(collect(2, batch) == 1 && batch.id == 2 && batch.events[0].data == 3);
  assert(collect(2, batch, true) == 0 && !idle_workloops_pending());
  assert(close(fd) == 0);
}
