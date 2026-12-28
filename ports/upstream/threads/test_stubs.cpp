// SPDX-License-Identifier: GPL-3.0-or-later
//
// K6 standalone test stubs for upstream kernel symbols supplied by other
// modules in the mounted build.

#include "test_stubs.h"

#include <sys/mman.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <new>

#include "darwin.h"
#include "ipc.h"
#include "kevent.h"
#include "log.h"
#include "vm.h"

namespace cider::k6_test {
namespace {
StubState g_stubs;
}

StubState& stubs() { return g_stubs; }

void reset_stubs() {
  new (&g_stubs) StubState();
  g_stubs.next_port.store(0x100);
}

}  // namespace cider::k6_test

namespace idroid {

uint32_t g_log_mask = 0;
char g_log_only[256] = {};

void logf(const char* /*fmt*/, ...) {}

void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  std::vfprintf(stderr, fmt, ap);
  va_end(ap);
  std::fputc('\n', stderr);
  std::abort();
}

namespace darwin {
int err(int linux_errno) {
  switch (linux_errno) {
    case 11: return EAGAIN_;       // Linux EAGAIN -> Darwin 35
    case 95: return ENOTSUP_;      // Linux EOPNOTSUPP -> Darwin 45
    default: return linux_errno;
  }
}
}  // namespace darwin

namespace vm {

int map_anon(uint64_t* addr, uint64_t size, uint64_t /*mask*/, uint32_t /*flags*/, int /*prot*/) {
  using cider::k6_test::stubs;
  stubs().map_anon_calls.fetch_add(1);
  if (stubs().fail_map_anon.load()) return 3;  // KERN_NO_SPACE
  if (addr == nullptr || size == 0) return 4;  // KERN_INVALID_ARGUMENT
  void* p = mmap(nullptr, static_cast<size_t>(size), PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return 3;
  *addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p));
  return 0;
}

int protect(uint64_t addr, uint64_t size, int prot) {
  using cider::k6_test::stubs;
  stubs().protect_calls.fetch_add(1);
  const int host_prot = prot == 0 ? PROT_NONE : (PROT_READ | PROT_WRITE);
  if (mprotect(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)),
               static_cast<size_t>(size), host_prot) != 0)
    return 1;
  return 0;
}

int deallocate(uint64_t /*addr*/, uint64_t /*size*/) {
  cider::k6_test::stubs().deallocate_calls.fetch_add(1);
  return 0;
}

}  // namespace vm

namespace ipc {

TranslatedWake* translated_wake() noexcept { return nullptr; }

uint32_t kobject_port(mig::Kobj /*kind*/, uint64_t /*data*/) {
  using cider::k6_test::stubs;
  stubs().kobject_port_calls.fetch_add(1);
  const uint32_t port = stubs().next_port.fetch_add(1);
  stubs().last_port.store(port);
  return port;
}

uint64_t kobject_key(uint32_t name, mig::Kobj kind) {
  if (name == 0) return 0;
  return (static_cast<uint64_t>(name) << 8) | static_cast<uint64_t>(kind);
}

uint32_t kobject_copyout_send(uint64_t /*key*/, mig::Kobj /*kind*/) { return 0; }

void kobject_destroy(uint32_t /*name*/) {
  cider::k6_test::stubs().kobject_destroy_calls.fetch_add(1);
}

int thread_set_voucher_by_key(uint64_t key, uint32_t voucher) {
  if (!key) return 4;
  cider::k6_test::stubs().worker_voucher.store(voucher);
  return 0;
}

int port_deallocate(uint32_t /*name*/) {
  cider::k6_test::stubs().port_deallocate_calls.fetch_add(1);
  return 0;
}

uint64_t semaphore_signal(uint32_t name, bool /*all*/) {
  using cider::k6_test::stubs;
  stubs().semaphore_signal_calls.fetch_add(1);
  stubs().last_semaphore.store(name);
  return 0;
}

}  // namespace ipc

namespace kevent {

int workq_collect(uint64_t /*changes*/, int /*nchanges*/, uint64_t list, uint64_t /*data_buf*/,
                  uint64_t /*data_size*/, uint64_t* data_left, bool manager, bool* pending) {
  using cider::k6_test::stubs;
  stubs().wq_collect_calls.fetch_add(1);
  if (manager) stubs().wq_collect_manager_calls.fetch_add(1);
  if (data_left) *data_left = 0;
  if (pending) *pending = stubs().wq_collect_pending.load();
  const int n = stubs().wq_collect_events.load();
  if (n > 0 && list != 0) {
    *reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(list)) = 0x6b36;
  }
  return n;
}

int workloop_collect(uint64_t /*id*/, uint64_t /*changes*/, int /*nchanges*/, uint64_t list,
                     uint64_t /*data_buf*/, uint64_t /*data_size*/, uint64_t* data_left,
                     bool /*returning*/, uint32_t /*thread*/, WorkloopSync* /*sync*/) {
  using cider::k6_test::stubs;
  stubs().wl_collect_calls.fetch_add(1);
  if (data_left) *data_left = 0;
  const int n = stubs().wl_collect_events.load();
  if (n > 0 && list != 0) {
    *reinterpret_cast<uint64_t*>(static_cast<uintptr_t>(list)) = 0x6b37;
  }
  return n;
}

void workloop_rebind_thread(uint64_t /*id*/, uint32_t /*old_thread*/, uint32_t /*new_thread*/) {
  cider::k6_test::stubs().rebind_calls.fetch_add(1);
}

void workq_apply(uint64_t /*changes*/, int /*nchanges*/) {
  cider::k6_test::stubs().wq_apply_calls.fetch_add(1);
}

bool workq_pending(bool /*manager*/) {
  return cider::k6_test::stubs().wq_pending_result.load() != 0;
}

}  // namespace kevent

}  // namespace idroid

// K6 standalone: there is no guest dispatch bridge to route intercepted syscalls
// to, so spawned host threads run without SUD (their upcall code is ordinary host
// code). The production definition lives in
// ports/upstream/dispatch/thread_sud.cpp.
extern "C" int cider_host_thread_sud_begin(void) { return 0; }
