// SPDX-License-Identifier: GPL-3.0-or-later
//
// Deterministic two-thread regression for the K3 VM/memobj lock order:
//
//   Thread A (memobj::map_entry): takes LocalGuard (g_local_lock) and then
//   enters vm::host_map_at (g_api_lock).
//   Thread B (vm::map_anon): holds g_api_lock and calls memobj::on_unmap,
//   which takes LocalGuard (g_local_lock).
//
// Without a fixed lock order this is an ABBA deadlock. The production lock
// order is vm::ApiGuard (reentrant) -> memobj LocalGuard; the hooks compiled
// in only for this test (CIDER_K3_LOCK_TEST_HOOKS) force the exact interleaving
// and fail fast if the threads stop making progress.

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <thread>

#include "ipc.h"
#include "isa_compat.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "vm.h"

namespace idroid {

uint32_t g_log_mask = 0;

void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}

namespace isa_compat {
void forget(uint64_t, uint64_t) {}
void forget_all() {}
void reset_after_fork() {}
}  // namespace isa_compat

namespace path {
char g_shm_dir[256];
const char* shm_dir() { return g_shm_dir; }
}  // namespace path

namespace proc {
int host_pids(int32_t* out, int cap) {
  if (cap <= 0) return 0;
  out[0] = static_cast<int32_t>(getpid());
  return 1;
}
}  // namespace proc

namespace ipc {
static std::atomic<int> g_self_task{1};
static uint64_t g_port_entry[1024];
static std::atomic<uint32_t> g_next_port{1};

int current_task() { return g_self_task.load(std::memory_order_relaxed); }
int32_t pid_of_task(int task) { return task > 0 ? static_cast<int32_t>(getpid()) : -1; }

uint32_t kobject_port(mig::Kobj kind, uint64_t data) {
  (void)kind;
  uint32_t p = g_next_port.fetch_add(1, std::memory_order_relaxed);
  if (p < 1024) g_port_entry[p] = data;
  return p;
}

mig::Kobj kobject_of(uint32_t name, uint64_t* data) {
  if (name == 0 || name >= 1024 || g_port_entry[name] == 0) return mig::Kobj::kNone;
  if (data) *data = g_port_entry[name];
  return mig::Kobj::kMemEntry;
}

int port_deallocate(uint32_t name) {
  if (name > 0 && name < 1024 && g_port_entry[name]) {
    uint64_t idx = g_port_entry[name];
    g_port_entry[name] = 0;
    memobj::port_gone(idx);
  }
  return 0;
}
}  // namespace ipc

namespace commpage {
uint64_t frequency() { return 1000000000ull; }
uint64_t absolute_time() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<uint64_t>(ts.tv_nsec);
}
uint64_t host_frequency() { return 1000000000ull; }
}  // namespace commpage

}  // namespace idroid

extern "C" int idroid_guest_cas32(uint32_t* addr, uint32_t* expected, uint32_t desired) {
  uint32_t exp = *expected;
  if (__atomic_compare_exchange_n(addr, &exp, desired, false, __ATOMIC_SEQ_CST,
                                  __ATOMIC_SEQ_CST)) {
    return 1;
  }
  *expected = exp;
  return 0;
}

using namespace idroid;

namespace {

thread_local int g_role = 0;
std::atomic<int> g_gate{0};
std::atomic<int> g_notifications{0};

void require(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    std::_Exit(1);
  }
}

void cleanup_dir(const char* dir) {
  DIR* d = opendir(dir);
  if (d != nullptr) {
    struct dirent* de;
    while ((de = readdir(d)) != nullptr) {
      if (!std::strcmp(de->d_name, ".") || !std::strcmp(de->d_name, "..")) continue;
      char p[512];
      std::snprintf(p, sizeof p, "%s/%s", dir, de->d_name);
      unlink(p);
    }
    closedir(d);
  }
  rmdir(dir);
}

}  // namespace

// Events:
//   1: memobj::map_entry holds LocalGuard
//   2: memobj::on_unmap holds vm::ApiGuard, before LocalGuard
//   3: vm::ApiGuard is spinning on g_api_lock
//   4: memobj::on_unmap completed its LocalGuard section
extern "C" void idroid_k3_lock_test_hook(int event, const void* addr) {
  (void)addr;
  if (event == 1 && g_role == 1) {
    g_gate.store(1, std::memory_order_release);
    while (g_gate.load(std::memory_order_acquire) < 2) std::this_thread::yield();
  }
  if (g_role == 2 && (event == 2 || event == 3) &&
      g_gate.load(std::memory_order_acquire) == 1) {
    g_gate.store(2, std::memory_order_release);
  }
  if (event == 4 && g_role == 2) {
    g_notifications.fetch_add(1, std::memory_order_relaxed);
  }
}

int main() {
  const char* base = std::getenv("TMPDIR");
  if (base == nullptr || *base == '\0') base = "/tmp";
  char tmpl[256];
  std::snprintf(tmpl, sizeof tmpl, "%s/k3-lock-XXXXXX", base);
  char* dir = mkdtemp(tmpl);
  require(dir != nullptr, "mkdtemp for shm directory");
  std::snprintf(path::g_shm_dir, sizeof path::g_shm_dir, "%s", dir);

  shm::init();
  memobj::init();
  vm::reset();

  uint64_t sz = 4096;
  uint64_t src = 0;
  uint64_t a = 0;
  uint64_t b = 0;
  uint32_t port = 0;
  require(vm::map_anon(&src, sz, 0, 1, 3) == 0, "vm::map_anon src");
  *reinterpret_cast<int*>(src) = 81;
  require(memobj::make_entry(&sz, src, 3, 0, &port) == 0, "memobj::make_entry");
  const uint64_t id = memobj::entry_index(ipc::g_port_entry[port]);
  require(id != 0, "entry id present");

  uint64_t seed = 0;
  require(memobj::map_entry(id, &seed, sz, 0, 1, 0, false, 3) == 0, "seed map_entry");
  require(*reinterpret_cast<int*>(seed) == 81, "seed sees source bytes");

  // Thread A: memobj::map_entry takes LocalGuard and calls into vm while holding it.
  std::thread t1([&] {
    g_role = 1;
    require(memobj::map_entry(id, &a, sz, 0, 1, 0, false, 3) == 0, "thread A map_entry");
  });
  // Thread B: vm::map_anon holds ApiGuard and calls memobj::on_unmap.
  std::thread t2([&] {
    g_role = 2;
    while (g_gate.load(std::memory_order_acquire) == 0) std::this_thread::yield();
    require(vm::map_anon(&b, sz, 0, 1, 3) == 0, "thread B map_anon");
  });

  std::atomic<bool> finished{false};
  std::thread watchdog([&] {
    for (int i = 0; i < 60; ++i) {
      if (finished.load(std::memory_order_acquire)) return;
      struct timespec ts {0, 50 * 1000 * 1000};
      nanosleep(&ts, nullptr);
    }
    if (!finished.load(std::memory_order_acquire)) {
      std::fprintf(stderr, "FAIL: K3 lock-order regression timed out (deadlock)\n");
      std::_Exit(1);
    }
  });

  t1.join();
  t2.join();
  finished.store(true, std::memory_order_release);
  watchdog.join();

  require(a != 0 && b != 0 && a != b, "distinct mappings for A and B");
  require(g_notifications.load(std::memory_order_relaxed) == 1,
          "B entered on_unmap once under ApiGuard");
  require(*reinterpret_cast<int*>(a) == 81, "A mapping sees source bytes");
  *reinterpret_cast<int*>(a) = 95;
  require(*reinterpret_cast<int*>(seed) == 95, "seed shares page with A");
  require(*reinterpret_cast<int*>(b) == 0, "B mapping is anonymous zero");
  ipc::port_deallocate(port);
  require(*reinterpret_cast<int*>(a) == 95, "A mapping survives port deallocation");
  vm::release(a, sz);
  require(vm::is_free(a, sz), "A mapping released");
  require(*reinterpret_cast<int*>(seed) == 95, "seed survives A release");
  vm::release(seed, sz);
  vm::release(b, sz);
  vm::release(src, sz);

  cleanup_dir(dir);
  std::puts("PASS");
  return 0;
}
