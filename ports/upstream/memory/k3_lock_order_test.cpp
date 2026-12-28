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
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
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

#include "gpu.h"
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

int create_host_thread(pthread_t* thread, const pthread_attr_t* attr,
                       void* (*entry)(void*), void* arg) {
  return pthread_create(thread, attr, entry, arg);
}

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

// No GPU pool is mapped in this fixture. Match the inactive watch path
// while exercising the real memobj protection and unmap callbacks.
namespace gpu {
bool prepare_write(uint64_t, uint64_t) { return false; }
bool is_watched_writable(uint64_t, uint64_t) { return false; }
void on_protect(uint64_t, uint64_t, int) {}
void on_unmap(uint64_t, uint64_t) {}
}  // namespace gpu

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

namespace {

sigjmp_buf g_ag_jmp;
volatile sig_atomic_t g_ag_armed = 0;

void ag_segv_handler(int) {
  if (g_ag_armed) {
    g_ag_armed = 0;
    siglongjmp(g_ag_jmp, 1);
  }
  _exit(99);
}

// 在 SIGSEGV 保护下运行；若崩溃返回 false，否则返回 fn() 的结果。
template <typename Fn>
bool ag_access_ok(Fn&& fn) {
  if (sigsetjmp(g_ag_jmp, 1) == 0) {
    g_ag_armed = 1;
    const bool ok = fn();
    g_ag_armed = 0;
    return ok;
  }
  return false;
}

// 在 SIGSEGV 保护下运行，期望写入触发故障；返回是否真的触发了 SIGSEGV。
template <typename Fn>
bool ag_store_faults(Fn&& fn) {
  if (sigsetjmp(g_ag_jmp, 1) == 0) {
    g_ag_armed = 1;
    fn();
    g_ag_armed = 0;
    return false;
  }
  return true;
}

struct AgTable {
  uint64_t addr;
  uint64_t size;
};

// 模拟 AttributeGraph::data::table::grow_region：
//   new_addr = mmap(NULL, old_size * 4, RW)
//   mach_vm_remap_new(self, &new_addr, old_size, 0, VM_FLAGS_OVERWRITE,
//                     self, old_addr, copy=false, &cur, &max, VM_INHERIT_NONE)
bool ag_grow(AgTable* t, int cur_in, int max_in) {
  const uint64_t old_size = t->size;
  const uint64_t new_size = old_size * 4;
  const uint64_t old_addr = t->addr;
  uint64_t new_addr = 0;
  if (vm::map_anon(&new_addr, new_size, 0, 1 /*VM_FLAGS_ANYWHERE*/,
                   PROT_READ | PROT_WRITE) != 0) {
    return false;
  }
  // 新表末尾扩出的区域写入新项（AttributeGraph 在扩容后写入新槽位）。
  *reinterpret_cast<volatile uint8_t*>(new_addr + old_size + 0x18) = 0xA5;
  int cur = cur_in;
  int max = max_in;
  uint64_t out = new_addr;
  const int kr = memobj::remap(&out, old_size, 0, 0x4000 /*VM_FLAGS_OVERWRITE*/,
                               old_addr, /*copy=*/false, &cur, &max,
                               /*prot_inout=*/true);
  if (kr != 0 || out != new_addr || cur != (PROT_READ | PROT_WRITE) || max != 7) {
    vm::release(new_addr, new_size);
    return false;
  }
  t->addr = out;
  t->size = new_size;
  return true;
}

void test_ag_remap_growth() {
  struct sigaction sa {};
  struct sigaction old_sa {};
  sa.sa_handler = ag_segv_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_NODEFER;
  require(sigaction(SIGSEGV, &sa, &old_sa) == 0, "install AG SIGSEGV handler");

  // A. 精确 AttributeGraph 场景：1MiB -> 4MiB，未初始化的 inout 栈槽为 0,0。
  {
    vm::reset();
    AgTable t{0, 0x100000};
    require(vm::map_anon(&t.addr, t.size, 0, 1, PROT_READ | PROT_WRITE) == 0,
            "AG 1M map_anon");
    for (uint64_t off = 0; off < t.size; off += vm::kPage)
      *reinterpret_cast<volatile uint64_t*>(t.addr + off) = 0x1000 + off;
    *reinterpret_cast<volatile uint32_t*>(t.addr + t.size - 0x200) = 0xDEADBEEFu;
    const uint64_t old_addr = t.addr;
    require(ag_grow(&t, 0, 0), "AG 1M->4M remap_new(cur=0,max=0)");
    require(ag_access_ok([&] {
      return *reinterpret_cast<volatile uint32_t*>(t.addr + 0x100000 - 0x200) == 0xDEADBEEFu;
    }), "AG 1M->4M new table front readable");
    require(ag_access_ok([&] {
      *reinterpret_cast<volatile uint8_t*>(t.addr + 0x1000) = 0x5A;
      if (*reinterpret_cast<volatile uint8_t*>(old_addr + 0x1000) != 0x5A) return false;
      *reinterpret_cast<volatile uint8_t*>(old_addr + 0x2000) = 0x3C;
      return *reinterpret_cast<volatile uint8_t*>(t.addr + 0x2000) == 0x3C;
    }), "AG 1M->4M old/new addresses share pages");
    require(ag_access_ok([&] {
      if (*reinterpret_cast<volatile uint8_t*>(t.addr + 0x100000 + 0x18) != 0xA5) return false;
      *reinterpret_cast<volatile uint8_t*>(t.addr + 4 * 0x100000 - 8) = 0x42;
      return *reinterpret_cast<volatile uint8_t*>(t.addr + 4 * 0x100000 - 8) == 0x42;
    }), "AG 1M->4M grown tail writable");
    vm::release(t.addr, t.size);
    vm::release(old_addr, 0x100000);
  }

  // B. 连续 64K -> 256K -> 1M -> 4M，夹杂 mprotect / madvise。
  {
    vm::reset();
    AgTable t{0, 0x10000};
    require(vm::map_anon(&t.addr, t.size, 0, 1, PROT_READ | PROT_WRITE) == 0,
            "AG multi-round initial map");
    *reinterpret_cast<volatile uint8_t*>(t.addr) = 0x77;
    AgTable history[3];
    int hist_n = 0;
    for (int round = 0; round < 3; ++round) {
      history[hist_n++] = t;
      const uint64_t old_addr = t.addr;
      const uint64_t old_size = t.size;
      if (round == 1) {
        require(vm::protect(old_addr + 0x1000, vm::kPage, PROT_READ) == 0,
                "AG interim mprotect RO");
        require(ag_store_faults([&] {
          *reinterpret_cast<volatile uint8_t*>(old_addr + 0x1000) = 0x99;
        }), "AG interim RO page rejects store");
        require(vm::protect(old_addr + 0x1000, vm::kPage,
                            PROT_READ | PROT_WRITE) == 0,
                "AG interim mprotect RW restore");
        (void)::madvise(reinterpret_cast<void*>(old_addr + 0x2000), vm::kPage,
                        MADV_DONTNEED);
      }
      require(ag_grow(&t, 0, 0), "AG multi-round grow cur=max=0");
      require(ag_access_ok([&] {
        if (*reinterpret_cast<volatile uint8_t*>(t.addr) != 0x77) return false;
        *reinterpret_cast<volatile uint8_t*>(t.addr + 0x100) =
            static_cast<uint8_t>(0x10 + round);
        if (*reinterpret_cast<volatile uint8_t*>(old_addr + 0x100) !=
            static_cast<uint8_t>(0x10 + round)) return false;
        *reinterpret_cast<volatile uint8_t*>(old_addr + 0x200) =
            static_cast<uint8_t>(0x30 + round);
        if (*reinterpret_cast<volatile uint8_t*>(t.addr + 0x200) !=
            static_cast<uint8_t>(0x30 + round)) return false;
        *reinterpret_cast<volatile uint8_t*>(t.addr + old_size + 0x18) = 0x5C;
        if (*reinterpret_cast<volatile uint8_t*>(t.addr + old_size + 0x18) != 0x5C) return false;
        *reinterpret_cast<volatile uint8_t*>(t.addr + t.size - 1) = 0x42;
        return *reinterpret_cast<volatile uint8_t*>(t.addr + t.size - 1) == 0x42;
      }), "AG multi-round shared reads/writes and tail");
    }
    for (int i = 0; i < hist_n; ++i) vm::release(history[i].addr, history[i].size);
    vm::release(t.addr, t.size);
  }

  // C. 模拟 kernel/bsd.cpp:do_mmap 非 MAP_FIXED 与 B_mprotect 的账本保护同步：
  //    vm::allocate 预占后账本为 PROT_NONE，host map_file 建立 RW 映射；
  //    未同步时 mach_vm_remap_new 会把源当成 PROT_NONE 并共享成 ---s（C1 锁定旧缺陷），
  //    同步后新/旧表保持 RW 双向可见（C2），mprotect + vm::mark 也能被 copy remap 观察到（C3）。
  auto do_mmap_like = [](uint64_t want, bool mark_ledger) -> uint64_t {
    const uint64_t a = vm::allocate(want, vm::kAllocHint, vm::kPage, false);
    if (a == 0) return 0;
    void* p = ::mmap(reinterpret_cast<void*>(a), want, PROT_READ | PROT_WRITE,
                     MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != reinterpret_cast<void*>(a)) {
      vm::release(a, want);
      return 0;
    }
    if (mark_ledger) vm::mark(a, want, true);
    return a;
  };

  // C1：do_mmap 未调用 vm::mark 时，账本保护仍为 0，remap 会把共享段降级为 PROT_NONE。
  {
    vm::reset();
    const uint64_t old_bad = do_mmap_like(0x100000, false);
    const uint64_t new_bad = do_mmap_like(0x400000, false);
    require(old_bad != 0 && new_bad != 0, "AG unmarked do_mmap allocations");
    *reinterpret_cast<volatile uint8_t*>(old_bad + 0x43200) = 0x11;
    *reinterpret_cast<volatile uint8_t*>(new_bad + 0x100018) = 0xA5;
    int cur = 0, max = 0;
    uint64_t out = new_bad;
    const int kr = memobj::remap(&out, 0x100000, 0, 0x4000, old_bad, false, &cur, &max, true);
    require(kr == 0 && out == new_bad, "AG unmarked remap succeeds");
    require(cur == 0, "AG unmarked ledger lookup loses RW");
    require(!ag_access_ok([&] {
      return *reinterpret_cast<volatile uint8_t*>(new_bad + 0x43200) == 0x11;
    }), "AG unmarked do_mmap leaves shared front PROT_NONE (old bug locked)");
    vm::release(old_bad, 0x100000);
    vm::release(new_bad, 0x400000);
  }

  // C2：do_mmap 走 vm::mark 同步后，remap 继承源 RW 并保持旧/新表共享读写。
  {
    vm::reset();
    const uint64_t old_ok = do_mmap_like(0x100000, true);
    const uint64_t new_ok = do_mmap_like(0x400000, true);
    require(old_ok != 0 && new_ok != 0, "AG marked do_mmap allocations");
    *reinterpret_cast<volatile uint8_t*>(old_ok + 0x43200) = 0x11;
    *reinterpret_cast<volatile uint8_t*>(new_ok + 0x100018) = 0xA5;
    int cur = 0, max = 0;
    uint64_t out = new_ok;
    const int kr = memobj::remap(&out, 0x100000, 0, 0x4000, old_ok, false, &cur, &max, true);
    require(kr == 0 && out == new_ok, "AG marked remap succeeds");
    require(cur == (PROT_READ | PROT_WRITE) && max == 7, "AG marked remap preserves RW inout");
    require(ag_access_ok([&] {
      if (*reinterpret_cast<volatile uint8_t*>(new_ok + 0x43200) != 0x11) return false;
      *reinterpret_cast<volatile uint8_t*>(new_ok + 0x43200) = 0x22;
      if (*reinterpret_cast<volatile uint8_t*>(old_ok + 0x43200) != 0x22) return false;
      *reinterpret_cast<volatile uint8_t*>(old_ok + 0x200) = 0x33;
      if (*reinterpret_cast<volatile uint8_t*>(new_ok + 0x200) != 0x33) return false;
      if (*reinterpret_cast<volatile uint8_t*>(new_ok + 0x100018) != 0xA5) return false;
      *reinterpret_cast<volatile uint8_t*>(new_ok + 0x3FFFFF) = 0x42;
      return *reinterpret_cast<volatile uint8_t*>(new_ok + 0x3FFFFF) == 0x42;
    }), "AG marked remap shared reads/writes and tail writable");
    vm::release(old_ok, 0x100000);
    vm::release(new_ok, 0x400000);
  }

  // C3：host mprotect + vm::mark 同步后，账本查询与 copy remap 必须观察到 PROT_READ。
  {
    vm::reset();
    const uint64_t src = do_mmap_like(0x20000, true);
    const uint64_t dst = do_mmap_like(0x20000, true);
    require(src != 0 && dst != 0, "AG mprotect ledger mappings");
    require(::mprotect(reinterpret_cast<void*>(src), vm::kPage, PROT_READ) == 0,
            "AG host mprotect RO");
    vm::mark(src, vm::kPage, true);
    struct VisitCtx {
      uint64_t want;
      uint64_t hi;
      int prot;
      bool found;
    } vctx{src, 0, -1, false};
    auto visitor = [](void* raw, const vm::GuestMapRecord& rec) -> bool {
      auto* c = static_cast<VisitCtx*>(raw);
      if (rec.lo <= c->want && rec.hi > c->want) {
        c->hi = rec.hi;
        c->prot = rec.prot;
        c->found = true;
        return false;
      }
      return true;
    };
    require(vm::guest_visit_maps(src, visitor, &vctx) && vctx.found &&
            vctx.prot == PROT_READ && vctx.hi == src + vm::kPage,
            "AG mprotect + vm::mark updates ledger protection");
    int cur = 0, max = 0;
    uint64_t copy_dst = dst;
    const int kr = memobj::remap(&copy_dst, vm::kPage, 0, 0x4000, src, true, &cur, &max, true);
    require(kr == 0 && copy_dst == dst, "AG copy remap after mprotect succeeds");
    require(cur == PROT_READ && max == 7, "AG copy remap observes RO protection");
    require(ag_access_ok([&] {
      return *reinterpret_cast<volatile uint8_t*>(dst) == 0;
    }), "AG RO copy remap destination readable");
    require(ag_store_faults([&] {
      *reinterpret_cast<volatile uint8_t*>(dst) = 0x55;
    }), "AG RO copy remap destination rejects store");
    vm::release(src, 0x20000);
    vm::release(dst, 0x20000);
  }

  sigaction(SIGSEGV, &old_sa, nullptr);
}

}  // namespace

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

  // 8. mach_vm_remap_new(VM_FLAGS_OVERWRITE, copy=false) 回归：
  //    模拟 AttributeGraph table::grow_region（1M→4M 与 64K→256K→1M→4M），
  //    未初始化的 inout cur=max=0 只作源保护校验下限，新表前段必须继承源 RW
  //    并与旧表共享页面。
  test_ag_remap_growth();

  cleanup_dir(dir);
  std::puts("PASS");
  return 0;
}
