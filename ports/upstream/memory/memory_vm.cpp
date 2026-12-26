// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework upstream-kernel integration: idroid::vm on Linux x86_64.
//
// This adapter implements the twenty-one upstream idroid::vm symbols used by
// the 34 directly compiled kernel units (plus the rest of vm.h for later
// units such as loader/write_code) on top of the Phase 1A A4 sparse
// GuestMemory ledger (ports/host/linux/vm). Every allocation is an exact
// MAP_FIXED_NOREPLACE reservation; replacement/protect/unmap only touch ranges
// owned by the ledger; holes and __PAGEZERO are never treated as mapped; and
// unsupported or conflicting operations report explicit errors.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vm.h"
#include "memobj.h"
#include "api/guest_memory_provider.h"

#include <dirent.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "host/linux/vm/layout.h"

// Optional kernel callbacks. In a full upstream link these resolve to the
// strong definitions in kernel/memobj.cpp; in standalone memory tests they
// stay null and are skipped.
namespace idroid::memobj {
void on_unmap(uint64_t addr, uint64_t len) __attribute__((weak));
void on_protect(uint64_t addr, uint64_t len, int new_prot) __attribute__((weak));
bool prepare_write(uint64_t addr, uint64_t len) __attribute__((weak));
void forget_region(uint64_t addr, uint64_t len) __attribute__((weak));
void reset_local() __attribute__((weak));
}  // namespace idroid::memobj

namespace idroid::commpage {
uint64_t absolute_time() __attribute__((weak));
}

namespace idroid::vm {
#if defined(CIDER_K3_LOCK_TEST_HOOKS)
extern "C" void idroid_k3_lock_test_hook(int event, const void* addr);
#endif
namespace {

namespace lvm = cider::host::linuxvm;
using lvm::GuestMemory;
using lvm::MappingMeta;
using lvm::RegionView;

constexpr int kKernSuccess = 0;
constexpr int kKernInvalidAddress = 1;
constexpr int kKernProtectionFailure = 2;
constexpr int kKernNoSpace = 3;
constexpr int kKernInvalidArgument = 4;
constexpr int kKernInvalidTask = 16;
constexpr int kKernNotFound = 56;
constexpr int kReclaimResourceShortage =
    static_cast<int>((0x8u << 26) | (1u << 14) | 6u);

constexpr uint64_t kReclaimMaxBufferSize = 128ull << 20;
constexpr uint64_t kReclaimHeaderSize = 128;
constexpr uint64_t kReclaimEntrySize = 16;
constexpr uint64_t kReclaimHeadOff = 88;
constexpr uint64_t kReclaimBusyOff = 96;
constexpr uint64_t kReclaimTailOff = 104;
constexpr uint8_t kReclaimActionFree = 1;
constexpr uint8_t kReclaimActionDeallocate = 2;

constexpr int kMaxRoRanges = 256;

struct ReclaimRing {
  uint64_t addr = 0;
  uint64_t size = 0;
  uint32_t len = 0;
  uint32_t max_len = 0;
};

GuestMemory g_mem;

std::atomic_flag g_api_lock = ATOMIC_FLAG_INIT;
thread_local uint32_t t_api_depth = 0;

}  // namespace

ApiGuard::ApiGuard() {
  if (t_api_depth++ == 0) {
    while (g_api_lock.test_and_set(std::memory_order_acquire)) {
#if defined(CIDER_K3_LOCK_TEST_HOOKS)
      idroid_k3_lock_test_hook(3, &g_api_lock);
#endif
      sched_yield();
    }
  }
}

ApiGuard::~ApiGuard() {
  if (--t_api_depth == 0) {
    g_api_lock.clear(std::memory_order_release);
  }
}

namespace {

std::mutex g_ro_mutex;
Range g_ro_ranges[kMaxRoRanges];
int g_nro_ranges = 0;
uint64_t g_ro_lo = 0;
uint64_t g_ro_hi = 0;
std::atomic<bool> g_ro_dirty{false};

ReclaimRing g_reclaim;
std::atomic_flag g_reclaim_lock = ATOMIC_FLAG_INIT;

void notify_bump() {
  // memobj.h defines bump_maps_gen() inline; call it directly so no weak
  // undefined reference remains in the full cider-upstream ELF.
  idroid::memobj::bump_maps_gen();
}

void notify_on_unmap(uint64_t addr, uint64_t len) {
  if (idroid::memobj::on_unmap != nullptr) {
    idroid::memobj::on_unmap(addr, len);
  }
}

void notify_on_protect(uint64_t addr, uint64_t len, int prot) {
  if (idroid::memobj::on_protect != nullptr) {
    idroid::memobj::on_protect(addr, len, prot);
  }
}

void notify_prepare_write(uint64_t addr, uint64_t len) {
  if (idroid::memobj::prepare_write != nullptr) {
    (void)idroid::memobj::prepare_write(addr, len);
  }
}

void notify_forget_region(uint64_t addr, uint64_t len) {
  if (idroid::memobj::forget_region != nullptr) {
    idroid::memobj::forget_region(addr, len);
  }
}

void notify_reset_local() {
  if (idroid::memobj::reset_local != nullptr) {
    idroid::memobj::reset_local();
  }
}

uint64_t now_ns() {
  if (idroid::commpage::absolute_time != nullptr) {
    return idroid::commpage::absolute_time();
  }
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<uint64_t>(ts.tv_nsec);
}

cider::api::MemoryProtection to_api_prot(int prot) {
  return static_cast<cider::api::MemoryProtection>(static_cast<uint32_t>(prot) & 7u);
}

const cider::api::MemoryProtection kAllProt =
    static_cast<cider::api::MemoryProtection>(cider::api::kAllProtectionBits);

uint64_t align_up_safe(uint64_t v, uint64_t align) {
  if (align <= 1) {
    return v;
  }
  if (v > std::numeric_limits<uint64_t>::max() - (align - 1)) {
    return std::numeric_limits<uint64_t>::max();
  }
  return (v + align - 1) & ~(align - 1);
}

bool is_heap_tag_locked(uint32_t tag) {
  switch (tag) {
    case 2: case 3: case 4: case 7: case 9: case 12: case 13: case 42: case 43:
    case 45: case 51: case 53: case 70: case 88: case 89: case 100:
      return true;
    default:
      return false;
  }
}

bool overlaps_ro_cache_locked(uint64_t addr, uint64_t len) {
  if (len == 0 || g_nro_ranges <= 0) {
    return false;
  }
  const uint64_t end =
      len > std::numeric_limits<uint64_t>::max() - addr
          ? std::numeric_limits<uint64_t>::max()
          : addr + len;
  if (end <= g_ro_lo || addr >= g_ro_hi) {
    return false;
  }
  int lo = 0;
  int hi = g_nro_ranges;
  while (lo < hi) {
    const int mid = (lo + hi) >> 1;
    if (g_ro_ranges[mid].hi <= addr) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo < g_nro_ranges && g_ro_ranges[lo].lo < end;
}

void note_ro_cache_write_locked(uint64_t addr, uint64_t len) {
  if (overlaps_ro_cache_locked(addr, len)) {
    g_ro_dirty.store(true, std::memory_order_relaxed);
  }
}

struct HostSeg {
  uint64_t lo = 0;
  uint64_t hi = 0;
  uint64_t offset = 0;
  int prot = 0;
  bool shared = false;
  std::string path{};
};

std::vector<HostSeg> host_segments(uint64_t from, uint64_t to) {
  std::vector<HostSeg> out;
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return out;
  }
  char line[1024];
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long lo = 0;
    unsigned long long hi = 0;
    unsigned long long off = 0;
    char perms[8] = {};
    int consumed = 0;
    if (std::sscanf(line, "%llx-%llx %7s %llx %*s %*s%n", &lo, &hi, perms,
                    &off, &consumed) != 4) {
      continue;
    }
    if (static_cast<uint64_t>(hi) <= from || static_cast<uint64_t>(lo) >= to) {
      continue;
    }
    HostSeg seg{};
    seg.lo = std::max<uint64_t>(static_cast<uint64_t>(lo), from);
    seg.hi = std::min<uint64_t>(static_cast<uint64_t>(hi), to);
    seg.offset = static_cast<uint64_t>(off);
    seg.prot = (perms[0] == 'r' ? PROT_READ : 0) |
               (perms[1] == 'w' ? PROT_WRITE : 0) |
               (perms[2] == 'x' ? PROT_EXEC : 0);
    seg.shared = perms[3] == 's';
    const char* p = line + consumed;
    while (*p == ' ' || *p == '\t') {
      ++p;
    }
    size_t n = std::strcspn(p, "\r\n");
    if (n > 0 && p[0] != '[') {
      seg.path.assign(p, n);
    }
    out.push_back(std::move(seg));
  }
  std::fclose(maps);
  return out;
}

bool host_range_has_mapping(uint64_t from, uint64_t to) {
  // Single-page probes (the common is_free/claim case) are answered by one
  // mincore syscall instead of opening and scanning /proc/self/maps.
  if (to > from && to - from == kPage && (from & (kPage - 1)) == 0) {
    unsigned char resident = 0;
    if (::mincore(reinterpret_cast<void*>(static_cast<uintptr_t>(from)),
                  static_cast<size_t>(kPage), &resident) == 0) {
      return true;
    }
    if (errno == ENOMEM) {
      return false;
    }
  }
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return false;
  }
  bool overlap = false;
  char line[512];
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long lo = 0;
    unsigned long long hi = 0;
    if (std::sscanf(line, "%llx-%llx", &lo, &hi) != 2) {
      continue;
    }
    if (static_cast<uint64_t>(hi) > from && static_cast<uint64_t>(lo) < to) {
      overlap = true;
      break;
    }
  }
  std::fclose(maps);
  return overlap;
}

// ---------------------------------------------------------------------------
// Shared per-pid mapping snapshot (inherited by fork) for remote proc_info
// queries. Entries are rebuilt from the local sparse ledger after mutations.
// ---------------------------------------------------------------------------

constexpr uint32_t kSharedCap = 8192;
constexpr uint32_t kSharedSlotWords = kSharedCap / 64;
constexpr size_t kSharedPathLen = 256;

struct SharedRegion {
  uint32_t owner = 0;
  uint32_t used = 0;
  uint64_t lo = 0;
  uint64_t hi = 0;
  uint64_t offset = 0;
  uint32_t prot = 0;
  uint32_t shared = 0;
  char path[kSharedPathLen] = {};
};

struct SharedTable {
  uint32_t lock = 0;
  uint32_t reserved = 0;
  // One bit per entry, so slot allocation and owner scans touch 1 KiB
  // instead of the 2.4 MiB entry array.
  uint64_t used_bits[kSharedSlotWords] = {};
  SharedRegion entries[kSharedCap]{};
};

// Process-local mirror of the slots this pid owns in SharedTable, kept sorted
// by lo. Mutations publish only the affected range instead of rebuilding the
// whole table, so hot allocate/protect/release paths cost O(delta) rather
// than O(regions + kSharedCap).
struct SharedSlotRef {
  uint64_t lo = 0;
  uint64_t hi = 0;
  uint32_t slot = 0;
};

// Per-slot incarnation tokens and coarse bookkeeping live in a separate shared
// mapping so the SharedTable layout stays stable for existing observers.
struct SharedMeta {
  uint64_t tokens[kSharedCap] = {};
  uint64_t last_empty_reclaim_ns = 0;
  uint32_t free_slots = 0;
  uint32_t reserved = 0;
};

constexpr uint64_t kReclaimEmptyIntervalNs = 100ull * 1000000ull;
constexpr uint32_t kHealBatch = 64;

SharedTable* g_shared = nullptr;
SharedMeta* g_meta = nullptr;
std::atomic_flag g_shared_init_lock = ATOMIC_FLAG_INIT;
int32_t g_fork_pid = 0;
std::vector<SharedSlotRef> g_my_slots;
uint32_t g_slot_hint = 0;
bool g_shared_synced = false;
bool g_shared_incomplete = false;
uint64_t g_heal_cursor = 0;
uint64_t g_process_token = 0;
std::vector<SharedRegion> g_fork_snapshot;
bool g_fork_snapshot_valid = false;
thread_local std::vector<RegionView> g_sync_scratch;

uint64_t mono_now_ns() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<uint64_t>(ts.tv_nsec);
}

uint64_t make_process_token() {
  uint64_t x = mono_now_ns() ^
               (static_cast<uint64_t>(getpid()) << 32) ^
               reinterpret_cast<uintptr_t>(&g_process_token);
  x ^= x >> 30;
  x *= 0xbf58476d1ce4e5b9ull;
  x ^= x >> 27;
  x *= 0x94d049bb133111ebull;
  x ^= x >> 31;
  return x != 0 ? x : 1;
}

uint32_t shared_alloc_slot_locked(SharedTable* table) {
  for (uint32_t i = 0; i < kSharedSlotWords; ++i) {
    const uint32_t word = (g_slot_hint + i) % kSharedSlotWords;
    const uint64_t free_mask = ~table->used_bits[word];
    if (free_mask != 0) {
      const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(free_mask));
      table->used_bits[word] |= (uint64_t{1} << bit);
      g_slot_hint = word;
      if (g_meta != nullptr && g_meta->free_slots > 0) {
        --g_meta->free_slots;
      }
      return word * 64 + bit;
    }
  }
  return kSharedCap;
}

void shared_free_slot_locked(SharedTable* table, uint32_t slot) {
  if (slot >= kSharedCap) {
    return;
  }
  const uint64_t mask = uint64_t{1} << (slot & 63);
  if ((table->used_bits[slot >> 6] & mask) != 0) {
    table->used_bits[slot >> 6] &= ~mask;
    if (g_meta != nullptr) {
      g_meta->tokens[slot] = 0;
      if (g_meta->free_slots < kSharedCap) {
        ++g_meta->free_slots;
      }
    }
  }
  table->entries[slot].used = 0;
}

bool proc_available() {
  static const bool available = [] {
    DIR* dir = ::opendir("/proc/self/task");
    if (dir == nullptr) return false;
    ::closedir(dir);
    return true;
  }();
  return available;
}

// Reads the process state character from a stat file. Returns false when the
// file cannot be read or parsed; ENOENT is reported separately because it is
// only evidence of death when /proc itself is mounted and readable.
bool read_stat_state(const char* path, char* state_out, bool* missing_out) {
  *missing_out = false;
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    if (errno == ENOENT || errno == ESRCH) *missing_out = true;
    return false;
  }
  char buf[256];
  const ssize_t n = ::read(fd, buf, sizeof buf - 1);
  ::close(fd);
  if (n <= 0) return false;
  buf[n] = '\0';
  const char* rparen = std::strrchr(buf, ')');
  if (!rparen || rparen[1] != ' ' || rparen[2] == '\0') return false;
  *state_out = rparen[2];
  return true;
}

// 检查宿主机 PID 是否已死亡（包括尚未被 waitpid 回收的 Z/X 僵尸进程）。
// Linux 上 kill(pid, 0) 对僵尸进程仍返回 0，若仅依赖 ESRCH，当持锁进程被 SIGKILL
// 变为僵尸且 launchd 自身也在等锁收尸时会永久死锁。
// A thread-group leader can be a zombie while other threads are still alive
// (pthread_exit from the main thread), so check every task in /proc/<pid>/task.
// If /proc is not mounted we cannot confirm a zombie, so the answer stays
// "alive" unless kill() itself reports ESRCH.
bool host_pid_dead(pid_t pid) {
  if (pid <= 0) return false;
  if (::kill(pid, 0) != 0 && errno == ESRCH) return true;
  if (!proc_available()) return false;
  char dir_buf[64];
  std::snprintf(dir_buf, sizeof dir_buf, "/proc/%d/task",
                static_cast<int>(pid));
  DIR* dir = ::opendir(dir_buf);
  if (dir != nullptr) {
    bool saw_task = false;
    bool saw_entry = false;
    bool any_alive = false;
    while (struct dirent* ent = ::readdir(dir)) {
      if (ent->d_name[0] < '0' || ent->d_name[0] > '9') {
        continue;
      }
      saw_entry = true;
      char stat_buf[320];
      std::snprintf(stat_buf, sizeof stat_buf, "/proc/%d/task/%s/stat",
                    static_cast<int>(pid), ent->d_name);
      char state = 0;
      bool missing = false;
      if (!read_stat_state(stat_buf, &state, &missing)) continue;
      (void)missing;
      saw_task = true;
      if (state != 'Z' && state != 'X' && state != 'x') {
        any_alive = true;
        break;
      }
    }
    ::closedir(dir);
    if (any_alive) return false;
    if (saw_task) return true;
    if (saw_entry) return false;
  } else if (errno != ENOENT && errno != ESRCH) {
    return false;
  }
  char path_buf[64];
  std::snprintf(path_buf, sizeof path_buf, "/proc/%d/stat",
                static_cast<int>(pid));
  char state = 0;
  bool missing = false;
  if (read_stat_state(path_buf, &state, &missing)) {
    return state == 'Z' || state == 'X' || state == 'x';
  }
  return missing;
}

void shared_lock(SharedTable* table) {
  const uint32_t me = static_cast<uint32_t>(getpid());
  const uint32_t my_tag = me ? me : 1u;
  uint32_t spins = 0;
  for (;;) {
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(&table->lock, &expected, my_tag, false,
                                    __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
      return;
    }
    if (++spins >= 1024) {
      spins = 0;
      const uint32_t owner = __atomic_load_n(&table->lock, __ATOMIC_RELAXED);
      if (owner != 0 && owner != my_tag &&
          host_pid_dead(static_cast<pid_t>(owner))) {
        uint32_t stale = owner;
        if (__atomic_compare_exchange_n(&table->lock, &stale, my_tag, false,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
          return;
        }
      }
      struct timespec ts = {0, 100000};  // 100us backoff to avoid 100% CPU burn
      ::nanosleep(&ts, nullptr);
    } else {
      sched_yield();
    }
  }
}

void shared_unlock(SharedTable* table) {
  __atomic_store_n(&table->lock, 0u, __ATOMIC_RELEASE);
}

// Bounded, throttled dead-owner reclaim. The table is only sampled under the
// lock; all /proc liveness checks happen outside it, and each freed slot must
// still carry the same owner and per-process incarnation token under the lock.
struct ReclaimSnap {
  uint32_t slot;
  uint32_t owner;
  uint64_t token;
};

uint32_t reclaim_dead_slots_bounded() {
  if (g_shared == nullptr || g_meta == nullptr) {
    return 0;
  }
  SharedTable* table = g_shared;
  thread_local std::vector<ReclaimSnap> snap;
  thread_local std::vector<uint32_t> owners;
  thread_local std::vector<uint32_t> dead;
  snap.clear();
  const uint64_t now = mono_now_ns();
  shared_lock(table);
  const uint64_t last_empty = g_meta->last_empty_reclaim_ns;
  if (last_empty != 0 && now - last_empty < kReclaimEmptyIntervalNs) {
    shared_unlock(table);
    return 0;
  }
  for (uint32_t word = 0; word < kSharedSlotWords; ++word) {
    uint64_t bits = table->used_bits[word];
    while (bits != 0) {
      const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(bits));
      bits &= bits - 1;
      const uint32_t slot = word * 64 + bit;
      const SharedRegion& entry = table->entries[slot];
      if (entry.used != 0) {
        snap.push_back(ReclaimSnap{slot, entry.owner, g_meta->tokens[slot]});
      }
    }
  }
  shared_unlock(table);
  if (snap.empty()) {
    return 0;
  }
  owners.clear();
  owners.reserve(snap.size());
  for (const ReclaimSnap& entry : snap) {
    owners.push_back(entry.owner);
  }
  std::sort(owners.begin(), owners.end());
  owners.erase(std::unique(owners.begin(), owners.end()), owners.end());
  dead.clear();
  const uint32_t self = static_cast<uint32_t>(getpid());
  for (uint32_t owner : owners) {
    if (owner == 0 || owner == self) continue;
    if (host_pid_dead(static_cast<pid_t>(owner))) {
      dead.push_back(owner);
    }
  }
  if (dead.empty()) {
    shared_lock(table);
    g_meta->last_empty_reclaim_ns = mono_now_ns();
    shared_unlock(table);
    return 0;
  }
  uint32_t freed = 0;
  shared_lock(table);
  for (const ReclaimSnap& sampled : snap) {
    if (sampled.token == 0) continue;
    if (!std::binary_search(dead.begin(), dead.end(), sampled.owner)) continue;
    const SharedRegion& entry = table->entries[sampled.slot];
    if (entry.used == 0 || entry.owner != sampled.owner) continue;
    if (g_meta->tokens[sampled.slot] != sampled.token) continue;
    shared_free_slot_locked(table, sampled.slot);
    ++freed;
  }
  if (freed > 0) {
    g_meta->last_empty_reclaim_ns = 0;
  }
  shared_unlock(table);
  return freed;
}

// Allocates a slot with the shared lock held, briefly releasing it to reclaim
// dead owners if the table is full. Returns with the lock held again.
uint32_t alloc_slot_reclaiming(SharedTable* table) {
  uint32_t slot = shared_alloc_slot_locked(table);
  if (slot < kSharedCap) return slot;
  for (int attempt = 0; attempt < 2; ++attempt) {
    shared_unlock(table);
    const uint32_t freed = reclaim_dead_slots_bounded();
    shared_lock(table);
    slot = shared_alloc_slot_locked(table);
    if (slot < kSharedCap) return slot;
    if (freed == 0) break;
  }
  return slot;
}

void ensure_shared() {
  if (g_shared != nullptr) {
    return;
  }
  while (g_shared_init_lock.test_and_set(std::memory_order_acquire)) {
    sched_yield();
  }
  if (g_shared == nullptr) {
    void* p = ::mmap(nullptr, sizeof(SharedTable), PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
      g_shared = static_cast<SharedTable*>(p);
    }
    void* m = ::mmap(nullptr, sizeof(SharedMeta), PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (m != MAP_FAILED) {
      g_meta = static_cast<SharedMeta*>(m);
      g_meta->free_slots = kSharedCap;
    }
    if (g_process_token == 0) {
      g_process_token = make_process_token();
    }
  }
  g_shared_init_lock.clear(std::memory_order_release);
}

void fill_shared_region(SharedRegion& dst, uint32_t pid,
                        const RegionView& view) {
  dst.owner = pid;
  dst.used = 1;
  dst.lo = view.region.range.start;
  dst.hi = view.region.range.end;
  dst.offset = view.meta.file_offset;
  dst.prot = static_cast<uint32_t>(view.region.protection) & 7u;
  dst.shared = view.meta.shared ? 1u : 0u;
  const size_t n = std::min(view.meta.path.size(), kSharedPathLen - 1);
  if (n > 0) {
    std::memcpy(dst.path, view.meta.path.data(), n);
  }
  dst.path[n] = '\0';
}

void sync_shared_current() {
  if (g_shared == nullptr) {
    ensure_shared();
  }
  if (g_shared == nullptr) {
    g_shared_synced = false;
    return;
  }
  const std::vector<RegionView> snap = g_mem.snapshot();
  const uint32_t pid = static_cast<uint32_t>(getpid());
  SharedTable* table = g_shared;
  shared_lock(table);
  // Drop every slot currently owned by this pid (normally exactly
  // g_my_slots, plus any stale entry left by an earlier lifecycle path).
  for (uint32_t word = 0; word < kSharedSlotWords; ++word) {
    uint64_t bits = table->used_bits[word];
    while (bits != 0) {
      const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(bits));
      bits &= bits - 1;
      const uint32_t slot = word * 64 + bit;
      if (table->entries[slot].used != 0 &&
          table->entries[slot].owner == pid) {
        shared_free_slot_locked(table, slot);
      }
    }
  }
  g_my_slots.clear();
  g_my_slots.reserve(snap.size());
  bool complete = true;
  uint64_t first_omitted = 0;
  for (const RegionView& view : snap) {
    if (view.region.state != cider::api::RegionState::mapped) {
      continue;
    }
    const uint32_t slot = alloc_slot_reclaiming(table);
    if (slot >= kSharedCap) {
      complete = false;
      first_omitted = view.region.range.start;
      break;
    }
    fill_shared_region(table->entries[slot], pid, view);
    if (g_meta != nullptr) g_meta->tokens[slot] = g_process_token;
    g_my_slots.push_back(
        SharedSlotRef{view.region.range.start, view.region.range.end, slot});
  }
  shared_unlock(table);
  g_shared_synced = true;
  g_shared_incomplete = !complete;
  g_heal_cursor = complete ? 0 : first_omitted;
}

// Publishes up to max_new mapped ledger regions that are currently missing
// from this pid's shared snapshot, advancing a process-local cursor. Runs
// without the shared lock while walking the ledger, then publishes under it.
void heal_shared_slots(uint32_t max_new) {
  if (!g_shared_synced) {
    sync_shared_current();
    return;
  }
  if (!g_shared_incomplete || max_new == 0) {
    return;
  }
  SharedTable* table = g_shared;
  if (table == nullptr || g_meta == nullptr) {
    return;
  }
  thread_local std::vector<RegionView> cand;
  cand.clear();
  uint64_t cursor = g_heal_cursor;
  if (cursor < kGuestLo) cursor = kGuestLo;
  bool reached_end = false;
  while (cand.size() < max_new) {
    RegionView view;
    if (!g_mem.find_region_at_or_after(cursor, view)) {
      reached_end = true;
      break;
    }
    const uint64_t next = view.region.range.end;
    if (next <= cursor) {
      reached_end = true;
      break;
    }
    if (view.region.state == cider::api::RegionState::mapped) {
      bool published = false;
      auto it = std::lower_bound(
          g_my_slots.begin(), g_my_slots.end(), view.region.range.start,
          [](const SharedSlotRef& ref, uint64_t value) {
            return ref.lo < value;
          });
      if (it != g_my_slots.end() && it->lo == view.region.range.start &&
          it->hi == view.region.range.end) {
        published = true;
      }
      if (!published) cand.push_back(view);
    }
    cursor = next;
  }
  const uint64_t scan_after = cursor;
  if (cand.empty()) {
    if (reached_end) {
      g_shared_incomplete = false;
      g_heal_cursor = 0;
    } else {
      g_heal_cursor = scan_after;
    }
    return;
  }
  const uint32_t pid = static_cast<uint32_t>(getpid());
  shared_lock(table);
  size_t published_count = 0;
  bool stopped = false;
  for (size_t i = 0; i < cand.size(); ++i) {
    const RegionView& view = cand[i];
    const uint32_t slot = shared_alloc_slot_locked(table);
    if (slot >= kSharedCap) {
      g_heal_cursor = view.region.range.start;
      stopped = true;
      break;
    }
    fill_shared_region(table->entries[slot], pid, view);
    if (g_meta != nullptr) g_meta->tokens[slot] = g_process_token;
    auto pos = std::lower_bound(
        g_my_slots.begin(), g_my_slots.end(), view.region.range.start,
        [](const SharedSlotRef& ref, uint64_t value) {
          return ref.lo < value;
        });
    g_my_slots.insert(
        pos, SharedSlotRef{view.region.range.start, view.region.range.end,
                           slot});
    g_heal_cursor = view.region.range.end;
    ++published_count;
  }
  shared_unlock(table);
  if (stopped) {
    return;
  }
  if (reached_end && published_count == cand.size()) {
    g_shared_incomplete = false;
    g_heal_cursor = 0;
  } else {
    g_heal_cursor = scan_after;
  }
}

void note_omitted_range(uint64_t start) {
  if (!g_shared_incomplete) {
    g_shared_incomplete = true;
    g_heal_cursor = start;
  } else if (g_heal_cursor == 0 || start < g_heal_cursor) {
    g_heal_cursor = start;
  }
}

// Republishes only the part of the shared table affected by a ledger
// mutation of [lo, hi). If a previously published entry overlapped the range,
// its full span is widened so split survivors outside [lo, hi) are included.
// When the table is full, the highest-address published entries may be evicted
// so lower split survivors stay visible; evicted or unpublishable ranges are
// tracked for later healing when slots free up, avoiding a full rebuild on
// every mutation while over capacity.
void sync_shared_range(uint64_t lo, uint64_t hi) {
  if (hi <= lo) {
    return;
  }
  if (!g_shared_synced) {
    sync_shared_current();
    return;
  }
  SharedTable* table = g_shared;
  if (table == nullptr) {
    return;
  }
  auto first = std::lower_bound(
      g_my_slots.begin(), g_my_slots.end(), lo,
      [](const SharedSlotRef& ref, uint64_t value) { return ref.hi <= value; });
  const size_t first_idx =
      static_cast<size_t>(first - g_my_slots.begin());
  size_t last_idx = first_idx;
  uint64_t span_lo = lo;
  uint64_t span_hi = hi;
  while (last_idx < g_my_slots.size() && g_my_slots[last_idx].lo < hi) {
    span_lo = std::min(span_lo, g_my_slots[last_idx].lo);
    span_hi = std::max(span_hi, g_my_slots[last_idx].hi);
    ++last_idx;
  }
  g_mem.collect_overlapping(span_lo, span_hi, g_sync_scratch);
  struct FreshSlot {
    uint64_t lo;
    uint64_t hi;
    uint32_t slot;
  };
  thread_local std::vector<FreshSlot> fresh;
  fresh.clear();
  fresh.reserve(g_sync_scratch.size());
  const uint32_t pid = static_cast<uint32_t>(getpid());
  shared_lock(table);
  for (size_t i = first_idx; i < last_idx; ++i) {
    shared_free_slot_locked(table, g_my_slots[i].slot);
  }
  if (last_idx > first_idx) {
    g_my_slots.erase(g_my_slots.begin() + first_idx,
                     g_my_slots.begin() + last_idx);
  }
  for (const RegionView& view : g_sync_scratch) {
    if (view.region.state != cider::api::RegionState::mapped) {
      continue;
    }
    uint32_t slot = shared_alloc_slot_locked(table);
    if (slot >= kSharedCap && !g_my_slots.empty() &&
        g_my_slots.back().lo >= view.region.range.start) {
      const SharedSlotRef victim = g_my_slots.back();
      g_my_slots.pop_back();
      shared_free_slot_locked(table, victim.slot);
      note_omitted_range(victim.lo);
      slot = shared_alloc_slot_locked(table);
    }
    if (slot >= kSharedCap) {
      slot = alloc_slot_reclaiming(table);
      if (slot >= kSharedCap) {
        note_omitted_range(view.region.range.start);
        break;
      }
    }
    fill_shared_region(table->entries[slot], pid, view);
    if (g_meta != nullptr) g_meta->tokens[slot] = g_process_token;
    fresh.push_back(
        FreshSlot{view.region.range.start, view.region.range.end, slot});
  }
  for (const FreshSlot& entry : fresh) {
    auto pos = std::lower_bound(
        g_my_slots.begin(), g_my_slots.end(), entry.lo,
        [](const SharedSlotRef& ref, uint64_t value) {
          return ref.lo < value;
        });
    g_my_slots.insert(pos, SharedSlotRef{entry.lo, entry.hi, entry.slot});
  }
  const uint32_t free_after = g_meta != nullptr ? g_meta->free_slots : 0;
  shared_unlock(table);
  if (g_shared_incomplete && free_after > 0) {
    const uint32_t budget = std::min<uint32_t>(free_after, kHealBatch);
    heal_shared_slots(budget);
  }
}

// ---------------------------------------------------------------------------
// Ledger helpers (caller holds ApiGuard at least for concurrency; the
// GuestMemory methods take their own mutex).
// ---------------------------------------------------------------------------

bool ledger_region_overlaps(uint64_t start, uint64_t end) {
  if (end <= start) {
    return false;
  }
  return g_mem.overlaps(start, end);
}

bool ledger_fully_covers(uint64_t start, uint64_t end) {
  if (end <= start) {
    return false;
  }
  return g_mem.fully_covered(start, end, nullptr);
}

void reset_ledger_state() {
  g_mem.clear_all();
  {
    std::lock_guard<std::mutex> lock(g_ro_mutex);
    g_nro_ranges = 0;
    g_ro_lo = 0;
    g_ro_hi = 0;
    g_ro_dirty.store(false, std::memory_order_relaxed);
  }
  g_reclaim = {};
  sync_shared_current();
}

bool reserve_exact_range(uint64_t addr, uint64_t len,
                         cider::api::VmError* out_error, bool publish = true) {
  cider::api::ReserveRequest request{};
  request.contract_version = cider::api::kVmContractVersion;
  request.flags = cider::api::kReserveFlagFixedNoreplace |
                  cider::api::kReserveFlagNoAccess;
  request.protection = cider::api::MemoryProtection::none;
  request.alignment = static_cast<uint32_t>(kPage);
  request.range = {addr, addr + len};
  cider::api::Reservation reservation{};
  cider::api::VmError error{};
  const cider::api::VmStatus status =
      g_mem.reserve_exact(request, reservation, error);
  if (out_error != nullptr) {
    *out_error = error;
  }
  if (status == cider::api::VmStatus::ok && publish) {
    sync_shared_range(addr, addr + len);
  }
  return status == cider::api::VmStatus::ok;
}

uint64_t allocate_internal(uint64_t len, uint64_t hint, uint64_t align,
                           bool publish = true) {
  if (len == 0 || len > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return 0;
  }
  const uint64_t alen = round_up(len);
  if (alen == 0 || (align & (align - 1)) != 0 || align < kPage) {
    align = (align < kPage) ? kPage : align;
    if ((align & (align - 1)) != 0 || align >= g_guest_hi) {
      return 0;
    }
  }
  if (align >= g_guest_hi || alen > g_guest_hi - kGuestLo) {
    return 0;
  }
  struct Window {
    uint64_t lo;
    uint64_t hi;
  };
  Window windows[3];
  int window_count = 0;
  if (hint == kAllocHint) {
    const uint64_t h = std::clamp(hint, kGuestLo, g_guest_hi);
    windows[window_count++] = {h, std::min(kDefaultRangeEnd, g_guest_hi)};
    if (h > kGuestLo) {
      windows[window_count++] = {kGuestLo, std::min(h, g_guest_hi)};
    }
    windows[window_count++] = {std::min(kDefaultRangeEnd, g_guest_hi),
                               g_guest_hi};
  } else if (hint == kHeapRangeLo) {
    windows[window_count++] = {kHeapRangeLo, std::min(kHeapRangeHi, g_guest_hi)};
    windows[window_count++] = {kGuestLo, std::min(kHeapRangeLo, g_guest_hi)};
    windows[window_count++] = {std::min(kHeapRangeHi, g_guest_hi), g_guest_hi};
  } else {
    const uint64_t h =
        hint < kGuestLo ? kGuestLo : std::min(hint, g_guest_hi);
    windows[window_count++] = {h, g_guest_hi};
    if (h > kGuestLo) {
      windows[window_count++] = {kGuestLo, h};
    }
  }

  for (int wi = 0; wi < window_count; ++wi) {
    const Window& win = windows[wi];
    if (win.hi <= win.lo) {
      continue;
    }
    uint64_t search_lo = std::max(win.lo, kGuestLo);
    for (;;) {
      uint64_t cur = 0;
      if (!g_mem.find_gap(search_lo, win.hi, align, alen, cur)) {
        break;
      }
      cider::api::VmError error{};
      if (reserve_exact_range(cur, alen, &error, publish)) {
        return cur;
      }
      uint64_t skip = cur + kPage;
      if (error.conflict_range.end > skip) {
        skip = error.conflict_range.end;
      }
      const uint64_t next_lo = align_up_safe(skip, align);
      if (next_lo <= cur || next_lo > win.hi) {
        break;
      }
      search_lo = next_lo;
    }
  }
  return 0;
}

void release_internal(uint64_t start, uint64_t len) {
  if (len == 0 || !range_in_guest(start, len)) {
    return;
  }
  notify_on_unmap(start, len);
  note_ro_cache_write(start, len);
  cider::api::VmError error{};
  (void)g_mem.unmap_owned_range({start, start + len}, false, error);
  notify_bump();
  sync_shared_range(start, start + len);
}

void mark_internal(uint64_t addr, uint64_t len, bool used) {
  if (len == 0) {
    return;
  }
  const uint64_t start = round_down(addr);
  if (len > std::numeric_limits<uint64_t>::max() - (addr - start)) {
    return;
  }
  const uint64_t raw_end = addr + len;
  if (raw_end > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return;
  }
  const uint64_t end = round_up(raw_end);
  if (end <= start || !range_in_guest(start, end - start)) {
    return;
  }
  cider::api::VmError error{};
  if (!used) {
    (void)g_mem.clear_ledger_range({start, end}, error);
    notify_bump();
    sync_shared_range(start, end);
    return;
  }

  const std::vector<HostSeg> segs = host_segments(start, end);
  uint64_t cursor = start;
  for (const HostSeg& seg : segs) {
    if (seg.hi <= cursor) {
      continue;
    }
    const uint64_t lo = std::max(cursor, seg.lo);
    if (lo > cursor) {
      (void)g_mem.upsert_ledger_range(
          {cursor, lo}, cider::api::RegionState::reserved,
          cider::api::MemoryProtection::none, kAllProt, "", 0, false, error);
    }
    const uint64_t hi = std::min(end, seg.hi);
    if (hi > lo) {
      (void)g_mem.upsert_ledger_range(
          {lo, hi}, cider::api::RegionState::mapped, to_api_prot(seg.prot),
          kAllProt, seg.path.c_str(), seg.offset, seg.shared, error);
    }
    cursor = hi;
    if (cursor >= end) {
      break;
    }
  }
  if (cursor < end) {
    (void)g_mem.upsert_ledger_range(
        {cursor, end}, cider::api::RegionState::reserved,
        cider::api::MemoryProtection::none, kAllProt, "", 0, false, error);
  }
  notify_bump();
  sync_shared_range(start, end);
}

int protect_internal(uint64_t addr, uint64_t size, int prot) {
  if (size == 0) {
    return kKernSuccess;
  }
  if ((prot & ~7) != 0) {
    return kKernInvalidAddress;
  }
  uint64_t end = 0;
  if (__builtin_add_overflow(addr, size, &end) ||
      end > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return kKernInvalidAddress;
  }
  const uint64_t start = round_down(addr);
  const uint64_t rounded_end = round_up(end);
  if (rounded_end <= start) {
    return kKernSuccess;
  }
  const uint64_t len = rounded_end - start;
  if (!range_in_guest(start, len)) {
    return kKernInvalidAddress;
  }
  if ((prot & PROT_WRITE) != 0) {
    std::lock_guard<std::mutex> lock(g_ro_mutex);
    note_ro_cache_write_locked(start, len);
  }
  cider::api::VmError error{};
  const cider::api::VmStatus status =
      g_mem.protect({start, rounded_end}, to_api_prot(prot), error);
  if (status != cider::api::VmStatus::ok) {
    if (status == cider::api::VmStatus::not_reserved ||
        status == cider::api::VmStatus::unmapped ||
        status == cider::api::VmStatus::invalid_argument ||
        status == cider::api::VmStatus::misaligned ||
        status == cider::api::VmStatus::overflow) {
      return kKernInvalidAddress;
    }
    return kKernProtectionFailure;
  }
  notify_on_protect(start, len, prot);
  notify_bump();
  sync_shared_range(start, rounded_end);
  return kKernSuccess;
}

int map_anon_internal(uint64_t* addr_io, uint64_t size, uint64_t mask,
                      uint32_t flags, int prot) {
  if (addr_io == nullptr || size == 0 ||
      size > std::numeric_limits<uint64_t>::max() - (kPage - 1) ||
      (prot & ~7) != 0) {
    return kKernInvalidArgument;
  }
  const uint64_t len = round_up(size);
  if (len == 0) {
    return kKernInvalidArgument;
  }
  uint64_t addr = *addr_io;
  uint64_t align = kPage;
  if (mask >= kPage) {
    const uint64_t addr_bits =
        (1ull << (64 - __builtin_clzll(g_guest_hi - 1))) - 1;
    const uint64_t eff_mask = mask & addr_bits;
    if (eff_mask >= kPage) {
      align = 1ull << (64 - __builtin_clzll(eff_mask));
      if (align >= g_guest_hi) {
        return kKernNoSpace;
      }
    }
  }
  const bool anywhere = (flags & 1u) != 0;
  const bool heap = is_heap_tag_locked(flags >> 24);
  const uint64_t pref_lo = heap ? kHeapRangeLo : kGuestLo;
  const uint64_t pref_hi = heap ? kHeapRangeHi : kDefaultRangeEnd;
  if (anywhere) {
    const uint64_t hint =
        (addr >= pref_lo && addr < pref_hi)
            ? addr
            : (heap ? kHeapRangeLo : kAllocHint);
    addr = allocate_internal(len, hint, align, false);
    if (addr == 0) {
      return kKernNoSpace;
    }
    if (addr < pref_lo || addr + len > pref_hi) {
      cider::api::SparseRegion reg{};
      if (g_mem.find_region(addr, reg) && reg.range.start == addr &&
          reg.range.end == addr + len) {
        release_internal(addr, len);
      }
      return kKernNoSpace;
    }
    notify_on_unmap(addr, len);
    cider::api::VmError error{};
    const cider::api::VmStatus status = g_mem.protect(
        {addr, addr + len}, to_api_prot(prot), error);
    if (status != cider::api::VmStatus::ok) {
      release_internal(addr, len);
      return kKernNoSpace;
    }
    notify_bump();
    sync_shared_range(addr, addr + len);
    *addr_io = addr;
    return kKernSuccess;
  }

  if ((addr & (kPage - 1)) != 0 || addr < kGuestLo) {
    return kKernInvalidAddress;
  }
  if (!range_in_guest(addr, len)) {
    return kKernNoSpace;
  }
  const bool overwrite = (flags & 0x4000u) != 0;
  if (!overwrite) {
    if (!is_free(addr, len)) {
      return kKernNoSpace;
    }
  } else {
    if (!ledger_fully_covers(addr, addr + len)) {
      return kKernNoSpace;
    }
  }
  if (!anywhere) {
    std::lock_guard<std::mutex> lock(g_ro_mutex);
    note_ro_cache_write_locked(addr, len);
  }
  notify_on_unmap(addr, len);
  cider::api::VmError error{};
  const lvm::GuestMemory::MapReplace replace =
      overwrite ? lvm::GuestMemory::MapReplace::kOwned
                : lvm::GuestMemory::MapReplace::kNever;
  const cider::api::VmStatus status = g_mem.map_host_range(
      {addr, addr + len}, to_api_prot(prot), kAllProt,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, "", false, replace, error);
  if (status != cider::api::VmStatus::ok) {
    return kKernNoSpace;
  }
  notify_bump();
  sync_shared_range(addr, addr + len);
  *addr_io = addr;
  return kKernSuccess;
}

std::mutex g_share_mutex;
std::atomic<uint64_t> g_held_lo{0};
std::atomic<uint64_t> g_held_hi{0};
std::atomic<uint32_t> g_holding{0};
std::atomic<int64_t> g_released_ns{0};

void hold_begin(uint64_t lo, uint64_t hi) {
  g_held_lo.store(lo, std::memory_order_relaxed);
  g_held_hi.store(hi, std::memory_order_relaxed);
  g_holding.store(1, std::memory_order_release);
}

void hold_end(bool ok) {
  if (!ok) {
    g_held_lo.store(0, std::memory_order_relaxed);
    g_held_hi.store(0, std::memory_order_relaxed);
  } else {
    g_released_ns.store(static_cast<int64_t>(now_ns()), std::memory_order_relaxed);
  }
  g_holding.store(0, std::memory_order_release);
  g_holding.notify_all();
}

bool held_wait(uint64_t addr) {
  const uint64_t lo = g_held_lo.load(std::memory_order_relaxed);
  const uint64_t hi = g_held_hi.load(std::memory_order_relaxed);
  if (lo == 0 || addr < lo || addr >= hi) {
    return false;
  }
  uint32_t value = g_holding.load(std::memory_order_acquire);
  while (value == 1) {
    g_holding.wait(value, std::memory_order_acquire);
    value = g_holding.load(std::memory_order_acquire);
  }
  const int64_t released = g_released_ns.load(std::memory_order_relaxed);
  return static_cast<int64_t>(now_ns()) - released < 2 * 1000000000ll;
}

bool write_code_internal(uint64_t addr, const void* bytes, size_t n,
                         bool cache_kept) {
  if (n == 0) {
    return true;
  }
  if (bytes == nullptr ||
      n > std::numeric_limits<uint64_t>::max() - addr ||
      addr > std::numeric_limits<uint64_t>::max() - n) {
    return false;
  }
  const uint64_t page = round_down(addr);
  const uint64_t raw_end = addr + n;
  if (raw_end > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return false;
  }
  const uint64_t len = round_up(raw_end) - page;
  if (!range_in_guest(page, len)) {
    return false;
  }
  {
    std::lock_guard<std::mutex> lock(g_ro_mutex);
    if (!cache_kept) {
      note_ro_cache_write_locked(page, len);
    }
  }
  if (!ledger_fully_covers(page, page + len)) {
    return false;
  }
  notify_prepare_write(page, len);
  cider::api::VmError error{};
  if (g_mem.protect({page, page + len},
                    to_api_prot(PROT_READ | PROT_WRITE | PROT_EXEC), error) ==
      cider::api::VmStatus::ok) {
    std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), bytes, n);
    if (g_mem.protect({page, page + len}, to_api_prot(PROT_READ | PROT_EXEC),
                      error) == cider::api::VmStatus::ok) {
      notify_bump();
      sync_shared_range(page, page + len);
      return true;
    }
  }
  // Fall back to a staged private executable page moved in one step.
  void* stage = ::mmap(nullptr, static_cast<size_t>(len),
                       PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                       -1, 0);
  if (stage == MAP_FAILED) {
    return false;
  }
  std::memcpy(stage, reinterpret_cast<void*>(static_cast<uintptr_t>(page)),
              static_cast<size_t>(len));
  std::memcpy(static_cast<char*>(stage) + (addr - page), bytes, n);
  if (::mprotect(stage, static_cast<size_t>(len),
                 PROT_READ | PROT_EXEC) != 0) {
    ::munmap(stage, static_cast<size_t>(len));
    return false;
  }
  cider::api::VmStatus status =
      g_mem.move_into_range({page, page + len},
                            reinterpret_cast<uint64_t>(stage),
                            to_api_prot(PROT_READ | PROT_EXEC), "", 0, false,
                            error);
  if (status != cider::api::VmStatus::ok) {
    ::munmap(stage, static_cast<size_t>(len));
    return false;
  }
  notify_bump();
  sync_shared_range(page, page + len);
  return true;
}

// ---------------------------------------------------------------------------
// Reclaim ring
// ---------------------------------------------------------------------------

struct ReclaimGuard {
  ReclaimGuard() {
    while (g_reclaim_lock.test_and_set(std::memory_order_acquire)) {
      sched_yield();
    }
  }
  ~ReclaimGuard() { g_reclaim_lock.clear(std::memory_order_release); }
};

bool all_used_in_range(uint64_t addr, uint64_t len) {
  if (!range_in_guest(addr, len) || len == 0) {
    return false;
  }
  const uint64_t start = round_down(addr);
  const uint64_t end = round_up(addr + len);
  return ledger_fully_covers(start, end);
}

int reclaim_flush_locked(uint32_t max_entries, uint64_t* bytes_reclaimed_out) {
  if (bytes_reclaimed_out == nullptr) {
    return kKernInvalidArgument;
  }
  *bytes_reclaimed_out = 0;
  if (g_reclaim.addr == 0 || g_reclaim.len == 0) {
    return kKernInvalidArgument;
  }
  if (!all_used_in_range(g_reclaim.addr, g_reclaim.size)) {
    return kKernInvalidAddress;
  }
  auto* base = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g_reclaim.addr));
  auto* head_p = reinterpret_cast<std::atomic<uint64_t>*>(base + kReclaimHeadOff);
  auto* busy_p = reinterpret_cast<std::atomic<uint64_t>*>(base + kReclaimBusyOff);
  auto* tail_p = reinterpret_cast<std::atomic<uint64_t>*>(base + kReclaimTailOff);
  struct ReclaimEntry {
    uint64_t address;
    uint32_t size;
    uint8_t behavior;
    uint8_t pad[3];
  };
  static_assert(sizeof(ReclaimEntry) == kReclaimEntrySize);
  auto* entries = reinterpret_cast<ReclaimEntry*>(base + kReclaimHeaderSize);

  uint64_t total_bytes = 0;
  uint32_t done = 0;
  int retries = 0;
  while (done < max_entries) {
    const uint64_t head = head_p->load(std::memory_order_relaxed);
    const uint64_t tail = tail_p->load(std::memory_order_acquire);
    if (head >= tail) {
      break;
    }
    if (tail - head > g_reclaim.len) {
      return kKernInvalidArgument;
    }
    uint64_t want = tail - head;
    if (want > max_entries - done) {
      want = max_entries - done;
    }
    if (want > 64) {
      want = 64;
    }
    uint64_t target = head + want;
    busy_p->store(target, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    const uint64_t tail2 = tail_p->load(std::memory_order_relaxed);
    if (tail2 < target) {
      if (tail2 <= head) {
        busy_p->store(head, std::memory_order_release);
        if (++retries >= 4) {
          break;
        }
        continue;
      }
      target = tail2;
      busy_p->store(target, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_seq_cst);
    }
    retries = 0;
    for (uint64_t id = head; id < target; ++id) {
      ReclaimEntry& slot = entries[id % g_reclaim.len];
      const uint64_t addr = slot.address;
      const uint32_t sz = slot.size;
      const uint8_t act = slot.behavior;
      slot = {};
      if (addr == 0 || sz == 0 || !range_in_guest(addr, sz)) {
        continue;
      }
      if (addr < g_reclaim.addr + g_reclaim.size &&
          addr + sz > g_reclaim.addr) {
        continue;
      }
      bool ro_overlap = false;
      {
        std::lock_guard<std::mutex> lock(g_ro_mutex);
        const uint64_t blo = round_down(addr);
        const uint64_t bhi = round_up(addr + sz);
        ro_overlap = bhi > blo && overlaps_ro_cache_locked(blo, bhi - blo);
      }
      if (ro_overlap) {
        continue;
      }
      if (act == kReclaimActionFree) {
        const uint64_t lo = round_up(addr);
        const uint64_t hi = round_down(addr + sz);
        if (hi > lo &&
            ::madvise(reinterpret_cast<void*>(static_cast<uintptr_t>(lo)),
                      static_cast<size_t>(hi - lo), MADV_DONTNEED) == 0) {
          total_bytes += hi - lo;
        }
      } else if (act == kReclaimActionDeallocate) {
        const uint64_t lo = round_down(addr);
        const uint64_t hi = round_up(addr + sz);
        if (hi > lo) {
          cider::api::VmError error{};
          if (g_mem.unmap_owned_range({lo, hi}, true, error) ==
              cider::api::VmStatus::ok) {
            total_bytes += hi - lo;
            notify_bump();
            sync_shared_range(lo, hi);
          }
        }
      }
    }
    head_p->store(target, std::memory_order_release);
    done += static_cast<uint32_t>(target - head);
  }
  *bytes_reclaimed_out = total_bytes;
  return kKernSuccess;
}

}  // namespace

// ---------------------------------------------------------------------------
// Public idroid::vm API
// ---------------------------------------------------------------------------

void reserve_all() {
  ApiGuard guard;
  g_guest_hi = kGuestHiMac;
  ensure_shared();
  sync_shared_current();
}

void reset() {
  ApiGuard guard;
  notify_reset_local();
  reset_ledger_state();
  notify_bump();
}

void reset_keeping(const Range* kept, int nkept) {
  ApiGuard guard;
  notify_reset_local();
  std::vector<cider::api::GuestRange> keep;
  if (kept != nullptr && nkept > 0) {
    keep.reserve(static_cast<size_t>(nkept));
    for (int i = 0; i < nkept; ++i) {
      if (kept[i].lo < kept[i].hi) {
        keep.push_back({kept[i].lo, kept[i].hi});
      }
    }
  }
  g_mem.clear_except(keep);
  g_reclaim = {};
  sync_shared_current();
  notify_bump();
}

void before_fork() {
  ensure_shared();
  while (g_api_lock.test_and_set(std::memory_order_acquire)) {
    sched_yield();
  }
  t_api_depth = 1;
  const int32_t pid = static_cast<int32_t>(getpid());
  g_fork_pid = pid;
  g_fork_snapshot.clear();
  g_fork_snapshot_valid = false;
  if (g_shared != nullptr) {
    SharedTable* table = g_shared;
    shared_lock(table);
    for (uint32_t word = 0; word < kSharedSlotWords; ++word) {
      uint64_t bits = table->used_bits[word];
      while (bits != 0) {
        const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(bits));
        bits &= bits - 1;
        const uint32_t slot = word * 64 + bit;
        const SharedRegion& entry = table->entries[slot];
        if (entry.used != 0 &&
            entry.owner == static_cast<uint32_t>(pid)) {
          g_fork_snapshot.push_back(entry);
        }
      }
    }
    // A fork may be followed by child exits; allow the next allocation
    // failure to recheck dead owners promptly.
    if (g_meta != nullptr) g_meta->last_empty_reclaim_ns = 0;
    shared_unlock(table);
    g_fork_snapshot_valid = true;
  }
}

void after_fork() {
  const int32_t now = static_cast<int32_t>(getpid());
  if (g_fork_pid != 0 && now != g_fork_pid) {
    const bool inherited_synced = g_shared_synced;
    const bool inherited_incomplete = g_shared_incomplete;
    const uint64_t inherited_cursor = g_heal_cursor;
    g_process_token = make_process_token();
    SharedTable* table = g_shared;
    if (table != nullptr) {
      std::vector<SharedSlotRef> child_slots;
      bool complete = true;
      uint64_t first_missing = 0;
      if (g_fork_snapshot_valid) {
        child_slots.reserve(g_fork_snapshot.size());
        shared_lock(table);
        for (const SharedRegion& src : g_fork_snapshot) {
          const uint32_t slot = alloc_slot_reclaiming(table);
          if (slot >= kSharedCap) {
            complete = false;
            first_missing = src.lo;
            break;
          }
          SharedRegion& dst = table->entries[slot];
          dst = src;
          dst.owner = static_cast<uint32_t>(now);
          dst.used = 1;
          if (g_meta != nullptr) g_meta->tokens[slot] = g_process_token;
          child_slots.push_back(SharedSlotRef{dst.lo, dst.hi, slot});
        }
        shared_unlock(table);
      }
      std::sort(child_slots.begin(), child_slots.end(),
                [](const SharedSlotRef& a, const SharedSlotRef& b) {
                  return a.lo < b.lo;
                });
      g_my_slots.swap(child_slots);
      if (g_fork_snapshot_valid) {
        g_shared_synced = inherited_synced;
        g_shared_incomplete = inherited_incomplete || !complete;
        if (!g_shared_incomplete) {
          g_heal_cursor = 0;
        } else {
          g_heal_cursor = inherited_incomplete ? inherited_cursor : 0;
          if (first_missing != 0 &&
              (g_heal_cursor == 0 || first_missing < g_heal_cursor)) {
            g_heal_cursor = first_missing;
          }
        }
      } else {
        g_shared_synced = false;
        g_shared_incomplete = false;
        g_heal_cursor = 0;
      }
    } else {
      g_my_slots.clear();
      g_shared_synced = false;
      g_shared_incomplete = false;
      g_heal_cursor = 0;
    }
    g_fork_snapshot.clear();
    g_fork_snapshot_valid = false;
  } else {
    g_fork_snapshot.clear();
    g_fork_snapshot_valid = false;
  }
  g_fork_pid = 0;
  t_api_depth = 0;
  g_api_lock.clear(std::memory_order_release);
}

void set_ro_cache_ranges(const Range* ranges, int nranges) {
  std::lock_guard<std::mutex> lock(g_ro_mutex);
  if (ranges == nullptr || nranges < 0 || nranges > kMaxRoRanges) {
    g_nro_ranges = 0;
  } else {
    std::vector<Range> sorted(ranges, ranges + nranges);
    std::sort(sorted.begin(), sorted.end(),
              [](const Range& a, const Range& b) { return a.lo < b.lo; });
    g_nro_ranges = nranges;
    for (int i = 0; i < g_nro_ranges; ++i) {
      g_ro_ranges[i] = sorted[static_cast<size_t>(i)];
    }
  }
  g_ro_lo = g_nro_ranges > 0 ? g_ro_ranges[0].lo : 0;
  g_ro_hi = g_nro_ranges > 0 ? g_ro_ranges[g_nro_ranges - 1].hi : 0;
  g_ro_dirty.store(false, std::memory_order_relaxed);
}

void note_ro_cache_write(uint64_t addr, uint64_t len) {
  if (len == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_ro_mutex);
  note_ro_cache_write_locked(addr, len);
}

bool ro_cache_dirty() {
  return g_ro_dirty.load(std::memory_order_relaxed);
}

void clear_ro_cache_dirty() {
  g_ro_dirty.store(false, std::memory_order_relaxed);
}

void mark(uint64_t addr, uint64_t len, bool used) {
  ApiGuard guard;
  mark_internal(addr, len, used);
}

bool is_free(uint64_t addr, uint64_t len) {
  if (!range_in_guest(addr, len)) {
    return false;
  }
  if (len == 0) {
    return true;
  }
  const uint64_t start = round_down(addr);
  const uint64_t raw_end = addr + len;
  if (raw_end > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return false;
  }
  const uint64_t end = round_up(raw_end);
  if (end <= start || !range_in_guest(start, end - start)) {
    return false;
  }
  ApiGuard guard;
  if (ledger_region_overlaps(start, end)) {
    return false;
  }
  if (host_range_has_mapping(start, end)) {
    return false;
  }
  return true;
}

uint64_t mapped_bytes() {
  ApiGuard guard;
  return g_mem.owned_bytes();
}

bool page_free_unlocked(uint64_t addr) {
  if (!in_guest(addr)) return true;
  // Signal-handler safe: lock-free radix bitmap lookup, no allocation.
  return !g_mem.page_owned_unlocked(round_down(addr));
}

bool fault_is_protection(int si_code, uint64_t addr) {
  return si_code > 0 && in_guest(addr) && !page_free_unlocked(addr);
}

bool claim_if_free(uint64_t addr, uint64_t len) {
  if (len == 0 || (addr & (kPage - 1)) != 0) return false;
  if (len > std::numeric_limits<uint64_t>::max() - (kPage - 1)) return false;
  const uint64_t rlen = round_up(len);
  if (rlen == 0 || !range_in_guest(addr, rlen)) return false;
  ApiGuard guard;
  if (ledger_region_overlaps(addr, addr + rlen)) return false;
  if (host_range_has_mapping(addr, addr + rlen)) return false;
  cider::api::VmError error{};
  const cider::api::VmStatus st = g_mem.upsert_ledger_range(
      {addr, addr + rlen}, cider::api::RegionState::mapped,
      to_api_prot(0), kAllProt, nullptr, 0, false, error);
  if (st != cider::api::VmStatus::ok) return false;
  sync_shared_range(addr, addr + rlen);
  return true;
}

uint64_t allocate(uint64_t len, uint64_t hint, uint64_t align, bool heap) {
  ApiGuard guard;
  const uint64_t eff_hint = heap ? kHeapRangeLo : hint;
  return allocate_internal(len, eff_hint, align);
}

void release(uint64_t addr, uint64_t len) {
  if (len == 0) {
    return;
  }
  const uint64_t start = round_down(addr);
  if (len > std::numeric_limits<uint64_t>::max() - (addr - start)) {
    return;
  }
  const uint64_t raw_end = addr + len;
  if (raw_end > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return;
  }
  const uint64_t end = round_up(raw_end);
  if (end <= start) {
    return;
  }
  ApiGuard guard;
  release_internal(start, end - start);
}

int map_anon(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags,
             int prot) {
  // MIG may be servicing a translated address space. A host reservation
  // there would return success without publishing any guest mapping.
  if (auto* memory = cider::api::current_guest_memory_provider()) {
    namespace api = cider::api;
    if (!addr || !size || (prot & ~7)) return kKernInvalidArgument;
    const uint64_t page = memory->page_size();
    if (!page || (page & (page - 1)) || size > UINT64_MAX - (page - 1))
      return kKernInvalidArgument;
    const uint64_t rounded = (size + page - 1) & ~(page - 1);
    const bool fixed = !(flags & 1u);
    const bool overwrite = (flags & 0x4000u) != 0;
    if (fixed ? ((*addr & (page - 1)) || (*addr & mask)) : mask >= page)
      return kKernInvalidArgument;
    if (fixed && overwrite) {
      // VM_FLAGS_OVERWRITE replaces an already mapped fixed range after
      // unmapping it. XNU requires the range to be fully covered.
      if (*addr > UINT64_MAX - rounded) return kKernInvalidArgument;
      api::VmError unmap_error{};
      const auto unmapped = memory->deallocate({*addr, *addr + rounded}, unmap_error);
      if (unmapped != api::VmStatus::ok)
        return (unmapped == api::VmStatus::invalid_argument ||
                unmapped == api::VmStatus::misaligned)
                   ? kKernInvalidArgument
                   : kKernNoSpace;
      flags &= ~0x4000u;
    } else if (!fixed && overwrite) {
      flags &= ~0x4000u;
    }
    api::GuestAllocation allocation{};
    api::VmError error{};
    const auto status = memory->allocate_anonymous(
        *addr, size, static_cast<api::MemoryProtection>(prot), fixed, allocation, error);
    if (status != api::VmStatus::ok)
      return status == api::VmStatus::invalid_argument || status == api::VmStatus::misaligned
                 ? kKernInvalidArgument : kKernNoSpace;
    *addr = allocation.range.start;
    return 0;
  }
  ApiGuard guard;
  return map_anon_internal(addr, size, mask, flags, prot);
}

int map_staged(uint64_t* addr, uint64_t len, uint64_t mask, uint32_t flags,
               int prot, void* staged) {
  if (!addr || !staged || len == 0 || (len & (kPage - 1)) != 0) {
    return kKernInvalidArgument;
  }
  const bool anywhere = (flags & 0x1u) != 0;
  const bool overwrite = (flags & 0x4000u) != 0;
  uint64_t align = kPage;
  if (mask != 0) {
    uint64_t m = mask + 1;
    if (m != 0 && (m & (m - 1)) == 0 && m > align) align = m;
  }
  uint64_t target = 0;
  {
    ApiGuard guard;
    if (anywhere) {
      const uint64_t hint = (*addr >= kGuestLo && *addr < guest_hi()) ? *addr : kAllocHint;
      target = allocate_internal(len, hint, align);
      if (target == 0) return kKernNoSpace;
    } else {
      target = *addr;
      if ((target & (kPage - 1)) != 0 || (target & mask) != 0 ||
          !range_in_guest(target, len)) {
        return kKernInvalidAddress;
      }
      if (!overwrite) {
        if (ledger_region_overlaps(target, target + len) ||
            host_range_has_mapping(target, target + len)) {
          return kKernNoSpace;
        }
      } else {
        notify_on_unmap(target, len);
        note_ro_cache_write(target, len);
      }
    }
  }
  void* moved = host_move_at(target, reinterpret_cast<uint64_t>(staged), len, prot);
  if (moved == MAP_FAILED) {
    if (anywhere) release(target, len);
    return kKernNoSpace;
  }
  *addr = target;
  return kKernSuccess;
}

int map_prepared(uint64_t* addr, uint64_t len, uint64_t mask, uint32_t flags,
                 int prot, PrepareMapping prepare, void* context) {
  if (!addr || !prepare || len == 0 || (len & (kPage - 1)) != 0) {
    return kKernInvalidArgument;
  }
  const bool anywhere = (flags & 0x1u) != 0;
  const bool overwrite = (flags & 0x4000u) != 0;
  if (!anywhere) {
    if ((*addr & (kPage - 1)) != 0 || (*addr & mask) != 0 ||
        !range_in_guest(*addr, len)) {
      return kKernInvalidAddress;
    }
    if (!overwrite && !is_free(*addr, len)) {
      return kKernNoSpace;
    }
  }
  void* staged = nullptr;
  int kr = prepare(context, &staged);
  if (kr != 0) return kr;
  kr = map_staged(addr, len, mask, flags, prot, staged);
  if (kr != 0) ::munmap(staged, static_cast<size_t>(len));
  return kr;
}

int protect(uint64_t addr, uint64_t size, int prot) {
  ApiGuard guard;
  return protect_internal(addr, size, prot);
}

int deallocate(uint64_t addr, uint64_t size) {
  if (size == 0) {
    return kKernSuccess;
  }
  uint64_t end = 0;
  if (__builtin_add_overflow(addr, size, &end) ||
      end > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return kKernInvalidAddress;
  }
  const uint64_t start = round_down(addr);
  const uint64_t rounded_end = round_up(end);
  if (rounded_end <= start || !range_in_guest(start, rounded_end - start)) {
    return kKernInvalidAddress;
  }
  ApiGuard guard;
  const uint64_t len = rounded_end - start;
  cider::api::VmError error{};
  const cider::api::VmStatus status =
      g_mem.unmap_owned_range({start, rounded_end}, true, error);
  if (status != cider::api::VmStatus::ok) {
    return kKernInvalidAddress;
  }
  notify_on_unmap(start, len);
  note_ro_cache_write(start, len);
  notify_bump();
  sync_shared_range(start, rounded_end);
  return kKernSuccess;
}

bool write_code(uint64_t addr, const void* bytes, size_t n, bool cache_kept) {
  ApiGuard guard;
  return write_code_internal(addr, bytes, n, cache_kept);
}

void share_before_fork() { g_share_mutex.lock(); }
void share_after_fork() { g_share_mutex.unlock(); }

bool make_shareable(uint64_t addr, uint64_t len, int prot, int backing_fd) {
  if (len == 0 || (addr & (kPage - 1)) != 0 || (len & (kPage - 1)) != 0 ||
      !range_in_guest(addr, len) || (prot & ~7) != 0) {
    return false;
  }
  {
    ApiGuard guard;
    if (!ledger_fully_covers(addr, addr + len)) {
      return false;
    }
    RegionView view;
    if (g_mem.find_covering(addr, addr + len, view) && view.meta.shared) {
      return true;
    }
  }
  notify_prepare_write(addr, len);
  notify_forget_region(addr, len);
  note_ro_cache_write(addr, len);

  std::lock_guard<std::mutex> share_lock(g_share_mutex);
  const bool owns_fd = backing_fd < 0;
  const int fd = owns_fd
      ? static_cast<int>(::syscall(SYS_memfd_create, "ikernel-twice", 1 /*MFD_CLOEXEC*/))
      : backing_fd;
  if (fd < 0) {
    return false;
  }
  if (owns_fd && ::ftruncate(fd, static_cast<off_t>(len)) != 0) {
    ::close(fd);
    return false;
  }
  // Hold writers while the bytes move into the shared file.
  hold_begin(addr, addr + len);
  if (::mprotect(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)),
                 static_cast<size_t>(len), PROT_READ) != 0) {
    hold_end(false);
    if (owns_fd) ::close(fd);
    return false;
  }
  bool copied = true;
  uint64_t done = 0;
  while (done < len) {
    const ssize_t written =
        ::pwrite(fd, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr + done)),
                 static_cast<size_t>(len - done), static_cast<off_t>(done));
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written <= 0) {
      copied = false;
      break;
    }
    done += static_cast<uint64_t>(written);
  }
  bool ok = copied;
  if (ok) {
    void* res = ::mmap(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)),
                       static_cast<size_t>(len), prot, MAP_SHARED | MAP_FIXED,
                       fd, 0);
    ok = res != MAP_FAILED;
  }
  if (!ok) {
    ::mprotect(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)),
               static_cast<size_t>(len), prot);
  } else {
    ApiGuard guard;
    cider::api::VmError error{};
    (void)g_mem.upsert_ledger_range(
        {addr, addr + len}, cider::api::RegionState::mapped,
        to_api_prot(prot), kAllProt, "/memfd:ikernel-twice", 0, true, error);
    notify_bump();
    sync_shared_range(addr, addr + len);
  }
  hold_end(ok);
  if (owns_fd) ::close(fd);
  return ok;
}

bool share_at(uint64_t src, uint64_t len, uint64_t dst) {
  if (len == 0 || (src & (kPage - 1)) != 0 || (dst & (kPage - 1)) != 0 ||
      (len & (kPage - 1)) != 0 || !range_in_guest(src, len) ||
      !range_in_guest(dst, len)) {
    return false;
  }
  int src_prot = 0;
  {
    ApiGuard guard;
    RegionView view;
    if (!g_mem.find_covering(src, src + len, view) || !view.meta.shared) {
      return false;
    }
    src_prot = static_cast<int>(view.region.protection) & 7;
    if (!ledger_fully_covers(dst, dst + len)) {
      if (ledger_region_overlaps(dst, dst + len)) {
        return false;
      }
      if (host_range_has_mapping(dst, dst + len)) {
        return false;
      }
    }
  }
  notify_on_unmap(dst, len);
  note_ro_cache_write(dst, len);
  void* moved = ::mremap(
      reinterpret_cast<void*>(static_cast<uintptr_t>(src)), 0,
      static_cast<size_t>(len), MREMAP_MAYMOVE | MREMAP_FIXED,
      reinterpret_cast<void*>(static_cast<uintptr_t>(dst)));
  if (moved == MAP_FAILED) {
    return false;
  }
  {
    ApiGuard guard;
    cider::api::VmError error{};
    const cider::api::VmStatus status = g_mem.upsert_ledger_range(
        {dst, dst + len}, cider::api::RegionState::mapped,
        to_api_prot(src_prot), kAllProt, "/memfd:ikernel-twice", 0, true,
        error);
    // The mremap itself already installed the mapping; if the ledger update
    // refused unexpectedly, report failure rather than silently diverging.
    if (status != cider::api::VmStatus::ok) {
      return false;
    }
    notify_bump();
    sync_shared_range(dst, dst + len);
  }
  return true;
}

bool write_held(uint64_t addr) {
  return held_wait(addr);
}

void reset_reclaim_lock_after_fork() { g_reclaim_lock.clear(); }

int reclaim_allocate(uint32_t len, uint32_t max_len, uint64_t* addr_out,
                     uint64_t* timestamp_out) {
  if (addr_out == nullptr || timestamp_out == nullptr || len == 0 ||
      max_len == 0 || max_len < len) {
    return kKernInvalidArgument;
  }
  constexpr uint64_t kMaxCap =
      (kReclaimMaxBufferSize - kReclaimHeaderSize) / kReclaimEntrySize;
  if (max_len > kMaxCap) {
    return kKernNoSpace;
  }
  const uint64_t bytes =
      round_up(kReclaimHeaderSize + static_cast<uint64_t>(max_len) * kReclaimEntrySize);
  if (bytes == 0 || bytes > kReclaimMaxBufferSize) {
    return kKernNoSpace;
  }
  ApiGuard guard;
  ReclaimGuard reclaim_guard;
  if (g_reclaim.addr != 0) {
    return kReclaimResourceShortage;
  }
  uint64_t addr = 0;
  const int kr = map_anon_internal(&addr, bytes, 0, 1 /*ANYWHERE*/,
                                   PROT_READ | PROT_WRITE);
  if (kr != kKernSuccess) {
    return kr;
  }
  g_reclaim = {addr, bytes, len, max_len};
  *addr_out = addr;
  *timestamp_out = now_ns();
  return kKernSuccess;
}

int reclaim_flush(uint32_t max_entries, uint64_t* bytes_reclaimed_out,
                  uint64_t* timestamp_out) {
  ApiGuard guard;
  ReclaimGuard reclaim_guard;
  const int kr = reclaim_flush_locked(max_entries, bytes_reclaimed_out);
  if (kr == kKernSuccess && timestamp_out != nullptr) {
    *timestamp_out = now_ns();
  }
  return kr;
}

int reclaim_resize(uint32_t new_len, uint64_t* bytes_reclaimed_out,
                   uint64_t* timestamp_out) {
  if (bytes_reclaimed_out == nullptr) {
    return kKernInvalidArgument;
  }
  *bytes_reclaimed_out = 0;
  if (timestamp_out != nullptr) {
    *timestamp_out = 0;
  }
  if (new_len == 0) {
    return kKernInvalidArgument;
  }
  ApiGuard guard;
  ReclaimGuard reclaim_guard;
  if (g_reclaim.addr == 0) {
    return kKernInvalidTask;
  }
  if (new_len > g_reclaim.max_len) {
    return kKernNoSpace;
  }
  const uint64_t new_size =
      round_up(kReclaimHeaderSize + static_cast<uint64_t>(new_len) * kReclaimEntrySize);
  if (new_size == 0 || new_size > g_reclaim.size) {
    return kKernNoSpace;
  }
  const int kr = reclaim_flush_locked(UINT32_MAX, bytes_reclaimed_out);
  if (kr != kKernSuccess) {
    return kr;
  }
  g_reclaim.len = new_len;
  if (timestamp_out != nullptr) {
    *timestamp_out = now_ns();
  }
  return kKernSuccess;
}

int reclaim_query(uint64_t* addr_out, uint64_t* size_out) {
  if (addr_out == nullptr || size_out == nullptr) {
    return kKernInvalidArgument;
  }
  ApiGuard guard;
  ReclaimGuard reclaim_guard;
  *addr_out = g_reclaim.addr;
  *size_out = g_reclaim.size;
  return kKernSuccess;
}

int reclaim_update_accounting(uint64_t* bytes_reclaimed_out,
                             uint64_t* timestamp_out) {
  if (bytes_reclaimed_out == nullptr) {
    return kKernInvalidArgument;
  }
  ApiGuard guard;
  ReclaimGuard reclaim_guard;
  if (g_reclaim.addr == 0) {
    return kKernNotFound;
  }
  *bytes_reclaimed_out = 0;
  if (timestamp_out != nullptr) {
    *timestamp_out = now_ns();
  }
  return kKernSuccess;
}

bool is_heap_tag(uint32_t tag) { return is_heap_tag_locked(tag); }

// ---------------------------------------------------------------------------
// Managed mapping hooks for kernel/memobj.cpp
// ---------------------------------------------------------------------------

bool guest_visit_maps(uint64_t from, GuestMapVisitor visitor, void* ctx) {
  if (visitor == nullptr) {
    return false;
  }
  uint64_t cursor = from;
  // Point probes (host_region, map_info) stop after the first mapping that
  // intersects [from, ...). Answer that one in O(log regions); only walks that
  // continue pay for a snapshot, matching the original full-walk cost.
  {
    RegionView view;
    bool found = false;
    {
      ApiGuard guard;
      found = g_mem.find_region_at_or_after(cursor, view);
    }
    if (!found) {
      return true;
    }
    const uint64_t next = view.region.range.end;
    if (next <= cursor) {
      return true;
    }
    cursor = next;
    alignas(16) GuestMapRecord record{};
    record.lo = view.region.range.start;
    record.hi = view.region.range.end;
    record.offset = view.meta.file_offset;
    record.prot = static_cast<int>(view.region.protection) & 7;
    record.shared = view.meta.shared;
    const size_t n =
        std::min(view.meta.path.size(), sizeof(record.path) - 1);
    if (n > 0) {
      std::memcpy(record.path, view.meta.path.data(), n);
    }
    record.path[n] = '\0';
    if (!visitor(ctx, record)) {
      return true;
    }
  }
  std::vector<RegionView> rest;
  {
    ApiGuard guard;
    rest = g_mem.snapshot();
  }
  const uint64_t skip_until = cursor;
  for (const RegionView& view : rest) {
    if (view.region.range.end <= skip_until) {
      continue;
    }
    alignas(16) GuestMapRecord record{};
    record.lo = view.region.range.start;
    record.hi = view.region.range.end;
    record.offset = view.meta.file_offset;
    record.prot = static_cast<int>(view.region.protection) & 7;
    record.shared = view.meta.shared;
    const size_t n =
        std::min(view.meta.path.size(), sizeof(record.path) - 1);
    if (n > 0) {
      std::memcpy(record.path, view.meta.path.data(), n);
    }
    record.path[n] = '\0';
    if (!visitor(ctx, record)) {
      break;
    }
  }
  return true;
}

int guest_maps_for_host_pid(int32_t host_pid, GuestMapVisitor visitor,
                            void* ctx) {
  if (visitor == nullptr) {
    return -1;
  }
  if (host_pid <= 0 || host_pid == static_cast<int32_t>(getpid())) {
    int count = 0;
    uint64_t cursor = 0;
    for (;;) {
      RegionView view;
      bool found = false;
      {
        ApiGuard guard;
        found = g_mem.find_region_at_or_after(cursor, view);
      }
      if (!found) {
        break;
      }
      const uint64_t next = view.region.range.end;
      if (next <= cursor) {
        break;
      }
      cursor = next;
      if (view.region.state != cider::api::RegionState::mapped) {
        continue;
      }
      GuestMapRecord record{};
      record.lo = view.region.range.start;
      record.hi = view.region.range.end;
      record.offset = view.meta.file_offset;
      record.prot = static_cast<int>(view.region.protection) & 7;
      record.shared = view.meta.shared;
      const size_t n =
          std::min(view.meta.path.size(), sizeof(record.path) - 1);
      if (n > 0) {
        std::memcpy(record.path, view.meta.path.data(), n);
      }
      record.path[n] = '\0';
      ++count;
      if (!visitor(ctx, record)) {
        break;
      }
    }
    return count;
  }
  std::vector<GuestMapRecord> records;
  {
    ApiGuard guard;
    ensure_shared();
    if (g_shared == nullptr) {
      return -1;
    }
    SharedTable* table = g_shared;
    shared_lock(table);
    for (uint32_t word = 0; word < kSharedSlotWords; ++word) {
      uint64_t bits = table->used_bits[word];
      while (bits != 0) {
        const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(bits));
        bits &= bits - 1;
        const SharedRegion& entry = table->entries[word * 64 + bit];
        if (entry.used == 0 ||
            entry.owner != static_cast<uint32_t>(host_pid)) {
          continue;
        }
        GuestMapRecord record{};
        record.lo = entry.lo;
        record.hi = entry.hi;
        record.offset = entry.offset;
        record.prot = static_cast<int>(entry.prot);
        record.shared = entry.shared != 0;
        const size_t n = strnlen(entry.path, kSharedPathLen - 1);
        std::memcpy(record.path, entry.path, n);
        record.path[n] = '\0';
        records.push_back(record);
      }
    }
    shared_unlock(table);
  }
  std::sort(records.begin(), records.end(),
            [](const GuestMapRecord& a, const GuestMapRecord& b) {
              return a.lo < b.lo;
            });
  int count = 0;
  for (const GuestMapRecord& record : records) {
    ++count;
    if (!visitor(ctx, record)) {
      break;
    }
  }
  return count;
}

void* host_map_at(uint64_t addr, uint64_t len, int prot, int host_flags,
                  int fd, uint64_t file_offset) {
  if (len == 0 || (addr & (kPage - 1)) != 0 || (len & (kPage - 1)) != 0 ||
      !range_in_guest(addr, len) || (prot & ~7) != 0) {
    errno = EINVAL;
    return MAP_FAILED;
  }
  std::string path;
  if ((host_flags & MAP_ANONYMOUS) == 0 && fd >= 0) {
    char link_path[64];
    std::snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
    char resolved[512];
    const ssize_t n = ::readlink(link_path, resolved, sizeof(resolved) - 1);
    if (n > 0) {
      resolved[n] = '\0';
      path.assign(resolved);
    }
  }
  const bool shared = (host_flags & MAP_SHARED) != 0;
  ApiGuard guard;
  cider::api::VmError error{};
  const cider::api::VmStatus status = g_mem.map_host_range(
      {addr, addr + len}, to_api_prot(prot), kAllProt, host_flags, fd,
      file_offset, path.c_str(), shared,
      lvm::GuestMemory::MapReplace::kOwnedOrFree, error);
  if (status != cider::api::VmStatus::ok) {
    errno = error.host_errno != 0 ? error.host_errno
                                  : (status == cider::api::VmStatus::address_conflict
                                         ? EEXIST
                                         : (status == cider::api::VmStatus::out_of_memory
                                                ? ENOMEM
                                                : EACCES));
    return MAP_FAILED;
  }
  notify_bump();
  sync_shared_range(addr, addr + len);
  return reinterpret_cast<void*>(static_cast<uintptr_t>(addr));
}

bool host_protect_at(uint64_t addr, uint64_t len, int prot) {
  if (len == 0) {
    return true;
  }
  if ((addr & (kPage - 1)) != 0 || (len & (kPage - 1)) != 0 ||
      !range_in_guest(addr, len) || (prot & ~7) != 0) {
    errno = EINVAL;
    return false;
  }
  ApiGuard guard;
  cider::api::VmError error{};
  const cider::api::VmStatus status =
      g_mem.protect({addr, addr + len}, to_api_prot(prot), error);
  if (status != cider::api::VmStatus::ok) {
    errno = error.host_errno != 0 ? error.host_errno : EACCES;
    return false;
  }
  notify_bump();
  sync_shared_range(addr, addr + len);
  return true;
}

void* host_move_at(uint64_t dst, uint64_t src_staging, uint64_t len, int prot) {
  if (len == 0 || (dst & (kPage - 1)) != 0 || (len & (kPage - 1)) != 0 ||
      !range_in_guest(dst, len) || (prot & ~7) != 0) {
    errno = EINVAL;
    return MAP_FAILED;
  }
  ApiGuard guard;
  cider::api::VmError error{};
  const cider::api::VmStatus status = g_mem.move_into_range(
      {dst, dst + len}, src_staging, to_api_prot(prot), "", 0, false, error);
  if (status != cider::api::VmStatus::ok) {
    errno = error.host_errno != 0 ? error.host_errno : EACCES;
    return MAP_FAILED;
  }
  notify_bump();
  sync_shared_range(dst, dst + len);
  return reinterpret_cast<void*>(static_cast<uintptr_t>(dst));
}

}  // namespace idroid::vm

namespace idroid::vm::detail {

cider::host::linuxvm::GuestMemory& guest_memory() { return g_mem; }

}  // namespace idroid::vm::detail
