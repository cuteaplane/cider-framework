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
  SharedRegion entries[kSharedCap]{};
};

SharedTable* g_shared = nullptr;
std::atomic_flag g_shared_init_lock = ATOMIC_FLAG_INIT;
int32_t g_fork_pid = 0;

// 检查宿主机 PID 是否已死亡（包括尚未被 waitpid 回收的 Z/X 僵尸进程）。
// Linux 上 kill(pid, 0) 对僵尸进程仍返回 0，若仅依赖 ESRCH，当持锁进程被 SIGKILL
// 变为僵尸且 launchd 自身也在等锁收尸时会永久死锁。
bool host_pid_dead(pid_t pid) {
  if (pid <= 0) return true;
  if (::kill(pid, 0) != 0 && errno == ESRCH) return true;
  char path_buf[64];
  std::snprintf(path_buf, sizeof path_buf, "/proc/%d/stat", static_cast<int>(pid));
  const int fd = ::open(path_buf, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT || errno == ESRCH;
  char buf[256];
  const ssize_t n = ::read(fd, buf, sizeof buf - 1);
  ::close(fd);
  if (n <= 0) return false;
  buf[n] = '\0';
  const char* rparen = std::strrchr(buf, ')');
  if (!rparen || rparen[1] != ' ' || rparen[2] == '\0') return false;
  const char state = rparen[2];
  return state == 'Z' || state == 'X' || state == 'x';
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
    return;
  }
  const std::vector<RegionView> snap = g_mem.snapshot();
  const uint32_t pid = static_cast<uint32_t>(getpid());
  SharedTable* table = g_shared;
  shared_lock(table);
  for (uint32_t i = 0; i < kSharedCap; ++i) {
    if (table->entries[i].used != 0 && table->entries[i].owner == pid) {
      table->entries[i].used = 0;
    }
  }
  uint32_t cursor = 0;
  for (const RegionView& view : snap) {
    if (view.region.state != cider::api::RegionState::mapped) {
      continue;
    }
    while (cursor < kSharedCap && table->entries[cursor].used != 0) {
      ++cursor;
    }
    if (cursor >= kSharedCap) {
      break;
    }
    SharedRegion fresh{};
    fill_shared_region(fresh, pid, view);
    table->entries[cursor] = fresh;
    ++cursor;
  }
  shared_unlock(table);
}

void shared_duplicate_owner(int32_t from_pid, int32_t to_pid) {
  if (g_shared == nullptr || from_pid <= 0 || to_pid <= 0 ||
      from_pid == to_pid) {
    return;
  }
  SharedTable* table = g_shared;
  shared_lock(table);
  std::vector<SharedRegion> copies;
  for (uint32_t i = 0; i < kSharedCap; ++i) {
    if (table->entries[i].used != 0 &&
        table->entries[i].owner == static_cast<uint32_t>(from_pid)) {
      copies.push_back(table->entries[i]);
    }
  }
  for (SharedRegion& copy : copies) {
    uint32_t slot = kSharedCap;
    for (uint32_t i = 0; i < kSharedCap; ++i) {
      if (table->entries[i].used == 0) {
        slot = i;
        break;
      }
    }
    if (slot == kSharedCap) {
      break;
    }
    copy.owner = static_cast<uint32_t>(to_pid);
    table->entries[slot] = copy;
  }
  shared_unlock(table);
}

// ---------------------------------------------------------------------------
// Ledger helpers (caller holds ApiGuard at least for concurrency; the
// GuestMemory methods take their own mutex).
// ---------------------------------------------------------------------------

bool ledger_region_overlaps(uint64_t start, uint64_t end) {
  if (end <= start) {
    return false;
  }
  const std::vector<RegionView> snap = g_mem.snapshot();
  for (const RegionView& view : snap) {
    if (view.region.range.end > start && view.region.range.start < end) {
      return true;
    }
  }
  return false;
}

bool ledger_fully_covers(uint64_t start, uint64_t end) {
  if (end <= start) {
    return false;
  }
  const std::vector<RegionView> snap = g_mem.snapshot();
  uint64_t cursor = start;
  for (const RegionView& view : snap) {
    if (view.region.range.end <= cursor) {
      continue;
    }
    if (view.region.range.start > cursor ||
        view.region.state != cider::api::RegionState::mapped) {
      return false;
    }
    cursor = std::min(end, view.region.range.end);
    if (cursor >= end) {
      return true;
    }
  }
  return false;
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
                         cider::api::VmError* out_error) {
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
  return status == cider::api::VmStatus::ok;
}

uint64_t allocate_internal(uint64_t len, uint64_t hint, uint64_t align) {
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
  std::vector<Window> windows;
  if (hint == kAllocHint) {
    const uint64_t h = std::clamp(hint, kGuestLo, g_guest_hi);
    windows.push_back({h, std::min(kDefaultRangeEnd, g_guest_hi)});
    if (h > kGuestLo) {
      windows.push_back({kGuestLo, std::min(h, g_guest_hi)});
    }
    windows.push_back({std::min(kDefaultRangeEnd, g_guest_hi), g_guest_hi});
  } else if (hint == kHeapRangeLo) {
    windows.push_back({kHeapRangeLo, std::min(kHeapRangeHi, g_guest_hi)});
    windows.push_back({kGuestLo, std::min(kHeapRangeLo, g_guest_hi)});
    windows.push_back({std::min(kHeapRangeHi, g_guest_hi), g_guest_hi});
  } else {
    const uint64_t h =
        hint < kGuestLo ? kGuestLo : std::min(hint, g_guest_hi);
    windows.push_back({h, g_guest_hi});
    if (h > kGuestLo) {
      windows.push_back({kGuestLo, h});
    }
  }

  const std::vector<RegionView> snap = g_mem.snapshot();
  for (const Window& win : windows) {
    if (win.hi <= win.lo) {
      continue;
    }
    uint64_t cur = align_up_safe(std::max(win.lo, kGuestLo), align);
    while (cur <= win.hi && alen <= win.hi - cur) {
      bool merged = false;
      for (const RegionView& view : snap) {
        if (view.region.range.end <= cur) {
          continue;
        }
        if (view.region.range.start >= cur + alen) {
          break;
        }
        const uint64_t next =
            view.region.range.end > cur ? view.region.range.end : cur + kPage;
        cur = align_up_safe(std::max(next, cur + kPage), align);
        merged = true;
        break;
      }
      if (merged) {
        continue;
      }
      if (cur > win.hi || alen > win.hi - cur) {
        break;
      }
      cider::api::VmError error{};
      if (reserve_exact_range(cur, alen, &error)) {
        return cur;
      }
      uint64_t skip = cur + kPage;
      if (error.conflict_range.end > skip) {
        skip = error.conflict_range.end;
      }
      cur = align_up_safe(skip, align);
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
  sync_shared_current();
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
    const std::vector<RegionView> snap = g_mem.snapshot();
    for (const RegionView& view : snap) {
      const uint64_t lo = std::max(start, view.region.range.start);
      const uint64_t hi = std::min(end, view.region.range.end);
      if (lo < hi) {
        (void)g_mem.clear_ledger_range({lo, hi}, error);
      }
    }
    notify_bump();
    sync_shared_current();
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
  sync_shared_current();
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
  sync_shared_current();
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
    addr = allocate_internal(len, hint, align);
    if (addr == 0) {
      return kKernNoSpace;
    }
    if (addr < pref_lo || addr + len > pref_hi) {
      const std::vector<RegionView> snap = g_mem.snapshot();
      for (const RegionView& view : snap) {
        if (view.region.range.start == addr && view.region.range.end == addr + len) {
          release_internal(addr, len);
          break;
        }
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
    sync_shared_current();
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
  sync_shared_current();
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
      sync_shared_current();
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
  sync_shared_current();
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
            sync_shared_current();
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
  g_fork_pid = static_cast<int32_t>(getpid());
}

void after_fork() {
  const int32_t now = static_cast<int32_t>(getpid());
  if (g_shared != nullptr && g_fork_pid != 0 && now != g_fork_pid) {
    shared_duplicate_owner(g_fork_pid, now);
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
  const uint64_t page = round_down(addr);
  return !ledger_region_overlaps(page, page + kPage);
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
  sync_shared_current();
  return true;
}

uint64_t allocate(uint64_t len, uint64_t hint, uint64_t align, bool heap) {
  ApiGuard guard;
  const uint64_t eff_hint = heap ? kHeapRangeLo : hint;
  const uint64_t addr = allocate_internal(len, eff_hint, align);
  if (addr != 0) {
    sync_shared_current();
  }
  return addr;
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
  ApiGuard guard;
  const int kr = map_anon_internal(addr, size, mask, flags, prot);
  if (kr == kKernSuccess) {
    sync_shared_current();
  }
  return kr;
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
  sync_shared_current();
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
    const std::vector<RegionView> snap = g_mem.snapshot();
    for (const RegionView& view : snap) {
      if (view.region.range.start <= addr &&
          view.region.range.end >= addr + len && view.meta.shared) {
        return true;
      }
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
    sync_shared_current();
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
  bool src_shared = false;
  {
    ApiGuard guard;
    const std::vector<RegionView> snap = g_mem.snapshot();
    bool found_src = false;
    for (const RegionView& view : snap) {
      if (view.region.range.start <= src &&
          view.region.range.end >= src + len) {
        src_prot = static_cast<int>(view.region.protection) & 7;
        src_shared = view.meta.shared;
        found_src = true;
        break;
      }
    }
    if (!found_src || !src_shared) {
      return false;
    }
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
    sync_shared_current();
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
  sync_shared_current();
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
  std::vector<RegionView> snap;
  {
    ApiGuard guard;
    snap = g_mem.snapshot();
  }
  for (const RegionView& view : snap) {
    if (view.region.range.end <= from) {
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
    ApiGuard guard;
    const std::vector<RegionView> snap = g_mem.snapshot();
    int count = 0;
    for (const RegionView& view : snap) {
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
  ensure_shared();
  if (g_shared == nullptr) {
    return -1;
  }
  std::vector<GuestMapRecord> records;
  SharedTable* table = g_shared;
  shared_lock(table);
  for (uint32_t i = 0; i < kSharedCap; ++i) {
    const SharedRegion& entry = table->entries[i];
    if (entry.used == 0 || entry.owner != static_cast<uint32_t>(host_pid)) {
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
  shared_unlock(table);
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
  sync_shared_current();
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
  sync_shared_current();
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
  sync_shared_current();
  return reinterpret_cast<void*>(static_cast<uintptr_t>(dst));
}

}  // namespace idroid::vm

namespace idroid::vm::detail {

cider::host::linuxvm::GuestMemory& guest_memory() { return g_mem; }

}  // namespace idroid::vm::detail
