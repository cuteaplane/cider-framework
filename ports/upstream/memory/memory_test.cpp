// SPDX-License-Identifier: GPL-3.0-or-later
//
// K3 standalone tests for the upstream idroid::vm adapter backed by the A4
// sparse GuestMemory ledger. Covers host sentinel pages, read/write/exec
// permissions, cross-range refusal, atomic rollback, ro-cache dirty tracking,
// fork locks, reclaim rings, and shared remap.

#include "vm.h"

#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "host/linux/vm/layout.h"
#include "upstream/memory/memory_internal.h"

namespace {

using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::api::RegionState;
using cider::api::ReserveBatchRequest;
using cider::api::ReserveBatchResult;
using cider::api::ReserveRequest;
using cider::api::SparseRegion;
using cider::api::VmError;
using cider::api::VmStatus;
using cider::host::linuxvm::GuestMemory;
using cider::host::linuxvm::RegionView;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                           \
  do {                                                                        \
    ++g_checks;                                                               \
    if (!(cond)) {                                                            \
      ++g_failures;                                                           \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
    }                                                                         \
  } while (0)

bool find_ledger(uint64_t addr, SparseRegion& out) {
  return idroid::vm::detail::guest_memory().find_region(addr, out);
}

uint8_t* host_ptr(uint64_t addr) {
  return reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(addr));
}

void write_pattern(uint64_t addr, uint8_t seed, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    host_ptr(addr)[i] = static_cast<uint8_t>((seed + i * 31u) & 0xffu);
  }
}

bool pattern_ok(uint64_t addr, uint8_t seed, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (host_ptr(addr)[i] != static_cast<uint8_t>((seed + i * 31u) & 0xffu)) {
      return false;
    }
  }
  return true;
}

void test_constants_and_bounds() {
  using namespace idroid::vm;
  CHECK(kPage == 0x1000);
  CHECK(guest_hi() == (1ull << 47));
  CHECK(in_guest(kGuestLo));
  CHECK(!in_guest(kGuestLo - 1));
  CHECK(!in_guest(guest_hi()));
  CHECK(!in_guest(0));
  CHECK(range_in_guest(kGuestLo, guest_hi() - kGuestLo));
  CHECK(!range_in_guest(kGuestLo, guest_hi() - kGuestLo + 1));
  CHECK(!range_in_guest(kGuestLo - 1, 1));
  CHECK(!range_in_guest(guest_hi() - 1, 2));
  CHECK(range_in_guest(guest_hi() - 1, 1));
  CHECK(!range_in_guest(kGuestLo, UINT64_MAX));
  CHECK(round_up(1) == kPage);
  CHECK(round_down(kPage + 5) == kPage);
  CHECK(is_heap_tag(2));
  CHECK(is_heap_tag(100));
  CHECK(!is_heap_tag(1));
  CHECK(!is_heap_tag(0xdeadbeefu));
}

void test_alloc_map_protect_release() {
  using namespace idroid::vm;
  reset();
  const uint64_t before = mapped_bytes();
  uint64_t a = allocate(kPage);
  CHECK(a != 0);
  CHECK(a >= kGuestLo && a < guest_hi());
  CHECK((a & (kPage - 1)) == 0);
  CHECK(!is_free(a, kPage));
  CHECK(mapped_bytes() >= before + kPage);
  SparseRegion reg{};
  CHECK(find_ledger(a, reg));
  CHECK(reg.state == RegionState::mapped);
  release(a, kPage);
  CHECK(is_free(a, kPage));
  CHECK(!find_ledger(a, reg));
}

void test_permissions_and_protect() {
  using namespace idroid::vm;
  reset();
  CHECK(is_free(kGuestLo, kPage));
  CHECK(!is_free(kGuestLo - kPage, kPage));
  uint64_t addr = 0;
  CHECK(map_anon(&addr, 2 * kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(addr >= kGuestLo && addr < guest_hi());
  CHECK((addr & (kPage - 1)) == 0);
  CHECK(!is_free(addr, 2 * kPage));
  SparseRegion reg{};
  CHECK(find_ledger(addr, reg));
  CHECK(reg.state == RegionState::mapped);
  CHECK((static_cast<uint32_t>(reg.protection) & 3u) == 3u);

  write_pattern(addr, 7, 2 * kPage);
  CHECK(pattern_ok(addr, 7, 2 * kPage));

  auto& gm = idroid::vm::detail::guest_memory();
  VmError err{};
  uint8_t buf[64] = {};
  CHECK(gm.copy_in(buf, addr + 32, sizeof(buf), err) == VmStatus::ok);
  CHECK(buf[0] == host_ptr(addr + 32)[0]);
  CHECK(gm.copy_out(addr + 64, buf, sizeof(buf), err) == VmStatus::ok);

  // Read-only: reads succeed, writes are refused by the ledger.
  CHECK(protect(addr, kPage, PROT_READ) == 0);
  CHECK(find_ledger(addr, reg));
  CHECK(reg.protection == MemoryProtection::read);
  CHECK(gm.copy_in(buf, addr + 16, sizeof(buf), err) == VmStatus::ok);
  CHECK(gm.copy_out(addr + 16, buf, sizeof(buf), err) ==
        VmStatus::permission_denied);
  CHECK(protect(addr, kPage, PROT_NONE) == 0);
  CHECK(gm.copy_in(buf, addr + 16, sizeof(buf), err) ==
        VmStatus::permission_denied);
  CHECK(gm.copy_out(addr + 16, buf, sizeof(buf), err) ==
        VmStatus::permission_denied);

  // Exec-read permission and invalid range refusal.
  CHECK(protect(addr, kPage, PROT_READ | PROT_EXEC) == 0);
  CHECK(gm.copy_in(buf, addr + 16, sizeof(buf), err) == VmStatus::ok);
  CHECK(gm.copy_out(addr + 16, buf, sizeof(buf), err) ==
        VmStatus::permission_denied);
  CHECK(protect(addr + kPage, 2 * kPage, PROT_READ) != 0);
  CHECK(find_ledger(addr, reg));
  CHECK(reg.protection ==
        (MemoryProtection::read | MemoryProtection::execute));
  CHECK(protect(kGuestLo - kPage, kPage, PROT_READ) != 0);
  CHECK(protect(guest_hi() - kPage, kPage, PROT_READ) != 0);

  // Release drops ownership and frees the range for reallocation.
  const uint64_t before = mapped_bytes();
  release(addr, 2 * kPage);
  CHECK(find_ledger(addr, reg) == false);
  CHECK(is_free(addr, 2 * kPage));
  CHECK(mapped_bytes() + 2 * kPage <= before);

  // Overwrite only replaces ledger-owned ranges.
  reset();
  uint64_t fixed = 0x4000000000ull;
  CHECK(map_anon(&fixed, kPage, 0, 0, PROT_READ | PROT_WRITE) == 0);
  write_pattern(fixed, 9, kPage);
  CHECK(map_anon(&fixed, kPage, 0, 0, PROT_READ | PROT_WRITE) == 3);
  CHECK(pattern_ok(fixed, 9, kPage));
  CHECK(map_anon(&fixed, kPage, 0, 0x4000, PROT_READ | PROT_WRITE) == 0);
  CHECK(host_ptr(fixed)[0] == 0);
  CHECK(deallocate(fixed, kPage) == 0);
  CHECK(deallocate(fixed, kPage) == 1);
  CHECK(protect(fixed, kPage, PROT_READ) != 0);
}

void test_sentinel_and_cross_range() {
  using namespace idroid::vm;
  reset();
  const uint64_t sentinel = 0x2000000000ull;
  void* mapped = ::mmap(reinterpret_cast<void*>(sentinel), kPage,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1,
                        0);
  if (mapped == MAP_FAILED) {
    std::fprintf(stderr, "SKIP sentinel unavailable errno %d\n", errno);
    return;
  }
  CHECK(mapped == reinterpret_cast<void*>(sentinel));
  write_pattern(sentinel, 0x5a, kPage);

  // A host mapping in the guest range is not free and is never replaced.
  CHECK(!is_free(sentinel, kPage));
  uint64_t saved = 0;
  CHECK(map_anon(&saved, kPage, 0, 0, PROT_READ | PROT_WRITE) != 0);
  CHECK(saved == 0);
  CHECK(pattern_ok(sentinel, 0x5a, kPage));
  uint64_t overwrite_addr = sentinel;
  CHECK(map_anon(&overwrite_addr, kPage, 0, 0x4000,
                 PROT_READ | PROT_WRITE) != 0);
  CHECK(pattern_ok(sentinel, 0x5a, kPage));
  CHECK(protect(sentinel, kPage, PROT_NONE) != 0);
  CHECK(pattern_ok(sentinel, 0x5a, kPage));
  CHECK(deallocate(sentinel, kPage) != 0);
  CHECK(pattern_ok(sentinel, 0x5a, kPage));
  release(sentinel, kPage);
  CHECK(pattern_ok(sentinel, 0x5a, kPage));

  // allocate with the sentinel as hint skips the host mapping.
  uint64_t a = allocate(kPage, sentinel);
  CHECK(a != 0);
  CHECK(a != sentinel);
  CHECK(pattern_ok(sentinel, 0x5a, kPage));
  release(a, kPage);

  // A range that straddles a hole and the sentinel fails with no partial map.
  uint64_t straddle = sentinel - kPage;
  const uint64_t straddle_saved = straddle;
  CHECK(map_anon(&straddle, 3 * kPage, 0, 0, PROT_READ | PROT_WRITE) != 0);
  CHECK(straddle == straddle_saved);
  SparseRegion reg{};
  CHECK(!find_ledger(sentinel - kPage, reg));
  CHECK(!find_ledger(sentinel + kPage, reg));
  CHECK(pattern_ok(sentinel, 0x5a, kPage));

  // map_host_range(owned) refuses partial ledger coverage and leaves mapping.
  reset();
  uint64_t owned = 0;
  CHECK(map_anon(&owned, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  write_pattern(owned, 3, kPage);
  // Put the owned page adjacent to the sentinel by using the sentinel's
  // previous page only if currently free; instead test an owned page plus hole.
  auto& gm = idroid::vm::detail::guest_memory();
  VmError err{};
  CHECK(gm.map_host_range(GuestRange{owned, owned + 2 * kPage},
                          MemoryProtection::read | MemoryProtection::write,
                          static_cast<MemoryProtection>(
                              cider::api::kAllProtectionBits),
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, "", false,
                          GuestMemory::MapReplace::kOwned, err) != VmStatus::ok);
  CHECK(pattern_ok(owned, 3, kPage));

  ::munmap(reinterpret_cast<void*>(sentinel), kPage);
}

void test_batch_rollback() {
  GuestMemory gm;
  const uint64_t base = 0x3000000000ull;
  const uint64_t conflict_addr = 0x3100000000ull;
  void* conflict = ::mmap(reinterpret_cast<void*>(conflict_addr), 4096,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                          -1, 0);
  if (conflict == MAP_FAILED) {
    std::fprintf(stderr, "SKIP batch conflict sentinel unavailable\n");
    return;
  }
  write_pattern(conflict_addr, 0x33, 4096);

  ReserveBatchRequest batch{};
  batch.request_count = 2;
  for (uint32_t i = 0; i < 2; ++i) {
    batch.requests[i].contract_version = cider::api::kVmContractVersion;
    batch.requests[i].flags = cider::api::kReserveFlagFixedNoreplace;
    batch.requests[i].protection =
        MemoryProtection::read | MemoryProtection::write;
    batch.requests[i].alignment = 4096;
  }
  batch.requests[0].range = GuestRange{base, base + 4096};
  batch.requests[1].range = GuestRange{conflict_addr, conflict_addr + 4096};

  ReserveBatchResult result{};
  VmError error{};
  CHECK(gm.reserve_batch(batch, result, error) == VmStatus::address_conflict);
  CHECK(result.reserved_count == 0);
  CHECK(result.rollback.attempted == 1);
  CHECK(result.rollback.rolled_back == 1);
  CHECK(result.rollback.failed == 0);
  CHECK(gm.region_count() == 0);
  CHECK(pattern_ok(conflict_addr, 0x33, 4096));

  // The rolled-back address is usable again; a pre-existing reservation is
  // never touched by a failing later batch.
  ReserveRequest one{};
  one.contract_version = cider::api::kVmContractVersion;
  one.flags = cider::api::kReserveFlagFixedNoreplace;
  one.protection = MemoryProtection::read | MemoryProtection::write;
  one.alignment = 4096;
  one.range = GuestRange{base, base + 4096};
  cider::api::Reservation reservation{};
  CHECK(gm.reserve_exact(one, reservation, error) == VmStatus::ok);
  // Re-point request 0 at a new address so rollback must only undo that one.
  batch.requests[0].range = GuestRange{base + 4096, base + 8192};
  CHECK(gm.reserve_batch(batch, result, error) == VmStatus::address_conflict);
  CHECK(result.rollback.attempted == 1);
  CHECK(result.rollback.rolled_back == 1);
  CHECK(gm.region_count() == 1);
  SparseRegion region{};
  CHECK(gm.find_region(base, region));
  CHECK(!gm.find_region(base + 4096, region));
  CHECK(pattern_ok(conflict_addr, 0x33, 4096));
  ::munmap(reinterpret_cast<void*>(conflict_addr), 4096);
}

void test_ro_cache_and_fork_locks() {
  using namespace idroid::vm;
  reset();
  Range ranges[2] = {{kGuestLo, kGuestLo + 0x2000},
                     {kGuestLo + 0x10000, kGuestLo + 0x12000}};
  set_ro_cache_ranges(ranges, 2);
  CHECK(!ro_cache_dirty());
  note_ro_cache_write(kGuestLo + 0x1000000, 16);
  CHECK(!ro_cache_dirty());
  note_ro_cache_write(kGuestLo + 0x1000, kPage);
  CHECK(ro_cache_dirty());
  clear_ro_cache_dirty();
  CHECK(!ro_cache_dirty());
  note_ro_cache_write(kGuestLo + 0x12000 - 8, 16);
  CHECK(ro_cache_dirty());
  set_ro_cache_ranges(nullptr, 0);
  CHECK(!ro_cache_dirty());

  // fork lock round-trip and recursion-safe use.
  before_fork();
  uint64_t a = allocate(kPage);
  CHECK(a != 0);
  after_fork();
  reset_reclaim_lock_after_fork();
  release(a, kPage);

  // A child process inherits the ledger and resets the fork lock cleanly.
  before_fork();
  pid_t child = ::fork();
  if (child == 0) {
    idroid::vm::after_fork();
    uint64_t c = idroid::vm::allocate(kPage);
    _exit(c != 0 ? 0 : 1);
  }
  idroid::vm::after_fork();
  int status = 0;
  CHECK(child > 0);
  CHECK(::waitpid(child, &status, 0) == child);
  if (child > 0) {
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
}

void test_reclaim_and_share() {
  using namespace idroid::vm;
  reset();
  uint64_t addr = 0;
  uint64_t ts = 0;
  CHECK(reclaim_allocate(0, 1, &addr, &ts) == 4);
  uint64_t bytes = 0;
  CHECK(reclaim_resize(1, &bytes, &ts) == 16);
  CHECK(reclaim_update_accounting(&bytes, &ts) == 56);
  uint64_t qaddr = 1, qsize = 1;
  CHECK(reclaim_query(&qaddr, &qsize) == 0);
  CHECK(qaddr == 0 && qsize == 0);

  CHECK(reclaim_allocate(16, 32, &addr, &ts) == 0);
  CHECK(addr != 0);
  CHECK(ts != 0);
  CHECK(reclaim_allocate(16, 32, &qaddr, &qsize) ==
        static_cast<int>((0x8u << 26) | (1u << 14) | 6u));
  uint64_t raddr = 0, rsize = 0;
  CHECK(reclaim_query(&raddr, &rsize) == 0);
  CHECK(raddr == addr && rsize >= 128 + 32 * 16);
  CHECK(reclaim_flush(4, &bytes, &ts) == 0);
  CHECK(bytes == 0);
  CHECK(reclaim_resize(32, &bytes, &ts) == 0);
  CHECK(reclaim_resize(33, &bytes, &ts) == 3);
  reset();

  // Shared mapping and write-held observation.
  uint64_t src = 0, dst = 0;
  CHECK(map_anon(&src, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(map_anon(&dst, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  write_pattern(src, 0x11, 256);
  CHECK(!write_held(src));
  CHECK(make_shareable(src, kPage, PROT_READ | PROT_WRITE));
  CHECK(pattern_ok(src, 0x11, 256));
  CHECK(share_at(src, kPage, dst));
  host_ptr(dst)[3] = 0xAB;
  CHECK(host_ptr(src)[3] == 0xAB);
  host_ptr(src)[4] = 0xCD;
  CHECK(host_ptr(dst)[4] == 0xCD);
  // share_at refuses a non-shared source.
  uint64_t plain = 0, dst2 = 0;
  CHECK(map_anon(&plain, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(map_anon(&dst2, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(!share_at(plain, kPage, dst2));
  release(dst2, kPage);
  release(plain, kPage);
  release(dst, kPage);
  release(src, kPage);
}

void test_write_code_and_managed_hooks() {
  using namespace idroid::vm;
  reset();
  uint64_t code = 0;
  CHECK(map_anon(&code, kPage, 0, 1, PROT_READ | PROT_EXEC) == 0);
  const uint8_t bytes[4] = {0x90, 0x90, 0x90, 0xC3};
  CHECK(write_code(code, bytes, sizeof(bytes), false));
  CHECK(std::memcmp(host_ptr(code), bytes, sizeof(bytes)) == 0);
  SparseRegion reg{};
  CHECK(find_ledger(code, reg));
  CHECK(reg.protection ==
        (MemoryProtection::read | MemoryProtection::execute));
  release(code, kPage);

  // Managed hooks used by memobj: map/protect/move over owned ranges and
  // refusal to replace an unowned host sentinel.
  reset();
  uint64_t owned = allocate(kPage);
  CHECK(owned != 0);
  void* r = host_map_at(owned, kPage, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  CHECK(r != MAP_FAILED);
  write_pattern(owned, 0x44, 128);
  CHECK(pattern_ok(owned, 0x44, 128));
  CHECK(host_protect_at(owned, kPage, PROT_READ));
  CHECK(find_ledger(owned, reg));
  CHECK(reg.protection == MemoryProtection::read);
  CHECK(!host_protect_at(owned, 2 * kPage, PROT_READ | PROT_WRITE));

  uint64_t dst = allocate(kPage);
  CHECK(dst != 0);
  void* stage = ::mmap(nullptr, kPage, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(stage != MAP_FAILED);
  std::memcpy(stage, host_ptr(owned), 128);
  void* moved = host_move_at(dst, reinterpret_cast<uint64_t>(stage), kPage,
                             PROT_READ | PROT_WRITE);
  CHECK(moved != MAP_FAILED);
  CHECK(pattern_ok(dst, 0x44, 128));
  CHECK(find_ledger(dst, reg));
  CHECK((static_cast<uint32_t>(reg.protection) & 3u) == 3u);
  release(dst, kPage);
  deallocate(owned, kPage);

  // Unavailable sentinel range refusal through host_map_at.
  const uint64_t sentinel = 0x2100000000ull;
  void* s = ::mmap(reinterpret_cast<void*>(sentinel), kPage,
                   PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (s != MAP_FAILED) {
    write_pattern(sentinel, 0x66, kPage);
    CHECK(host_map_at(sentinel, kPage, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) ==
          MAP_FAILED);
    CHECK(pattern_ok(sentinel, 0x66, kPage));
    CHECK(!host_protect_at(sentinel, kPage, PROT_READ));
    ::munmap(s, kPage);
  }
  reset();
}

void test_mark_and_reset_keeping() {
  using namespace idroid::vm;
  reset();
  uint64_t mark_addr = 0x4200000000ull;
  CHECK(is_free(mark_addr, kPage));
  mark(mark_addr, kPage, true);
  CHECK(!is_free(mark_addr, kPage));
  SparseRegion reg{};
  CHECK(find_ledger(mark_addr, reg));
  release(mark_addr, kPage);
  CHECK(is_free(mark_addr, kPage));

  reset();
  uint64_t a = 0, b = 0;
  CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(map_anon(&b, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  write_pattern(a, 0x21, kPage);
  write_pattern(b, 0x22, kPage);
  Range keep{a, a + kPage};
  reset_keeping(&keep, 1);
  CHECK(find_ledger(a, reg));
  CHECK(!find_ledger(b, reg));
  CHECK(pattern_ok(a, 0x21, kPage));
  release(a, kPage);
  reset();
}

void test_remote_snapshot_after_fork() {
  using namespace idroid::vm;
  reset();
  uint64_t a = 0;
  CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  int pipefd[2] = {-1, -1};
  CHECK(::pipe(pipefd) == 0);
  before_fork();
  pid_t child = ::fork();
  if (child == 0) {
    idroid::vm::after_fork();
    struct Ctx {
      uint64_t want;
      bool found;
    } ctx{a, false};
    const int32_t parent = static_cast<int32_t>(::getppid());
    idroid::vm::guest_maps_for_host_pid(
        parent,
        [](void* raw, const GuestMapRecord& rec) -> bool {
          auto* c = static_cast<Ctx*>(raw);
          if (rec.lo == c->want && rec.hi == c->want + kPage) {
            c->found = true;
            return false;
          }
          return true;
        },
        &ctx);
    const char ok = ctx.found ? 1 : 0;
    (void)!::write(pipefd[1], &ok, 1);
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    _exit(0);
  }
  idroid::vm::after_fork();
  char ok = 0;
  (void)!::read(pipefd[0], &ok, 1);
  ::close(pipefd[0]);
  ::close(pipefd[1]);
  int status = 0;
  CHECK(child > 0);
  CHECK(::waitpid(child, &status, 0) == child);
  CHECK(ok == 1);
  release(a, kPage);
  reset();
}

void test_shared_remap_growth() {
  using namespace idroid::vm;
  reset();
  const uint64_t sizes[4] = {0x10000, 0x40000, 0x100000, 0x400000};
  uint64_t tables[4] = {};
  uint64_t tsizes[4] = {};
  int ntables = 0;
  uint64_t table = 0;
  CHECK(map_anon(&table, sizes[0], 0, 1, PROT_READ | PROT_WRITE) == 0 && table != 0);
  if (table == 0) return;
  tables[ntables] = table;
  tsizes[ntables] = sizes[0];
  ++ntables;
  for (uint64_t off = 0; off < sizes[0]; off += kPage)
    *reinterpret_cast<volatile uint64_t*>(table + off) = 0xA1B2C3D400000000ull + off;

  for (int round = 0; round < 3; ++round) {
    const uint64_t old_addr = table;
    const uint64_t old_size = sizes[round];
    const uint64_t new_size = sizes[round + 1];

    // 模拟 AttributeGraph grow_region：mmap 4 倍新表，再用 share_at 将旧表各共享段
    // 映射进 [0, old_size)，尾部 [old_size, new_size) 保持原匿名 RW。
    uint64_t next = 0;
    CHECK(map_anon(&next, new_size, 0, 1, PROT_READ | PROT_WRITE) == 0 && next != 0);
    if (next == 0) return;
    *reinterpret_cast<volatile uint8_t*>(next + old_size + 0x18) = 0xA5;

    uint64_t off = 0;
    while (off < old_size) {
      const auto snap = idroid::vm::detail::guest_memory().snapshot();
      uint64_t seg_end = off;
      int prot = PROT_READ | PROT_WRITE;
      bool shared = false;
      bool found = false;
      for (const auto& view : snap) {
        if (view.region.range.start <= old_addr + off &&
            view.region.range.end > old_addr + off &&
            view.region.state == cider::api::RegionState::mapped) {
          seg_end = std::min(old_size, view.region.range.end - old_addr);
          prot = static_cast<int>(view.region.protection) & 7;
          shared = view.meta.shared;
          found = true;
          break;
        }
      }
      CHECK(found);
      if (!found || seg_end <= off) break;
      const uint64_t n = seg_end - off;
      if (!shared) {
        CHECK(make_shareable(old_addr + off, n, prot));
      }
      CHECK(share_at(old_addr + off, n, next + off));
      off = seg_end;
    }
    CHECK(off == old_size);

    // 扩容后校验旧/新表前段共享（双向写透）与尾部新扩容区可读写。
    volatile uint8_t* oldp = reinterpret_cast<volatile uint8_t*>(old_addr);
    volatile uint8_t* newp = reinterpret_cast<volatile uint8_t*>(next);
    newp[0x100] = static_cast<uint8_t>(0x10 + round);
    CHECK(oldp[0x100] == static_cast<uint8_t>(0x10 + round));
    oldp[0x200] = static_cast<uint8_t>(0x20 + round);
    CHECK(newp[0x200] == static_cast<uint8_t>(0x20 + round));
    CHECK(newp[old_size + 0x18] == 0xA5);
    newp[new_size - 1] = 0x5C;
    CHECK(newp[new_size - 1] == 0x5C);

    if (round == 0) {
      // 夹杂 mprotect / madvise：对已共享段改保护、恢复，再 DONTNEED。
      CHECK(protect(next + 0x1000, kPage, PROT_READ) == 0);
      CHECK(protect(next + 0x1000, kPage, PROT_READ | PROT_WRITE) == 0);
      CHECK(::madvise(reinterpret_cast<void*>(next + 0x2000), kPage,
                      MADV_DONTNEED) == 0);
    }
    table = next;
    tables[ntables] = table;
    tsizes[ntables] = new_size;
    ++ntables;
  }

  for (int i = 0; i < ntables; ++i) {
    release(tables[i], tsizes[i]);
  }
  reset();
}

void test_do_mmap_mark_protection_sync() {
  using namespace idroid::vm;
  reset();
  constexpr uint64_t kSize = 0x100000;
  uint64_t a = allocate(kSize, kAllocHint, kPage, false);
  CHECK(a != 0);
  if (a == 0) return;
  // do_mmap 非 MAP_FIXED：vm::allocate 先以 PROT_NONE 预留账本，host map_file 建 RW。
  void* p = ::mmap(reinterpret_cast<void*>(a), kSize, PROT_READ | PROT_WRITE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(p == reinterpret_cast<void*>(a));
  if (p != reinterpret_cast<void*>(a)) {
    release(a, kSize);
    reset();
    return;
  }
  SparseRegion reg{};
  CHECK(find_ledger(a, reg));
  CHECK(reg.protection == MemoryProtection::none);

  // 模拟 kernel/bsd.cpp:do_mmap 修复后的 vm::mark 同步。
  mark(a, kSize, true);
  CHECK(find_ledger(a, reg));
  CHECK(reg.protection == (MemoryProtection::read | MemoryProtection::write));

  // 模拟 kernel/bsd.cpp:B_mprotect 在 host mprotect 后通过 vm::mark 同步新保护。
  CHECK(::mprotect(reinterpret_cast<void*>(a), kPage, PROT_READ) == 0);
  mark(a, kPage, true);
  SparseRegion first{};
  CHECK(find_ledger(a, first));
  CHECK(first.protection == MemoryProtection::read);
  CHECK(first.range.end == a + kPage);
  SparseRegion rest{};
  CHECK(find_ledger(a + kPage, rest));
  CHECK(rest.protection == (MemoryProtection::read | MemoryProtection::write));

  CHECK(::mprotect(reinterpret_cast<void*>(a), kPage, PROT_READ | PROT_WRITE) == 0);
  mark(a, kPage, true);
  SparseRegion whole{};
  CHECK(find_ledger(a, whole));
  CHECK(whole.protection == (MemoryProtection::read | MemoryProtection::write));
  CHECK(whole.range.end >= a + kPage);

  release(a, kSize);
  reset();
}

volatile sig_atomic_t g_signal_probes = 0;
uint64_t g_signal_probe_addr = 0;

void on_probe_alarm(int) {
  (void)idroid::vm::page_free_unlocked(g_signal_probe_addr);
  (void)idroid::vm::fault_is_protection(2, g_signal_probe_addr);
  g_signal_probes = g_signal_probes + 1;
}

struct MapQueryCtx {
  uint64_t lo1 = 0;
  uint64_t lo2 = 0;
  bool seen1 = false;
  bool seen2 = false;
  int count = 0;
  int prot1 = 0;
  int prot2 = 0;
};

bool map_query_visitor(void* raw, const idroid::vm::GuestMapRecord& rec) {
  auto* ctx = static_cast<MapQueryCtx*>(raw);
  ++ctx->count;
  if (rec.lo == ctx->lo1 && rec.hi == ctx->lo1 + idroid::vm::kPage) {
    ctx->seen1 = true;
    ctx->prot1 = rec.prot;
  }
  if (rec.lo == ctx->lo2 && rec.hi == ctx->lo2 + idroid::vm::kPage) {
    ctx->seen2 = true;
    ctx->prot2 = rec.prot;
  }
  return true;
}

struct RangeListCtx {
  struct Entry {
    uint64_t lo;
    uint64_t hi;
    int prot;
  };
  Entry entries[16];
  int count = 0;
};

bool range_list_visitor(void* raw, const idroid::vm::GuestMapRecord& rec) {
  auto* ctx = static_cast<RangeListCtx*>(raw);
  if (ctx->count < 16) {
    ctx->entries[ctx->count] = {rec.lo, rec.hi, rec.prot};
  }
  ++ctx->count;
  return true;
}

struct RemoteProbeReq {
  int32_t pid;
  uint64_t lo1;
  uint64_t hi1;
  uint64_t lo2;
  uint64_t hi2;
};

struct RemoteProbeResp {
  int count;
  int seen1;
  int seen2;
  int prot1;
  int prot2;
};

struct RemoteProbeCtx {
  RemoteProbeResp resp;
  uint64_t lo1;
  uint64_t hi1;
  uint64_t lo2;
  uint64_t hi2;
};

bool remote_probe_ctx_visitor(void* raw,
                             const idroid::vm::GuestMapRecord& rec) {
  auto* ctx = static_cast<RemoteProbeCtx*>(raw);
  ++ctx->resp.count;
  if (rec.lo == ctx->lo1 && rec.hi == ctx->hi1) {
    ctx->resp.seen1 = 1;
    ctx->resp.prot1 = rec.prot;
  }
  if (rec.hi == ctx->hi2 && rec.lo == ctx->lo2) {
    ctx->resp.seen2 = 1;
    ctx->resp.prot2 = rec.prot;
  }
  return true;
}

// A one-shot observer process that queries another pid through the shared
// table (the remote proc_info consumer path). It is started before the test
// maps anything so it holds no shared slots of its own.
struct RemoteProbe {
  int req = -1;
  int resp = -1;
  pid_t child = -1;
};

bool start_remote_probe(RemoteProbe* probe) {
  using namespace idroid::vm;
  int req[2] = {-1, -1};
  int resp[2] = {-1, -1};
  if (::pipe(req) != 0) return false;
  if (::pipe(resp) != 0) {
    ::close(req[0]);
    ::close(req[1]);
    return false;
  }
  before_fork();
  const pid_t child = ::fork();
  if (child == 0) {
    idroid::vm::after_fork();
    ::close(req[1]);
    ::close(resp[0]);
    for (;;) {
      RemoteProbeReq rq{};
      const ssize_t n = ::read(req[0], &rq, sizeof(rq));
      if (n != static_cast<ssize_t>(sizeof(rq))) break;
      RemoteProbeCtx ctx{};
      ctx.lo1 = rq.lo1;
      ctx.hi1 = rq.hi1;
      ctx.lo2 = rq.lo2;
      ctx.hi2 = rq.hi2;
      guest_maps_for_host_pid(rq.pid, remote_probe_ctx_visitor, &ctx);
      (void)!::write(resp[1], &ctx.resp, sizeof(ctx.resp));
    }
    ::close(req[0]);
    ::close(resp[1]);
    _exit(0);
  }
  idroid::vm::after_fork();
  ::close(req[0]);
  ::close(resp[1]);
  probe->req = req[1];
  probe->resp = resp[0];
  probe->child = child;
  return child > 0;
}

void stop_remote_probe(RemoteProbe* probe) {
  if (probe->req >= 0) ::close(probe->req);
  if (probe->resp >= 0) ::close(probe->resp);
  if (probe->child > 0) {
    int status = 0;
    ::waitpid(probe->child, &status, 0);
  }
  probe->req = -1;
  probe->resp = -1;
  probe->child = -1;
}

RemoteProbeResp query_remote_probe(const RemoteProbe& probe, int32_t pid,
                                   uint64_t lo1, uint64_t hi1,
                                   uint64_t lo2, uint64_t hi2) {
  RemoteProbeResp out{};
  RemoteProbeReq rq{};
  rq.pid = pid;
  rq.lo1 = lo1;
  rq.hi1 = hi1;
  rq.lo2 = lo2;
  rq.hi2 = hi2;
  if (::write(probe.req, &rq, sizeof(rq)) !=
      static_cast<ssize_t>(sizeof(rq))) {
    return out;
  }
  if (::read(probe.resp, &out, sizeof(out)) !=
      static_cast<ssize_t>(sizeof(out))) {
    return out;
  }
  return out;
}

void test_page_free_and_signal_safety() {
  using namespace idroid::vm;
  reset();
  uint64_t a = 0;
  CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(!page_free_unlocked(a));
  CHECK(!page_free_unlocked(a + 123));
  CHECK(fault_is_protection(2 /*SEGV_ACCERR*/, a));
  CHECK(!fault_is_protection(0, a));
  release(a, kPage);
  CHECK(page_free_unlocked(a));
  CHECK(!fault_is_protection(2, a));
  CHECK(!fault_is_protection(2, kGuestLo - kPage));
  CHECK(page_free_unlocked(kGuestLo - kPage));

  const uint64_t mark_addr = 0x7a00000000ull;
  CHECK(is_free(mark_addr, kPage));
  mark(mark_addr, kPage, true);
  CHECK(!page_free_unlocked(mark_addr + 17));
  CHECK(fault_is_protection(2, mark_addr + 17));
  mark(mark_addr, kPage, false);
  CHECK(page_free_unlocked(mark_addr + 17));
  reset();

  // The fault-handler probe must be lock-free: a real SIGALRM arriving while
  // a vm mutation holds the ledger lock must not deadlock the process.
  uint64_t probe = 0;
  CHECK(map_anon(&probe, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  g_signal_probe_addr = probe;
  g_signal_probes = 0;
  struct sigaction sa {};
  struct sigaction old {};
  sa.sa_handler = on_probe_alarm;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  CHECK(sigaction(SIGALRM, &sa, &old) == 0);
  struct itimerval timer {};
  timer.it_value.tv_usec = 50;
  timer.it_interval.tv_usec = 50;
  CHECK(setitimer(ITIMER_REAL, &timer, nullptr) == 0);
  for (int i = 0; i < 2000; ++i) {
    uint64_t x = allocate(kPage);
    if (x != 0) {
      release(x, kPage);
    }
  }
  struct itimerval off {};
  CHECK(setitimer(ITIMER_REAL, &off, nullptr) == 0);
  CHECK(sigaction(SIGALRM, &old, nullptr) == 0);
  CHECK(g_signal_probes > 0);
  release(probe, kPage);
  reset();
}

void test_incremental_shared_sync() {
  using namespace idroid::vm;
  reset();
  uint64_t r = 0;
  CHECK(map_anon(&r, 4 * kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(protect(r + kPage, 2 * kPage, PROT_READ) == 0);
  RangeListCtx self{};
  CHECK(guest_maps_for_host_pid(getpid(), range_list_visitor, &self) == 3);
  CHECK(self.count == 3);
  if (self.count == 3) {
    CHECK(self.entries[0].lo == r && self.entries[0].hi == r + kPage);
    CHECK((self.entries[0].prot & 3) == 3);
    CHECK(self.entries[1].lo == r + kPage &&
          self.entries[1].hi == r + 3 * kPage);
    CHECK((self.entries[1].prot & 3) == 1);
    CHECK(self.entries[2].lo == r + 3 * kPage &&
          self.entries[2].hi == r + 4 * kPage);
    CHECK((self.entries[2].prot & 3) == 3);
  }
  release(r, 4 * kPage);

  // Parent adds and removes mappings after fork; the child must observe the
  // incremental shared-table updates through guest_maps_for_host_pid.
  uint64_t a = 0;
  uint64_t b = 0;
  CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  int to_child[2] = {-1, -1};
  int to_parent[2] = {-1, -1};
  CHECK(::pipe(to_child) == 0);
  CHECK(::pipe(to_parent) == 0);
  before_fork();
  pid_t child = ::fork();
  if (child == 0) {
    idroid::vm::after_fork();
    ::close(to_child[1]);
    ::close(to_parent[0]);
    char byte = 0;
    char ok = 0;
    uint64_t child_b = 0;
    if (::read(to_child[0], &child_b, sizeof(child_b)) !=
        static_cast<ssize_t>(sizeof(child_b))) {
      _exit(10);
    }
    const int32_t parent = static_cast<int32_t>(::getppid());
    MapQueryCtx first{a, child_b};
    guest_maps_for_host_pid(parent, map_query_visitor, &first);
    const bool first_ok = first.seen1 && first.seen2;
    byte = '1';
    (void)!::write(to_parent[1], &byte, 1);
    if (::read(to_child[0], &byte, 1) != 1) _exit(11);
    MapQueryCtx second{a, child_b};
    guest_maps_for_host_pid(parent, map_query_visitor, &second);
    const bool second_ok = !second.seen1 && second.seen2;
    ok = (first_ok && second_ok) ? 1 : 0;
    (void)!::write(to_parent[1], &ok, 1);
    ::close(to_child[0]);
    ::close(to_parent[1]);
    _exit(ok == 1 ? 0 : 12);
  }
  idroid::vm::after_fork();
  ::close(to_child[0]);
  ::close(to_parent[1]);
  CHECK(child > 0);
  CHECK(map_anon(&b, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(::write(to_child[1], &b, sizeof(b)) ==
        static_cast<ssize_t>(sizeof(b)));
  char byte = '0';
  CHECK(::read(to_parent[0], &byte, 1) == 1);
  release(a, kPage);
  byte = '1';
  CHECK(::write(to_child[1], &byte, 1) == 1);
  char child_ok = 0;
  CHECK(::read(to_parent[0], &child_ok, 1) == 1);
  ::close(to_child[1]);
  ::close(to_parent[0]);
  int status = 0;
  CHECK(child > 0);
  CHECK(::waitpid(child, &status, 0) == child);
  if (child > 0) {
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  CHECK(child_ok == 1);
  release(b, kPage);
  reset();
}

struct SplitCheckCtx {
  uint64_t lo = 0;
  uint64_t mid_lo = 0;
  uint64_t mid_hi = 0;
  uint64_t hi = 0;
  bool left = false;
  bool mid = false;
  bool right = false;
  bool prot_ok = true;
  int count = 0;
};

bool split_check_visitor(void* raw, const idroid::vm::GuestMapRecord& rec) {
  auto* ctx = static_cast<SplitCheckCtx*>(raw);
  ++ctx->count;
  if (rec.lo == ctx->lo && rec.hi == ctx->mid_lo) {
    ctx->left = true;
    if ((rec.prot & 3) != 3) ctx->prot_ok = false;
  } else if (rec.lo == ctx->mid_lo && rec.hi == ctx->mid_hi) {
    ctx->mid = true;
    if ((rec.prot & 3) != 1) ctx->prot_ok = false;
  } else if (rec.lo == ctx->mid_hi && rec.hi == ctx->hi) {
    ctx->right = true;
    if ((rec.prot & 3) != 3) ctx->prot_ok = false;
  }
  return true;
}

// A protect that splits one region into three must never leave only a partial
// delta published in the shared table when the table is already full: remote
// proc_info consumers would see holes in a live process's map. The full-table
// path must fall back to a consistent per-pid rebuild instead of dropping the
// split survivors.
void test_shared_table_full_split_visible() {
  using namespace idroid::vm;
  reset();
  uint64_t split = 0;
  CHECK(map_anon(&split, 4 * kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(split != 0);
  std::vector<uint64_t> mapped;
  mapped.reserve(299);
  for (int i = 0; i < 299; ++i) {
    uint64_t a = 0;
    CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
    if (a == 0) break;
    mapped.push_back(a);
  }
  CHECK(mapped.size() == 299);
  if (split == 0 || mapped.size() != 299) {
    reset();
    return;
  }
  CHECK(split < mapped.front());

  int q2p[2] = {-1, -1};
  int p2q[2] = {-1, -1};
  CHECK(::pipe(q2p) == 0);
  CHECK(::pipe(p2q) == 0);
  before_fork();
  pid_t helper = ::fork();
  if (helper == 0) {
    idroid::vm::after_fork();
    ::close(q2p[0]);
    ::close(p2q[1]);
    char go = 0;
    if (::read(p2q[0], &go, 1) == 1) {
      SplitCheckCtx ctx{split, split + kPage, split + 3 * kPage,
                      split + 4 * kPage};
      guest_maps_for_host_pid(static_cast<int32_t>(::getppid()),
                              split_check_visitor, &ctx);
      (void)!::write(q2p[1], &ctx, sizeof(ctx));
    }
    ::close(q2p[1]);
    ::close(p2q[0]);
    _exit(0);
  }
  idroid::vm::after_fork();
  ::close(q2p[1]);
  ::close(p2q[0]);
  CHECK(helper > 0);

  // Each fork duplicates the parent's 300 entries under its own pid. The
  // helper holds another 300; 24 live children with 15 extra pages each bring
  // the table to 8160 slots, and the 25th child exhausts the remaining 32.
  std::vector<pid_t> fillers;
  bool fillers_ok = true;
  for (int i = 0; i < 25; ++i) {
    int ready[2] = {-1, -1};
    if (::pipe(ready) != 0) {
      fillers_ok = false;
      break;
    }
    before_fork();
    pid_t child = ::fork();
    if (child == 0) {
      ::close(ready[0]);
      idroid::vm::after_fork();
      for (int j = 0; j < 15; ++j) {
        uint64_t x = 0;
        (void)map_anon(&x, kPage, 0, 1, PROT_READ | PROT_WRITE);
      }
      const char ok = 1;
      (void)!::write(ready[1], &ok, 1);
      ::pause();
      _exit(0);
    }
    idroid::vm::after_fork();
    ::close(ready[1]);
    char ok = 0;
    const bool synced = child > 0 && ::read(ready[0], &ok, 1) == 1;
    ::close(ready[0]);
    if (!synced) {
      if (child > 0) {
        ::kill(child, SIGKILL);
        ::waitpid(child, nullptr, 0);
      }
      fillers_ok = false;
      break;
    }
    fillers.push_back(child);
  }
  CHECK(fillers_ok);
  if (!fillers_ok) {
    if (helper > 0) {
      ::kill(helper, SIGKILL);
      ::waitpid(helper, nullptr, 0);
    }
    for (pid_t c : fillers) {
      ::kill(c, SIGKILL);
      ::waitpid(c, nullptr, 0);
    }
    ::close(q2p[0]);
    ::close(p2q[1]);
    reset();
    return;
  }

  CHECK(protect(split + kPage, 2 * kPage, PROT_READ) == 0);
  char go = 1;
  CHECK(::write(p2q[1], &go, 1) == 1);
  SplitCheckCtx seen{};
  CHECK(::read(q2p[0], &seen, sizeof(seen)) ==
        static_cast<ssize_t>(sizeof(seen)));
  CHECK(seen.count >= 300);
  CHECK(seen.left);
  CHECK(seen.mid);
  CHECK(seen.right);
  CHECK(seen.prot_ok);

  ::close(q2p[0]);
  ::close(p2q[1]);
  ::kill(helper, SIGKILL);
  ::waitpid(helper, nullptr, 0);
  for (pid_t c : fillers) {
    ::kill(c, SIGKILL);
    ::waitpid(c, nullptr, 0);
  }
  reset();
}

void test_fork_exec_replaces_child_slots() {
  using namespace idroid::vm;
  reset();
  std::vector<uint64_t> inherited;
  inherited.reserve(20);
  for (int i = 0; i < 20; ++i) {
    uint64_t a = 0;
    CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
    if (a != 0) inherited.push_back(a);
  }
  CHECK(inherited.size() == 20);
  if (inherited.size() != 20) {
    reset();
    return;
  }
  const uint64_t keep_lo = inherited[5];
  int to_parent[2] = {-1, -1};
  int to_child[2] = {-1, -1};
  CHECK(::pipe(to_parent) == 0);
  CHECK(::pipe(to_child) == 0);
  before_fork();
  pid_t child = ::fork();
  if (child == 0) {
    idroid::vm::after_fork();
    ::close(to_parent[0]);
    ::close(to_child[1]);
    Range keep{keep_lo, keep_lo + kPage};
    reset_keeping(&keep, 1);
    uint64_t fresh = 0;
    if (map_anon(&fresh, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0) {
      (void)!::write(to_parent[1], &fresh, sizeof(fresh));
    }
    char go = 0;
    (void)!::read(to_child[0], &go, 1);
    ::close(to_parent[1]);
    ::close(to_child[0]);
    _exit(0);
  }
  idroid::vm::after_fork();
  ::close(to_parent[1]);
  ::close(to_child[0]);
  CHECK(child > 0);
  uint64_t fresh = 0;
  CHECK(::read(to_parent[0], &fresh, sizeof(fresh)) ==
        static_cast<ssize_t>(sizeof(fresh)));
  struct ExecCtx {
    uint64_t keep_lo;
    uint64_t keep_hi;
    uint64_t fresh_lo;
    uint64_t fresh_hi;
    int count;
    bool saw_keep;
    bool saw_fresh;
  } ctx{keep_lo, keep_lo + kPage, fresh, fresh + kPage, 0, false, false};
  guest_maps_for_host_pid(
      child,
      [](void* raw, const GuestMapRecord& rec) -> bool {
        auto* c = static_cast<ExecCtx*>(raw);
        ++c->count;
        if (rec.lo == c->keep_lo && rec.hi == c->keep_hi) c->saw_keep = true;
        if (rec.lo == c->fresh_lo && rec.hi == c->fresh_hi) c->saw_fresh = true;
        return true;
      },
      &ctx);
  CHECK(ctx.count == 2);
  CHECK(ctx.saw_keep);
  CHECK(ctx.saw_fresh);
  char go = 1;
  CHECK(::write(to_child[1], &go, 1) == 1);
  ::close(to_parent[0]);
  ::close(to_child[1]);
  int status = 0;
  CHECK(::waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  reset();
}

// After many forked children exit, their dead-owner slots must not exhaust
// the shared table and hide the parent's new mappings from remote consumers.
void test_shared_dead_children_reclaimed() {
  using namespace idroid::vm;
  reset();
  RemoteProbe probe;
  CHECK(start_remote_probe(&probe));
  if (probe.child <= 0) {
    reset();
    return;
  }
  std::vector<uint64_t> old;
  old.reserve(100);
  for (int i = 0; i < 100; ++i) {
    uint64_t a = 0;
    CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
    if (a != 0) old.push_back(a);
  }
  CHECK(old.size() == 100);
  bool churn_ok = true;
  for (int i = 0; i < 82 && churn_ok; ++i) {
    before_fork();
    pid_t child = ::fork();
    if (child == 0) {
      idroid::vm::after_fork();
      _exit(0);
    }
    idroid::vm::after_fork();
    int status = 0;
    if (child <= 0 || ::waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      churn_ok = false;
    }
  }
  CHECK(churn_ok);
  uint64_t fresh = 0;
  CHECK(map_anon(&fresh, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  if (churn_ok && fresh != 0 && old.size() == 100) {
    const RemoteProbeResp r =
        query_remote_probe(probe, static_cast<int32_t>(getpid()), old[0],
                           old[0] + kPage, fresh, fresh + kPage);
    CHECK(r.seen2 == 1);
    CHECK(r.count >= 101);
  }
  stop_remote_probe(&probe);
  reset();
}

// Protecting a published page while the process already exceeds the shared
// table capacity must stay incremental (no full rebuild), and releasing a
// slot must heal a previously omitted mapping.
void test_shared_overflow_incremental_heal() {
  using namespace idroid::vm;
  reset();
  RemoteProbe probe;
  CHECK(start_remote_probe(&probe));
  if (probe.child <= 0) {
    reset();
    return;
  }
  constexpr int kPages = 8192;
  std::vector<uint64_t> pages;
  pages.reserve(kPages + 2);
  bool mapped_ok = true;
  for (int i = 0; i < kPages; ++i) {
    uint64_t a = 0;
    if (map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) != 0) {
      mapped_ok = false;
      break;
    }
    pages.push_back(a);
  }
  CHECK(mapped_ok);
  if (!mapped_ok) {
    stop_remote_probe(&probe);
    reset();
    return;
  }
  uint64_t extra = 0;
  CHECK(map_anon(&extra, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(extra != 0);
  CHECK(protect(pages[0], kPage, PROT_READ) == 0);
  if (extra != 0) {
    RemoteProbeResp r =
        query_remote_probe(probe, static_cast<int32_t>(getpid()), pages[0],
                           pages[0] + kPage, extra, extra + kPage);
    CHECK(r.count == kPages);
    CHECK(r.seen1 == 1);
    CHECK((r.prot1 & 3) == 1);
    // Free a slot; the omitted high-address mapping should be healed in.
    release(pages[0], kPage);
    r = query_remote_probe(probe, static_cast<int32_t>(getpid()), extra,
                           extra + kPage, pages[1], pages[1] + kPage);
    CHECK(r.count == kPages);
    CHECK(r.seen1 == 1);
    CHECK(r.seen2 == 1);
  }
  stop_remote_probe(&probe);
  reset();
}

// A child delayed between fork() and after_fork() must publish the mappings
// captured at fork time (A), not mappings the parent added afterwards (B).
void test_shared_fork_snapshot_isolated() {
  using namespace idroid::vm;
  reset();
  uint64_t a = 0x4000000000ull;
  CHECK(map_anon(&a, kPage, 0, 0, PROT_READ | PROT_WRITE) == 0);
  const uint64_t b_addr = 0x4100000000ull;
  const uint64_t c_addr = 0x4200000000ull;
  int to_parent[2] = {-1, -1};
  int to_child[2] = {-1, -1};
  CHECK(::pipe(to_parent) == 0);
  CHECK(::pipe(to_child) == 0);
  before_fork();
  pid_t child = ::fork();
  if (child == 0) {
    ::close(to_parent[0]);
    ::close(to_child[1]);
    char cmd = 0;
    if (::read(to_child[0], &cmd, 1) != 1) _exit(2);
    idroid::vm::after_fork();
    char ok = '1';
    (void)!::write(to_parent[1], &ok, 1);
    if (::read(to_child[0], &cmd, 1) != 1) _exit(3);
    uint64_t c = c_addr;
    if (map_anon(&c, kPage, 0, 0, PROT_READ | PROT_WRITE) != 0) _exit(4);
    (void)!::write(to_parent[1], &c, sizeof(c));
    (void)!::read(to_child[0], &cmd, 1);
    ::close(to_parent[1]);
    ::close(to_child[0]);
    _exit(0);
  }
  idroid::vm::after_fork();
  ::close(to_parent[1]);
  ::close(to_child[0]);
  CHECK(child > 0);
  release(a, kPage);
  uint64_t b = b_addr;
  CHECK(map_anon(&b, kPage, 0, 0, PROT_READ | PROT_WRITE) == 0);
  char go = 1;
  CHECK(::write(to_child[1], &go, 1) == 1);
  char ready = 0;
  CHECK(::read(to_parent[0], &ready, 1) == 1);
  struct ChildCtx {
    uint64_t a;
    uint64_t b;
    uint64_t c;
    int count;
    bool saw_a;
    bool saw_b;
    bool saw_c;
  } ctx{a, b, c_addr, 0, false, false, false};
  guest_maps_for_host_pid(
      child,
      [](void* raw, const GuestMapRecord& rec) -> bool {
        auto* c = static_cast<ChildCtx*>(raw);
        ++c->count;
        if (rec.lo == c->a) c->saw_a = true;
        if (rec.lo == c->b) c->saw_b = true;
        if (rec.lo == c->c) c->saw_c = true;
        return true;
      },
      &ctx);
  CHECK(ctx.count == 1);
  CHECK(ctx.saw_a);
  CHECK(!ctx.saw_b);
  CHECK(!ctx.saw_c);
  CHECK(::write(to_child[1], &go, 1) == 1);
  uint64_t mapped_c = 0;
  CHECK(::read(to_parent[0], &mapped_c, sizeof(mapped_c)) ==
        static_cast<ssize_t>(sizeof(mapped_c)));
  ctx = {a, b, mapped_c, 0, false, false, false};
  guest_maps_for_host_pid(
      child,
      [](void* raw, const GuestMapRecord& rec) -> bool {
        auto* c = static_cast<ChildCtx*>(raw);
        ++c->count;
        if (rec.lo == c->a) c->saw_a = true;
        if (rec.lo == c->b) c->saw_b = true;
        if (rec.lo == c->c) c->saw_c = true;
        return true;
      },
      &ctx);
  CHECK(ctx.count == 2);
  CHECK(ctx.saw_a);
  CHECK(!ctx.saw_b);
  CHECK(ctx.saw_c);
  CHECK(::write(to_child[1], &go, 1) == 1);
  ::close(to_parent[0]);
  ::close(to_child[1]);
  int status = 0;
  CHECK(::waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  reset();
}

void test_map_and_visit_queries() {
  using namespace idroid::vm;
  reset();
  struct Ctx {
    int count = 0;
    uint64_t lo = 0;
    uint64_t hi = 0;
    int prot = 0;
  } ctx;
  auto cb = [](void* raw, const GuestMapRecord& rec) -> bool {
    auto* c = static_cast<Ctx*>(raw);
    ++c->count;
    c->lo = rec.lo;
    c->hi = rec.hi;
    c->prot = rec.prot;
    return true;
  };
  uint64_t a = 0;
  CHECK(map_anon(&a, kPage, 0, 1, PROT_READ | PROT_WRITE) == 0);
  CHECK(guest_visit_maps(a, cb, &ctx));
  CHECK(ctx.count >= 1);
  CHECK(ctx.lo == a);
  CHECK(ctx.hi == a + kPage);
  CHECK((ctx.prot & 3) == 3);
  ctx.count = 0;
  CHECK(guest_maps_for_host_pid(getpid(), cb, &ctx) > 0);
  release(a, kPage);
  reset();
}

}  // namespace

int main() {
  test_constants_and_bounds();
  test_alloc_map_protect_release();
  test_permissions_and_protect();
  test_sentinel_and_cross_range();
  test_batch_rollback();
  test_ro_cache_and_fork_locks();
  test_reclaim_and_share();
  test_write_code_and_managed_hooks();
  test_mark_and_reset_keeping();
  test_remote_snapshot_after_fork();
  test_shared_remap_growth();
  test_do_mmap_mark_protection_sync();
  test_map_and_visit_queries();
  test_page_free_and_signal_safety();
  test_incremental_shared_sync();
  test_shared_table_full_split_visible();
  test_fork_exec_replaces_child_slots();
  test_shared_dead_children_reclaimed();
  test_shared_overflow_incremental_heal();
  test_shared_fork_snapshot_isolated();
  std::printf("k3 memory test: checks=%d failures=%d\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
