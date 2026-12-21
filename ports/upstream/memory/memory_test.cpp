// SPDX-License-Identifier: GPL-3.0-or-later
//
// K3 standalone tests for the upstream idroid::vm adapter backed by the A4
// sparse GuestMemory ledger. Covers host sentinel pages, read/write/exec
// permissions, cross-range refusal, atomic rollback, ro-cache dirty tracking,
// fork locks, reclaim rings, and shared remap.

#include "vm.h"

#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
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
  std::printf("k3 memory test: checks=%d failures=%d\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
