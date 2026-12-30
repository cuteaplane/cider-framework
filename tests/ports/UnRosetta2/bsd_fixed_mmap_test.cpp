// SPDX-License-Identifier: GPL-3.0-or-later
// Anonymous MAP_FIXED through the real BSD adapter and translated VM.
// Only anonymous synthetic memory and a deterministic observer are involved;
// no CPU backend, Apple material, host filesystem or guest execution.
#include "arch/arm64/vm/bsd_memory.h"
#include "darwin.h"
#include "gen/trap_names.inc"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <map>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace r = cider::unrosetta2;
namespace d = idroid::darwin;
namespace s = cider::unrosetta2::bsd_memory;
using idroid::gen::B_mmap;
using idroid::gen::B_mprotect;
constexpr uint64_t P = r::kPageSize;
constexpr uint64_t Base = 0x1'1000'0000ULL;
constexpr uint32_t Fixed = d::MAP_ANON_ | d::MAP_PRIVATE_ | d::MAP_FIXED_;

// Record the backing/protection/identity of every observed synthetic page.
// A failed observer operation is atomic. A single injected failure leaves
// subsequent restoration operations available to the VM's rollback path.
struct Observer final : r::MemoryObserver {
  struct Page {
    uint8_t* host;
    uint32_t prot;
    uint64_t epoch;
    bool operator==(const Page&) const = default;
  };
  std::map<uint64_t, Page> pages;
  unsigned fail_maps = 0;
  bool fail_unmap = false;
  unsigned rejected_map = 0, rejected_unmap = 0;
  unsigned reject_protect_after = 0, rejected_protect = 0;

  bool map(const r::Mapping& m) override {
    if (fail_maps) { --fail_maps; ++rejected_map; return false; }
    assert(m.host && m.begin < m.end && (m.begin % P) == 0 && (m.end % P) == 0);
    for (uint64_t a = m.begin; a < m.end; a += P)
      assert(!pages.contains(a));
    for (uint64_t a = m.begin; a < m.end; a += P)
      pages.emplace(a, Page{m.host + (a - m.begin), m.protection, m.epoch});
    return true;
  }
  bool protect(uint64_t addr, uint64_t size, uint32_t prot) override {
    if (reject_protect_after && --reject_protect_after == 0) {
      ++rejected_protect;
      return false;
    }
    for (uint64_t a = addr; a < addr + size; a += P) assert(pages.contains(a));
    for (uint64_t a = addr; a < addr + size; a += P) pages.at(a).prot = prot;
    return true;
  }
  bool unmap(uint64_t addr, uint64_t size) override {
    if (fail_unmap) { fail_unmap = false; ++rejected_unmap; return false; }
    for (uint64_t a = addr; a < addr + size; a += P) assert(pages.contains(a));
    for (uint64_t a = addr; a < addr + size; a += P) pages.erase(a);
    return true;
  }
};

s::Result mmap(r::Guest& g, uint64_t addr, uint64_t len, uint32_t prot,
               uint32_t flags = Fixed, uint64_t fd = UINT64_MAX, uint64_t off = 0) {
  const uint64_t args[6] = {addr, len, prot, flags, fd, off};
  return s::dispatch(g, B_mmap, args);
}
s::Result protect(r::Guest& g, uint64_t addr, uint64_t len, uint32_t prot) {
  const uint64_t args[3] = {addr, len, prot};
  return s::dispatch(g, B_mprotect, args);
}
void errno_is(s::Result result, int expected) {
  assert(result.err == expected && result.v0 == 0);
}
void unchanged(const r::Guest& g, const std::vector<r::Mapping>& prior,
               const Observer& observer, const std::map<uint64_t, Observer::Page>& pages,
               uint64_t epoch) {
  assert(g.mappings.size() == prior.size() && observer.pages == pages);
  for (size_t i = 0; i < prior.size(); ++i) {
    const auto& old = prior[i]; const auto& now = g.mappings[i];
    assert(old.begin == now.begin && old.end == now.end && old.host == now.host &&
           old.protection == now.protection && old.maximum == now.maximum && old.epoch == now.epoch);
  }
  for (unsigned i = 0; i < 3; ++i) {
    const uint64_t addr = Base + i*P;
    auto* bytes = g.translate(addr, P, r::Read);
    assert(bytes);
    for (size_t j = 0; j < P; ++j) assert(bytes[j] == 0x31 + i);
    assert(g.wait_identity(addr, P, r::Read) == epoch);
  }
}
void run() {
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  uint64_t addr = 0;
  // Seed one anonymous backing spanning an interior replacement and both
  // neighbors. Keep one neighbor readonly to catch protection drift.
  assert(guest.map_anonymous(Base, 3*P, r::Read | r::Write, true, &addr) == 0 && addr == Base);
  for (unsigned i = 0; i < 3; ++i) std::memset(guest.translate(Base+i*P, P, r::Write), 0x31+i, P);
  assert(guest.protect(Base+2*P, P, r::Read) == 0);
  const auto prior = guest.mappings;
  const auto prior_pages = observer.pages;
  const uint64_t epoch = guest.wait_identity(Base, P, r::Read);
  assert(epoch);
  const uint64_t middle = Base + P;

  // Preserve the historical guest-facing errno checks and their precedence.
  errno_is(mmap(guest, middle, 0, r::Read), d::EINVAL_);
  errno_is(mmap(guest, middle, P, 8), d::EINVAL_);
  errno_is(mmap(guest, middle+1, P, r::Read), d::EINVAL_);
  errno_is(mmap(guest, middle, P, r::Read, Fixed, 3), d::ENODEV_);
  errno_is(mmap(guest, middle, UINT64_MAX, r::Read), d::ENOMEM_);
  errno_is(mmap(guest, UINT64_MAX & ~(P-1), P, r::Read), d::ENOMEM_);
  unchanged(guest, prior, observer, prior_pages, epoch);

  // Failing to unmap or install a replacement must never destroy the old
  // mapping, bytes, protection or waiter identity. Verify metadata as well.
  observer.fail_unmap = true;
  errno_is(mmap(guest, middle, P, r::Read), d::ENOMEM_);
  assert(observer.rejected_unmap == 1);
  unchanged(guest, prior, observer, prior_pages, epoch);
  observer.fail_maps = 1;
  errno_is(mmap(guest, middle, P, r::Read), d::ENOMEM_);
  assert(observer.rejected_map == 1);
  unchanged(guest, prior, observer, prior_pages, epoch);

  // The nonzero anonymous offset is ignored and length is still rounded up.
  const auto ok = mmap(guest, middle, P-1, r::Read, Fixed, UINT64_MAX, 99);
  assert(!ok.err && ok.v0 == middle);
  const uint64_t new_epoch = guest.wait_identity(middle, P, r::Read);
  assert(new_epoch && new_epoch != epoch);
  assert(guest.wait_identity(Base, P, r::Read | r::Write) == epoch);
  assert(guest.wait_identity(Base+2*P, P, r::Read) == epoch);
  assert(!guest.wait_identity(middle, 1, r::Write) && !guest.wait_identity(Base+2*P, 1, r::Write));
  auto* zero = guest.translate(middle, P, r::Read);
  assert(zero);
  for (size_t i = 0; i < P; ++i) {
    assert(zero[i] == 0);
    assert(guest.translate(Base, P, r::Read)[i] == 0x31);
    assert(guest.translate(Base+2*P, P, r::Read)[i] == 0x33);
  }
  assert(observer.pages.at(Base) == prior_pages.at(Base));
  assert(observer.pages.at(Base+2*P) == prior_pages.at(Base+2*P));
  assert(observer.pages.at(middle).epoch == new_epoch && observer.pages.at(middle).prot == r::Read);
  // An ordinary nonfixed anonymous mapping continues to choose a free range.
  const auto other = mmap(guest, middle, P, r::Read|r::Write, d::MAP_ANON_|d::MAP_PRIVATE_);
  assert(!other.err && other.v0 != middle && guest.wait_identity(other.v0, P, r::Read));

  // libsystem uses tagged anonymous memory for e.g. color profile data.
  constexpr uint32_t anon = d::MAP_PRIVATE_ | d::MAP_ANON_ | 0x40000u;
  for (uint32_t tag : {0u, 0x33000000u, 0x68000000u, 0xff000000u, 0x2u, 0x81000006u}) {
    const auto tagged = mmap(guest, 0, P, r::Read | r::Write, anon, tag);
    assert(!tagged.err && tagged.v0);
    auto* data = guest.translate(tagged.v0, P, r::Read | r::Write);
    assert(data && data[0] == 0 && data[P-1] == 0);
    data[0] = 1;
  }
  errno_is(mmap(guest, 0, P, r::Read, anon, 0x68000003u), d::ENODEV_);
  errno_is(mmap(guest, 0, P, r::Read, anon, 0x10000u), d::EINVAL_);  // no ARM superpages
  errno_is(mmap(guest, 0, P, r::Read, d::MAP_ANON_ | 0x40000u), d::EINVAL_);
}

void shared_anonymous() {
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  constexpr uint32_t rw = r::Read | r::Write;
  constexpr uint32_t shared = d::MAP_ANON_ | d::MAP_SHARED_ | 0x40000u;
  constexpr uint32_t accelerate = 0x4b000002u;  // VM_MAKE_TAG(VM_MEMORY_ACCELERATE) | PURGABLE
  constexpr uint64_t len = 0x20000;
  observer.fail_maps = 1;
  errno_is(mmap(guest, 0, len, rw, shared, accelerate), d::ENOMEM_);
  assert(guest.memory_consistent() && guest.mappings.empty() && observer.pages.empty());
  const auto source = mmap(guest, 0, len, rw, shared, accelerate);
  assert(!source.err && source.v0);
  auto* bytes = guest.translate(source.v0, len, rw);
  assert(bytes && !bytes[0] && !bytes[len - 1]);
  bytes[0] = 1;
  bytes[len - 1] = 2;
  const uint64_t release[] = {source.v0, len, 7};
  errno_is(s::dispatch(guest, idroid::gen::B_madvise, release), 0);
  assert(bytes[0] == 1 && bytes[len - 1] == 2);
  const uint64_t middle = source.v0 + P;
  auto remap_page = [&](bool copy) {
    uint64_t dest = 0;
    int cur = 0, max = 0;
    assert(!guest.remap(&dest, P, 0, 1 /*ANYWHERE*/, middle, copy, &cur, &max));
    assert(dest && cur == rw);
    return dest;
  };
  // A no-copy remap must alias the requested page, not the start of the
  // object. A copying remap takes a private snapshot instead.
  bytes[P] = 3;
  const uint64_t mirror = remap_page(false);
  auto* alias = guest.translate(mirror, P, rw);
  auto* snapshot = guest.translate(remap_page(true), P, rw);
  assert(alias && snapshot && alias[0] == 3 && snapshot[0] == 3);
  alias[0] = 4;
  assert(bytes[P] == 4 && bytes[0] == 1 && snapshot[0] == 3);
  errno_is(protect(guest, middle, P, r::Read), 0);
  assert(!guest.translate(middle, 1, r::Write));
  alias[0] = 5;
  assert(*guest.translate(middle, 1, r::Read) == 5);

  // Failed publication preserves both views. Successful MAP_FIXED with
  // fd=-1 detaches just this page without invalidating the old alias.
  const auto before = observer.pages;
  observer.fail_maps = 1;
  errno_is(mmap(guest, middle, P, rw, shared | d::MAP_FIXED_), d::ENOMEM_);
  assert(guest.memory_consistent() && observer.pages == before);
  assert(*guest.translate(middle, 1, r::Read) == 5 && alias[0] == 5);
  const auto replacement = mmap(guest, middle, P, rw, shared | d::MAP_FIXED_);
  assert(!replacement.err && replacement.v0 == middle);
  auto* fresh = guest.translate(middle, P, rw);
  assert(fresh && !fresh[0]);
  const uint64_t new_mirror = remap_page(false);
  fresh[0] = 6;
  assert(*guest.translate(new_mirror, 1, r::Read) == 6);
  assert(alias[0] == 5 && *guest.translate(source.v0 + len - 1, 1, r::Read) == 2);
  // A no-copy remap of a private page must propagate writes in both
  // directions, including writes through an old pointer after relocation.
  const auto priv = mmap(guest, middle, P, rw, Fixed);
  assert(!priv.err && priv.v0 == middle);
  const uint64_t private_alias = remap_page(false);
  *guest.translate(middle, 1, rw) = 7;
  assert(*guest.translate(private_alias, 1, r::Read) == 7);
  *guest.translate(private_alias, 1, rw) = 8;
  assert(*guest.translate(middle, 1, r::Read) == 8);
  assert(*guest.translate(new_mirror, 1, r::Read) == 6);
  assert(!guest.deallocate(source.v0, len));
  assert(*guest.translate(mirror, 1, rw) == 5 && snapshot[0] == 3);
}

void private_views() {
  constexpr uint32_t rw = r::Read | r::Write;
  constexpr uint64_t dst = Base + 7 * P, middle = Base + P;
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  assert(!mmap(guest, Base, 3 * P, rw).err);
  assert(!mmap(guest, Base + 5 * P, P, rw).err);
  for (unsigned i = 0; i < 3; ++i)
    std::memset(guest.translate(Base + i*P, P, rw), 0x31 + i, P);
  const auto prior = guest.mappings;
  const auto before = observer.pages;
  const auto epoch = prior.front().epoch;
  auto addr = dst;
  int cur = 0, max = 0;
  observer.fail_maps = 1;
  assert(guest.remap(&addr, P - 7, 0, 0, middle + 7, false, &cur, &max));
  unchanged(guest, prior, observer, before, epoch);
  assert(addr == dst && !cur && !max && guest.memory_consistent());
  assert(!guest.remap(&addr, P - 7, 0, 0, middle + 7, false, &cur, &max));
  assert(addr == dst + 7 && cur == rw && observer.pages.at(Base + 5*P) == before.at(Base + 5*P));
  assert(guest.wait_identity(middle, 1, rw) == epoch && guest.wait_identity(dst, 1, rw) != epoch);
  assert(guest.translate(middle, 1, rw) == observer.pages.at(middle).host);
  auto third = dst + 2 * P;
  assert(!guest.remap(&third, P, 0, 0, dst, false, &cur, &max));
  assert(!guest.protect(middle, P, r::Read));
  assert(!guest.translate(middle, 1, r::Write));
  *guest.translate(addr, 1, rw) = 42;
  assert(*guest.translate(middle + 7, 1, r::Read) == 42);
  assert(*guest.translate(third + 7, 1, r::Read) == 42);
  const auto child = fork();
  assert(child >= 0);
  if (!child) {
    *guest.translate(addr, 1, rw) = 99;
    _exit(*guest.translate(third + 7, 1, r::Read) == 99 ? 0 : 1);
  }
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
  assert(!guest.deallocate(middle, P) && !guest.deallocate(dst, P));
  assert(*guest.translate(third + 7, 1, rw) == 42);
  assert(*guest.translate(Base, 1, rw) == 0x31 && *guest.translate(Base + 2*P, 1, rw) == 0x33);
}

void overlapping_views() {
  constexpr uint32_t rw = r::Read | r::Write;
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  assert(!mmap(guest, Base, 4 * P, rw).err);
  for (unsigned i = 0; i < 4; ++i) *guest.translate(Base + i*P, 1, rw) = 10 + i;
  assert(!guest.protect(Base + P, P, r::Read));
  uint64_t dst = Base + P;
  int cur = 0, max = 0;
  assert(!guest.remap(&dst, 3 * P, 0, 0x4000, Base, false, &cur, &max));
  assert(cur == rw && *guest.translate(dst, 1, rw) == 10);
  assert(!guest.translate(dst + P, 1, r::Write));
  assert(*guest.translate(dst + P, 1, r::Read) == 11);
  assert(*guest.translate(dst + 2 * P, 1, rw) == 12);
  *guest.translate(dst, 1, rw) = 9;
  assert(*guest.translate(Base, 1, rw) == 9);
  assert(!guest.deallocate(Base, 4 * P) && observer.pages.empty());
}

void fail_stop() {
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  uint64_t addr = 0;
  assert(guest.map_anonymous(Base, P, r::Read | r::Write, true, &addr) == 0);
  assert(guest.memory_consistent());
  const auto prior = guest.mappings;
  assert(prior.size() == 1 && prior[0].epoch);
  // Fail both publishing the new backing and restoring the previous observer
  // registration. The BSD errno is still historical ENOMEM, but the VM must
  // mark itself unusable so the runtime cannot resume a desynchronized guest.
  observer.fail_maps = 2;
  errno_is(mmap(guest, Base, P, r::Read), d::ENOMEM_);
  assert(observer.rejected_map == 2 && !guest.memory_consistent());
  assert(guest.mappings.size() == prior.size() && guest.mappings[0].host == prior[0].host &&
         guest.mappings[0].epoch == prior[0].epoch && guest.mappings[0].protection == prior[0].protection);
  assert(!guest.translate(Base, 1, r::Read));
  assert(!guest.wait_identity(Base, 1, r::Read));
  errno_is(mmap(guest, Base, P, r::Read), d::ENOMEM_);
  errno_is(protect(guest, Base, P, r::Read), d::EINVAL_);
  errno_is(protect(guest, Base, 0, r::Read), d::EINVAL_);
  assert(!guest.memory_consistent());
}

void protection_contract() {
  constexpr uint64_t Low = 0x400000;
  Observer observer;
  r::Guest guest;
  // Legitimate low image segments are already owned by Guest::install, not
  // obtained by changing the anonymous reservation floor. A hole follows
  // a restricted page; two independent RW backings follow the hole.
  const std::array<std::byte, 1> a{std::byte{0x41}}, b{std::byte{0x42}}, c{std::byte{0x43}};
  std::vector<r::Segment> segments{
      {Low, P, r::Read, a, -1, 0, r::Read},
      {Low+2*P, P, r::Read|r::Write, b, -1, 0, r::Read|r::Write},
      {Low+3*P, P, r::Read|r::Write, c, -1, 0, r::Read|r::Write}};
  std::string error;
  assert(guest.install(segments, error));
  for (const auto& item : guest.mappings) assert(observer.map(item));
  guest.observer = &observer;
  const auto before = guest.mappings;
  const auto pages = observer.pages;
  auto preserved = [&] {
    assert(guest.memory_consistent() && guest.mappings.size() == before.size());
    assert(observer.pages == pages);
    for (size_t i = 0; i < before.size(); ++i) {
      const auto& old = before[i]; const auto& now = guest.mappings[i];
      assert(old.begin==now.begin && old.end==now.end && old.host==now.host && old.protection==now.protection &&
             old.maximum==now.maximum && old.epoch==now.epoch);
      const auto* byte = guest.translate(now.begin, 1, r::Read);
      assert(byte && *byte == 0x41+i);
    }
  };
  errno_is(protect(guest, UINT64_MAX, 0, r::Read), 0);
  errno_is(protect(guest, UINT64_MAX, 0, 8), d::EINVAL_);
  errno_is(protect(guest, UINT64_MAX-1, 4, r::Read), d::EINVAL_);
  errno_is(protect(guest, Low, UINT64_MAX-Low, r::Read), d::EINVAL_);
  errno_is(protect(guest, 1ULL<<39, P, r::Read), d::EINVAL_);
  // Coverage precedes max-protection: a hole wins even if an earlier page
  // forbids the requested access. An actually mapped restricted page alone
  // returns EACCES. Neither failure updates the observer/permissions.
  errno_is(protect(guest, Low, 3*P, r::Write), d::EINVAL_);
  errno_is(protect(guest, Low, P, r::Write), d::EACCES_);
  errno_is(protect(guest, Low+P, P, r::Read), d::EINVAL_);
  errno_is(protect(guest, Low+2*P, 2*P, r::Execute), d::EACCES_);
  // Low image protection is legal, but fixed anonymous allocation below the
  // existing floor remains refused without replacing that image.
  errno_is(mmap(guest, Low, P, r::Read), d::ENOMEM_);
  preserved();
  observer.reject_protect_after = 2;
  errno_is(protect(guest, Low+2*P, 2*P, r::Read), d::EINVAL_);
  assert(observer.rejected_protect == 1);
  preserved();
  // Unaligned input rounds to its contained page, preserving neighboring
  // access, backing identity and bytes. Both pages can then be restored.
  const auto first_epoch=guest.wait_identity(Low+2*P, P, r::Read);
  const auto neighbor_epoch=guest.wait_identity(Low+3*P, P, r::Read);
  errno_is(protect(guest, Low+2*P+7, P-16, r::Read), 0);
  assert(!guest.translate(Low+2*P, 1, r::Write));
  assert(guest.translate(Low+3*P, 1, r::Write));
  assert(guest.wait_identity(Low+2*P, P, r::Read) == first_epoch);
  assert(guest.wait_identity(Low+3*P, P, r::Read) == neighbor_epoch);
  errno_is(protect(guest, Low+2*P, 2*P, r::Read|r::Write), 0);
  preserved();
}
void residency_ranges() {
  r::Guest guest;
  constexpr uint32_t rw = r::Read | r::Write;
  constexpr uint64_t Vec = Base + 300*P;
  const auto query = [&](uint64_t start, uint64_t len, uint64_t out = Vec) {
    const uint64_t args[] = {start, len, out};
    return s::dispatch(guest, idroid::gen::B_mincore, args);
  };
  assert(mmap(guest, Base, 2*P, rw).v0 == Base);
  assert(mmap(guest, Base+3*P, P, rw).v0 == Base+3*P);
  assert(mmap(guest, Vec, P, rw).v0 == Vec);
  auto* bytes = guest.translate(Base, 2*P, rw);
  auto* out = guest.translate(Vec, P, rw);
  assert(bytes && out);
  std::memset(out, 9, P);
  bytes[P-1] = 1;
  assert(!::madvise(bytes+P, P, MADV_DONTNEED));
  *guest.translate(Base+3*P, 1, rw) = 1;
  assert(!guest.protect(Base+3*P, P, 0));
  // SQLite queries an unaligned eight-byte range before using a tokenizer.
  // A single resident constituent counts even at the end of a guest page.
  errno_is(query(Base+8, 8), 0);
  assert(out[0] == 1 && out[1] == 9);
  errno_is(query(Base+P-1, 2*P+2), 0);
  assert(out[0] == 1 && out[1] == 0 && out[2] == 0x80 && out[3] == 1 && out[4] == 9);
  // A hole may span several output batches. Do not consult unrelated host VAs.
  errno_is(query(0xffffff8000000000ULL, 257*P), 0);
  for (size_t i = 0; i < 257; ++i) assert(out[i] == 0x80);
  assert(out[257] == 9);
  errno_is(query(UINT64_MAX, 0, 0), 0);
  errno_is(query(UINT64_MAX, 8), d::EINVAL_);
  errno_is(query(UINT64_MAX-1, 1), d::EINVAL_);
  errno_is(query(Base, 8, 0), d::EFAULT_);
  assert(!guest.protect(Vec, P, r::Read));
  errno_is(query(Base+2*P, 8), d::EFAULT_);
}

void advice_ranges() {
  Observer observer;
  r::Guest guest;
  guest.observer = &observer;
  constexpr uint32_t rw = r::Read | r::Write;
  const auto advise = [&](uint64_t addr, uint64_t size, uint64_t advice) {
    const uint64_t args[] = {addr, size, advice};
    return s::dispatch(guest, idroid::gen::B_madvise, args);
  };
  const long host_page = sysconf(_SC_PAGESIZE);
  assert(host_page > 0 && P % host_page == 0);
  std::vector<unsigned char> residency(P / host_page);
  const auto resident = [&](uint8_t* bytes, bool expected) {
    assert(::mincore(bytes, P, residency.data()) == 0);
    for (auto page : residency) assert(bool(page & 1) == expected);
  };
  uint64_t addr = 0;
  assert(!guest.map_anonymous(Base, 3*P, rw, true, &addr));
  assert(mmap(guest, Base+3*P, P, rw).v0 == Base+3*P);
  auto* bytes = guest.translate(Base, 3*P, rw);
  auto* fixed = guest.translate(Base+3*P, P, rw);
  assert(bytes && fixed);
  const auto before = observer.pages;
  for (unsigned advice : {5, 7}) {
    std::memset(bytes, 0x45, 3*P);
    std::memset(fixed, 0x46, P);
    resident(bytes+P, true);
    errno_is(advise(Base+1, 3*P-2, advice), 0);
    // Check before reading: memset alone would leave all host pages resident.
    resident(bytes+P, false);
    for (size_t i = 0; i < P; ++i)
      assert(bytes[i] == 0x45 && !bytes[P+i] && bytes[2*P+i] == 0x45);
    errno_is(advise(Base+2*P, 2*P, advice), 0);
    resident(bytes+2*P, false);
    resident(fixed, false);
    fixed[0] = 21;
    errno_is(advise(Base+3*P, P, 8), 0);
    assert(fixed[0] == 21 && guest.translate(Base+3*P, P, rw) == fixed);
    assert(observer.pages == before && guest.wait_identity(Base, P, rw) == before.at(Base).epoch);
  }
  errno_is(advise(UINT64_MAX, 2, 7), d::EINVAL_);
  errno_is(advise(Base, 0, 5), 0);
  std::memset(bytes, 0x57, 3*P);
  assert(!guest.protect(Base+P, P, r::Read));
  assert(!guest.protect(Base+2*P, P, rw | r::Execute));
  errno_is(advise(Base+P, 2*P, 7), 0);
  assert(bytes[P] == 0x57 && bytes[2*P] == 0x57);
  errno_is(advise(Base+P-1, 2, 11), d::EPERM_);
  resident(bytes, false);
  assert(!bytes[0] && !bytes[P-1] && bytes[P] == 0x57);
  fixed[0] = 55;
  errno_is(advise(Base+3*P, P+1, 11), d::EINVAL_);
  assert(!fixed[0]);

  // Mach allocations come through a different entry point from BSD mmap.
  assert(!guest.allocate(Base+3*P, P, 0, 1 /*ANYWHERE*/, rw));
  std::memcpy(&addr, fixed, sizeof(addr));
  auto* allocated = guest.translate(addr, P, rw);
  assert(allocated);
  std::memset(allocated, 0x61, P);
  errno_is(advise(addr, P, 7), 0);
  resident(allocated, false);
  errno_is(advise(addr, P, 8), 0);
  allocated[0] = 42;
  assert(*guest.translate(addr, 1, rw) == 42);

  // Both no-copy views and private snapshots can have anonymous host VMAs.
  int cur = 0, max = 0;
  uint64_t alias = Base+5*P, copy = Base+6*P;
  bytes[0] = 31;
  assert(!guest.remap(&copy, P, 0, 0, Base, true, &cur, &max));
  assert(!guest.remap(&alias, P, 0, 0, Base, false, &cur, &max));
  errno_is(advise(Base, P, 5), 0);
  errno_is(advise(alias, 2*P, 7), 0);
  assert(*guest.translate(Base, 1, rw) == 31 && *guest.translate(copy, 1, rw) == 31);
  errno_is(advise(alias, P, 11), 0);
  assert(!*guest.translate(Base, 1, rw) && *guest.translate(copy, 1, rw) == 31);
}

void sync_ranges() {
  r::Guest guest;
  const auto sync = [&](uint64_t addr, uint64_t size, uint32_t flags) {
    const uint64_t args[] = {addr, size, flags};
    return s::dispatch(guest, idroid::gen::B_msync, args);
  };
  assert(mmap(guest, Base, 2*P, r::Read | r::Write).v0 == Base);
  assert(mmap(guest, Base+2*P, P, r::Read).v0 == Base+2*P);
  errno_is(sync(Base+P, P+1, 0x10), 0);
  errno_is(sync(Base, P, 1), 0);
  errno_is(sync(Base, P, 0x11), d::EINVAL_);
  errno_is(sync(Base, 0, 0), d::EINVAL_);
  errno_is(sync(Base+1, 1, 0), d::EINVAL_);
  errno_is(sync(Base, UINT64_MAX, 0), d::EINVAL_);
  errno_is(sync(UINT64_MAX-(P-1), P, 0), d::EINVAL_);
  errno_is(sync(Base, 3*P+1, 0), d::ENOMEM_);
  assert(!guest.deallocate(Base+P, P));
  errno_is(sync(Base, 3*P, 0x10), d::ENOMEM_);
  errno_is(sync(Base+2*P, 1, 0x10), 0);
}

// Check first-fit placement against a page-by-page reference. A candidate
// can cross the cache reservation, then collide again after mask alignment.
static void anywhere_placement() {
  r::Guest guest;
  constexpr uint32_t rw = r::Read | r::Write;
  constexpr uint64_t limit = cider::arch::arm64::kGuestAddressLimit;
  constexpr uint64_t start = 0x2'0000'0000ULL;
  constexpr uint64_t slot = Base;
  uint64_t addr = 0;
  assert(!guest.map_anonymous(slot, P, rw, true, &addr));
  guest.cache_base = start + 33 * P;
  guest.cache_size = 12 * P;
  std::array<bool, 96> occupied{};
  for (size_t i = 0; i < occupied.size(); ++i) {
    const bool in_cache = i >= 33 && i < 45;
    const bool mapped = i < 31 || i == 36 || i == 44 || i == 45 || i == 48 || i % 7 == 1;
    occupied[i] = in_cache || mapped;
    if (mapped) assert(!guest.map_anonymous(start + i * P, P, rw, true, &addr));
  }
  auto* ptr = guest.translate(slot, sizeof(addr), rw);
  assert(ptr);
  for (uint64_t align : {1, 2, 4, 8}) {
    for (uint64_t pages : {1, 2, 3, 6}) {
      for (uint64_t first : {0, 7, 30, 31, 32, 35, 44, 47, 60, 95}) {
        uint64_t wanted = first;
        for (;; ++wanted) {
          if (wanted % align) continue;
          bool free = true;
          for (uint64_t i = wanted; i < wanted + pages && i < occupied.size(); ++i)
            if (occupied[i]) free = false;
          if (free) break;
        }
        const uint64_t hint = first ? start + first * P - 1 : 0;
        std::memcpy(ptr, &hint, sizeof(hint));
        assert(!guest.allocate(slot, pages * P, align * P - 1, 1, rw));
        std::memcpy(&addr, ptr, sizeof(addr));
        assert(addr == start + wanted * P);
        assert(!guest.deallocate(addr, pages * P));
      }
    }
  }
  assert(!guest.map_anonymous(limit - P, P, rw, true, &addr));
  assert(guest.map_anonymous(limit - 2 * P, 2 * P, rw, false, &addr) == -1);
  assert(!guest.map_anonymous(limit - 2 * P, P, rw, false, &addr));
  assert(addr == limit - 2 * P);
}

int main() {
  anywhere_placement();
  run();
  shared_anonymous();
  private_views();
  overlapping_views();
  fail_stop();
  protection_contract();
  residency_ranges();
  advice_ranges();
  sync_ranges();
  std::puts("PASS BSD anonymous mmap: tags, shared aliases, private copies, fixed replacement, observer rollback, fail-stop; mprotect lowVA/coverage/max/errno/rollback");
}
