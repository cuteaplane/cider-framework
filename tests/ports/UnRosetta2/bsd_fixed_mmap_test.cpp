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
int main() {
  run();
  fail_stop();
  protection_contract();
  std::puts("PASS BSD anonymous fixed mmap: errno, observer rollback, old bytes/epochs, local replacement, failed restoration fail-stop; mprotect lowVA/coverage/max/errno/rollback");
}
