// SPDX-License-Identifier: GPL-3.0-or-later
#include "objc_fixture.h"

#ifdef CIDER_TEST_OBJC_WINDOW
#include <sys/mman.h>
#include <unistd.h>
#endif

#ifdef CIDER_TEST_OBJC_SITES
#include "arch/arm64/profile/execution_profile.h"
#include <optional>
#endif

#include <random>
#include <vector>

using namespace cider::unrosetta2;
using namespace cider::unrosetta2::objc_test;

namespace {
constexpr uint64_t selector = 0x192018108;
constexpr uint64_t isa = cls | 0x8100000000000005ULL;
constexpr uint64_t mask = 127;
constexpr uint64_t slot = buckets + index(selector, mask) * 16;

struct Result {
  Cpu cpu;
  RunStop stop;
  uint64_t pc;
  std::string reason;
};

bool same(const Cpu& a, const Cpu& b) {
  return a.x == b.x && a.q == b.q && a.pc == b.pc && a.sp == b.sp &&
         a.tsd == b.tsd && a.tpidr_el0 == b.tpidr_el0 && a.tpidrro_el0 == b.tpidrro_el0 &&
         a.nzcv == b.nzcv && a.fpcr == b.fpcr && a.fpsr == b.fpsr;
}

struct Cases : Machine {
  uint64_t entry;
  std::mt19937_64 random{0x26b131};
  std::vector<Result> results;

  Cases(Site site) : Machine(site), entry(site.entry) {
    page(object);
#ifdef CIDER_TEST_OBJC_WINDOW
    if (std::getenv("CIDER_TEST_FILE_CLASS")) {
      // Before creating the JIT, append a private file page above all
      // existing mappings, as with the writable part of the shared cache.
      assert(guest.mappings.back().end <= cls);
      const int fd = memfd_create("objc-class", MFD_CLOEXEC);
      assert(fd >= 0 && !ftruncate(fd, kPageSize));
      std::array<std::byte, kPageSize> bytes{};
      std::vector<Segment> segments{{cls, kPageSize, rw, bytes, fd, 0, rw}};
      std::string error;
      assert(guest.install(segments, error) && guest.mappings.back().external);
      assert(!close(fd));
    } else
#endif
    {
      page(cls);
    }
    page(buckets);
    auto* target = page(imp);
    for (unsigned n = 0; n < 16; ++n) std::memcpy(target + 4 * n, &svc, 4);
    constexpr uint32_t probes[]{
        0xc85f7eb4, 0xd61f0260,  // ldxr x20,[x21]; br x19
        0xc8167eb4, svc,         // stxr w22,x20,[x21]; svc
        0xd63f0260, svc,         // blr x19; svc
        0xd65f03c0};             // ret
    std::memcpy(target + 0x100, probes, sizeof(probes));
    constexpr uint32_t round[]{0x1e67c020, svc};  // frinti d0,d1
    std::memcpy(target + 0x180, round, sizeof(round));
    constexpr uint32_t replace[]{0xf9000064, 0xd61f0040};  // str x4,[x3]; br x2
    std::memcpy(target + 0x1a0, replace, sizeof(replace));
    protect(imp, rx);
    start();
  }

  void store(uint64_t address, uint64_t word) {
    auto* p = guest.translate(address, 8, Write);
    assert(p);
    put(p, word);
  }

  Cpu prepare(uint64_t sel = selector, uint64_t target = imp, uint64_t bits = mask) {
    store(object, isa);
    store(cls + 16, buckets | (bits << 48));
    const auto at = buckets + index(sel, bits) * 16;
    store(at, target);
    store(at + 8, sel);
    Cpu cpu{};
    for (auto& x : cpu.x) x = random();
    for (auto& q : cpu.q) q = {random(), random()};
    cpu.pc = entry;
    cpu.x[0] = object;
    cpu.x[1] = sel;
    cpu.x[30] = imp + 32;
    cpu.sp = 0x370000000;
    cpu.tpidr_el0 = random();
    cpu.tsd = cpu.tpidrro_el0 = random();
    cpu.nzcv = random() & 0xf0000000;
    cpu.fpcr = random() & 0xc00000;
    cpu.fpsr = random() & 0x800009f;
    return cpu;
  }

  Result run(Cpu cpu, size_t budget, bool expect_store = false) {
    // Check every accessible data page, including bytes outside the probe.
    // Only the synthetic method at imp + 0x1a0 may write a cache word.
    constexpr uint64_t pages[]{object, cls, buckets, buckets + kPageSize};
    std::array<std::array<uint8_t, kPageSize>, std::size(pages)> before;
    for (size_t i = 0; i < std::size(pages); ++i)
      if (auto* p = guest.translate(pages[i], kPageSize, Read))
        std::memcpy(before[i].data(), p, kPageSize);
    if (expect_store) {
      assert(cpu.x[3] == slot || cpu.x[3] == slot + 8 || cpu.x[3] == cls + 16);
      const size_t i = cpu.x[3] == cls + 16 ? 1 : 2;
      put(before[i].data() + (cpu.x[3] - pages[i]), cpu.x[4]);
    }
    const auto r = engine->run(guest, cpu, budget);
    for (size_t i = 0; i < std::size(pages); ++i)
      if (auto* p = guest.translate(pages[i], kPageSize, Read))
        assert(!std::memcmp(before[i].data(), p, kPageSize));
    results.push_back({cpu, r.stop, r.pc, r.error ? r.error : ""});
    return results.back();
  }

  void hits() {
    for (unsigned n = 0; n < 512; ++n) {
      // A tagged IMP must survive in X17 and at the budget boundary.
      // Only the descriptor used to enter the method ignores its tag.
      const auto sel = random() | 1, method = imp + 4 * (n % 16);
      const uint64_t target = method | (n < 256 ? 0 : uint64_t{0xa5} << 56);
      const auto bits = (1ull << (n % 11)) - 1;
      auto cpu = prepare(sel, target, bits);
      if (n & 1) cpu.pc += 8;  // resumed probe
      const size_t prefix = n & 1 ? 0 : 2;
      const size_t budget = (n / 2) % 23;
      const auto r = run(cpu, budget);
      if (prefix && budget) {
        cpu.nzcv = 0x20000000;
        cpu.pc = entry + 8;
      }
      if (budget > prefix) {
        cpu.x[9] = sel;
        cpu.x[10] = buckets;
        cpu.x[11] = bits;
        cpu.x[12] = index(sel, bits);
        cpu.x[13] = buckets + 16 * cpu.x[12] - 16;
        cpu.x[14] = isa;
        cpu.x[15] = cpu.x[16] = cls;
        cpu.x[17] = target;
        cpu.nzcv = 0x60000000;
        cpu.pc = entry + 0x44;
      }
      if (budget > prefix + 15) {
        cpu.x[10] ^= sel ^ cls;
        cpu.pc = target;
      }
      const bool svc_taken = budget > prefix + 18;
      if (svc_taken) cpu.pc = method + 4;
      assert(same(cpu, r.cpu) && cpu.pc == r.pc && r.reason.empty());
      assert(r.stop == (svc_taken ? RunStop::Syscall : RunStop::Budget));
    }
  }

  void fallback() {
    // Nil, tagged, empty and wrap exits must retain guest semantics.
    for (size_t budget = 0; budget <= 32; ++budget) {
      auto cpu = prepare();
      cpu.x[0] = 0;
      run(cpu, budget);
      cpu.x[0] = UINT64_MAX;
      run(cpu, budget);
      cpu.x[0] = object | (1ull << 56);  // top-byte callback
      run(cpu, budget);
      cpu.x[0] = object;
      store(slot + 8, 0);
      if (budget <= 18) run(cpu, budget);  // stop before uncached helper
      store(slot + 8, selector + 1);
      store(slot - 16, imp + 4);
      store(slot - 8, selector);
      const auto collision = run(cpu, budget);
      constexpr uint64_t first = 0x10000;
      static_assert(index(first, mask) == 0);
      cpu = prepare(first);
      store(buckets + 8, first + 1);
      store(buckets + 16 * mask, imp + 8);
      store(buckets + 16 * mask + 8, first);
      const auto wrap = run(cpu, budget);
      if (budget == 32) {
        assert(collision.stop == RunStop::Syscall && collision.pc == imp + 8);
        assert(wrap.stop == RunStop::Syscall && wrap.pc == imp + 12);
      }
    }
    auto cpu = prepare(0);
    assert(run(cpu, 21).stop == RunStop::Syscall);
    cpu = prepare();
    auto next = run(cpu, 17).cpu;
    assert(next.pc == entry + 0x44);
    store(slot, imp + 4);  // partial slice must retain the previously loaded IMP
    assert(run(next, 4).pc == imp + 4);
    assert(run(cpu, 21).pc == imp + 8);
  }

  void probe_chains() {
    // Seven collisions end at index zero. Shift the table to force a
    // transition between two JIT pages inside the same 16 KiB guest page.
    constexpr uint64_t key = 0x10007;
    static_assert(index(key, mask) == 7);
    auto cpu = prepare(key);
    for (const auto table : {buckets, buckets + 3, buckets + 4096 - 64, buckets + 4096 - 61}) {
      store(cls + 16, table | (mask << 48));
      for (unsigned i = 0; i <= 7; ++i) {
        store(table + 16 * i, imp + 4 * i);
        store(table + 16 * i + 8, i ? key + i : key);
      }
      for (size_t budget = 1; budget <= 63; ++budget) {
        const auto r = run(cpu, budget);
        if (budget >= 17 && budget <= 59 && (budget - 17) % 6 == 0) {
          const auto i = 7 - (budget - 17) / 6;
          assert(r.stop == RunStop::Budget && r.pc == entry + (i ? 0x50 : 0x44));
          assert(r.cpu.x[13] == table + 16 * i - 16 && r.cpu.x[9] == key + i);
          assert(r.cpu.x[17] == imp + 4 * i && r.cpu.x[12] == 7);
        }
        if (budget == 63) assert(r.stop == RunStop::Syscall && r.pc == imp + 4);
      }
    }

    // A replacement before the next LDP must be observed. One after
    // that LDP must not affect the saved X17 or cause a second read.
    cpu = prepare();
    store(slot + 8, selector + 1);
    store(slot - 8, selector + 2);
    store(slot - 24, selector);
    const auto paused = run(cpu, 26);
    assert(paused.stop == RunStop::Budget && paused.pc == entry + 0x38);
    store(slot - 32, imp + 12);
    const auto hit = run(cpu, 29);
    assert(hit.stop == RunStop::Budget && hit.pc == entry + 0x44 && hit.cpu.x[17] == imp + 12);
    store(slot - 32, imp + 20);
    assert(run(paused.cpu, 7).pc == imp + 24);
    assert(run(hit.cpu, 4).pc == imp + 16);
    assert(run(cpu, 33).pc == imp + 24);
    store(slot - 24, 0);  // empty after two same-page collisions
    const auto empty = run(cpu, 29);
    assert(empty.pc == entry + 0x50 && !empty.cpu.x[9] && empty.cpu.x[13] == slot - 48);

    // Reach index zero after a retry, with another readable slot below
    // the table. Take the guest wrap path instead of using that decoy.
    constexpr auto table = buckets + 128;
    cpu.x[1] = 0x10001;
    assert(index(cpu.x[1], mask) == 1);
    store(cls + 16, table | (mask << 48));
    store(table + 24, selector + 1);
    store(table + 8, selector + 2);
    store(table - 16, imp);
    store(table - 8, cpu.x[1]);
    store(table + mask * 16, imp + 8);
    store(table + mask * 16 + 8, cpu.x[1]);
    const auto wrapped = run(cpu, 38);
    assert(wrapped.stop == RunStop::Syscall && wrapped.pc == imp + 12);

    // The next bucket is in an inaccessible guest page. The two previous
    // LDPs are visible, but the faulting one must not write back.
    constexpr auto boundary = buckets + kPageSize;
    page(boundary);
    store(cls + 16, (boundary - 16) | (mask << 48));
    cpu.x[1] = 0x10002;
    assert(index(cpu.x[1], mask) == 2);
    store(boundary + 16, imp);
    store(boundary + 24, selector);
    store(boundary, imp + 12);
    store(boundary + 8, selector + 1);
    protect(buckets, 0);
    const auto fault = run(cpu, 27);
    assert(fault.stop == RunStop::Fault && fault.pc == entry + 0x38);
    assert(fault.cpu.x[13] == boundary - 16 && fault.cpu.x[17] == imp + 12 && fault.cpu.x[9] == selector + 1);
    protect(buckets, rw);
    store(boundary - 16, imp + 8);
    store(boundary - 8, cpu.x[1]);
    assert(run(cpu, 33).pc == imp + 12);
    assert(!guest.deallocate(boundary, kPageSize));
  }

  void hot_dispatch() {
    // Keep LR, SEL, receiver and class fixed. FPCR affects the actual IMP
    // result, even when the same address has already been translated.
    constexpr auto method = imp + 0x180;
    auto cpu = prepare(selector, method);
    cpu.q[1][0] = 0x3ff4000000000000ULL;  // 1.25
    cpu.fpsr = 0;
    for (unsigned mode : {0, 1, 2, 3, 1, 0}) {
      cpu.fpcr = mode << 22;
      for (unsigned repeat = 0; repeat < 2; ++repeat) {
        const auto hit = run(cpu, 22);
        assert(hit.stop == RunStop::Syscall && hit.pc == method + 8);
        assert(hit.cpu.q[0][0] == (mode == 1 ? 0x4000000000000000ULL : 0x3ff0000000000000ULL));
        assert(hit.cpu.fpcr == cpu.fpcr && hit.cpu.fpsr == 0);
      }
      // No mapping change or code invalidation when swapping methods.
      store(slot, imp);
      assert(run(cpu, 21).pc == imp + 4);
      store(slot, method);
      const auto paused = run(cpu, 20);
      assert(paused.stop == RunStop::Budget && paused.pc == method && paused.cpu.q == cpu.q);
    }

    // Rewrite the translated IMP itself while retaining its address.
    const auto patch = [&](uint32_t insn) {
      protect(imp, rw);
      auto* p = guest.translate(method, 4, Write);
      assert(p);
      std::memcpy(p, &insn, 4);
      protect(imp, rx);
    };
    patch(svc);
    assert(run(cpu, 22).pc == method + 4);
    patch(0x1e67c020);
    assert(run(cpu, 22).pc == method + 8);
  }

  void probe_inputs() {
    // An unaligned receiver may cross a 4 KiB table boundary. A fault
    // fetching its class must expose the earlier MOVK, never the table.
    auto cpu = prepare();
    cpu.x[0] = object + 4093;
    store(cpu.x[0], isa);
    assert(run(cpu, 21).pc == imp + 4);
    protect(cls, 0);
    const auto fault = run(cpu, 21);
    assert(fault.stop == RunStop::Fault && fault.pc == entry + 0x20);
    assert(fault.cpu.x[10] == (cpu.x[0] | 0x6ae1000000000000ULL));
    assert(fault.cpu.x[14] == isa && fault.cpu.x[15] == cls && fault.cpu.x[16] == cls);
    protect(cls, rw);

    // Exercise all mask bits. The high nibble of a 48-bit table base
    // cannot leak into the shifted index, even on the fault path.
    constexpr uint64_t high = 0xf00000000000ULL;
    for (uint64_t bits : {0x8000u, 0xa55au, 0xffffu}) {
      cpu.x[1] = 0x123456789abcdef0ULL;
      store(cls + 16, high | (bits << 48));
      const auto bad = run(cpu, 21);
      const auto i = index(cpu.x[1], bits);
      assert(bad.stop == RunStop::Fault && bad.pc == entry + 0x38);
      assert(bad.cpu.x[10] == high && bad.cpu.x[11] == bits && bad.cpu.x[12] == i);
      assert(bad.cpu.x[13] == high + 16 * i);
      assert(bad.cpu.x[9] == cpu.x[9] && bad.cpu.x[17] == cpu.x[17]);
    }
  }

  void callers() {
    // Preserve the live exclusive reservation across the lookup. STXR
    // writes back the same value so every data page can still be compared.
    auto cpu = prepare(selector, imp + 0x108);
    cpu.pc = imp + 0x100;
    cpu.x[19] = entry;
    cpu.x[21] = object;
    const auto exclusive = run(cpu, 24);
    assert(exclusive.stop == RunStop::Syscall && exclusive.cpu.x[22] == 0);
    assert(exclusive.cpu.x[20] == isa);
    cpu = prepare(selector, imp + 0x118);
    cpu.pc = imp + 0x110;
    cpu.x[19] = entry;
    for (size_t budget = 1; budget <= 23; ++budget) {
      const auto r = run(cpu, budget);
      assert(r.cpu.x[30] == imp + 0x114);
      if (budget == 23) assert(r.stop == RunStop::Syscall && r.pc == imp + 0x118);
    }
  }

  void faults() {
    auto cpu = prepare();
    assert(run(cpu, 21).stop == RunStop::Syscall);
    for (const auto va : {object, cls, buckets}) {
      protect(va, 0);
      const auto r = run(cpu, 21);
      const auto pc = entry + (va == object ? 8 : va == cls ? 0x20 : 0x38);
      assert(r.stop == RunStop::Fault && r.pc == pc && r.cpu.pc == pc);
      const auto addr = va == object ? object : va == cls ? cls + 16 : slot + 8;
      char message[100];
      std::snprintf(message, sizeof(message), "guest read fault at %#llx (size 8)",
                    static_cast<unsigned long long>(addr));
      assert(r.reason == message);
      protect(va, Read);
      for (int repeat = 0; repeat < 2; ++repeat)
        assert(run(cpu, 21).stop == RunStop::Syscall);
      protect(va, rw);
    }
    // A split pair can fault on either half. No post-index or destination
    // writeback on either fault, including a successful selector read.
    constexpr auto boundary = buckets + kPageSize;
    store(cls + 16, boundary - 8);
    store(boundary - 8, imp);
    auto r = run(cpu, 21);
    assert(r.stop == RunStop::Fault && r.pc == entry + 0x38 && r.cpu.x[13] == boundary - 8);
    assert(r.cpu.x[17] == cpu.x[17] && r.cpu.x[9] == cpu.x[9]);
    page(boundary);
    store(boundary, selector);
    assert(run(cpu, 21).stop == RunStop::Syscall);
    protect(buckets, 0);
    r = run(cpu, 21);
    assert(r.stop == RunStop::Fault && r.pc == entry + 0x38 && r.cpu.x[13] == boundary - 8);
    assert(r.cpu.x[17] == cpu.x[17] && r.cpu.x[9] == cpu.x[9]);
    protect(buckets, rw);

    // Retain the guest branch even for a non-executable IMP.
    cpu = prepare();
    protect(imp, Read);
    assert(run(cpu, 20).pc == imp);
    assert(run(cpu, 21).stop == RunStop::Fault);
    protect(imp, rx);
    assert(run(cpu, 21).stop == RunStop::Syscall);
    assert(!guest.deallocate(buckets, kPageSize));
    assert(run(cpu, 21).stop == RunStop::Fault);
    page(buckets);
    store(slot, imp + 12);
    store(slot + 8, selector);
    assert(run(cpu, 21).pc == imp + 16);
  }

#ifdef CIDER_TEST_OBJC_WINDOW
  void cache_hints() {
    // Two selectors share the same prediction slot. Keep both classes
    // and tables live, then revoke only the previously predicted table.
    constexpr auto second = selector ^ (1ULL << 18);
    constexpr auto other = buckets + kPageSize;
    static_assert(index(selector, 255) == index(second, 255));
    static_assert(index(selector, mask) != 0);
    // Two sends in one JIT run. The first method replaces itself and
    // dispatches again with the same selector and class cache word.
    // A cached IMP would re-enter the first method instead of taking SVC.
    auto cpu = prepare(selector, imp + 0x1a0);
    cpu.fpcr = 0;
    cpu.x[2] = entry;
    cpu.x[3] = slot;
    cpu.x[4] = imp;
    const auto changed = run(cpu, 43, true);
    assert(changed.stop == RunStop::Syscall && changed.pc == imp + 4);
    protect(buckets, 0);
    assert(run(cpu, 20).stop == RunStop::Fault);
    protect(buckets, rw);

    // Same selector, different bucket page before returning to the
    // scheduler. A hash-only hit would read the old, still accessible page.
    store(other, imp + 8);
    store(other + 8, selector);
    store(slot, imp + 0x1a0);
    cpu.x[3] = cls + 16;
    cpu.x[4] = other;
    assert(run(cpu, 43, true).pc == imp + 12);
    store(cls + 16, buckets | (mask << 48));
    protect(other, 0);
    assert(run(cpu, 43, true).stop == RunStop::Fault);
    protect(other, rw);

    // A translation hit must also reload the live selector. The first
    // slot now collides and the previous slot contains the new method.
    store(cls + 16, buckets | (mask << 48));
    store(slot - 16, imp + 12);
    store(slot - 8, selector);
    cpu.x[3] = slot + 8;
    cpu.x[4] = second;
    assert(run(cpu, 49, true).pc == imp + 16);
    cpu = prepare();
    cpu.fpcr = 0;
    store(cls + 64 + 16, other | (mask << 48));
    const auto alternate = other + index(second, mask) * 16;
    store(alternate, imp + 4);
    store(alternate + 8, second);
    for (size_t budget = 1; budget <= 21; ++budget) {
      for (bool changed : {false, true, true}) {
        store(object, changed ? cls + 64 : cls);
        cpu.x[1] = changed ? second : selector;
        const auto result = run(cpu, budget);
        if (budget == 20) assert(result.pc == (changed ? imp + 4 : imp));
      }
    }

    protect(other, 0);
    cpu.x[1] = selector;
    store(object, cls);
    assert(run(cpu, 20).pc == imp);
    // Change only the high mask bits, then only the live method.
    store(cls + 16, buckets);
    store(buckets, imp + 8);
    store(buckets + 8, selector);
    assert(run(cpu, 20).pc == imp + 8);
    store(buckets, imp + 12);
    assert(run(cpu, 20).pc == imp + 12);
    // Change only the base. A stale match would suppress this fault.
    store(cls + 16, other);
    const auto fault = run(cpu, 20);
    assert(fault.stop == RunStop::Fault && fault.pc == entry + 0x38);
    protect(other, rw);
    store(other, imp + 16);
    store(other + 8, selector);
    assert(run(cpu, 20).pc == imp + 16);
  }

  void replace_class() {
    if (!std::getenv("CIDER_TEST_FILE_CLASS")) return;
    const auto cpu = prepare();
    for (int i = 0; i < 2; ++i) assert(run(cpu, 21).pc == imp + 4);
    assert(!guest.deallocate(cls, kPageSize));
    const auto fault = run(cpu, 21);
    assert(fault.stop == RunStop::Fault && fault.pc == entry + 0x20);
    page(cls);
    // Keep the same class VA. A stale bias or cache word would return
    // the original IMP or fault instead of following the new bucket.
    store(cls + 16, buckets);
    store(buckets, imp + 8);
    store(buckets + 8, selector);
    for (int i = 0; i < 2; ++i) assert(run(cpu, 21).pc == imp + 12);
  }
#endif

  void invalidation() {
    const auto cpu = prepare();
    protect(header, rw);
    uint64_t saved;
    std::memcpy(&saved, guest.translate(header + 88, 8, Read), sizeof(saved));
    store(header + 88, 0);  // synthetic identity mismatch
    protect(header, rx);
    assert(run(cpu, 21).stop == RunStop::Syscall);
    protect(header, rw);
    store(header + 88, saved);
    protect(header, rx);
    assert(run(cpu, 21).stop == RunStop::Syscall);
    const auto text = entry - 0x800;
    protect(text, Read);
    assert(run(cpu, 21).stop == RunStop::Fault);
    protect(text, rx);
    assert(run(cpu, 21).stop == RunStop::Syscall);
    // Change just the conditional back edge, leaving the first 80 bytes
    // intact. A cached collision loop must not bypass the new SVC.
    store(slot + 8, selector + 1);
    store(slot - 16, imp + 4);
    store(slot - 8, selector);
    assert(run(cpu, 27).pc == imp + 8);
    protect(text, rw);
    auto* edge = guest.translate(entry + 0x58, 4, Write);
    assert(edge);
    uint32_t saved_edge;
    std::memcpy(&saved_edge, edge, 4);
    std::memcpy(edge, &svc, 4);
    protect(text, rx);
    const auto changed = run(cpu, 27);
    assert(changed.stop == RunStop::Syscall && changed.pc == entry + 0x5c);
    protect(text, rw);
    edge = guest.translate(entry + 0x58, 4, Write);
    assert(edge);
    std::memcpy(edge, &saved_edge, 4);
    protect(text, rx);
    assert(run(cpu, 27).pc == imp + 8);
    store(slot + 8, selector);
    // Change only a successor instruction in our private Guest copy.
    protect(text, rw);
    const uint32_t move = 0xd280054a;  // mov x10,#42
    auto* p = guest.translate(entry + 0x44, 4, Write);
    assert(p);
    std::memcpy(p, &move, 4);
    protect(text, rx);
    auto r = run(cpu, 21);
    assert(r.stop == RunStop::Syscall && r.cpu.x[10] == (42 ^ cls));
  }
};

std::vector<Result> exercise(Site site, const char* mode) {
  assert(!setenv(setting, mode, 1));
  Cases t(site);
  t.hits();
  t.fallback();
  t.probe_chains();
  t.hot_dispatch();
  t.probe_inputs();
  t.callers();
#ifdef CIDER_TEST_OBJC_WINDOW
  t.replace_class();
#endif
  t.faults();
#ifdef CIDER_TEST_OBJC_WINDOW
  t.cache_hints();
#endif
  t.invalidation();
  return std::move(t.results);
}

#ifdef CIDER_TEST_OBJC_SITES
void observe_sites() {
  assert(!setenv(setting, "1", 1));
  assert(!setenv("UNROSETTA2_PROFILE", "objc-sites,objc-cases", 1));
  assert(!setenv("UNROSETTA2_PROFILE_COUNTS", "1", 1));
  profile::Session session("objc-sites", "");
  Cases t(sites[0]);
  auto send = [&](uint64_t lr, uint64_t klass, uint64_t sel, uint64_t method, bool short_slice = false) {
    auto cpu = t.prepare(sel, method);
    cpu.x[30] = lr;
    cpu.fpcr = 0;
    t.store(object, klass);
    t.store(klass + 16, buckets | (mask << 48));
    session.enter(4099);
    auto r = t.run(cpu, short_slice ? 17 : 20);
    session.leave();
    assert(r.stop == RunStop::Budget && r.cpu.x[30] == lr);
    assert(r.cpu.pc == (short_slice ? t.entry + 0x44 : method));
    assert(r.cpu.x[16] == klass && r.cpu.x[9] == sel && r.cpu.x[17] == method);
  };
  constexpr uint64_t a = imp + 32, b = a + (1ULL << 32);
  send(a, cls, selector, imp);
  send(a, cls, selector, imp + 4, true);  // not fused, must not replace the slot
  send(a, cls, selector, imp);
  send(a, cls, selector, imp + 4);        // same key, new implementation
  send(a, cls, selector + 1, imp + 4);
  send(a, cls, selector, imp + 4);
  send(a, cls, selector + 1, imp + 4);
  send(a, cls + 64, selector + 1, imp + 4);
  send(b, cls + 64, selector + 1, imp + 4);
  send(b, cls + 64, selector + 1, imp + 4);
}
#endif
}  // namespace

int main(int argc, char** argv) {
#ifdef CIDER_TEST_OBJC_SITES
  const bool observe = argc == 2 && !std::strcmp(argv[1], "--sites");
  assert(argc == 1 || observe);
  if (observe) observe_sites();
#else
  (void)argv;
  assert(argc == 1);
#endif
  size_t total = 0;
  for (auto site : sites) {
    const auto original = exercise(site, "0");
#ifdef CIDER_TEST_OBJC_SITES
    std::optional<profile::Session> session;
    if (observe) session.emplace("objc-cases", "").enter(4099);
#endif
    const auto candidate = exercise(site, "1");
#ifdef CIDER_TEST_OBJC_SITES
    if (session) session->leave();
#endif
    assert(original.size() == candidate.size());
    for (size_t i = 0; i < original.size(); ++i) {
      const auto& a = original[i];
      const auto& b = candidate[i];
      if (a.stop != b.stop || a.pc != b.pc || a.reason != b.reason || !same(a.cpu, b.cpu)) {
        std::fprintf(stderr, "objc differential failed at %#llx case %zu\n",
                     static_cast<unsigned long long>(site.entry), i);
        return 1;
      }
    }
    total += original.size();
  }
  std::printf("objc first bucket: %zu compared runs across %zu sites\n", total, std::size(sites));
}
