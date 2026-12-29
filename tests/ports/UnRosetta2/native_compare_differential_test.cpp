// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"
#include "arch/arm64/native_bridge/compare_loop.h"

#include <algorithm>
#include <ctime>
#include <string_view>

using namespace cider::unrosetta2;
using namespace fixture;
using Stop = cider::api::ExecutionStop;
using Cpu = thread::CpuContext;

namespace cider::unrosetta2 {
uint64_t counter_ticks() { std::abort(); }
}

namespace {

constexpr uint64_t page = 0x185550000, entry = page + 0x3170, loop = page + 0x3190;
constexpr uint64_t ret = 0x100000000;
static_assert(page == 0x180000000 + CompareRule::page_offset);

void load_page(Guest& g) {
  std::ifstream file(input("CIDER_NATIVE_ARM_DSC_01"), std::ios::binary);
  auto* code = allocate(g, page, kPageSize);
  assert(file.seekg(0x5150000).read(reinterpret_cast<char*>(code), kPageSize));
  assert(!g.protect(page, kPageSize, Read | Execute));
}

struct Machine {
  Guest guest;
  CompareLoop compare;
  std::unique_ptr<Engine> engine;

  Machine() {
    load_page(guest);
    assert(compare.bind(guest, page, uuid) && compare.pc() == loop);
    constexpr uint32_t svc = 0xd4001001;
    std::memcpy(allocate(guest, ret, kPageSize), &svc, sizeof(svc));
    assert(!guest.protect(ret, kPageSize, Read | Execute));
    for (auto addr : {src, dst}) allocate(guest, addr, capacity);
    engine = create_engine(guest);
    assert(engine);
  }

  // pos == n means equal. Include several unequal lanes in the same
  // vector so both the full CMEQ mask and the first byte matter.
  void fill(unsigned n, unsigned pos, unsigned a, unsigned b) {
    auto* left = guest.translate(src + a, n, Write);
    auto* right = guest.translate(dst + b, n, Write);
    assert(left && right && pos <= n);
    for (unsigned i = 0; i < n; ++i)
      left[i] = right[i] = static_cast<uint8_t>(i * 91 + (i >> 7) + n);
    for (unsigned i = pos; i < n && i < pos + 16; i += 3) right[i] ^= 0xff;
  }

  RunResult run(Cpu& c, uint64_t ticks) { return engine->run(guest, c, ticks); }
};

Cpu initial(unsigned n, unsigned a = 0, unsigned b = 0, bool tagged = false) {
  Cpu c{};
  c.pc = entry;
  c.sp = 0x330000000;
  c.tsd = c.tpidrro_el0 = 0x4567;
  c.tpidr_el0 = 0x1234;
  c.nzcv = 0x90000000;
  c.fpcr = 0x400000;
  c.fpsr = 0x80;
  for (size_t i = 0; i < c.q.size(); ++i) c.q[i] = {i + 1234, 6789 - i};
  for (size_t i = 0; i < c.x.size(); ++i) c.x[i] = UINT64_MAX - i;
  c.x[0] = (src + a) | (tagged ? 0xa100000000000000ULL : 0);
  c.x[1] = (dst + b) | (tagged ? 0xbc00000000000000ULL : 0);
  c.x[2] = n;
  c.x[30] = ret;
  return c;
}

Cpu at_loop(Cpu c) {
  assert(c.x[2] > 16);
  c.pc = loop;
  c.x[2] -= 16;
  c.x[4] = c.x[0] + c.x[2];
  c.x[5] = c.x[1] + c.x[2];
  // Leave noncanonical incoming flags to detect accidental updates on CBZ.
  return c;
}

void decline(const CompareLoop& compare, const Guest& g, Cpu c, Skip skip) {
  const auto before = c;
  const auto result = compare.run(g, c, kInstructionLimit);
  assert(result.status == Status::declined && result.skip == skip);
  assert(!result.bytes && !result.ticks && same(before, c));
}

// Distinct guest address spaces, JIT caches and fault diagnostics.
struct Pair {
  Machine ref, fast;
  unsigned cases = 0, hits = 0, faults = 0, calls = 0;

  void fill(unsigned n, unsigned pos, unsigned a = 0, unsigned b = 0) {
    for (auto* m : {&ref, &fast}) m->fill(n, pos, a, b);
  }

  void memory() const {
    for (auto base : {src, dst}) {
      for (size_t i = 0; i < capacity; i += kPageSize) {
        auto* a = ref.guest.translate(base + i, kPageSize, Read);
        auto* b = fast.guest.translate(base + i, kPageSize, Read);
        assert((!a && !b) || (a && b && !std::memcmp(a, b, kPageSize)));
      }
    }
  }

  // Check the exact replacement endpoint and the caller's uninterrupted
  // quantum separately. Run may finish a basic block past a small budget.
  LoopResult check(Cpu start, uint64_t budget, uint64_t fault_pc = 0) {
    auto a = start, b = start;
    const auto r = fast.compare.run(fast.guest, b, budget);
    assert(r.ticks <= budget);
    if (r.status == Status::completed) {
      assert(r.bytes && r.ticks && r.skip == Skip::none);
      assert(ref.run(a, r.ticks).stop == Stop::Budget && same(a, b));
      ++hits;
    } else {
      assert(r.status == Status::declined && !r.ticks && !r.bytes && same(start, b));
    }
    a = start;
    const auto expected = ref.run(a, budget);
    const auto actual = fast.run(b, budget - r.ticks);
    assert(expected.stop == actual.stop && expected.pc == actual.pc && same(a, b));
    if (fault_pc) {
      if (expected.pc != fault_pc)
        std::fprintf(stderr, "fault expected=%lx actual=%lx %s\n", fault_pc, expected.pc,
                     expected.error ? expected.error : "");
      assert(expected.stop == Stop::Fault && expected.pc == fault_pc);
      assert(expected.error && actual.error && !std::strcmp(expected.error, actual.error));
      ++faults;
    } else {
      assert(expected.stop == (budget == kInstructionLimit ? Stop::Syscall : Stop::Budget));
    }
    memory();
    ++cases;
    return r;
  }

  void positions(unsigned n, unsigned pos, unsigned a, unsigned b) {
    fill(n, pos, a, b);
    const auto start = initial(n, a, b, (pos + n) & 1);
    if (n > 16) {
      const auto r = check(at_loop(start), kInstructionLimit);
      const unsigned main = (n - 1) / 16;
      const bool mismatch = pos / 16 < main;
      const unsigned equal = std::min(pos / 16, main);
      assert(r.bytes == 16 * (equal + mismatch) && r.ticks == 8 * equal + 6 * mismatch);
    }
    // Start at the true ABI entry and stop after the first complete
    // back edge. Short inputs and early exits stay entirely on ARM.
    auto x = start, y = start;
    assert(ref.run(x, kInstructionLimit).stop == Stop::Syscall);
    if (n > 32 && pos >= 16) {
      assert(fast.run(y, 16).stop == Stop::Budget && y.pc == loop);
      const auto r = fast.compare.run(fast.guest, y, kInstructionLimit - 16);
      assert(r.status == Status::completed);
      assert(fast.run(y, kInstructionLimit - 16 - r.ticks).stop == Stop::Syscall);
      ++calls;
    } else {
      decline(fast.compare, fast.guest, y, Skip::site);
      assert(fast.run(y, kInstructionLimit).stop == Stop::Syscall);
    }
    assert(x.pc == ret + 4 && same(x, y));
    const auto& g = ref.guest;
    const int diff = pos == n ? 0 : *g.translate(src + a + pos, 1, Read) -
                                    *g.translate(dst + b + pos, 1, Read);
    assert(x.x[0] == static_cast<uint64_t>(diff));
    memory();
  }
};

void positions_and_budgets(Pair& p) {
  for (unsigned n = 0; n <= 96; ++n)
    for (unsigned pos = 0; pos <= n; ++pos)
      p.positions(n, pos, pos % 16, (n + pos * 7) % 16);
  for (unsigned n : {255, 256, 257, 4095, 4096, 4097, 16383, 16384, 16385, 32769, 65536})
    for (unsigned pos : {0u, 15u, 16u, n / 2, n - 17, n - 16, n - 1, n})
      p.positions(n, pos, capacity - n, std::min<unsigned>(capacity - n, 7));

  for (unsigned n : {17, 32, 33, 127, 128, 129}) {
    for (unsigned pos : {0u, 15u, 16u, n / 2, n - 1, n}) {
      p.fill(n, pos);
      const unsigned main = (n - 1) / 16;
      const unsigned equal = std::min(pos / 16, main);
      for (unsigned t = 0; t <= 8 * equal + 6; ++t) {
        const auto r = p.check(at_loop(initial(n)), t);
        assert((r.status == Status::completed) == (t >= 6));
        const unsigned taken = std::min(t / 8, equal);
        const bool compared = taken < main && t >= taken * 8 + 6;
        assert(r.ticks == 8 * taken + 6 * compared && r.bytes == 16 * (taken + compared));
      }
    }
  }
}

void boundaries(Pair& p) {
  // A second batch must obtain fresh data views even at the same VAs.
  p.fill(257, 257);
  auto saved = at_loop(initial(257)), remapped = saved;
  assert(p.fast.compare.run(p.fast.guest, remapped, 8).ticks == 8);
  assert(p.ref.run(saved, 8).stop == Stop::Budget && same(saved, remapped));
  for (auto* m : {&p.ref, &p.fast}) {
    uint64_t addr;
    assert(!m->guest.map_anonymous_fixed_replace(dst, capacity, Read | Write, &addr));
    assert(addr == dst);
    *m->guest.translate(dst + 16, 1, Write) = *m->guest.translate(src + 16, 1, Read) ^ 0xff;
  }
  assert(p.check(remapped, kInstructionLimit).ticks == 6);

  // CBZ has already retired. The mismatch epilogue must still reload the
  // selected bytes, even if their mapping disappeared between quanta.
  for (unsigned side = 0; side < 2; ++side) {
    p.fill(512, 41);
    auto a = at_loop(initial(512)), b = a;
    const auto r = p.fast.compare.run(p.fast.guest, b, 22);
    assert(r.ticks == 22 && r.bytes == 48 && b.pc == page + 0x31d8);
    assert(p.ref.run(a, 22).stop == Stop::Budget && same(a, b));
    const auto base = side ? dst : src;
    for (auto* m : {&p.ref, &p.fast}) assert(!m->guest.protect(base, capacity, 0));
    assert(p.check(b, kInstructionLimit, page + 0x31ec + side * 4).skip == Skip::site);
    for (auto* m : {&p.ref, &p.fast}) assert(!m->guest.protect(base, capacity, Read | Write));
  }
  for (auto* m : {&p.ref, &p.fast}) {
    for (auto base : {src, dst})
      std::memset(m->guest.translate(base, capacity, Write), 0x5a, capacity);
    assert(!m->guest.protect(src, capacity, Read));
  }
  // True aliases and partial overlaps, with unaligned loads crossing
  // both host and guest pages within one protected, readable mapping.
  for (unsigned shift : {0, 1, 8, 15, 16, 31}) {
    auto c = initial(32768, kPageSize - 15);
    c.x[1] = c.x[0] + shift;
    assert(p.check(at_loop(c), kInstructionLimit).status == Status::completed);
  }
  for (unsigned side = 0; side < 2; ++side) {
    const auto guard = (side ? dst : src) + kPageSize;
    auto before_guard = [&](unsigned n, unsigned valid) {
      auto c = initial(n);
      c.x[side] = guard - valid;
      return at_loop(c);
    };
    // Complete one iteration, then change permissions before resuming.
    auto resumed = before_guard(257, 45);
    auto reference = resumed;
    const auto first = p.fast.compare.run(p.fast.guest, resumed, 8);
    assert(first.ticks == 8 && first.bytes == 16);
    assert(p.ref.run(reference, 8).stop == Stop::Budget && same(reference, resumed));
    for (auto* m : {&p.ref, &p.fast}) assert(!m->guest.protect(guard, kPageSize, 0));
    const auto fault = loop + side * 4;
    assert(p.check(resumed, kInstructionLimit, fault).skip == Skip::mapping);
    for (unsigned valid : {0, 1, 12, 15, 16, 17, 31, 32, 63, 64, 80, 255}) {
      auto c = before_guard(257, valid);
      if (valid & 1) c.x[side] |= 0xa500000000000000ULL;
      assert(p.check(c, kInstructionLimit, fault).skip == Skip::mapping);
    }
    // A main vector ending exactly on the boundary is safe. A fault
    // in the overlapping final vector must come from the original tail.
    for (unsigned n : {17, 33, 49, 257}) {
      const auto r = p.check(before_guard(n, n - 1), kInstructionLimit, page + 0x31b8 + side * 4);
      assert(r.status == Status::completed && r.bytes == n - 1);
      assert(p.check(before_guard(n, n), kInstructionLimit).status == Status::completed);
    }
    // Invalid bytes beyond an earlier mismatch must never raise a fault.
    const auto early = before_guard(257, 32);
    for (auto* m : {&p.ref, &p.fast}) *m->guest.translate(early.x[1], 1, Write) ^= 1;
    assert(p.check(early, kInstructionLimit).skip == Skip::mapping);
    assert(p.check(early, 6).ticks == 6);
    for (auto* m : {&p.ref, &p.fast}) {
      *m->guest.translate(early.x[1], 1, Write) ^= 1;
      assert(!m->guest.protect(guard, kPageSize, Read));
    }
    // A legal split-mapping LDR is still executable by the ARM engine.
    assert(p.check(before_guard(257, 11), kInstructionLimit).skip == Skip::mapping);
  }
}

void invalidation(Pair& p) {
  auto& m = p.fast;
  auto& g = m.guest;
  auto& rule = m.compare;
  const auto c = at_loop(initial(257));
  decline(rule, p.ref.guest, c, Skip::site);
  auto bad = c;
  bad.pc += 4;
  decline(rule, g, bad, Skip::site);
  for (uint64_t n : {uint64_t{0}, UINT64_MAX, uint64_t{1} << 39}) {
    bad = c;
    bad.x[2] = n;
    decline(rule, g, bad, Skip::budget_or_tail);
  }
  bad = c;
  bad.x[1] = UINT64_MAX - 7;
  decline(rule, g, bad, Skip::mapping);
  assert(!rule.bind(g, page, "wrong") && !rule.pc());
  decline(rule, g, c, Skip::site);
  assert(!rule.bind(g, page + 4, uuid) && rule.bind(g, page, uuid));
  const auto old = rule;
  assert(!g.protect(page, kPageSize, Read | Write));
  decline(rule, g, c, Skip::site);
  *g.translate(loop + 31, 1, Write) ^= 1;
  assert(!g.protect(page, kPageSize, Read | Execute));
  decline(rule, g, c, Skip::pattern);
  assert(!rule.bind(g, page, uuid));
  assert(!g.deallocate(page, kPageSize));
  load_page(g);
  decline(old, g, c, Skip::site);
  assert(rule.bind(g, page, uuid));
  uint64_t addr;
  assert(!g.map_anonymous_fixed_replace(dst, capacity, Read | Write, &addr, true));
  decline(rule, g, c, Skip::mapping);
  assert(!g.map_anonymous_fixed_replace(dst, capacity, Read | Execute, &addr));
  decline(rule, g, c, Skip::mapping);
}

uint64_t now() {
  timespec t{};
  assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
  return uint64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
}

// "loop" starts with both CPUs already stopped at the vector loop.
// "entry" charges the candidate an extra Engine::run for the prologue
// and first equal iteration. Neither measures an automatic JIT guard.
void bench(Pair& p) {
  std::puts("Thread CPU ns/call, median of 9 alternating pairs, equal when pos == n");
  std::puts("start      n    pos       ARM   compare     saved");
  for (bool abi : {false, true}) {
    for (unsigned n : {64, 128, 256, 512, 1024, 4096, 16384, 32768}) {
      for (unsigned pos : {abi ? 16u : 0u, n / 2, n}) {
        p.fill(n, pos);
        const auto start = abi ? initial(n) : at_loop(initial(n));
        auto call = [&](bool candidate) {
          auto& m = candidate ? p.fast : p.ref;
          auto c = start;
          auto ticks = kInstructionLimit;
          if (candidate) {
            if (abi) {
              assert(m.run(c, 16).stop == Stop::Budget && c.pc == loop);
              ticks -= 16;
            }
            const auto r = m.compare.run(m.guest, c, ticks);
            assert(r.status == Status::completed && r.ticks <= ticks);
            ticks -= r.ticks;
          }
          assert(m.run(c, ticks).stop == Stop::Syscall && c.pc == ret + 4);
          return c;
        };
        const auto reference = call(false);
        assert(same(reference, call(true)));
        const unsigned repeats = std::clamp(1024u * 1024 / (pos + 1), 128u, 4096u);
        double times[3][9]{};
        for (int round = 0; round < 9; ++round) {
          for (int i = 0; i < 2; ++i) {
            const int candidate = (round + i) % 2;
            const auto begin = now();
            for (unsigned j = 0; j < repeats; ++j) call(candidate);
            times[candidate][round] = double(now() - begin) / repeats;
            assert(same(reference, call(candidate)));
          }
          times[2][round] = times[0][round] - times[1][round];
        }
        p.memory();
        for (auto& row : times) std::sort(row, row + 9);
        std::printf("%-5s %6u %6u %9.1f %9.1f %+9.1f\n", abi ? "entry" : "loop", n, pos,
                    times[0][4], times[1][4], times[2][4]);
      }
    }
  }
}

}  // namespace

int main(int argc, char** argv) {
  Pair p;
  if (argc == 2 && std::string_view(argv[1]) == "--bench") {
    bench(p);
    return 0;
  }
  assert(argc == 1);
  positions_and_budgets(p);
  boundaries(p);
  invalidation(p);
  std::printf("%u loop cases, %u hits, %u faults, %u accelerated ABI calls\n",
              p.cases, p.hits, p.faults, p.calls);
}
