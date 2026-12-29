// SPDX-License-Identifier: GPL-3.0-or-later
#include "objc_fixture.h"

#include <algorithm>
#include <ctime>
#include <random>

using namespace cider::unrosetta2;
using namespace cider::unrosetta2::objc_test;

namespace {
constexpr uint64_t sequence = imp + kPageSize;
constexpr uint64_t selector = 0x192018100;
constexpr size_t batch = 1024 * 256;

uint64_t thread_ns() {
  timespec t{};
  assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
  return t.tv_sec * 1'000'000'000ULL + t.tv_nsec;
}

struct Workload {
  unsigned selectors, targets, collisions;
  unsigned tables = 1;

  uint64_t key(unsigned i) const {
    if (selectors == 1) return selector + (collisions > 2 ? 8 : 0);
    return selector + i * (collisions ? 8 : 1);
  }

  unsigned misses(unsigned i) const {
    // Mixed runs use distinct eight-slot groups. One key in four collides.
    return selectors == 1 || i % 4 == 0 ? collisions : 0;
  }
};

struct Bench : Machine {
  Cpu cpu{};
  size_t ticks;
  const char* mode;

  Bench(Workload w, const char* enable) : Machine(sites[0]), mode(enable) {
    auto* objects = page(object);
    auto* classes = page(cls);
    auto* table = page(buckets);
    auto* methods = page(imp);
    auto* stream = page(sequence);
    assert(w.selectors && w.selectors <= 128 && w.targets && w.targets <= w.selectors);
    assert(!w.collisions || w.selectors == 1 || (w.selectors == 16 && w.collisions <= 2));
    constexpr size_t table_bytes = 128 * 16;
    assert(w.tables && w.tables <= kPageSize / table_bytes);
    for (unsigned i = 0; i < 128; ++i) {
      put(objects + 64 * i, cls + 64 * i);
      put(classes + 64 * i + 16, (buckets + (i % w.tables) * table_bytes) | (127ULL << 48));
    }
    for (unsigned i = 0; i < w.selectors; ++i) {
      const auto sel = w.key(i);
      auto* slot = table + 16 * index(sel, 127);
      for (unsigned j = 0; j < w.misses(i); ++j) {
        assert(slot > table);
        put(slot + 8, sel + j + 1);
        slot -= 16;
      }
      put(slot, imp + 32 * (i % w.targets));
      put(slot + 8, sel);
    }
    // Vary the class cache address independently of the selector and IMP.
    for (unsigned i = 1; i < w.tables; ++i)
      std::memcpy(table + i * table_bytes, table, table_bytes);
    std::mt19937_64 rng(0x26b131);
    size_t misses = 0;
    for (unsigned i = 0; i < 1024; ++i) {
      const unsigned key = rng() % w.selectors;
      put(stream + i * 8, w.key(key));
      misses += w.misses(key);
      put(stream + 8192 + i * 8, object + 64 * (rng() % 128));
    }
    // Synthetic guest IMP. The fixed receiver case uses just BR X2.
    constexpr uint32_t loop[]{
        0x91000484, 0x8a060084,  // add x4,x4,#1; and x4,x4,x6
        0xf8647861, 0xf86478a0,  // ldr x1,[x3,x4,lsl #3]; ldr x0,[x5,x4,lsl #3]
        0xd61f0040};              // br x2
    const unsigned body = w.selectors == 1 ? 1 : std::size(loop);
    for (unsigned i = 0; i < w.targets; ++i)
      std::memcpy(methods + 32 * i, loop + std::size(loop) - body, body * 4);
    protect(imp, rx);
    cpu.pc = cpu.x[2] = sites[0].entry;
    cpu.x[0] = object;
    // The IMP advances X4 before loading a selector. Start at stream[0]
    // so even the first batch has exactly the charged collision count.
    std::memcpy(&cpu.x[1], stream, sizeof(cpu.x[1]));
    cpu.x[3] = sequence;
    cpu.x[5] = sequence + 8192;
    cpu.x[6] = 1023;
    static_assert(batch % 1024 == 0);
    ticks = batch * (20 + body) + (batch / 1024) * 6 * misses;
    assert(!setenv(setting, mode, 1));
    start();
    sample();  // compile and link before timing
  }

  double sample() {
    assert(!setenv(setting, mode, 1));
    const auto begin = thread_ns();
    const auto r = engine->run(guest, cpu, ticks);
    const auto elapsed = thread_ns() - begin;
    assert(r.stop == RunStop::Budget && cpu.pc == sites[0].entry && !cpu.x[4]);
    return static_cast<double>(elapsed) / batch;
  }
};

void measure(Workload w) {
  constexpr size_t half = 10;
  std::array<double, 2 * half> off{}, on{}, ratios{};
  for (size_t swap = 0; swap < 2; ++swap) {
    Bench a(w, swap ? "1" : "0"), b(w, swap ? "0" : "1");
    for (size_t j = 0; j < half; ++j) {
      const size_t i = swap * half + j;
      auto& ref = swap ? b : a;
      auto& opt = swap ? a : b;
      if (j % 2 == 0) off[i] = ref.sample();
      on[i] = opt.sample();
      if (j % 2) off[i] = ref.sample();
      ratios[i] = on[i] / off[i];
    }
  }
  const auto median = [](auto values) {
    std::sort(values.begin(), values.end());
    return (values[half - 1] + values[half]) * 0.5;
  };
  const char* kind = w.tables > 1 ? "poly  " : !w.collisions ? "first " : w.selectors > 1 ? "mixed " :
                     w.collisions == 1 ? "second" : "chain ";
  std::printf("%s sel=%3u imp=%2u off=%.3f on=%.3f ns/send paired=%.3f collisions=%u tables=%u\n",
              kind, w.selectors, w.targets,
              median(off), median(on), median(ratios), w.collisions, w.tables);
}
}  // namespace

int main() {
  for (Workload w : {Workload{1, 1, 0}, {16, 1, 0}, {16, 4, 0},
                     {16, 16, 0}, {128, 64, 0}, {1, 1, 1}, {1, 1, 8}, {16, 4, 2},
                     {16, 4, 0, 2}, {16, 4, 0, 8}})
    measure(w);
}
