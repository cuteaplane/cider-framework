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
  unsigned selectors, targets;
  bool collision;
};

struct Bench : Machine {
  Cpu cpu{};
  unsigned cycles;
  const char* mode;

  Bench(Workload w, const char* enable) : Machine(sites[0]), mode(enable) {
    auto* objects = page(object);
    auto* classes = page(cls);
    auto* table = page(buckets);
    auto* methods = page(imp);
    auto* stream = page(sequence);
    assert(w.selectors && w.selectors <= 128 && w.targets && w.targets <= w.selectors);
    assert(!w.collision || w.selectors == 1);
    for (unsigned i = 0; i < 128; ++i) {
      put(objects + 64 * i, cls + 64 * i);
      put(classes + 64 * i + 16, buckets | (127ULL << 48));
    }
    for (unsigned i = 0; i < w.selectors; ++i) {
      const auto sel = selector + i;
      auto* slot = table + 16 * index(sel, 127);
      if (w.collision) {
        assert(slot > table);
        put(slot + 8, sel + 1);
        slot -= 16;
      }
      put(slot, imp + 32 * (i % w.targets));
      put(slot + 8, sel);
    }
    std::mt19937_64 rng(0x26b131);
    for (unsigned i = 0; i < 1024; ++i) {
      put(stream + i * 8, selector + rng() % w.selectors);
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
    cpu.x[1] = selector;
    cpu.x[3] = sequence;
    cpu.x[5] = sequence + 8192;
    cpu.x[6] = 1023;
    cycles = (w.collision ? 26 : 20) + body;
    assert(!setenv(setting, mode, 1));
    start();
    sample();  // compile and link before timing
  }

  double sample() {
    assert(!setenv(setting, mode, 1));
    const auto begin = thread_ns();
    const auto r = engine->run(guest, cpu, batch * cycles);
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
  std::printf("%s sel=%3u imp=%2u off=%.3f on=%.3f ns/send paired=%.3f\n",
              w.collision ? "second" : "first ", w.selectors, w.targets,
              median(off), median(on), median(ratios));
}
}  // namespace

int main() {
  for (Workload w : {Workload{1, 1, false}, {16, 1, false}, {16, 4, false},
                     {16, 16, false}, {128, 64, false}, {1, 1, true}})
    measure(w);
}
