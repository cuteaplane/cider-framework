// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"

#include <algorithm>
#include <ctime>

using namespace cider::unrosetta2;
using namespace fixture;

namespace cider::unrosetta2 {
uint64_t counter_ticks() { std::abort(); }
}

static uint64_t now() {
  timespec t{};
  assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
  return uint64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
}

int main() {
  Guest g;
  ArmLoopRegistry registry;
  install(g, registry);
  NativeBridge bridge(image(LoopPath::intel));
  auto* in = allocate(g, src, capacity);
  auto* out = allocate(g, dst, capacity);
  for (size_t i = 0; i < capacity; ++i) in[i] = uint8_t(i ^ (i >> 8));
  auto engine = create_engine(g);
  std::puts("Thread CPU ns/batch, median of 7; stopped context to stopped context, no JIT hook");
  std::puts("loop    bytes    Dynarmic      Intel       libc");
  for (int mode = 0; mode < 3; ++mode) {
    if (mode == 1) assert(!g.protect(src, capacity, Read));
    const bool fill = mode == 2;
    for (unsigned n : {1024, 2048, 4096, 8192, 16384, 32768}) {
      auto site = sites[(fill ? 2 : 0) + (n < (fill ? 32768u : 16384u))];
      const unsigned budget = n / (fill ? 64 : 32) * site.cost;
      const auto initial = context(site, in, n + 1);
      auto call = [&](int path) {
        auto c = initial;
        if (!path) {
          auto r = engine->run(g, c, budget);
          assert(r.stop == cider::api::ExecutionStop::Budget);
        } else {
          const LoopPolicy force{path == 1 ? LoopPath::intel : LoopPath::libc, 0, 0, 0};
          auto r = bridge.run_loop(registry, g, c, budget, force);
          assert(r.status == Status::completed && r.ticks == budget && r.bytes == n);
        }
        assert(c.pc == initial.pc && c.x[2] == 1 && c.x[3] == dst + 64 + n);
        return c;
      };
      const int repeats = std::min(2048u, 8 * 1024 * 1024 / n);
      double times[3][7]{};
      std::memset(out, 0, capacity);
      auto expected = call(0);
      const std::vector<uint8_t> bytes(out, out + capacity);
      for (int round = 0; round < 7; ++round) {
        for (int i = 0; i < 3; ++i) {
          int path = (i + round) % 3;
          std::memset(out, 0, capacity);
          assert(same(expected, call(path)));
          const auto start = now();
          for (int j = 0; j < repeats; ++j) call(path);
          times[path][round] = double(now() - start) / repeats;
          assert(!std::memcmp(out, bytes.data(), capacity));
        }
      }
      for (auto& row : times) std::sort(row, row + 7);
      std::printf("%-6s %6u %11.1f %10.1f %10.1f\n", fill ? "fill" : mode ? "RO" : "RW",
                  n, times[0][3], times[1][3], times[2][3]);
    }
  }
}
