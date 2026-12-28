// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/native_bridge/native_bridge.h"
#include "arch/arm64/native_bridge/native_memory.h"
#include "arch/arm64/native_bridge/replacement_registry.h"
#include "arch/arm64/threads/thread_scheduler.h"
#include "upstream/machine/platform_clock.h"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>

using namespace cider::unrosetta2;

namespace cider::unrosetta2 {
uint64_t counter_ticks() {
  return upstream::platform_clock::guest_ticks(upstream::platform_clock::arm64_provider);
}
}  // namespace cider::unrosetta2

namespace {

constexpr uint64_t text = 0x185554000, caller = 0x100000000;
// Own AArch64 caller. Keep the original arguments in callee-saved registers
// so the real ARM leaf can clobber x0..x18 on each iteration.
constexpr uint32_t loop[]{
    0xaa1503e0, 0xaa1603e1, 0xaa1703e2,  // mov x0,x21 ; mov x1,x22 ; mov x2,x23
    0xd63f0260,                          // blr x19
    0xf1000694, 0x54ffff61,              // subs x20,x20,#1 ; b.ne caller
    0xd4001001,                          // svc #0x80
};
constexpr uint64_t stop = caller + sizeof(loop) - 4;
constexpr int batch = 32;
enum Path { arm_single, arm_loop, intel_leaf, checked_libc, raw_libc, paths };
constexpr uint64_t src = 0x210000000, dst = src + 4 * kPageSize;
constexpr size_t capacity = 4 * kPageSize;

uint8_t* allocate(Guest& g, uint64_t va, size_t size) {
  uint64_t out;
  assert(!g.map_anonymous(va, size, Read | Write, true, &out) && out == va);
  auto* p = g.translate(va, size, Write);
  assert(p);
  return p;
}

// Benchmark-only fixture for ARM 26B131. Load the one original, digest-pinned
// platform page from .01 as guest data. The return stub is our own svc #0x80.
bool install_arm(Guest& g, const char* path) {
  static_assert(kPageSize == 16384);
  auto* code = allocate(g, text, kPageSize);
  std::ifstream file(path, std::ios::binary);
  const native::Leaf fixture{"libsystem_platform", 0, kPageSize,
      "bb3e86ce39ee8d9fc586d188bb493172861d607db6d2ffc02eac132341f98b7c"};
  if (!file.seekg(0x5154000).read(reinterpret_cast<char*>(code), kPageSize) ||
      !native::verify_pages(fixture, {code, kPageSize})) return false;
  std::memcpy(allocate(g, caller, kPageSize), loop, sizeof(loop));
  return !g.protect(text, kPageSize, Read | Execute) &&
         !g.protect(caller, kPageSize, Read | Execute);
}

uint64_t cpu_ns() {
  timespec t;
  assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
  return uint64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
}

}  // namespace

int main(int argc, char** argv) {
  auto* intel = argc > 1 ? argv[1] : std::getenv("CIDER_NATIVE_INTEL_DSC");
  auto* arm = argc > 2 ? argv[2] : std::getenv("CIDER_NATIVE_ARM_DSC_01");
  if (!intel || !*intel || !arm || !*arm) return 77;
  std::string error;
  native::NativeBridge bridge(native::IntelImage::load(intel, error));
  if (!bridge.ready()) {
    std::fprintf(stderr, "Intel initialization failed: %s\n", error.c_str());
    return 1;
  }
  Guest g;
  if (!install_arm(g, arm)) {
    std::fprintf(stderr, "expected ARM64e 26B131 .01 subcache\n");
    return 1;
  }
  auto* input = allocate(g, src, capacity);
  auto* output = allocate(g, dst, capacity);
  for (size_t i = 0; i < capacity; ++i) input[i] = uint8_t(i * 13 + 7);
  auto engine = create_engine(g);
  assert(engine);
  std::printf("thread CPU ns/call, median of 7; Dynarmic runs 1 or %d calls per SVC. "
              "Intel includes guest checks + A1, checked libc uses the same guest checks. "
              "Neither includes a JIT hook.\n", batch);
  std::puts("operation   bytes   ARM single   ARM loop     Intel   checked libc   raw libc");
  for (int mode = 0; mode < 3; ++mode) {
    const bool fill = mode == 2;
    if (mode == 1) assert(!g.protect(src, capacity, Read));
    for (size_t n : {64, 1024, 4096, 8192, 16384, 65536}) {
      auto call = [&](int path) {
        if (path == arm_single || path == arm_loop) {
          thread::CpuContext ctx{};
          ctx.x[19] = text + (fill ? 0x1a90 : 0x1d60);
          ctx.pc = path == arm_loop ? caller : ctx.x[19];
          ctx.x[20] = path == arm_loop ? batch : 0;
          ctx.x[21] = ctx.x[0] = dst;
          ctx.x[22] = ctx.x[1] = fill ? 33 : src;
          ctx.x[23] = ctx.x[2] = n;
          ctx.x[30] = stop;
          ctx.sp = dst + capacity;
          auto result = engine->run(g, ctx, kInstructionLimit);
          assert(result.stop == cider::api::ExecutionStop::Syscall &&
                 ctx.pc == stop + 4 && ctx.x[0] == dst && ctx.x[20] == 0);
        } else if (path == intel_leaf) {
          auto r = fill ? bridge.fill(g, dst, 33, n) : bridge.move(g, dst, src, n);
          assert(r.status == native::Status::completed && r.value == dst);
        } else if (path == checked_libc) {
          auto out = native::borrow(g, dst, n, Write);
          assert(out.host);
          if (fill) {
            std::memset(out.host, 33, n);
          } else {
            auto in = native::borrow(g, src, n, Read);
            assert(in.host && !out.overlaps(in));
            std::memmove(out.host, in.host, n);
          }
          asm volatile("" ::: "memory");
        } else {
          if (fill) std::memset(output, 33, n);
          else std::memmove(output, input, n);
          asm volatile("" ::: "memory");  // Keep every libc write observable.
        }
      };
      double timings[paths][7]{};
      const int repeats = int(std::min<size_t>(2048, 16 * 1024 * 1024 / n));
      assert(repeats % batch == 0);
      for (int path = 0; path < paths; ++path) call(path);
      for (int round = 0; round < 7; ++round) {
        for (int i = 0; i < paths; ++i) {
          const int path = (round + i) % paths;
          const int runs = path == arm_loop ? repeats / batch : repeats;
          std::memset(output, 0, capacity);
          auto start = cpu_ns();
          for (int j = 0; j < runs; ++j) call(path);
          timings[path][round] = double(cpu_ns() - start) / repeats;
          for (size_t k = 0; k < capacity; ++k)
            assert(output[k] == (k >= n ? 0 : fill ? 33 : input[k]));
        }
      }
      for (auto& values : timings) std::sort(values, values + 7);
      std::printf("%-10s %6zu %12.1f %10.1f %9.1f %14.1f %10.1f\n",
                  fill ? "fill" : mode ? "move-RO" : "move-RW", n,
                  timings[arm_single][3], timings[arm_loop][3], timings[intel_leaf][3],
                  timings[checked_libc][3], timings[raw_libc][3]);
    }
  }
}
