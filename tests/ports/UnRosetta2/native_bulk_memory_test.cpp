// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/native_bridge/native_bridge.h"
#include "arch/arm64/exec/backend.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>

using namespace cider::unrosetta2;

// The differential arena below has adjacent readable halves. Put the source
// above the destination here and guard both ends of both buffers so even
// overreads that leave no trace in the result are observable at page edges.
static unsigned guarded_edges(native::NativeBridge& bridge) {
  Guest g;
  constexpr uint64_t p = kPageSize, base = 0x220000000;
  constexpr uint64_t dst = base + p, src = base + 3 * p;
  uint64_t addr;
  assert(!g.map_anonymous(base, 5 * p, Read | Write, true, &addr));
  for (auto guard : {base, base + 2 * p, base + 4 * p})
    assert(!g.protect(guard, p, 0));
  auto* input = g.translate(src, p, Write);
  auto* output = g.translate(dst, p, Write);
  assert(input && output);
  for (size_t i = 0; i < p; ++i) input[i] = uint8_t(i ^ (i >> 8));
  assert(!g.protect(src, p, Read));
  unsigned cases = 0;
  std::vector<uint8_t> expected(p);
  for (size_t n : {1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 79, 80, 81, 127, 128,
                   129, 4095, 4096, 4097, int(p) - 1, int(p)}) {
    for (size_t edge = 0; edge < 4; ++edge) {
      const size_t s = edge & 1 ? p - n : 0;
      const size_t d = edge & 2 ? p - n : 0;
      std::memset(output, 0x5a, p);
      std::memset(expected.data(), 0x5a, p);
      auto r = bridge.move(g, dst + d, src + s, n);
      assert(r.status == native::Status::completed && r.value == dst + d);
      std::memcpy(expected.data() + d, input + s, n);
      assert(!std::memcmp(output, expected.data(), p));
      r = bridge.fill(g, dst + d, -2, n);
      assert(r.status == native::Status::completed && r.value == dst + d);
      std::memset(expected.data() + d, -2, n);
      assert(!std::memcmp(output, expected.data(), p));
      cases += 2;
    }
  }
  return cases;
}

int main(int argc, char** argv) {
  const char* path = argc > 1 ? argv[1] : std::getenv("CIDER_NATIVE_INTEL_DSC");
  if (!path || !*path) return 77;
  std::string error;
  native::NativeBridge bridge(native::IntelImage::load(path, error));
  if (!bridge.ready()) {
    std::fprintf(stderr, "bridge initialization failed: %s\n", error.c_str());
    return 1;
  }
  Guest g;
  constexpr uint64_t base = 0x210000000, half = 4 * kPageSize, tag = 0xcd00000000000000;
  constexpr uint64_t dst = base + half;
  uint64_t addr;
  assert(!g.map_anonymous(base, half * 2, Read | Write, true, &addr));
  auto* ram = g.translate(base, half * 2, Write);
  assert(ram);
  std::mt19937 rng(27);
  std::vector<uint8_t> expected(half * 2);
  for (auto& b : expected) b = rng();
  std::memcpy(ram, expected.data(), expected.size());
  assert(!g.protect(base, half, Read));

  unsigned cases = guarded_edges(bridge);
  unsigned empty = 0;
  auto check = [&](size_t n, size_t s, size_t d) {
    const auto out = tag | (dst + d);
    auto r = bridge.move(g, out, tag | (base + s), n);
    assert(r.status == native::Status::completed && r.value == out);
    std::memmove(expected.data() + half + d, expected.data() + s, n);
    assert(!std::memcmp(ram, expected.data(), expected.size()));
    const int byte = int(rng() % 2048) - 1024;
    r = bridge.fill(g, out, byte, n);
    assert(r.status == native::Status::completed && r.value == out);
    std::memset(expected.data() + half + d, byte, n);
    assert(!std::memcmp(ram, expected.data(), expected.size()));
    cases += 2;
    if (!n) empty += 2;
  };
  for (size_t n = 0; n <= 512; ++n) {
    check(n, 0, 0);
    check(n, 1, 15);
    check(n, half - n, half - n);
  }
  for (size_t n = 1024; n <= half; n *= 2) {
    check(n, 0, 0);
    check(n - 1, half - n + 1, 1);
    if (n < half) check(n + 1, 3, half - n - 1);
  }
  for (int i = 0; i < 2048; ++i) {
    const size_t n = rng() % (half + 1);
    const size_t s = rng() % (half + 1 - n);
    const size_t d = rng() % (half + 1 - n);
    check(n, s, d);
  }

  for (auto r : {bridge.move(g, dst, dst + 1, 512), bridge.move(g, dst + 1, dst, 512),
                 bridge.move(g, dst, tag | dst, 1), bridge.move(g, dst, dst - 1, 2),
                 bridge.move(g, dst, base - 1, 1), bridge.fill(g, base, 0, 1),
                 bridge.fill(g, dst + half - 1, 0, 2), bridge.fill(g, dst, 0, UINT64_MAX)})
    assert(r.status == native::Status::declined);
  assert(!std::memcmp(ram, expected.data(), expected.size()));
  std::printf("%u differential cases passed (%u Intel calls, %u zero-length)\n",
              cases, cases - empty, empty);
}
