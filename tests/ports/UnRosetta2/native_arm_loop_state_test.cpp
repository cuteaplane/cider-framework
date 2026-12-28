// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"

using namespace cider::unrosetta2;
using namespace fixture;

int main() {
  uint8_t data[128]{};
  for (unsigned i = 0; i < sizeof(data); ++i) data[i] = i;
  for (auto s : sites) {
    const unsigned stride = s.kind == LoopKind::move ? 32 : 64;
    assert(!plan_batch(s.kind, UINT64_MAX, UINT64_MAX).bytes);
    for (unsigned count = 0; count <= 513; ++count) {
      for (unsigned budget = 0; budget < 108; ++budget) {
        unsigned n = 0;
        while ((n + 1) * stride < count && (n + 1) * s.cost <= budget) ++n;
        auto b = plan_batch(s.kind, count, budget);
        assert(b.bytes == n * stride && b.ticks == n * s.cost);
        if (!n) continue;
        auto actual = context(s, data, count), expected = actual;
        expected.x[2] -= n * stride;
        expected.x[3] += n * stride;
        expected.nzcv = 0x20000000;
        if (stride == 32) {
          expected.x[1] += n * stride;
          std::memcpy(expected.q[0].data(), data, 16);
          std::memcpy(expected.q[1].data(), data + 16, 16);
        }
        commit_batch(actual, b, stride == 32 ? data : nullptr);
        assert(same(actual, expected));
      }
    }
  }
}
