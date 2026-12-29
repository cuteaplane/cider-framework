// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"

using namespace cider::unrosetta2;
using namespace fixture;

int main() {
  Guest g, other;
  ArmLoopRegistry registry, second;
  install(g, registry);
  install(other, second);
  for (auto s : sites) {
    const auto m = registry.match(g, s.pc);
    assert(m.valid && registry.pc(m.slot) == s.pc);
    assert(kRules[m.slot].kind == s.kind && std::string_view(kRules[m.slot].name) == s.rule);
    assert(!registry.match(other, s.pc).valid);
    assert(registry.match(g, s.pc + 4).slot == kRules.size());
    // The last byte of B.HI belongs to the pattern. A stale guard still
    // needs its slot for one-shot resumption, even across RW -> RX.
    const auto last = s.pc + s.cost * 4 - 1;
    for (bool changed : {true, false}) {
      assert(!g.protect(text, kPageSize, Read | Write));
      *g.translate(last, 1, Write) ^= 1;
      assert(!g.protect(text, kPageSize, Read | Execute));
      const auto now = registry.match(g, s.pc);
      assert(now.slot == m.slot && now.valid == !changed);
    }
  }
  auto pc = sites[0].pc;
  assert(!registry.bind(g, text, "wrong") && !registry.match(g, pc).valid);
  assert(!registry.bind(g, text + 4, uuid));
  assert(registry.bind(g, text, uuid));
  assert(!g.protect(text, kPageSize, Read | Write));
  assert(!registry.match(g, pc).valid);
  *g.translate(pc, 1, Write) ^= 1;
  assert(!g.protect(text, kPageSize, Read | Execute));
  assert(!registry.match(g, pc).valid);
  assert(!registry.bind(g, text, uuid));

  assert(!g.deallocate(text, kPageSize));
  install(g, registry);
  auto old = registry;
  assert(!g.deallocate(text, kPageSize));
  assert(!old.match(g, pc).valid);
  install(g, registry);
  assert(!old.match(g, pc).valid);
  assert(registry.match(g, pc).valid);
}
