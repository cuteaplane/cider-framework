// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"

using namespace cider::unrosetta2;
using namespace fixture;

int main() {
  Guest g, other;
  ArmLoopRegistry registry, second;
  install(g, registry);
  install(other, second);
  LoopKind kind;
  for (auto s : sites) {
    assert(registry.match(g, s.pc, kind) && kind == s.kind);
    assert(!registry.match(other, s.pc, kind));
    assert(!registry.match(g, s.pc + 4, kind));
  }
  auto pc = sites[0].pc;
  assert(!registry.bind(g, text, "wrong") && !registry.match(g, pc, kind));
  assert(!registry.bind(g, text + 4, uuid));
  assert(registry.bind(g, text, uuid));
  assert(!g.protect(text, kPageSize, Read | Write));
  assert(!registry.match(g, pc, kind));
  *g.translate(pc, 1, Write) ^= 1;
  assert(!g.protect(text, kPageSize, Read | Execute));
  assert(!registry.match(g, pc, kind));
  assert(!registry.bind(g, text, uuid));

  assert(!g.deallocate(text, kPageSize));
  install(g, registry);
  auto old = registry;
  assert(!g.deallocate(text, kPageSize));
  assert(!old.match(g, pc, kind));
  install(g, registry);
  assert(!old.match(g, pc, kind));
  assert(registry.match(g, pc, kind));
}
