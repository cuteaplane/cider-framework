// SPDX-License-Identifier: GPL-3.0-or-later
#include "hybrid_cpu.h"

#include <cassert>

namespace {
cpu_set_t mask(const char* cpus) {
  cpu_set_t set{};
  int count = 0;
  idroid::cpu_topo::parse_cpu_list(cpus, &set, &count);
  return set;
}
}  // namespace

int main() {
  using cider::upstream::boot::hybrid_masks;
  using cider::upstream::boot::intel_p_core_programs;
  assert(!intel_p_core_programs(nullptr));
  assert(!intel_p_core_programs("0"));
  assert(!intel_p_core_programs("ipc,other"));
  assert(std::strcmp(intel_p_core_programs("1"), "WindowServer") == 0);
  assert(std::strcmp(intel_p_core_programs("ipc"), "WindowServer,launchservicesd") == 0);
  auto info = idroid::cpu_topo::classify(16, nullptr, 0);
  assert(hybrid_masks(info, mask("0-5"), mask("6-13"), mask("14-15")));
  assert(info.heterogeneous && info.p_cpus == 6 && info.e_cpus == 10);
  assert(CPU_ISSET(5, &info.p_mask) && !CPU_ISSET(6, &info.p_mask));
  assert(CPU_ISSET(6, &info.e_mask) && CPU_ISSET(15, &info.e_mask));
  assert(!hybrid_masks(info, mask("0-5"), mask("6-13"), {}));
  assert(!hybrid_masks(info, mask("0-6"), mask("6-15"), {}));
  assert(!hybrid_masks(info, mask("0-5"), mask("6-14"), mask("14-15")));
  assert(!hybrid_masks(info, mask("0-5"), mask("6-14,16"), {}));
  assert(!hybrid_masks(info, mask("0-15"), {}, {}));
  assert(!hybrid_masks(info, {}, {}, {}));
  assert(info.p_cpus == 6 && info.e_cpus == 10);
  assert(hybrid_masks(info, mask("0-3,8-11"), mask("4-7,12-15"), {}));
  assert(info.p_cpus == 8 && info.e_cpus == 8);
}
