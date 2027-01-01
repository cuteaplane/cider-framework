// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdio>
#include <cstring>
#include "cpu_topo.h"

namespace cider::upstream::boot {

// WindowServer synchronously consults LaunchServices during window moves.
// Only opt the peer in for an explicit IPC experiment.
inline const char* intel_p_core_programs(const char* mode) {
  if (mode && std::strcmp(mode, "1") == 0) return "WindowServer";
  if (mode && std::strcmp(mode, "ipc") == 0) return "WindowServer,launchservicesd";
  return nullptr;
}

// The lowest cpufreq policy can be a separate low-power cluster. In that
// case the upstream frequency heuristic puts the other efficiency CPUs in
// the performance mask. Use Linux hybrid PMU membership for this experiment.
inline bool hybrid_masks(idroid::cpu_topo::Info& info, const cpu_set_t& core,
                         const cpu_set_t& atom, const cpu_set_t& lowpower) {
  cpu_set_t efficiency, all;
  CPU_OR(&efficiency, &atom, &lowpower);
  CPU_OR(&all, &core, &efficiency);
  const int p = CPU_COUNT(&core);
  const int e = CPU_COUNT(&efficiency);
  // Reject incomplete, overlapping or out-of-range PMU data. A partial
  // read during hotplug must not yield a different total or drop CPUs.
  if (p < 2 || !e || e != CPU_COUNT(&atom) + CPU_COUNT(&lowpower) ||
      p + e != info.total || !CPU_EQUAL(&all, &info.all_mask)) return false;
  info.p_mask = core;
  info.e_mask = efficiency;
  info.p_cpus = p;
  info.e_cpus = e;
  info.heterogeneous = true;
  return true;
}

inline cpu_set_t pmu_cpus(const char* path) {
  cpu_set_t mask{};
  if (FILE* file = std::fopen(path, "r")) {
    char line[4096];
    if (std::fgets(line, sizeof line, file) && std::strchr(line, '\n')) {
      int count = 0;
      idroid::cpu_topo::parse_cpu_list(line, &mask, &count);
    }
    std::fclose(file);
  }
  return mask;
}

inline bool linux_hybrid_masks(idroid::cpu_topo::Info& info) {
  return hybrid_masks(info, pmu_cpus("/sys/devices/cpu_core/cpus"),
                      pmu_cpus("/sys/devices/cpu_atom/cpus"),
                      pmu_cpus("/sys/devices/cpu_lowpower/cpus"));
}

}  // namespace cider::upstream::boot
