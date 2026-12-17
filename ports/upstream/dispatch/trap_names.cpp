// SPDX-License-Identifier: GPL-3.0-or-later
//
// K1 (dispatch): missing idroid::trap name symbols.
//
// Names come from the generated upstream table kernel/gen/trap_names.inc,
// preserving the exact fallback ("?") behavior of upstream trap.cpp.

#include "trap.h"

#include "gen/trap_names.inc"

namespace idroid::trap {

const char* bsd_name(int n) {
  if (n >= 0 &&
      n < static_cast<int>(sizeof(idroid::gen::kBsd) / sizeof(idroid::gen::kBsd[0])) &&
      idroid::gen::kBsd[n].name != nullptr) {
    return idroid::gen::kBsd[n].name;
  }
  return "?";
}

const char* mach_name(int n) {
  if (n >= 0 &&
      n < static_cast<int>(sizeof(idroid::gen::kMach) / sizeof(idroid::gen::kMach[0])) &&
      idroid::gen::kMach[n].name != nullptr) {
    return idroid::gen::kMach[n].name;
  }
  return "?";
}

}  // namespace idroid::trap
