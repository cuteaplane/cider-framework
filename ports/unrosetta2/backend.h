// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cider::unrosetta2 {

inline constexpr size_t kInstructionLimit = 1'000'000;
enum Access : uint32_t { Read = 1, Write = 2, Execute = 4 };  // Mach VM_PROT

struct Mapping {
  uint64_t begin, end;
  uint32_t protection;
  uint8_t* host;
};

struct Guest {
  std::vector<Mapping> mappings;
  uint64_t pc, sp;

  uint8_t* translate(uint64_t address, uint64_t length, uint32_t access) const;
};

// Direct and indirect write/exit need at most X0..X3. The guest PC is already
// past SVC on both engines. Preserve X1 on errors and all flags except carry.
struct Trap {
  uint64_t number, x[4];
  uint32_t nzcv;
};
void dispatch(const Guest& guest, Trap& trap);

// Linked once per runner. A normal exit never returns; failures report guest PC.
int execute(const Guest& guest);
int execution_error(const char* reason, uint64_t pc);

}  // namespace cider::unrosetta2
