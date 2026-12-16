// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A `cider` runner.
//
// Loading half (A5 + A4):
//   read static Mach-O -> A5 parse/validate/ImagePlan/initial Darwin stack ->
//   A4 atomic MAP_FIXED_NOREPLACE reservation of loadable segments, stack
//   guard, stack and guest TSD page -> copy segments/stack -> final protects ->
//   entry permission verification.
//
// Execution half (A6 + A2 + A1 + A3 + minimal bridge):
//   A6 bind guest %gs TSD -> A2 prepare per-thread SUD -> A1 enter_guest ->
//   SUD SIGSYS callback decodes via A3, dispatches BSD write/exit/mmap through
//   the minimal adapter, encodes results via A3 (or redirects cleanly through
//   A1's return stub for TrapAction::Exit) -> restore %gs, disable SUD, release
//   VM and return the guest exit code.

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "api/exec.h"
#include "api/image.h"
#include "api/trap.h"
#include "api/vm.h"
#include "host/linux/vm/layout.h"

namespace cider::runner {

// Fixed Phase 1A guest stack placement. The 8 MiB stack plus 4 KiB guard lives
// below the host stack/mmap area and leaves the hardcoded high windows
// (0x7FFFFFE00000 Commpage, 0x7FF800000000 cache candidate) free.
inline constexpr uint64_t kDefaultGuestStackBase = 0x7FF000000000ull;
inline constexpr uint64_t kDefaultGuestStackSize = 8ull * 1024ull * 1024ull;
inline constexpr uint64_t kDefaultGuestStackGuardSize = 4096ull;

// Per-execution guest TSD backing page bound to %gs by A6.
inline constexpr uint64_t kDefaultGuestTsdBase = 0x600000000ull;  // 24 GiB
inline constexpr uint64_t kDefaultGuestTsdSize = 4096ull;

inline constexpr int kExitOk = 0;
inline constexpr int kExitImageError = 1;
inline constexpr int kExitUsage = 2;
inline constexpr int kExitExecutionError = 4;

// Owns the loaded guest image state until execution completes.
// GuestMemory owns all host mappings and unmaps them on destruction.
struct LoadedImage {
  api::ImagePlan plan{};
  std::unique_ptr<host::linuxvm::GuestMemory> memory;
  // Owned backing buffer used to build the initial Darwin stack in A5 and
  // copied into guest memory via GuestMemory::copy_out.
  std::vector<uint8_t> stack_backing;
  uint64_t tsd_base = 0;
  uint64_t tsd_size = 0;
  uint32_t entry_segment_index = 0;
  uint64_t stack_guard_start = 0;
  uint64_t stack_guard_size = 0;
  bool has_stack_guard = false;
};

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out,
                     std::string& error);

// Builds the ABI-level initial GuestContext from a validated ImagePlan
// (entry rip + initial stack pointer + bound TSD base).
api::GuestContext make_initial_guest_context(const api::ImagePlan& plan,
                                             uint64_t tsd_base = 0);

// Full front-half load path: A5 build_image_plan -> entry permission check ->
// A4 atomic reserve_batch -> copy file/zero-fill segments and stack ->
// final protects -> A4 runtime entry permission check. On failure all
// reservations created during the call have been released.
bool load_image_file(const std::string& path, LoadedImage& out, std::string& error);

// Runs the complete execution chain through A6/A2/A1/A3/minimal bridge and
// returns the guest process exit code (or kExitExecutionError on failure).
int execute_loaded(LoadedImage& loaded);

// CLI entry point for the `cider` executable:
//   cider [--load-only] <macho-path>
// Always writes the official 3-line banner to stderr first; guest stdout is
// never touched by the runner front half.
int cider_main(int argc, char** argv);

}  // namespace cider::runner
