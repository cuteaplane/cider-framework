// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A/1B `cider` runner.
//
// Loading half (A5 + A4, Phase 1B adds B2):
//   read static Mach-O -> A5 parse/validate/ImagePlan/initial Darwin stack ->
//   A4 atomic MAP_FIXED_NOREPLACE reservation of loadable segments, stack
//   guard, stack and guest TSD page -> copy segments/stack -> final protects ->
//   entry permission verification.
//   With --root <rootfs> the Phase 1B loader selects FAT/FAT_64 x86_64 slices
//   and dynamic LC_MAIN/LC_LOAD_DYLINKER images through B2, and static images
//   through A5 on the selected slice; the rest of the memory plan is shared.
//
// Execution half (A6 + A2 + A1 + A3 + bridge):
//   Phase 1A static mode (no --root): A6 bind guest %gs TSD -> A2 prepare
//   per-thread SUD -> A1 enter_guest -> SUD SIGSYS callback decodes via A3,
//   dispatches BSD write/exit/mmap through the minimal adapter, encodes via A3
//   (or redirects cleanly through A1's return stub for TrapAction::Exit) ->
//   restore %gs, disable SUD, release VM and return the guest exit code.
//   Phase 1B rootfs mode (--root): B3 installs the 4 KiB Commpage at
//   0x7FFFFFE00000 and backs sysctl; B4 ThreadLifecycle owns the TSD page,
//   %gs binding and per-thread SUD lifecycle; B5 DarwinBridge serves BSD,
//   Mach and machdep calls (files, mmap/mprotect/munmap, sysctl, getpid,
//   machdep 0x3000003 TSD switch, mach_timebase_info) against the rootfs.

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "api/exec.h"
#include "api/image.h"
#include "api/trap.h"
#include "api/vm.h"
#include "bridge/darwin/launch_facts.h"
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
  // Phase 1B (--root) metadata.
  bool phase1b = false;
  bool dynamic_image = false;
  bool from_fat = false;
  std::string root;
  std::string dylinker_path;
  // Phase 1B dyld (--dyld) metadata and preflight facts.
  bool dyld_mode = false;
  bridge::darwin::LaunchFacts launch_facts{};
  uint32_t mapped_segment_count = 0;
  uint32_t dyld_argc = 0;
  uint32_t dyld_apple_count = 0;
  bool stack_check_ok = false;
  // D2 shared cache main-file identity for dynamic region header + fsgetpath.
  int32_t cache_fsid = 0;
  uint64_t cache_ino = 0;
  std::string cache_guest_path;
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

// Phase 1B front-half load path used when `--root` is supplied: B2 selects a
// FAT/FAT_64 x86_64 slice and parses dynamic LC_MAIN/LC_LOAD_DYLINKER images
// (or A5 handles static slices), then the shared A4 mapping path maps segments,
// stack and guest TSD page. `root` is the canonical guest root directory.
bool load_image_file_phase1b(const std::string& path, const std::string& root,
                             LoadedImage& out, std::string& error);

// Phase 1B dyld launch path (`--root <dir> --dyld -- <guest_path> [args...]`):
// resolves and parses the guest MH_EXECUTE and its declared on-disk
// MH_DYLINKER (LC_LOAD_DYLINKER/LC_ID_DYLINKER identity check), slides dyld
// when linked at 0, builds the XNU load_dylinker KernelArgs stack with the
// main_mh prefix, maps both images + stack + TSD into one A4 address space and
// fills LaunchFacts / preflight summary state.
bool load_dyld_image(const std::string& root, const std::string& guest_path,
                     const std::vector<std::string>& guest_args,
                     LoadedImage& out, std::string& error);

// Runs the complete execution chain through A6/A2/A1/A3/minimal bridge and
// returns the guest process exit code (or kExitExecutionError on failure).
int execute_loaded(LoadedImage& loaded);

// Phase 1B execution: installs the B3 Commpage, wires the B5 DarwinBridge
// (rootfs, file/process/clock/sysctl/thread callbacks) and runs the guest
// under B4 ThreadLifecycle (%gs TSD + per-thread SUD + A1 entry).
int execute_loaded_phase1b(LoadedImage& loaded);

// Phase 1B dyld execution: same B3/B4/B5 chain entered at the disk
// MH_DYLINKER entry with LaunchFacts attached and a preallocated fixed-size
// diagnostic trace ring (zero allocation/locks in the SIGSYS handler; records
// printed to stderr after exit).
int execute_loaded_dyld(LoadedImage& loaded);

// Prints the sanitized --dyld --load-only preflight diagnostics to stderr.
void print_dyld_preflight(const LoadedImage& loaded);

// CLI entry point for the `cider` executable:
//   cider [--load-only] [--root <rootfs-dir>] [--dyld] <macho-path>
//   cider --root <rootfs-dir> --dyld [--load-only] -- <guest-path> [args...]
// Always writes the official 3-line banner to stderr first; guest stdout is
// never touched by the runner front half.
int cider_main(int argc, char** argv);

}  // namespace cider::runner
