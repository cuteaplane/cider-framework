// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B (dyld): XNU load_dylinker bootstrap helpers.
//
// Builds the 16-byte aligned KernelArgs stack for an on-disk MH_DYLINKER:
//   [initial_rsp + 0x00] main_mh
//   [initial_rsp + 0x08] argc
//   [initial_rsp + 0x10] argv[0..argc-1], NULL
//   ...                  envp[0..envc-1], NULL
//   ...                  apple[0..], NULL
// with NUL-terminated strings placed above the pointer table near stack top,
// a >=128-byte SysV red zone below initial_rsp and the table itself aligned
// down to 16 bytes (A1 requires an aligned initial_rsp). apple[] carries
// executable_path=, ptr_munge=, main_stack=, executable_file=, dyld_file=,
// executable_cdhash=, executable_boothash=, th_port=, stack_guard= and
// malloc_entropy= entries derived from the supplied inputs (no host
// environment is inherited).

#pragma once

#include <cstddef>
#include <cstdint>

#include "api/cpu.h"
#include "api/image.h"
#include "arch/x86_64/image/dyld_load.h"

namespace cider::image {

inline constexpr uint32_t kDyldBootstrapVersion = 1;

// Default slide base for an MH_DYLINKER linked at address 0. Chosen in the
// free high user window below the stack (0x7FF000000000) / cache / Commpage
// and far above the main executable and 24 GiB TSD page.
inline constexpr uint64_t kDyldPreferredLoadBase = 0x700000000000ull;

inline constexpr uint64_t kKernelArgsRedZone = 128;

struct KernelArgsSpec {
  uint64_t stack_base = 0;
  uint64_t stack_size = 0;
  uint64_t guard_size = 4096;
  uint64_t main_mh = 0;
  const char* executable_path = nullptr;
  uint32_t argc = 0;
  uint32_t envc = 0;
  const char* const* argv = nullptr;
  const char* const* envp = nullptr;

  uint64_t ptr_munge = 0;
  uint64_t stack_guard = 0;
  uint64_t malloc_entropy_0 = 0;
  uint64_t malloc_entropy_1 = 0;

  uint64_t executable_file_dev = 0;
  uint64_t executable_file_ino = 0;
  uint64_t dyld_file_dev = 0;
  uint64_t dyld_file_ino = 0;
  uint32_t main_thread_port = 0;
  uint32_t reserved0 = 0;

  uint8_t* stack_backing = nullptr;
  uint64_t stack_backing_size = 0;
  // Only true for a backing whose entire guest stack already reads as zero.
  // Reused buffers must keep the default so padding and unused bytes are cleared.
  bool stack_already_zeroed = false;
};

// Addresses of the constructed KernelArgs table fields inside guest memory.
struct KernelArgsLayout {
  uint64_t initial_rsp = 0;    // points at the main_mh slot
  uint64_t main_mh_slot = 0;   // equal to initial_rsp
  uint64_t argc_slot = 0;
  uint64_t argv_slot = 0;      // argv[0] pointer slot
  uint64_t envp_slot = 0;      // envp[0] pointer slot
  uint64_t apple_slot = 0;     // apple[0] pointer slot
  uint32_t argc = 0;
  uint32_t envc = 0;
  uint32_t apple_count = 0;
  uint32_t reserved0 = 0;
};

// Build the XNU load_dylinker KernelArgs stack. `out.initial_rsp` points at the
// main_mh slot and is 16-byte aligned; frame flags are GuardBelow | ZeroFill.
cider::api::ImageStatus build_kernel_args_stack(const KernelArgsSpec& spec,
                                                cider::api::ImageStack& out,
                                                KernelArgsLayout* layout = nullptr,
                                                DynamicLoadError* error = nullptr);

struct DyldSlideInfo {
  uint64_t slide = 0;
  uint64_t placed_mach_header = 0;
  uint64_t placed_entry_rip = 0;
  bool slid = false;
};

// Slide an on-disk MH_DYLINKER plan into its execution address. Images linked
// at vmaddr 0 (typical for /usr/lib/dyld) are placed at kDyldPreferredLoadBase;
// images already linked at a nonzero user address keep slide 0.
cider::api::ImageStatus place_dyld_linker(DyldLinkerPlan& plan,
                                          DyldSlideInfo* info = nullptr,
                                          DynamicLoadError* error = nullptr);

// Convert a placed DyldLinkerPlan into an ImagePlan (segments and entry; the
// caller installs the KernelArgs stack afterwards).
cider::api::ImageStatus make_dyld_image_plan(const DyldLinkerPlan& linker,
                                             cider::api::ImagePlan& out,
                                             DynamicLoadError* error = nullptr);

}  // namespace cider::image
