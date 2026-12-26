// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/cpu.h"
#include "api/exec.h"
#include "api/image.h"
#include "api/trap.h"
#include "api/vm.h"
#include "api/vm_identity.h"
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

namespace cider::unrosetta2::contract {

// Explicit ARM adaptation of the fixed-width v1 descriptors. Legacy
// api::kGuestPageSize remains the native 4 KiB default; use this profile's
// page_size and explicit alignment when working in the translated space.
api::CpuProfile cpu_profile(api::ArchSlice slice) noexcept;
api::ImageStatus image_plan(const Image& image, Role role, const api::ImageStack& stack,
                            api::ImagePlan& out) noexcept;
// Convert a validated descriptor plan to the existing backend's mapping
// requests. Only backing spans/fds are borrowed from the parsed image;
// addresses, sizes, protections and offsets come from ImagePlan.
api::ImageStatus prepare_image(const Image& image, Role role, const api::ImageStack& stack,
                               api::ImagePlan& out, std::vector<Segment>& segments);

// Only a backend which retains the complete CpuContext may use this ABI
// view. The v1 view is not a serialization of SIMD/TLS/FP state.
api::ExecStatus capture_context(const thread::CpuContext& cpu, api::ArchSlice slice,
                                api::GuestContext& out) noexcept;
api::ExecStatus enter_context(const Guest& guest, const api::EnterRequest& request,
                              thread::CpuContext& out) noexcept;
api::ExecStatus set_tsd(const Guest& guest, thread::CpuContext& cpu,
                        uint64_t tsd) noexcept;

struct DecodedTrap {
  api::TrapRequest request{};
  uint64_t arm_number = 0;  // original x16; not the normalized v1 class-coded number
  bool indirect = false;
};

// Called only on an SVC#0x80 already checked by the ARM execution engine.
// Normalize signed Mach traps, direct/indirect BSD, and platform set/get
// cthread calls. Native K1's register/stack decoding must not be reused.
// Argument-only normalization is used by the existing serialized syscall
// dispatcher. A full decode additionally records the concrete continuation.
// Neither path reclassifies arbitrary, out-of-contract call numbers.
api::ExecStatus decode_trap_arguments(const Trap& trap, DecodedTrap& out) noexcept;
api::ExecStatus decode_trap(const Trap& trap, const thread::CpuContext& cpu,
                            DecodedTrap& out) noexcept;
// Register-only BSD return encoder for the current Trap ABI. No context
// restoration or control-flow update.
api::ExecStatus encode_bsd_return(Trap& trap, const api::TrapResult& result) noexcept;
// Normal returns/exit decisions only. Restart/Restore need the full concrete
// saved context and scheduler; reject instead of pretending the v1 fields
// can authenticate or restore a missing ARM frame.
api::ExecStatus apply_trap_result(const Guest& guest, const DecodedTrap& decoded,
                                  const api::TrapResult& result,
                                  thread::CpuContext& cpu) noexcept;

// View/adaptor over Guest::mappings, not a second ownership ledger. Guest
// serializes its one execution CPU and all mapping notifications; callers
// must invoke this at a paused boundary. Existing MemoryObserver callbacks
// remain the single mapping/protection notification path. Region IDs here
// identify the current range start, not a handle surviving split/replace.
class MemoryBridge {
 public:
  explicit MemoryBridge(Guest& guest) : guest_(guest) {}

  api::VmStatus reserve_exact(const api::ReserveRequest& request,
                              api::Reservation& reservation, api::VmError& error);
  api::VmStatus reserve_batch(const api::ReserveBatchRequest& request,
                              api::ReserveBatchResult& result, api::VmError& error);
  api::VmStatus protect(const api::GuestRange& range, api::MemoryProtection protection,
                        api::VmError& error);
  api::VmStatus unmap(const api::GuestRange& range, api::VmError& error);
  bool find_region(uint64_t address, api::SparseRegion& region) const;
  api::MappingLifetime mapping_lifetime(uint64_t address, uint64_t length,
                                        api::MemoryProtection access) const noexcept;
  // The runtime may preflight a whole variable-length output before a
  // service call that would otherwise have guest-visible side effects.
  api::VmStatus check(uint64_t address, size_t length, api::MemoryProtection access,
                      api::VmError& error) const;
  api::VmStatus copy_in(void* host_dst, uint64_t guest_address, size_t length,
                        api::VmError& error);
  api::VmStatus copy_out(uint64_t guest_address, const void* host_src, size_t length,
                         api::VmError& error);

 private:
  Guest& guest_;
};

static_assert(api::GuestMemory<MemoryBridge>);  // interface shape only
static_assert(api::MappingLifetimeProvider<MemoryBridge>);

}  // namespace cider::unrosetta2::contract
