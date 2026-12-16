// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A api_contract_test.
// Verifies versioned contract invariants, fixed-width layouts, ownership-free
// POD constraints and compile-time backend/memory concepts.

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "api/cpu.h"
#include "api/exec.h"
#include "api/image.h"
#include "api/trap.h"
#include "api/vm.h"

namespace {

using namespace cider::api;

static_assert(kCpuContractVersion == 1);
static_assert(kTrapContractVersion == 1);
static_assert(kVmContractVersion == 1);
static_assert(kImageContractVersion == 1);
static_assert(kExecContractVersion == 1);

static_assert(std::is_trivially_copyable_v<CpuProfile>);
static_assert(std::is_standard_layout_v<CpuProfile>);
static_assert(std::is_trivially_copyable_v<TrapRequest>);
static_assert(std::is_standard_layout_v<TrapRequest>);
static_assert(std::is_trivially_copyable_v<TrapResult>);
static_assert(std::is_standard_layout_v<TrapResult>);
static_assert(std::is_trivially_copyable_v<GuestRange>);
static_assert(std::is_standard_layout_v<GuestRange>);
static_assert(std::is_trivially_copyable_v<SparseRegion>);
static_assert(std::is_trivially_copyable_v<VmError>);
static_assert(std::is_trivially_copyable_v<ReserveBatchRequest>);
static_assert(std::is_trivially_copyable_v<ReserveBatchResult>);
static_assert(std::is_trivially_copyable_v<ImageSegment>);
static_assert(std::is_trivially_copyable_v<ImageStack>);
static_assert(std::is_trivially_copyable_v<CacheDependency>);
static_assert(std::is_trivially_copyable_v<ImagePlan>);
static_assert(std::is_trivially_copyable_v<GuestContext>);
static_assert(std::is_trivially_copyable_v<EnterRequest>);
static_assert(std::is_trivially_copyable_v<ExecError>);

// CpuProfile layout.
static_assert(sizeof(CpuProfile) == 96);
static_assert(offsetof(CpuProfile, page_size) == 20);
static_assert(offsetof(CpuProfile, commpage_base) == 32);
static_assert(offsetof(CpuProfile, capabilities) == 64);
static_assert(CpuProfile::kPageSize == 4096);
static_assert(kGuestPageSize == 4096);

// Trap layout and argument capacity/valid bits.
static_assert(sizeof(TrapRequest) == 104);
static_assert(offsetof(TrapRequest, trap_class) == 4);
static_assert(offsetof(TrapRequest, valid_arg_mask) == 5);
static_assert(offsetof(TrapRequest, call_number) == 16);
static_assert(offsetof(TrapRequest, args) == 24);
static_assert(offsetof(TrapRequest, resume_rip) == 88);
static_assert(offsetof(TrapRequest, resume_rsp) == 96);
static_assert(kTrapMaxArgs == 8);
static_assert(kTrapRegisterArgCount == 6);
static_assert(TrapRequest::kMaxArgs == 8);

static_assert(sizeof(TrapResult) == 56);
static_assert(offsetof(TrapResult, action) == 4);
static_assert(offsetof(TrapResult, carry) == 5);
static_assert(offsetof(TrapResult, errno_value) == 8);
static_assert(offsetof(TrapResult, v0) == 16);
static_assert(offsetof(TrapResult, v1) == 24);
static_assert(offsetof(TrapResult, resume_rip) == 32);
static_assert(offsetof(TrapResult, exit_code) == 48);

static_assert(TrapResult::ok(7, 9).action == TrapAction::Return);
static_assert(TrapResult::ok(7, 9).v0 == 7 && TrapResult::ok(7, 9).v1 == 9);
static_assert(TrapResult::fail(22).carry == 1);
static_assert(TrapResult::fail(22).errno_value == 22);
static_assert(TrapResult::fail(22).flags == kTrapResultFlagErrnoValid);
static_assert(TrapResult::restart(0x1000, 0x2000).action == TrapAction::Restart);
static_assert(TrapResult::restore(0x3000).action == TrapAction::Restore);
static_assert(TrapResult::exit_process(42).action == TrapAction::Exit);
static_assert(TrapResult::exit_process(42).exit_code == 42);

// VM layout, half-open [start, end) range semantics.
static_assert(sizeof(GuestRange) == 16);
static_assert(sizeof(SparseRegion) == 40);
static_assert(sizeof(ReserveRequest) == 32);
static_assert(sizeof(Reservation) == 40);
static_assert(sizeof(RollbackReport) == 16);
static_assert(sizeof(VmError) == 64);
static_assert(sizeof(ReserveBatchRequest) == 2056);
static_assert(sizeof(ReserveBatchResult) == 2584);

static_assert(GuestRange{0x1000, 0x3000}.size() == 0x2000);
static_assert(GuestRange{0x1000, 0x3000}.contains(0x1000));
static_assert(GuestRange{0x1000, 0x3000}.contains(0x2fff));
static_assert(!GuestRange{0x1000, 0x3000}.contains(0x3000));
static_assert(GuestRange{0x1000, 0x3000}.contains_range(0x1000, 0x2000));
static_assert(GuestRange{0x1000, 0x3000}.contains_range(0x1800, 0x1800));
static_assert(!GuestRange{0x1000, 0x3000}.contains_range(0x1000, 0x2001));
static_assert(!GuestRange{0x1000, 0x3000}.contains_range(0x0fff, 0x10));
static_assert(GuestRange{0x1000, 0x3000}.overlaps(GuestRange{0x2000, 0x4000}));
static_assert(!GuestRange{0x1000, 0x3000}.overlaps(GuestRange{0x3000, 0x4000}));
static_assert(!GuestRange{0x1000, 0x3000}.overlaps(GuestRange{0x0000, 0x1000}));
static_assert(GuestRange{0x1000, 0x1000}.empty());
static_assert(GuestRange{0x3000, 0x1000}.empty());
static_assert(GuestRange{0x1000, 0x3000}.is_aligned(kGuestPageSize));
static_assert(!GuestRange{0x1001, 0x3000}.is_aligned(kGuestPageSize));
static_assert(kReserveFlagFixedNoreplace != 0);

static_assert(has_protection(MemoryProtection::read | MemoryProtection::execute,
                             MemoryProtection::execute));
static_assert(!has_protection(MemoryProtection::read, MemoryProtection::write));
static_assert(is_valid_protection(MemoryProtection::read | MemoryProtection::write |
                                  MemoryProtection::execute));
static_assert(!is_valid_protection(static_cast<MemoryProtection>(1u << 7)));

// Image layout and ownership-free descriptors.
static_assert(sizeof(ImageSegment) == 56);
static_assert(sizeof(ImageStack) == 48);
static_assert(sizeof(CacheDependency) == 48);
static_assert(sizeof(ImagePlan) == 5200);
static_assert(offsetof(ImagePlan, entry_rip) == 24);
static_assert(offsetof(ImagePlan, stack) == 32);
static_assert(offsetof(ImagePlan, segments) == 80);
static_assert(offsetof(ImagePlan, cache_dependencies) == 3664);
static_assert(ImagePlan::kMaxSegments == 64);
static_assert(ImagePlan::kMaxCacheDependencies == 32);

// Exec layout.
static_assert(sizeof(ExecError) == 32);
static_assert(sizeof(GuestContext) == 128);
static_assert(sizeof(EnterRequest) == 112);
static_assert(offsetof(GuestContext, rip) == 16);
static_assert(offsetof(GuestContext, tsd_base) == 56);
static_assert(offsetof(EnterRequest, entry_rip) == 16);
static_assert(offsetof(EnterRequest, stack_pointer) == 24);

struct MockExecBackend {
  ExecStatus enter(const EnterRequest&, TrapResult& out, ExecError& error) {
    error = {};
    out = TrapResult::ok(0x1234, 0);
    return ExecStatus::ok;
  }
  ExecStatus resume(GuestContext&, const TrapResult&, ExecError& error) {
    error = {};
    return ExecStatus::ok;
  }
  ExecStatus capture_state(GuestContext& out, ExecError& error) {
    error = {};
    out = {};
    return ExecStatus::ok;
  }
  ExecStatus set_tsd(GuestContext& context, uint64_t tsd_base, ExecError& error) {
    error = {};
    context.tsd_base = tsd_base;
    context.state_flags = context.state_flags | GuestStateFlags::tsd_valid;
    return ExecStatus::ok;
  }
};
static_assert(ExecBackend<MockExecBackend>);

struct MockGuestMemory {
  VmStatus reserve_exact(const ReserveRequest&, Reservation& out, VmError& error) {
    error = {};
    out = {};
    out.range = {0x100000000ull, 0x100001000ull};
    return VmStatus::ok;
  }
  VmStatus reserve_batch(const ReserveBatchRequest&, ReserveBatchResult& out, VmError& error) {
    error = {};
    out = {};
    return VmStatus::ok;
  }
  VmStatus protect(const GuestRange&, MemoryProtection, VmError& error) {
    error = {};
    return VmStatus::ok;
  }
  VmStatus unmap(const GuestRange&, VmError& error) {
    error = {};
    return VmStatus::ok;
  }
  bool find_region(uint64_t address, SparseRegion& out) const {
    if (address >= 0x100000000ull && address < 0x100001000ull) {
      out = {};
      out.range = {0x100000000ull, 0x100001000ull};
      out.state = RegionState::mapped;
      return true;
    }
    return false;
  }
  VmStatus copy_in(void* dst, uint64_t guest_address, std::size_t length, VmError& error) {
    (void)dst;
    (void)length;
    error = {};
    return guest_address >= 0x100000000ull ? VmStatus::ok : VmStatus::permission_denied;
  }
  VmStatus copy_out(uint64_t guest_address, const void* src, std::size_t length, VmError& error) {
    (void)src;
    (void)length;
    error = {};
    return guest_address >= 0x100000000ull ? VmStatus::ok : VmStatus::permission_denied;
  }
};
static_assert(GuestMemory<MockGuestMemory>);

}  // namespace

int main() {
  // Trap class decoding: high 8 bits of the low 32-bit call number.
  TrapClass decoded = TrapClass::bsd;
  if (!trap_class_from_code(trap_call_class_code(0x01000004u), decoded) ||
      decoded != TrapClass::mach) {
    return 1;
  }
  if (!trap_class_from_code(trap_call_class_code(0x02000004u), decoded) ||
      decoded != TrapClass::bsd) {
    return 2;
  }
  if (!trap_class_from_code(trap_call_class_code(0x03000004u), decoded) ||
      decoded != TrapClass::machdep) {
    return 3;
  }
  if (trap_class_from_code(0x7fu, decoded)) {
    return 4;
  }
  if (trap_call_number(0x02000004u) != 4u || trap_class_code(TrapClass::bsd) != kSyscallClassBsd ||
      trap_class_code(TrapClass::mach) != kSyscallClassMach ||
      trap_class_code(TrapClass::machdep) != kSyscallClassMachdep ||
      !trap_is_known_class(0x02000004u) || trap_is_known_class(0x00000004u)) {
    return 5;
  }

  // TrapRequest argument validity mask helpers.
  TrapRequest request{};
  request.trap_class = TrapClass::bsd;
  request.call_number = 4;
  request.raw_call_number = 0x02000004u;
  request.valid_arg_mask = 0x03u;
  if (!request.has_arg(0) || !request.has_arg(1) || request.has_arg(2) || request.has_arg(8)) {
    return 6;
  }

  // CpuProfile defaults and capability mask helpers.
  CpuProfile profile{};
  if (profile.contract_version != kCpuContractVersion || profile.page_size != 4096 ||
      profile.arch_slice != ArchSlice::unknown) {
    return 7;
  }
  profile.arch_slice = ArchSlice::x86_64;
  profile.capabilities = CpuCapability::sse2 | CpuCapability::fsgsbase;
  if (!has_capability(profile.capabilities, CpuCapability::sse2) ||
      !has_capability(profile.capabilities, CpuCapability::fsgsbase) ||
      has_capability(profile.capabilities, CpuCapability::avx2) ||
      capability_bits(CpuCapability::sse2) != 1ull) {
    return 8;
  }

  // ImagePlan fields: segments, permissions, entry rip, initial stack, cache deps.
  ImagePlan plan{};
  plan.arch_slice = ArchSlice::x86_64;
  plan.flags = kImagePlanFlagStatic;
  plan.entry_rip = 0x100000000ull;
  plan.stack.base = 0x7fff00000000ull;
  plan.stack.size = 8ull * 1024ull * 1024ull;
  plan.stack.initial_rsp = plan.stack.base + plan.stack.size - 16;
  if ((plan.stack.initial_rsp & 0xfull) != 0 || plan.stack.top() != plan.stack.base + plan.stack.size) {
    return 9;
  }
  plan.segment_count = 1;
  plan.segments[0].vm_addr = 0x100000000ull;
  plan.segments[0].vmsize = 0x2000;
  plan.segments[0].file_offset = 0;
  plan.segments[0].file_size = 0x1000;
  plan.segments[0].flags = kSegmentFlagZeroFill;
  plan.segments[0].initial_protection = MemoryProtection::read | MemoryProtection::execute;
  plan.segments[0].maximum_protection = MemoryProtection::read | MemoryProtection::execute;
  if (plan.segments[0].vm_end() != 0x100002000ull) {
    return 10;
  }
  plan.cache_dependency_count = 1;
  plan.cache_dependencies[0].kind = CacheDependencyKind::shared_cache_text;
  plan.cache_dependencies[0].base = 0x7ff800000000ull;
  plan.cache_dependencies[0].size = 0x1000;
  if (plan.cache_dependencies[0].end() != 0x7ff800001000ull) {
    return 11;
  }

  // ExecBackend concept and GuestContext TSD behavior.
  MockExecBackend backend;
  EnterRequest enter_request{};
  enter_request.arch_slice = ArchSlice::x86_64;
  enter_request.entry_rip = plan.entry_rip;
  enter_request.stack_pointer = plan.stack.initial_rsp;
  TrapResult result{};
  ExecError exec_error{};
  if (backend.enter(enter_request, result, exec_error) != ExecStatus::ok || result.v0 != 0x1234) {
    return 12;
  }
  GuestContext context{};
  if (backend.capture_state(context, exec_error) != ExecStatus::ok) {
    return 13;
  }
  if (backend.set_tsd(context, 0x1122334455667788ull, exec_error) != ExecStatus::ok ||
      context.tsd_base != 0x1122334455667788ull ||
      !has_state_flag(context.state_flags, GuestStateFlags::tsd_valid)) {
    return 14;
  }
  if (backend.resume(context, TrapResult::restart(enter_request.entry_rip, enter_request.stack_pointer),
                     exec_error) != ExecStatus::ok) {
    return 15;
  }

  // GuestMemory concept: half-open lookup and copy bounds.
  MockGuestMemory memory;
  ReserveRequest reserve_request{};
  reserve_request.range = {0x100000000ull, 0x100001000ull};
  reserve_request.protection = MemoryProtection::read | MemoryProtection::write;
  Reservation reservation{};
  VmError vm_error{};
  if (memory.reserve_exact(reserve_request, reservation, vm_error) != VmStatus::ok ||
      reservation.range.size() != 4096) {
    return 16;
  }
  SparseRegion region{};
  if (!memory.find_region(0x100000fffull, region) || memory.find_region(0x100001000ull, region) ||
      region.range.size() != 4096) {
    return 17;
  }
  if (memory.copy_in(nullptr, 0x100000000ull, 16, vm_error) != VmStatus::ok ||
      memory.copy_out(0x100000000ull, nullptr, 16, vm_error) != VmStatus::ok ||
      memory.copy_in(nullptr, 0, 16, vm_error) != VmStatus::permission_denied) {
    return 18;
  }

  return 0;
}
