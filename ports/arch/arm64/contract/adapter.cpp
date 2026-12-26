// SPDX-License-Identifier: GPL-3.0-or-later
#include "adapter.h"
#include "arch/arm64/machine/commpage.h"
#include "arch/arm64/vm/layout.h"
#include "arch/arm64/vm/guest_memory_view.h"
#include "api/guest_machine.h"
#include "api/image_geometry.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <new>
#include <utility>

namespace cider::unrosetta2::contract {
namespace {
using arch::arm64::kGuestAddressLimit;
using arch::arm64::kMinimumAddress;
constexpr uint64_t kGuestPage = arch::arm64::kPageSize;
constexpr uint32_t kNzcv = 0xf0000000;
constexpr uint32_t kCarry = 1u << 29;
constexpr uint64_t kPlatformCall = 0x80000000;
constexpr uint64_t kCallMask = api::kSyscallNumberMask;
constexpr uint32_t kReserveFlags = api::kReserveFlagFixedNoreplace |
    api::kReserveFlagAnonymous | api::kReserveFlagNoAccess | api::kReserveFlagZeroFill;

bool arm_slice(api::ArchSlice slice) noexcept {
  return slice == api::ArchSlice::arm64 || slice == api::ArchSlice::arm64e;
}
bool valid_control(const Guest& guest, uint64_t pc, uint64_t sp) noexcept {
  return pc && !(pc & 3) && sp >= 16 && !(sp & 15) &&
      guest.translate(pc, 4, Execute) && guest.translate(sp - 16, 16, Write);
}
api::VmStatus error_status(api::VmError& error, api::VmStatus status,
                           api::GuestRange range = {}) {
  error = {};
  error.status = status;
  error.failing_start = range.start;
  error.failing_size = range.size();
  return status;
}
api::VmStatus validate_range(const api::GuestRange& range, api::VmError& error,
                             bool anonymous_floor = true) {
  if (range.start > range.end) return error_status(error, api::VmStatus::overflow, range);
  if (range.empty() || (anonymous_floor && range.start < kMinimumAddress) ||
      range.end > kGuestAddressLimit)
    return error_status(error, api::VmStatus::invalid_argument, range);
  if (!range.is_aligned(kGuestPage)) return error_status(error, api::VmStatus::misaligned, range);
  return error_status(error, api::VmStatus::ok);
}
const Mapping* at(const Guest& guest, uint64_t addr) noexcept {
  auto it = std::lower_bound(guest.mappings.begin(), guest.mappings.end(), addr,
      [](const Mapping& m, uint64_t a) { return m.end <= a; });
  return it != guest.mappings.end() && it->begin <= addr ? &*it : nullptr;
}
uint32_t region_id(uint64_t addr) noexcept {
  return static_cast<uint32_t>(addr / kGuestPage);
}
api::VmStatus validate_reserve(const Guest& guest, const api::ReserveRequest& r,
                               api::VmError& error) {
  if (!guest.memory_consistent()) return error_status(error, api::VmStatus::host_error, r.range);
  if (auto status = validate_range(r.range, error); status != api::VmStatus::ok)
    return status;
  if (r.contract_version != api::kVmContractVersion ||
      !api::is_valid_protection(r.protection) ||
      !(r.flags & api::kReserveFlagFixedNoreplace) || (r.flags & ~kReserveFlags))
    return error_status(error, api::VmStatus::invalid_argument, r.range);
  if (r.alignment < kGuestPage || !r.range.is_aligned(r.alignment))
    return error_status(error, api::VmStatus::misaligned, r.range);
  for (const auto& m : guest.mappings) {
    const api::GuestRange existing{m.begin, m.end};
    if (existing.overlaps(r.range)) {
      auto status = error_status(error, api::VmStatus::overlap, r.range);
      error.conflict_range = existing;
      return status;
    }
  }
  return api::VmStatus::ok;
}
api::VmStatus validate_access(const Guest& guest, uint64_t addr, size_t len,
                              uint32_t access, api::VmError& error,
                              bool check_max = false) {
  if (!guest.memory_consistent()) return error_status(error, api::VmStatus::host_error);
  if (len > UINT64_MAX - addr)
    return error_status(error, api::VmStatus::overflow, {addr, UINT64_MAX});
  const api::GuestRange r{addr, addr + len};
  while (len) {
    const auto* m = at(guest, addr);
    if (!m || !m->host) return error_status(error, api::VmStatus::unmapped, r);
    const uint32_t available = check_max ? m->maximum : m->protection;
    if ((available & access) != access)
      return error_status(error, api::VmStatus::permission_denied, r);
    const size_t n = std::min<uint64_t>(len, m->end - addr);
    if (!guest.translate(addr, n, check_max ? 0 : access))
      return error_status(error, api::VmStatus::unmapped, r);
    addr += n; len -= n;
  }
  return error_status(error, api::VmStatus::ok);
}
}  // namespace

api::CpuProfile cpu_profile(api::ArchSlice slice) noexcept {
  api::CpuProfile p{};
  if (!arm_slice(slice)) return p;
  p.arch_slice = slice;
  p.page_size = api::guest_machine_profile(slice).page_size;
  p.commpage_base = kCommpageReadWriteBase;
  p.commpage_size = kGuestPage;
  p.commpage_data_base = kCommpageReadOnlyBase;
  p.commpage_data_size = kGuestPage;
  // v1 capability bits describe Intel instructions, not ARM HWCAP or PAC.
  // Leave them unknown; do not claim host CPUID features as guest ones.
  return p;
}

api::ImageStatus image_plan(const Image& image, Role role, const api::ImageStack& stack,
                            api::ImagePlan& out) noexcept {
  using S = api::ImageStatus;
  out = {};
  if (image.segments.empty()) return S::invalid_argument;
  if (image.segments.size() > api::kImageMaxSegments) return S::too_many_segments;
  if (role != Role::Static && role != Role::Main && role != Role::Dyld)
    return S::invalid_argument;
  if (role == Role::Static && image.arm64e) return S::unsupported_slice;
  constexpr uint32_t stack_flags = api::kStackFlagGuardBelow | api::kStackFlagZeroFill;
  if (stack.contract_version != api::kImageContractVersion || stack.flags & ~stack_flags ||
      stack.base < kMinimumAddress || stack.base > kGuestAddressLimit || !stack.size ||
      stack.size > kGuestAddressLimit - stack.base || stack.guard_size > stack.base - kMinimumAddress ||
      (stack.guard_size && !(stack.flags & api::kStackFlagGuardBelow)) ||
      ((stack.base | stack.size | stack.guard_size) & (kGuestPage - 1)) ||
      stack.size < 128 || stack.initial_rsp < stack.base + 128 ||
      stack.initial_rsp > stack.top() || (stack.initial_rsp & 15))
    return S::stack_invalid;
  const api::GuestRange stack_range{stack.base - stack.guard_size, stack.top()};
  api::ImagePlan result{};
  result.arch_slice = image.arm64e ? api::ArchSlice::arm64e : api::ArchSlice::arm64;
  result.stack = stack;
  result.entry_rip = image.entry;
  if (role == Role::Static) result.flags |= api::kImagePlanFlagStatic;
  for (size_t i = 0; i < image.segments.size(); ++i) {
    const Segment& s = image.segments[i];
    // Image placement uses the existing loader's guest VA rules, not the
    // stricter anonymous-allocation hint floor. The host never maps a guest
    // VA directly, and __PAGEZERO has already been validated and omitted.
    api::GuestRange range{};
    if (!s.size || s.address >= kGuestAddressLimit ||
        !api::checked_image_range(s.address, s.size, kGuestAddressLimit, range) ||
        s.data.size() > s.size || s.data.size() > UINT64_MAX - s.offset)
      return S::bounds_violation;
    if ((s.address | s.size) & (kGuestPage - 1)) return S::misaligned_segment;
    if (range.overlaps(stack_range)) return S::stack_invalid;
    for (size_t j = 0; j < i; ++j) {
      const auto& prev = result.segments[j];
      if (range.overlaps({prev.vm_addr, prev.vm_end()})) return S::segment_overlap;
    }
    const uint32_t maximum = s.max_protection ? s.max_protection : s.protection;
    if ((s.protection & ~maximum) || (maximum & ~api::kAllProtectionBits))
      return S::invalid_argument;
    auto& d = result.segments[i];
    d.segment_index = static_cast<uint16_t>(i);
    d.vm_addr = s.address;
    d.vmsize = s.size;
    d.file_offset = s.offset;
    d.file_size = s.data.size();
    d.initial_protection = static_cast<api::MemoryProtection>(s.protection);
    d.maximum_protection = static_cast<api::MemoryProtection>(maximum);
    d.flags = api::derived_segment_flags(d);
    if (d.flags & api::kSegmentFlagZeroFill) result.flags |= api::kImagePlanFlagHasZeroFill;
  }
  result.segment_count = static_cast<uint32_t>(image.segments.size());
  if (auto status = api::classify_image_entry(std::span(result.segments).first(result.segment_count),
          image.entry, {4, 4, true}); status != S::ok) return status;
  // No synthetic cache dependencies, no protected segment transforms.
  // Real dyld/cache bootstrap remains the existing loader's responsibility.
  out = result;
  return S::ok;
}

api::ImageStatus prepare_image(const Image& image, Role role, const api::ImageStack& stack,
                               api::ImagePlan& out, std::vector<Segment>& segments) {
  using S = api::ImageStatus;
  api::ImagePlan plan{};
  if (auto status = image_plan(image, role, stack, plan); status != S::ok) return status;
  std::vector<Segment> mapped;
  try {
    mapped.reserve(plan.segment_count);
    for (uint32_t i = 0; i < plan.segment_count; ++i) {
      const auto& descriptor = plan.segments[i];
      const auto& backing = image.segments[descriptor.segment_index];
      Segment segment{};
      segment.address = descriptor.vm_addr;
      segment.size = descriptor.vmsize;
      segment.protection = static_cast<uint32_t>(descriptor.initial_protection);
      segment.max_protection = static_cast<uint32_t>(descriptor.maximum_protection);
      segment.offset = descriptor.file_offset;
      segment.fd = backing.fd;
      segment.data = backing.data.first(descriptor.file_size);
      mapped.push_back(segment);
    }
  } catch (const std::bad_alloc&) {
    return S::host_error;
  }
  out = plan;
  segments = std::move(mapped);
  return S::ok;
}

api::ExecStatus capture_context(const thread::CpuContext& cpu, api::ArchSlice slice,
                                api::GuestContext& out) noexcept {
  out = {};
  if (!arm_slice(slice)) return api::ExecStatus::unsupported_slice;
  out.arch_slice = slice;
  out.state_flags = api::GuestStateFlags::context_valid |
                    api::GuestStateFlags::tsd_valid | api::GuestStateFlags::fp_state_valid;
  out.rip = cpu.pc;
  out.rsp = cpu.sp;
  out.status_flags = cpu.nzcv & kNzcv;
  out.carry = (cpu.nzcv & kCarry) != 0;
  out.tsd_base = cpu.tpidrro_el0;  // authoritative guest TSD register
  out.v0 = cpu.x[0];
  out.v1 = cpu.x[1];
  std::copy_n(cpu.x.begin(), out.args.size(), out.args.begin());
  return api::ExecStatus::ok;
}

api::ExecStatus set_tsd(const Guest& guest, thread::CpuContext& cpu, uint64_t tsd) noexcept {
  if (tsd && ((tsd & 7) || !guest.translate(tsd, 8, Read)))
    return api::ExecStatus::invalid_argument;
  // Darwin arm64 keeps the TSD base in TPIDRRO_EL0; TPIDR_EL0 is the
  // per-CPU/cluster token read by _os_cpu_number()/_os_cpu_cluster_number().
  cpu.tsd = cpu.tpidrro_el0 = cpu.x[18] = tsd;
  return api::ExecStatus::ok;
}

api::ExecStatus enter_context(const Guest& guest, const api::EnterRequest& request,
                              thread::CpuContext& out) noexcept {
  using S = api::ExecStatus;
  if (request.contract_version != api::kExecContractVersion ||
      (request.flags & ~api::kEnterFlagPreserveCarry)) return S::invalid_argument;
  if (!arm_slice(request.arch_slice)) return S::unsupported_slice;
  // The initial ABI SP may be at an empty stack's upper boundary or at
  // the first mapped byte after placing argv. A normal entry does not
  // dereference the unallocated red zone.
  if (!request.entry_rip || (request.entry_rip & 3) || (request.stack_pointer & 15) ||
      !guest.translate(request.entry_rip, 4, Execute) ||
      (!guest.translate(request.stack_pointer, 1, Write) &&
       (!request.stack_pointer || !guest.translate(request.stack_pointer - 1, 1, Write))))
    return S::invalid_argument;
  thread::CpuContext next{};
  next.pc = request.entry_rip;
  next.sp = request.stack_pointer;
  next.nzcv = static_cast<uint32_t>(request.status_flags) & kNzcv;
  if (!(request.flags & api::kEnterFlagPreserveCarry)) next.nzcv &= ~kCarry;
  std::copy(request.args.begin(), request.args.end(), next.x.begin());
  if (S status = set_tsd(guest, next, request.tsd_base); status != S::ok) return status;
  out = next;
  return S::ok;
}

api::ExecStatus decode_trap_arguments(const Trap& trap, DecodedTrap& out) noexcept {
  using S = api::ExecStatus;
  out = {};
  DecodedTrap d{};
  d.arm_number = trap.number;
  auto& r = d.request;
  uint64_t call = trap.number;
  size_t shift = 0;
  if (call == kPlatformCall) {
    r.trap_class = api::TrapClass::machdep;
    call = trap.x[3];
    if (call != 2 && call != 3) return S::invalid_argument;
  } else if (std::bit_cast<int64_t>(call) < 0) {
    r.trap_class = api::TrapClass::mach;
    call = uint64_t{0} - call;  // unsigned magnitude, no INT64_MIN overflow
  } else {
    r.trap_class = api::TrapClass::bsd;
    if (!call) {
      d.indirect = true;
      call = trap.x[0];
      shift = 1;
    }
  }
  if (call > kCallMask) return S::invalid_argument;
  r.call_number = static_cast<uint32_t>(call);
  r.raw_call_number = (uint32_t{api::trap_class_code(r.trap_class)} <<
                       api::kSyscallClassShift) | r.call_number;
  r.valid_arg_mask = 0xff;
  std::copy_n(trap.x + shift, r.args.size(), r.args.begin());
  out = d;
  return S::ok;
}

api::ExecStatus decode_trap(const Trap& trap, const thread::CpuContext& cpu,
                            DecodedTrap& out) noexcept {
  using S = api::ExecStatus;
  out = {};
  if (!cpu.pc || (cpu.pc & 3) || (cpu.sp & 15)) return S::invalid_argument;
  if (auto status = decode_trap_arguments(trap, out); status != S::ok) return status;
  out.request.resume_rip = cpu.pc;
  out.request.resume_rsp = cpu.sp;
  return S::ok;
}

api::ExecStatus encode_bsd_return(Trap& trap, const api::TrapResult& result) noexcept {
  using S = api::ExecStatus;
  if (result.contract_version != api::kTrapContractVersion ||
      result.action != api::TrapAction::Return) return S::invalid_argument;
  if (result.carry) {
    if (!(result.flags & api::kTrapResultFlagErrnoValid) ||
        result.errno_value <= 0) return S::invalid_argument;
    trap.x[0] = static_cast<uint32_t>(result.errno_value);
    trap.nzcv |= kCarry;
  } else {
    trap.x[0] = result.v0;
    trap.x[1] = result.v1;
    trap.nzcv &= ~kCarry;
  }
  return S::ok;
}

api::ExecStatus apply_trap_result(const Guest& guest, const DecodedTrap& decoded,
                                  const api::TrapResult& result,
                                  thread::CpuContext& cpu) noexcept {
  using S = api::ExecStatus;
  const auto& r = decoded.request;
  if (r.contract_version != api::kTrapContractVersion ||
      result.contract_version != api::kTrapContractVersion ||
      r.resume_rip != cpu.pc || r.resume_rsp != cpu.sp)
    return S::invalid_argument;
  if (result.action == api::TrapAction::Exit) return
      result.flags & api::kTrapResultFlagExitCodeValid ? S::ok : S::invalid_argument;
  if (result.action != api::TrapAction::Return) return S::invalid_state;
  thread::CpuContext next = cpu;
  if (result.resume_rip) next.pc = result.resume_rip;
  if (result.resume_rsp) next.sp = result.resume_rsp;
  if (!valid_control(guest, next.pc, next.sp)) return S::invalid_argument;
  switch (r.trap_class) {
    case api::TrapClass::bsd: {
      Trap trap{};
      trap.x[0] = next.x[0];
      trap.x[1] = next.x[1];
      trap.nzcv = next.nzcv;
      if (auto status = encode_bsd_return(trap, result); status != S::ok) return status;
      next.x[0] = trap.x[0];
      next.x[1] = trap.x[1];
      next.nzcv = trap.nzcv;
      break;
    }
    case api::TrapClass::mach:
      if (result.carry) return S::invalid_argument;
      next.x[0] = result.v0;  // ARM Mach trap preserves x1/NZCV
      break;
    case api::TrapClass::machdep:
      if (result.carry) return S::invalid_argument;
      if (r.call_number == 2) {
        if (!r.has_arg(0)) return S::invalid_argument;
        if (S status = set_tsd(guest, next, r.args[0]); status != S::ok) return status;
      } else if (r.call_number == 3) next.x[0] = next.tsd;
      else return S::invalid_argument;
      break;
    default: return S::invalid_argument;
  }
  cpu = next;
  return S::ok;
}

api::VmStatus MemoryBridge::reserve_exact(const api::ReserveRequest& request,
                                           api::Reservation& reservation, api::VmError& error) {
  using S = api::VmStatus;
  reservation = {};
  if (auto status = validate_reserve(guest_, request, error); status != S::ok)
    return status;
  const auto& range = request.range;
  // Avoid allocation failure after map_anonymous has acquired backing pages.
  try {
    guest_.mappings.reserve(guest_.mappings.size() + 1);
  } catch (const std::bad_alloc&) {
    return error_status(error, S::out_of_memory, range);
  }
  const auto protection = request.flags & api::kReserveFlagNoAccess ?
      api::MemoryProtection::none : request.protection;
  uint64_t addr = 0;
  if (guest_.map_anonymous(range.start, range.size(), static_cast<uint32_t>(protection),
                           true, &addr) != 0)
    return error_status(error, S::host_error, range);
  if (addr != range.start) {
    // Underlying exact-map contract violated. Never claim exact success.
    return error_status(error, S::rollback_failed, range);
  }
  reservation.region_id = region_id(range.start);
  reservation.flags = request.flags;
  reservation.protection = protection;
  reservation.range = range;
  return error_status(error, S::ok);
}

api::VmStatus MemoryBridge::reserve_batch(const api::ReserveBatchRequest& request,
                                           api::ReserveBatchResult& result, api::VmError& error) {
  using S = api::VmStatus;
  result = {};
  if (request.contract_version != api::kVmContractVersion ||
      request.request_count > request.requests.size())
    return error_status(error, S::invalid_argument);
  // Preflight every descriptor before any mapping. Real allocation/observer
  // failures below are rolled back only for ranges created by this batch.
  for (uint32_t i = 0; i < request.request_count; ++i) {
    const auto& r = request.requests[i];
    if (auto status = validate_reserve(guest_, r, error); status != S::ok)
      return status;
    for (uint32_t j = 0; j < i; ++j) {
      if (r.range.overlaps(request.requests[j].range)) {
        auto status = error_status(error, S::overlap, r.range);
        error.conflict_range = request.requests[j].range;
        return status;
      }
    }
  }
  for (uint32_t i = 0; i < request.request_count; ++i) {
    api::Reservation reservation{};
    auto status = reserve_exact(request.requests[i], reservation, error);
    if (status == S::ok) {
      result.reservations[result.reserved_count++] = reservation;
      continue;
    }
    result.rollback.attempted = result.reserved_count;
    while (result.reserved_count) {
      const auto& made = result.reservations[--result.reserved_count];
      if (guest_.deallocate(made.range.start, made.range.size()) == 0)
        ++result.rollback.rolled_back;
      else
        ++result.rollback.failed;
    }
    error.rollback = result.rollback;
    if (result.rollback.failed) error.status = S::rollback_failed;
    return error.status;
  }
  return error_status(error, S::ok);
}

api::VmStatus MemoryBridge::protect(const api::GuestRange& range,
                                     api::MemoryProtection protection, api::VmError& error) {
  using S = api::VmStatus;
  // Already-installed image regions may lie below the anonymous allocation
  // floor. This permits only protection changes to a fully mapped range,
  // never a new reservation nor an increase beyond the existing maximum.
  if (auto status = validate_range(range, error, false); status != S::ok) return status;
  if (!api::is_valid_protection(protection)) return error_status(error, S::invalid_argument, range);
  // Darwin mprotect reports a hole before testing any maximum protection.
  if (auto status = validate_access(guest_, range.start, range.size(), 0, error);
      status != S::ok) return status;
  if (auto status = validate_access(guest_, range.start, range.size(),
                                    static_cast<uint32_t>(protection), error, true);
      status != S::ok) return status;
  try {
    if (guest_.protect(range.start, range.size(), static_cast<uint32_t>(protection)) != 0)
      return error_status(error, guest_.memory_consistent() ? S::host_error : S::rollback_failed, range);
  } catch (const std::bad_alloc&) {
    return error_status(error, S::out_of_memory, range);
  }
  return error_status(error, S::ok);
}

api::VmStatus MemoryBridge::unmap(const api::GuestRange& range, api::VmError& error) {
  using S = api::VmStatus;
  if (auto status = validate_range(range, error); status != S::ok) return status;
  return guest_.deallocate_checked(range, error);
}

api::MappingLifetime MemoryBridge::mapping_lifetime(
    uint64_t address, uint64_t length, api::MemoryProtection access) const noexcept {
  if (!api::is_valid_protection(access)) return {};
  return {guest_.wait_identity(address, length, static_cast<uint32_t>(access))};
}

bool MemoryBridge::find_region(uint64_t address, api::SparseRegion& region) const {
  region = {};
  if (!guest_.memory_consistent()) return false;
  const auto* m = at(guest_, address);
  if (!m || !m->host) return false;
  region.region_id = region_id(m->begin);
  region.state = api::RegionState::mapped;
  region.range = {m->begin, m->end};
  region.protection = static_cast<api::MemoryProtection>(m->protection);
  region.max_protection = static_cast<api::MemoryProtection>(m->maximum);
  return true;
}

api::VmStatus MemoryBridge::check(uint64_t address, size_t len,
                                   api::MemoryProtection access, api::VmError& error) const {
  if (!api::is_valid_protection(access))
    return error_status(error, api::VmStatus::invalid_argument);
  return validate_access(guest_, address, len, static_cast<uint32_t>(access), error);
}

api::VmStatus MemoryBridge::copy_in(void* host_dst, uint64_t address, size_t len,
                                    api::VmError& error) {
  using S = api::VmStatus;
  if (!host_dst && len) return error_status(error, S::invalid_argument);
  if (auto status = validate_access(guest_, address, len, Read, error); status != S::ok)
    return status;
  // Precise VmStatus classification above is separate from the common
  // checked-span copy provider. GuestCopyRange owns the atomic preflight
  // and copy semantics for ordinary guest data access across all services.
  try {
    api::GuestCopyRange range;
    if (!range.prepare(guest_memory_view(guest_), address, len, api::MemoryProtection::read) ||
        !range.copy_in(host_dst, len))
      return error_status(error, S::unmapped, {address, address + len});
  } catch (const std::bad_alloc&) {
    return error_status(error, S::out_of_memory, {address, address + len});
  }
  return S::ok;
}

api::VmStatus MemoryBridge::copy_out(uint64_t address, const void* host_src, size_t len,
                                     api::VmError& error) {
  using S = api::VmStatus;
  if (!host_src && len) return error_status(error, S::invalid_argument);
  if (auto status = validate_access(guest_, address, len, Write, error); status != S::ok)
    return status;
  try {
    api::GuestCopyRange range;
    if (!range.prepare(guest_memory_view(guest_), address, len, api::MemoryProtection::write) ||
        !range.copy_out(host_src, len))
      return error_status(error, S::unmapped, {address, address + len});
  } catch (const std::bad_alloc&) {
    return error_status(error, S::out_of_memory, {address, address + len});
  }
  return S::ok;
}

}  // namespace cider::unrosetta2::contract
