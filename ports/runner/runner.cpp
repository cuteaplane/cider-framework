// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A `cider` runner implementation.

#include "runner/runner.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <string_view>
#include <sys/stat.h>
#include <utility>

#include "arch/x86_64/entry/state.h"
#include "arch/x86_64/image/dyld_load.h"
#include "arch/x86_64/image/fat.h"
#include "arch/x86_64/machine/commpage.h"
#include "arch/x86_64/machine/sysctl.h"
#include "arch/x86_64/threads/thread_lifecycle.h"
#include "arch/x86_64/trap/regs.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/host_services.h"
#include "bridge/minimal/minimal_bridge.h"
#include "host/linux/sud/selector.h"
#include "runner/banner.h"
#include "runner/image_api.h"

namespace cider::runner {

namespace {

using api::GuestRange;
using api::ImageSegment;
using api::ImageStatus;
using api::MemoryProtection;
using api::ReserveBatchRequest;
using api::ReserveBatchResult;
using api::ReserveRequest;
using api::SparseRegion;
using api::VmError;
using api::VmStatus;
using host::linuxvm::GuestMemory;

const char* image_status_name(ImageStatus status) noexcept {
  switch (status) {
    case ImageStatus::ok:
      return "ok";
    case ImageStatus::invalid_argument:
      return "invalid_argument";
    case ImageStatus::truncated:
      return "truncated";
    case ImageStatus::unsupported_arch:
      return "unsupported_arch";
    case ImageStatus::unsupported_slice:
      return "unsupported_slice";
    case ImageStatus::unsupported_interpreter:
      return "unsupported_interpreter";
    case ImageStatus::bounds_violation:
      return "bounds_violation";
    case ImageStatus::segment_overlap:
      return "segment_overlap";
    case ImageStatus::misaligned_segment:
      return "misaligned_segment";
    case ImageStatus::no_entry:
      return "no_entry";
    case ImageStatus::non_executable_entry:
      return "non_executable_entry";
    case ImageStatus::invalid_zero_fill:
      return "invalid_zero_fill";
    case ImageStatus::too_many_segments:
      return "too_many_segments";
    case ImageStatus::stack_invalid:
      return "stack_invalid";
    case ImageStatus::host_error:
      return "host_error";
  }
  return "unknown";
}

const char* vm_status_name(VmStatus status) noexcept {
  switch (status) {
    case VmStatus::ok:
      return "ok";
    case VmStatus::invalid_argument:
      return "invalid_argument";
    case VmStatus::misaligned:
      return "misaligned";
    case VmStatus::overflow:
      return "overflow";
    case VmStatus::overlap:
      return "overlap";
    case VmStatus::address_conflict:
      return "address_conflict";
    case VmStatus::not_reserved:
      return "not_reserved";
    case VmStatus::unmapped:
      return "unmapped";
    case VmStatus::permission_denied:
      return "permission_denied";
    case VmStatus::out_of_memory:
      return "out_of_memory";
    case VmStatus::host_error:
      return "host_error";
    case VmStatus::rollback_failed:
      return "rollback_failed";
  }
  return "unknown";
}

std::string format_vm_error(const char* action, const GuestRange& range,
                            VmStatus status, const VmError& error) {
  char buffer[512];
  std::snprintf(
      buffer, sizeof(buffer),
      "%s failed: status=%d(%s) host_errno=%d conflict=[0x%llx,0x%llx) "
      "failing=[0x%llx,+0x%llx) rollback=%u/%u/%u",
      action, static_cast<int>(status), vm_status_name(status),
      error.host_errno,
      static_cast<unsigned long long>(error.conflict_range.start),
      static_cast<unsigned long long>(error.conflict_range.end),
      static_cast<unsigned long long>(error.failing_start),
      static_cast<unsigned long long>(error.failing_size),
      error.rollback.attempted, error.rollback.rolled_back,
      error.rollback.failed);
  std::string result(buffer);
  if (range.start != error.failing_start ||
      range.end != error.failing_start + error.failing_size) {
    char range_buf[96];
    std::snprintf(range_buf, sizeof(range_buf), " range=[0x%llx,0x%llx)",
                  static_cast<unsigned long long>(range.start),
                  static_cast<unsigned long long>(range.end));
    result += range_buf;
  }
  return result;
}

// Darwin __PAGEZERO is a no-access, zero-filled guard starting at address 0.
// Linux refuses MAP_FIXED_NOREPLACE below mmap_min_addr (typically 65536), so
// it is intentionally left unmapped: guest accesses at address 0 still fault,
// and A5 validates that no loadable segment overlaps it.
bool is_darwin_pagezero(const ImageSegment& segment) noexcept {
  return segment.vm_addr == 0 && segment.vmsize > 0 &&
         segment.file_size == 0 &&
         segment.initial_protection == MemoryProtection::none;
}

struct SegmentLoad {
  uint32_t segment_index = 0;
  uint32_t batch_slot = 0;
  bool copy_file = false;
  bool apply_protection = false;
};

// Dispatches a decoded trap through the active bridge implementation.
// Returns false for malformed bridge requests that must reject the guest trap.
using BridgeDispatchFn = bool (*)(void* bridge, const api::TrapRequest& request,
                                  api::TrapResult& result, int32_t& status,
                                  uint64_t& detail) noexcept;

bool dispatch_minimal_bridge(void* bridge, const api::TrapRequest& request,
                             api::TrapResult& result, int32_t& status,
                             uint64_t& detail) noexcept {
  auto* minimal = static_cast<bridge::minimal::MinimalBridge*>(bridge);
  const bridge::minimal::BridgeResult bridge_result = minimal->dispatch(request);
  status = static_cast<int32_t>(bridge_result.status);
  detail = bridge_result.detail;
  result = bridge_result.trap;
  return bridge_result.status == bridge::minimal::BridgeStatus::ok;
}

bool dispatch_darwin_bridge(void* bridge, const api::TrapRequest& request,
                            api::TrapResult& result, int32_t& status,
                            uint64_t& detail) noexcept {
  auto* darwin = static_cast<bridge::darwin::DarwinBridge*>(bridge);
  const bridge::darwin::BridgeDispatchResult bridge_result =
      darwin->dispatch(request);
  status = static_cast<int32_t>(bridge_result.status);
  detail = bridge_result.detail;
  result = bridge_result.trap;
  return bridge_result.status == bridge::darwin::BridgeDispatchStatus::ok;
}

// Per-execution state shared with the A2 SUD SIGSYS callback.
struct TrapLoopContext {
  GuestMemory* memory = nullptr;
  void* bridge = nullptr;
  BridgeDispatchFn dispatch = nullptr;
  uint64_t initial_stack_pointer = 0;
  uint64_t return_stub = 0;
  bool exit_requested = false;
  int32_t exit_code = 0;
  bool rejected = false;
  int32_t reject_status = 0;
  uint64_t reject_detail = 0;
  uint64_t trap_count = 0;
};

bool guest_stack_read(void* context, uint64_t guest_address, void* host_dst,
                      std::size_t length) noexcept {
  auto* memory = static_cast<GuestMemory*>(context);
  if (memory == nullptr) {
    return false;
  }
  VmError vm_error{};
  return memory->copy_in(host_dst, guest_address, length, vm_error) == VmStatus::ok;
}

// Redirects the saved SUD signal frame to the global A1 return stub so that
// enter_guest unwinds cleanly to the host with host callee-saved/FP state
// restored. In process_start mode the guest entered with rsp == initial_rsp
// (with [rsp] == argc); no return slot was written onto the guest stack, so the
// stub address comes directly from A1 and rsp is restored to initial_rsp.
bool redirect_to_return_stub(TrapLoopContext& ctx,
                             cider::sud::SyscallFrame& frame) noexcept {
  if (ctx.return_stub == 0) {
    ctx.rejected = true;
    ctx.reject_status = static_cast<int32_t>(VmStatus::host_error);
    return false;
  }
  frame.rip = ctx.return_stub;
  frame.rsp = ctx.initial_stack_pointer;
  return true;
}

void reject_and_exit_guest(TrapLoopContext& ctx, cider::sud::SyscallFrame& frame,
                           int32_t status, uint64_t detail) noexcept {
  ctx.rejected = true;
  ctx.reject_status = status;
  ctx.reject_detail = detail;
  ctx.exit_requested = true;
  ctx.exit_code = kExitExecutionError;
  if (redirect_to_return_stub(ctx, frame)) {
    frame.rax = static_cast<uint64_t>(static_cast<uint32_t>(kExitExecutionError));
  }
}

// A2 SyscallHandler: SUD SIGSYS callback. Runs with selector == ALLOW on the
// dedicated altstack (installed by A2).
void cider_sud_trap_handler(cider::sud::SyscallFrame& frame, void* user_data) noexcept {
  auto* ctx = static_cast<TrapLoopContext*>(user_data);
  if (ctx == nullptr || ctx->memory == nullptr || ctx->bridge == nullptr ||
      ctx->dispatch == nullptr) {
    return;
  }
  ++ctx->trap_count;

  cider::arch::x86_64::Registers regs{};
  regs.rax = frame.rax;
  regs.rcx = frame.rcx;
  regs.rdx = frame.rdx;
  regs.rsi = frame.rsi;
  regs.rdi = frame.rdi;
  regs.rsp = frame.rsp;
  regs.r8 = frame.r8;
  regs.r9 = frame.r9;
  regs.r10 = frame.r10;
  regs.r11 = frame.r11;
  regs.rip = frame.rip;
  regs.rflags = frame.rflags;

  cider::arch::x86_64::GuestStackReader reader{};
  reader.context = ctx->memory;
  reader.read = &guest_stack_read;

  api::TrapRequest request{};
  uint64_t restart_rip = 0;
  const cider::arch::x86_64::TrapCodecStatus decode_status =
      cider::arch::x86_64::decode(regs, &reader, request, &restart_rip);
  if (decode_status != cider::arch::x86_64::TrapCodecStatus::ok) {
    // Unknown class / unreadable stack args / bad RIP: reject the trap and
    // terminate the guest loop cleanly rather than dispatch partial arguments.
    reject_and_exit_guest(*ctx, frame, static_cast<int32_t>(decode_status),
                          frame.rax);
    return;
  }

  api::TrapResult result{};
  int32_t dispatch_status = 0;
  uint64_t dispatch_detail = 0;
  if (!ctx->dispatch(ctx->bridge, request, result, dispatch_status,
                     dispatch_detail)) {
    // Mach/machdep rejections and invalid bridge requests are explicit.
    reject_and_exit_guest(*ctx, frame, dispatch_status, dispatch_detail);
    return;
  }

  if (result.action == api::TrapAction::Restart && result.resume_rip == 0) {
    result.resume_rip = restart_rip;
  }

  // Encode the dispatcher decision (validates contract/action/class). For
  // TrapAction::Exit the encoder leaves registers untouched by contract.
  const cider::arch::x86_64::TrapCodecStatus encode_status =
      cider::arch::x86_64::encode(request, result, regs);
  if (encode_status != cider::arch::x86_64::TrapCodecStatus::ok) {
    reject_and_exit_guest(*ctx, frame, static_cast<int32_t>(encode_status),
                          static_cast<uint64_t>(request.raw_call_number));
    return;
  }

  if (result.action == api::TrapAction::Exit) {
    ctx->exit_requested = true;
    ctx->exit_code = result.exit_code;
    if (redirect_to_return_stub(*ctx, frame)) {
      frame.rax = static_cast<uint64_t>(static_cast<uint32_t>(result.exit_code));
    }
    return;
  }

  // Write the encoded visitor state back into the SUD signal frame.
  frame.rax = regs.rax;
  frame.rdi = regs.rdi;
  frame.rsi = regs.rsi;
  frame.rdx = regs.rdx;
  frame.r10 = regs.r10;
  frame.r8 = regs.r8;
  frame.r9 = regs.r9;
  frame.rcx = regs.rcx;
  frame.r11 = regs.r11;
  frame.rip = regs.rip;
  frame.rsp = regs.rsp;
  frame.rflags = regs.rflags;
}

}  // namespace

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out,
                     std::string& error) {
  out.clear();
  error.clear();
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!file.is_open()) {
    error = "cannot open image file: " + std::string(std::strerror(errno));
    return false;
  }
  const std::streamoff end = file.tellg();
  if (end < 0) {
    error = "cannot determine image file size";
    return false;
  }
  const uint64_t size = static_cast<uint64_t>(end);
  if (size > static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
    error = "image file is too large for host address space";
    return false;
  }
  out.resize(static_cast<std::size_t>(size));
  file.seekg(0, std::ios::beg);
  if (!out.empty() &&
      !file.read(reinterpret_cast<char*>(out.data()),
                 static_cast<std::streamsize>(out.size()))) {
    error = "failed to read image file";
    out.clear();
    return false;
  }
  return true;
}

api::GuestContext make_initial_guest_context(const api::ImagePlan& plan,
                                             uint64_t tsd_base) {
  api::GuestContext context{};
  context.contract_version = api::kExecContractVersion;
  context.state_flags = api::GuestStateFlags::context_valid |
                        api::GuestStateFlags::tsd_valid;
  context.arch_slice = plan.arch_slice;
  context.rip = plan.entry_rip;
  context.rsp = plan.stack.initial_rsp;
  context.tsd_base = tsd_base;
  context.carry = 0;
  context.errno_value = 0;
  return context;
}

namespace {

// Shared A4 mapping half: validates entry permissions and stack/TSD geometry,
// atomically reserves segments + stack guard + stack + guest TSD page, copies
// file-backed segments (from the selected Mach-O slice) and the initial stack,
// applies final protections and verifies the entry/TSD regions.
bool map_plan_to_memory(const uint8_t* image_bytes, std::size_t image_size,
                        api::ImagePlan plan, std::vector<uint8_t> stack_backing,
                        LoadedImage& out, std::string& error) {
  // 2. Runner-side entry permission validation (independent of A5/B2).
  bool entry_found = false;
  uint32_t entry_segment_index = 0;
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    const ImageSegment& segment = plan.segments[i];
    if (segment.vmsize == 0) {
      continue;
    }
    const uint64_t segment_end = segment.vm_addr + segment.vmsize;
    if (plan.entry_rip >= segment.vm_addr && plan.entry_rip < segment_end) {
      if (!api::has_protection(segment.initial_protection,
                               MemoryProtection::execute)) {
        error = "entry rip 0x" + std::to_string(plan.entry_rip) +
                " is inside a non-executable segment";
        return false;
      }
      entry_found = true;
      entry_segment_index = i;
      break;
    }
  }
  if (!entry_found) {
    error = "entry rip is not contained in any executable image segment";
    return false;
  }

  // Stack geometry sanity before constructing the A4 reservation batch.
  if (plan.stack.size == 0 || plan.stack.base == 0 ||
      (plan.stack.base & (api::kGuestPageSize - 1)) != 0 ||
      (plan.stack.size & (api::kGuestPageSize - 1)) != 0 ||
      (plan.stack.guard_size & (api::kGuestPageSize - 1)) != 0) {
    error = "image plan produced an invalid stack geometry";
    return false;
  }
  if (plan.stack.size != stack_backing.size()) {
    error = "image plan stack size does not match the stack backing buffer";
    return false;
  }
  if (plan.stack.size > std::numeric_limits<uint64_t>::max() - plan.stack.base) {
    error = "stack range overflows 64-bit address space";
    return false;
  }
  const uint64_t stack_end = plan.stack.base + plan.stack.size;
  if (stack_end > host::linuxvm::kGuestAddressSpaceEnd) {
    error = "stack range exceeds 47-bit guest address space";
    return false;
  }
  const bool has_stack_guard =
      (plan.stack.flags & api::kStackFlagGuardBelow) != 0 &&
      plan.stack.guard_size > 0;
  const uint64_t stack_guard_start =
      has_stack_guard ? plan.stack.base - plan.stack.guard_size : 0;
  if (has_stack_guard && plan.stack.base < plan.stack.guard_size) {
    error = "stack guard range underflows base";
    return false;
  }

  // TSD backing page must be page-aligned, mapped RW, and disjoint from the
  // image/stack ranges (A4 rejects overlaps).
  const uint64_t tsd_base = kDefaultGuestTsdBase;
  const uint64_t tsd_size = kDefaultGuestTsdSize;
  if ((tsd_base & (api::kGuestPageSize - 1)) != 0 || tsd_size == 0 ||
      (tsd_size & (api::kGuestPageSize - 1)) != 0 ||
      tsd_base >= host::linuxvm::kGuestAddressSpaceEnd ||
      tsd_size > host::linuxvm::kGuestAddressSpaceEnd - tsd_base) {
    error = "invalid guest TSD geometry";
    return false;
  }

  // 3. A4: one atomic reserve_batch for loadable segments + stack guard +
  //    stack + guest TSD page. Intermediate permissions are R/W so copy_out
  //    can populate file/stack bytes; final protections follow with protect().
  ReserveBatchRequest batch{};
  batch.contract_version = api::kVmContractVersion;
  std::vector<SegmentLoad> loads;
  loads.reserve(plan.segment_count);

  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    const ImageSegment& segment = plan.segments[i];
    if (segment.vmsize == 0) {
      continue;
    }
    if (is_darwin_pagezero(segment)) {
      // See comment above is_darwin_pagezero(): no host mapping is placed.
      continue;
    }
    if (batch.request_count >= api::kMaxReserveBatch) {
      error = "image requires more than 64 atomic reservation entries";
      return false;
    }

    const uint64_t segment_end = segment.vm_addr + segment.vmsize;
    const bool no_access_guard =
        segment.initial_protection == MemoryProtection::none &&
        segment.file_size == 0;

    ReserveRequest request{};
    request.contract_version = api::kVmContractVersion;
    request.range = GuestRange{segment.vm_addr, segment_end};
    request.alignment = static_cast<uint32_t>(api::kGuestPageSize);
    request.protection =
        no_access_guard ? MemoryProtection::none
                        : (MemoryProtection::read | MemoryProtection::write);
    request.flags = api::kReserveFlagFixedNoreplace |
                    (no_access_guard ? api::kReserveFlagNoAccess
                                     : api::kReserveFlagAnonymous);
    if (!no_access_guard &&
        (segment.flags & api::kSegmentFlagZeroFill) != 0) {
      request.flags |= api::kReserveFlagZeroFill;
    }

    SegmentLoad load{};
    load.segment_index = i;
    load.batch_slot = batch.request_count;
    load.copy_file = segment.file_size > 0;
    load.apply_protection = !no_access_guard;
    batch.requests[batch.request_count] = request;
    ++batch.request_count;
    loads.push_back(load);
  }

  uint32_t stack_guard_slot = 0;
  if (has_stack_guard) {
    if (batch.request_count >= api::kMaxReserveBatch) {
      error = "reservation batch full before stack guard";
      return false;
    }
    ReserveRequest guard_request{};
    guard_request.contract_version = api::kVmContractVersion;
    guard_request.range = GuestRange{stack_guard_start, plan.stack.base};
    guard_request.alignment = static_cast<uint32_t>(api::kGuestPageSize);
    guard_request.protection = MemoryProtection::none;
    guard_request.flags =
        api::kReserveFlagFixedNoreplace | api::kReserveFlagNoAccess;
    stack_guard_slot = batch.request_count;
    batch.requests[batch.request_count] = guard_request;
    ++batch.request_count;
  }

  uint32_t stack_slot = 0;
  if (batch.request_count >= api::kMaxReserveBatch) {
    error = "reservation batch full before stack";
    return false;
  }
  ReserveRequest stack_request{};
  stack_request.contract_version = api::kVmContractVersion;
  stack_request.range = GuestRange{plan.stack.base, stack_end};
  stack_request.alignment = static_cast<uint32_t>(api::kGuestPageSize);
  stack_request.protection =
      MemoryProtection::read | MemoryProtection::write;
  stack_request.flags = api::kReserveFlagFixedNoreplace |
                        api::kReserveFlagAnonymous |
                        api::kReserveFlagZeroFill;
  stack_slot = batch.request_count;
  batch.requests[batch.request_count] = stack_request;
  ++batch.request_count;

  if (batch.request_count >= api::kMaxReserveBatch) {
    error = "reservation batch full before guest TSD";
    return false;
  }
  ReserveRequest tsd_request{};
  tsd_request.contract_version = api::kVmContractVersion;
  tsd_request.range = GuestRange{tsd_base, tsd_base + tsd_size};
  tsd_request.alignment = static_cast<uint32_t>(api::kGuestPageSize);
  tsd_request.protection =
      MemoryProtection::read | MemoryProtection::write;
  tsd_request.flags = api::kReserveFlagFixedNoreplace |
                      api::kReserveFlagAnonymous |
                      api::kReserveFlagZeroFill;
  const uint32_t tsd_slot = batch.request_count;
  batch.requests[batch.request_count] = tsd_request;
  ++batch.request_count;

  if (batch.request_count == 0 || batch.request_count > api::kMaxReserveBatch) {
    error = "invalid reservation batch size";
    return false;
  }

  auto memory = std::make_unique<GuestMemory>();
  ReserveBatchResult batch_result{};
  VmError vm_error{};
  const VmStatus reserve_status =
      memory->reserve_batch(batch, batch_result, vm_error);
  if (reserve_status != VmStatus::ok) {
    error = format_vm_error("A4 reserve_batch",
                            GuestRange{plan.stack.base, stack_end},
                            reserve_status, vm_error);
    return false;
  }
  if (batch_result.reserved_count != batch.request_count) {
    error = "A4 reserve_batch returned an unexpected reservation count";
    return false;
  }

  // 4. Copy file-backed segment contents and the initial stack into guest
  //    memory. Anonymous pages are already zero, giving zero-fill tails and
  //    a zero-initialized TSD page.
  for (const SegmentLoad& load : loads) {
    if (!load.copy_file) {
      continue;
    }
    const ImageSegment& segment = plan.segments[load.segment_index];
    if (segment.file_offset > image_size ||
        segment.file_size > image_size - segment.file_offset ||
        segment.file_size > static_cast<uint64_t>(
                                std::numeric_limits<std::size_t>::max())) {
      error = "segment file range escaped the loaded image";
      return false;
    }
    const VmStatus copy_status = memory->copy_out(
        segment.vm_addr, image_bytes + segment.file_offset,
        static_cast<std::size_t>(segment.file_size), vm_error);
    if (copy_status != VmStatus::ok) {
      const GuestRange range{segment.vm_addr,
                             segment.vm_addr + segment.vmsize};
      error = format_vm_error("A4 segment copy_out", range, copy_status,
                              vm_error);
      return false;
    }
  }

  const VmStatus stack_copy_status =
      memory->copy_out(plan.stack.base, stack_backing.data(),
                       stack_backing.size(), vm_error);
  if (stack_copy_status != VmStatus::ok) {
    error = format_vm_error("A4 stack copy_out",
                            GuestRange{plan.stack.base, stack_end},
                            stack_copy_status, vm_error);
    return false;
  }

  // 5. Apply each segment's final initial_protection (e.g. R|X for __TEXT).
  for (const SegmentLoad& load : loads) {
    if (!load.apply_protection) {
      continue;
    }
    const ImageSegment& segment = plan.segments[load.segment_index];
    const GuestRange range{segment.vm_addr,
                           segment.vm_addr + segment.vmsize};
    const VmStatus protect_status =
        memory->protect(range, segment.initial_protection, vm_error);
    if (protect_status != VmStatus::ok) {
      error = format_vm_error("A4 segment protect", range, protect_status,
                              vm_error);
      return false;
    }
  }

  // 6. Final entry permission verification through A4's region table.
  SparseRegion entry_region{};
  if (!memory->find_region(plan.entry_rip, entry_region)) {
    error = "entry rip is not reserved in A4 guest memory";
    return false;
  }
  if (entry_region.state != api::RegionState::mapped) {
    error = "entry segment is not in mapped state";
    return false;
  }
  if (!api::has_protection(entry_region.protection,
                           MemoryProtection::execute)) {
    error = "entry segment lacks execute permission after load";
    return false;
  }
  if (!entry_region.range.contains(plan.entry_rip)) {
    error = "entry region does not contain entry rip";
    return false;
  }

  SparseRegion tsd_region{};
  if (!memory->find_region(tsd_base, tsd_region) ||
      tsd_region.state != api::RegionState::mapped ||
      !api::has_protection(tsd_region.protection, MemoryProtection::read) ||
      !api::has_protection(tsd_region.protection, MemoryProtection::write)) {
    error = "guest TSD page is not mapped read/write";
    return false;
  }

  out.plan = std::move(plan);
  out.memory = std::move(memory);
  out.stack_backing = std::move(stack_backing);
  out.tsd_base = tsd_base;
  out.tsd_size = tsd_size;
  out.entry_segment_index = entry_segment_index;
  out.stack_guard_start = stack_guard_start;
  out.stack_guard_size = has_stack_guard ? out.plan.stack.guard_size : 0;
  out.has_stack_guard = has_stack_guard;
  (void)stack_guard_slot;
  (void)stack_slot;
  (void)tsd_slot;
  return true;
}

}  // namespace

bool load_image_file(const std::string& path, LoadedImage& out,
                     std::string& error) {
  out = LoadedImage{};
  error.clear();

  std::vector<uint8_t> file_bytes;
  if (!read_file_bytes(path, file_bytes, error)) {
    return false;
  }

  // 1. A5: parse, validate, build ImagePlan + Darwin initial stack.
  std::vector<uint8_t> stack_backing(
      static_cast<std::size_t>(kDefaultGuestStackSize), 0);
  const char* argv0 = path.c_str();
  cider::image::StackSpec stack_spec{};
  stack_spec.base = kDefaultGuestStackBase;
  stack_spec.size = kDefaultGuestStackSize;
  stack_spec.guard_size = kDefaultGuestStackGuardSize;
  stack_spec.argc = 1;
  stack_spec.envc = 0;
  stack_spec.apple_count = 0;
  stack_spec.argv = &argv0;
  stack_spec.envp = nullptr;
  stack_spec.apple = nullptr;

  cider::image::BuildOptions options{};
  options.stack = stack_spec;
  options.stack_backing = stack_backing.data();
  options.stack_backing_size = stack_backing.size();

  api::ImagePlan plan{};
  cider::image::ImageError image_error{};
  const ImageStatus image_status = cider::image::build_image_plan(
      file_bytes.data(), file_bytes.size(), options, plan, &image_error);
  if (image_status != ImageStatus::ok) {
    char buffer[320];
    std::snprintf(buffer, sizeof(buffer),
                  "image rejected by A5: status=%d(%s) command=0x%x detail=0x%llx",
                  static_cast<int>(image_status),
                  image_status_name(image_status), image_error.command,
                  static_cast<unsigned long long>(image_error.detail));
    error = buffer;
    return false;
  }
  return map_plan_to_memory(file_bytes.data(), file_bytes.size(),
                            std::move(plan), std::move(stack_backing), out,
                            error);
}

bool load_image_file_phase1b(const std::string& path, const std::string& root,
                             LoadedImage& out, std::string& error) {
  out = LoadedImage{};
  error.clear();

  std::vector<uint8_t> file_bytes;
  if (!read_file_bytes(path, file_bytes, error)) {
    return false;
  }

  // B3: single machine snapshot drives the Commpage, sysctl replies and the
  // CpuProfile used for B2 FAT slice selection.
  const cider::arch::x86_64::machine::MachineInfo& machine =
      cider::arch::x86_64::machine::machine_info();
  api::CpuProfile cpu{};
  cpu.contract_version = api::kCpuContractVersion;
  cpu.arch_slice = api::ArchSlice::x86_64;
  cpu.family = machine.family;
  cpu.model = machine.model;
  cpu.stepping = machine.stepping;
  cpu.page_size = api::kGuestPageSize;
  cpu.commpage_base = cider::arch::x86_64::machine::kCommpageBase;
  cpu.commpage_size = cider::arch::x86_64::machine::kCommpageSize;
  cpu.capabilities = machine.capabilities;
  cpu.host_capabilities = machine.capabilities;
  cpu.tsc_hz = machine.clock.tsc_reliable ? machine.clock.tsc_hz : 0;

  std::string executable_path = path;
  if (executable_path.size() >= cider::image::kDynamicPathMax) {
    const std::size_t slash = executable_path.find_last_of('/');
    if (slash != std::string::npos && slash + 1 < executable_path.size()) {
      executable_path = executable_path.substr(slash + 1);
    }
    if (executable_path.size() >= cider::image::kDynamicPathMax) {
      executable_path = "/bin/cider-guest";
    }
  }

  std::vector<uint8_t> stack_backing(
      static_cast<std::size_t>(kDefaultGuestStackSize), 0);

  // 1. B2: FAT/FAT_64 slice selection + dynamic LC_MAIN/LC_LOAD_DYLINKER
  //    launch plan with the Darwin initial stack (executable_path= apple[]).
  const char* argv0 = executable_path.c_str();
  cider::image::DynamicBuildOptions dynamic_options{};
  dynamic_options.executable_path = executable_path.c_str();
  dynamic_options.stack.base = kDefaultGuestStackBase;
  dynamic_options.stack.size = kDefaultGuestStackSize;
  dynamic_options.stack.guard_size = kDefaultGuestStackGuardSize;
  dynamic_options.stack.argc = 1;
  dynamic_options.stack.envc = 0;
  dynamic_options.stack.apple_count = 0;
  dynamic_options.stack.argv = &argv0;
  dynamic_options.stack.envp = nullptr;
  dynamic_options.stack.apple = nullptr;
  dynamic_options.stack_backing = stack_backing.data();
  dynamic_options.stack_backing_size = stack_backing.size();

  cider::image::DynamicLoadPlan dynamic_plan{};
  cider::image::DynamicLoadError dynamic_error{};
  const ImageStatus dynamic_status = cider::image::build_dynamic_load_plan(
      file_bytes.data(), file_bytes.size(), cpu, dynamic_options,
      dynamic_plan, &dynamic_error);
  if (dynamic_status == ImageStatus::ok) {
    if (dynamic_plan.slice_offset > file_bytes.size() ||
        dynamic_plan.slice_size >
            file_bytes.size() - dynamic_plan.slice_offset) {
      error = "B2 produced an out-of-bounds slice view";
      return false;
    }
    api::ImagePlan plan{};
    plan.contract_version = api::kImageContractVersion;
    plan.arch_slice = dynamic_plan.arch_slice;
    plan.flags = api::kImagePlanFlagNone;
    if ((dynamic_plan.flags & cider::image::kDynamicFlagPie) != 0) {
      plan.flags |= api::kImagePlanFlagPie;
    }
    if ((dynamic_plan.flags & cider::image::kDynamicFlagHasZeroFill) != 0) {
      plan.flags |= api::kImagePlanFlagHasZeroFill;
    }
    plan.segment_count = dynamic_plan.segment_count;
    for (uint32_t i = 0; i < dynamic_plan.segment_count; ++i) {
      plan.segments[i] = dynamic_plan.segments[i];
    }
    plan.cache_dependency_count = 0;
    plan.entry_rip = dynamic_plan.entry_rip;
    plan.stack = dynamic_plan.stack;

    const uint8_t* slice_bytes =
        file_bytes.data() + static_cast<std::size_t>(dynamic_plan.slice_offset);
    if (!map_plan_to_memory(slice_bytes,
                            static_cast<std::size_t>(dynamic_plan.slice_size),
                            std::move(plan), std::move(stack_backing), out,
                            error)) {
      return false;
    }
    out.phase1b = true;
    out.dynamic_image = true;
    out.from_fat = dynamic_plan.selected_from_fat != 0;
    out.root = root;
    out.dylinker_path = dynamic_plan.dylinker_path;
    return true;
  }

  // 2. B2 slice selection + A5 static plan for static (thin or FAT) images.
  cider::image::SelectedSlice slice{};
  cider::image::FatError fat_error{};
  const ImageStatus slice_status = cider::image::select_x86_64_slice(
      file_bytes.data(), file_bytes.size(), cpu, slice, &fat_error);
  if (slice_status != ImageStatus::ok) {
    char buffer[512];
    std::snprintf(
        buffer, sizeof(buffer),
        "image rejected by Phase 1B loader: dynamic=%d(%s) command=0x%x "
        "detail=0x%llx; slice=%d(%s) detail=0x%llx",
        static_cast<int>(dynamic_status), image_status_name(dynamic_status),
        dynamic_error.command,
        static_cast<unsigned long long>(dynamic_error.detail),
        static_cast<int>(slice_status), image_status_name(slice_status),
        static_cast<unsigned long long>(fat_error.detail));
    error = buffer;
    return false;
  }

  std::fill(stack_backing.begin(), stack_backing.end(), 0);
  const char* static_argv0 = path.c_str();
  cider::image::StackSpec stack_spec{};
  stack_spec.base = kDefaultGuestStackBase;
  stack_spec.size = kDefaultGuestStackSize;
  stack_spec.guard_size = kDefaultGuestStackGuardSize;
  stack_spec.argc = 1;
  stack_spec.envc = 0;
  stack_spec.apple_count = 0;
  stack_spec.argv = &static_argv0;
  stack_spec.envp = nullptr;
  stack_spec.apple = nullptr;

  cider::image::BuildOptions static_options{};
  static_options.stack = stack_spec;
  static_options.stack_backing = stack_backing.data();
  static_options.stack_backing_size = stack_backing.size();

  api::ImagePlan static_plan{};
  cider::image::ImageError static_error{};
  const ImageStatus static_status = cider::image::build_image_plan(
      slice.data, slice.size, static_options, static_plan, &static_error);
  if (static_status != ImageStatus::ok) {
    char buffer[512];
    std::snprintf(
        buffer, sizeof(buffer),
        "image rejected by Phase 1B loader: dynamic=%d(%s) command=0x%x "
        "detail=0x%llx; static=%d(%s) command=0x%x detail=0x%llx",
        static_cast<int>(dynamic_status), image_status_name(dynamic_status),
        dynamic_error.command,
        static_cast<unsigned long long>(dynamic_error.detail),
        static_cast<int>(static_status), image_status_name(static_status),
        static_error.command,
        static_cast<unsigned long long>(static_error.detail));
    error = buffer;
    return false;
  }
  if (!map_plan_to_memory(slice.data, slice.size, std::move(static_plan),
                          std::move(stack_backing), out, error)) {
    return false;
  }
  out.phase1b = true;
  out.dynamic_image = false;
  out.from_fat = slice.from_fat != 0;
  out.root = root;
  out.dylinker_path.clear();
  return true;
}

int execute_loaded(LoadedImage& loaded) {
  if (loaded.memory == nullptr) {
    std::fprintf(stderr, "cider: internal error: image memory is not loaded\n");
    return kExitImageError;
  }

  // 1. A6: bind guest %gs TSD base and keep host %fs protected/verified.
  cider::arch::x86_64::tsd::GsBinding gs_binding{};
  api::ExecError tsd_error{};
  const api::ExecStatus bind_status =
      cider::arch::x86_64::tsd::bind_guest_tsd(gs_binding, loaded.tsd_base,
                                               tsd_error);
  if (bind_status != api::ExecStatus::ok) {
    std::fprintf(stderr,
                 "cider: A6 bind_guest_tsd failed: status=%d host_errno=%d "
                 "detail=0x%llx\n",
                 static_cast<int>(bind_status), tsd_error.host_errno,
                 static_cast<unsigned long long>(tsd_error.detail));
    return kExitExecutionError;
  }

  // 2. Minimal BSD bridge + per-execution trap loop context.
  bridge::minimal::MinimalBridge bridge(*loaded.memory);
  TrapLoopContext context{};
  context.memory = loaded.memory.get();
  context.bridge = &bridge;
  context.dispatch = &dispatch_minimal_bridge;
  context.initial_stack_pointer = loaded.plan.stack.initial_rsp;
  context.return_stub =
      cider::arch::x86_64::entry::guest_return_stub_address();

  // 3. A2: install per-thread SUD selector, altstack and SIGSYS handler.
  cider::sud::ThreadOptions sud_options{};
  sud_options.handler = &cider_sud_trap_handler;
  sud_options.user_data = &context;
  cider::sud::SudError sud_error{};
  {
    const cider::sud::SudStatus sud_status =
        cider::sud::prepare_thread(sud_options, sud_error);
    if (sud_status != cider::sud::SudStatus::ok) {
      std::fprintf(stderr,
                   "cider: A2 prepare_thread failed: status=%d host_errno=%d "
                   "detail=0x%llx\n",
                   static_cast<int>(sud_status), sud_error.host_errno,
                   static_cast<unsigned long long>(sud_error.detail));
      api::ExecError cleanup_tsd{};
      (void)cider::arch::x86_64::tsd::unbind_guest_tsd(gs_binding, cleanup_tsd);
      return kExitExecutionError;
    }
  }

  // 4. Prepare A1 entry request and ABI-level initial context.
  api::EnterRequest enter_request{};
  enter_request.contract_version = api::kExecContractVersion;
  enter_request.arch_slice = loaded.plan.arch_slice;
  enter_request.flags = api::kEnterFlagNone;
  enter_request.entry_rip = loaded.plan.entry_rip;
  enter_request.stack_pointer = loaded.plan.stack.initial_rsp;
  enter_request.status_flags = 0x2;  // reserved RFLAGS bit 1; arithmetic flags clear
  enter_request.tsd_base = loaded.tsd_base;
  enter_request.args = {};

  api::GuestContext initial_context =
      make_initial_guest_context(loaded.plan, loaded.tsd_base);
  (void)initial_context;  // Seam metadata for backend/future ExecBackend adapters.

  // 5. Enable SUD in BLOCK mode on this thread and enter the guest via A1.
  //    There must be no host syscall between set_selector(block) and the
  //    guest's first intercepted syscall.
  cider::sud::set_selector(cider::sud::Selector::block);
  cider::arch::x86_64::entry::GuestExit guest_exit{};
  api::ExecError enter_error{};
  const api::ExecStatus enter_status =
      cider::arch::x86_64::entry::enter_guest(
          enter_request, guest_exit, enter_error,
          cider::arch::x86_64::entry::EntryMode::process_start);
  // Control is back in host code (normal guest `ret` or exit redirect through
  // A1's return stub). Immediately allow host syscalls before any stdio or VM
  // teardown work.
  cider::sud::set_selector(cider::sud::Selector::allow);

  // 6. Teardown: restore %gs, disable SUD, release VM.
  bool cleanup_ok = true;
  api::ExecError unbind_error{};
  const api::ExecStatus unbind_status =
      cider::arch::x86_64::tsd::unbind_guest_tsd(gs_binding, unbind_error);
  if (unbind_status != api::ExecStatus::ok) {
    cleanup_ok = false;
  }
  cider::sud::SudError teardown_error{};
  const cider::sud::SudStatus teardown_status =
      cider::sud::teardown_thread(teardown_error);
  if (teardown_status != cider::sud::SudStatus::ok) {
    cleanup_ok = false;
  }
  loaded.memory.reset();
  loaded.stack_backing.clear();

  if (enter_status != api::ExecStatus::ok) {
    std::fprintf(stderr,
                 "cider: A1 enter_guest failed: status=%d host_errno=%d "
                 "detail=0x%llx\n",
                 static_cast<int>(enter_status), enter_error.host_errno,
                 static_cast<unsigned long long>(enter_error.detail));
    return kExitExecutionError;
  }
  if (context.rejected) {
    std::fprintf(stderr,
                 "cider: guest trap rejected: status=%d detail=0x%llx "
                 "(traps=%llu)\n",
                 context.reject_status,
                 static_cast<unsigned long long>(context.reject_detail),
                 static_cast<unsigned long long>(context.trap_count));
    return kExitExecutionError;
  }
  if (!cleanup_ok) {
    std::fprintf(stderr,
                 "cider: cleanup failed: unbind_status=%d host_errno=%d "
                 "detail=0x%llx; teardown_status=%d host_errno=%d detail=0x%llx\n",
                 static_cast<int>(unbind_status), unbind_error.host_errno,
                 static_cast<unsigned long long>(unbind_error.detail),
                 static_cast<int>(teardown_status), teardown_error.host_errno,
                 static_cast<unsigned long long>(teardown_error.detail));
    return kExitExecutionError;
  }

  if (context.exit_requested) {
    return static_cast<int>(context.exit_code) & 0xFF;
  }
  // Guest returned normally via `ret` without SYS_exit: use its RAX low byte.
  return static_cast<int>(guest_exit.v0 & 0xFFu);
}

namespace {

uint64_t phase1b_clock_monotonic_ns(void* /*context*/) noexcept {
  return cider::arch::x86_64::machine::clock_now_ns();
}

bool phase1b_thread_set_tsd(void* /*context*/, uint64_t tsd_base) noexcept {
  return cider::arch::x86_64::tsd::write_gs_base(tsd_base);
}

uint64_t phase1b_thread_get_tsd(void* /*context*/) noexcept {
  uint64_t base = 0;
  if (!cider::arch::x86_64::tsd::read_gs_base(base)) {
    return 0;
  }
  return base;
}

// B3 sysctl reply provider for the B5 DarwinBridge: every answered key comes
// from the same MachineInfo snapshot that fills the Commpage. Returning 1
// leaves keys outside the B3 table to the bridge's builtin table.
int phase1b_sysctl_lookup(void* /*context*/, const int32_t* mib,
                          uint32_t mib_len, void* out, uint64_t cap,
                          uint64_t* out_size) noexcept {
  if (mib == nullptr || mib_len == 0 || mib_len > 4 || out_size == nullptr) {
    return 1;
  }
  int mib_native[4] = {};
  for (uint32_t i = 0; i < mib_len; ++i) {
    mib_native[i] = static_cast<int>(mib[i]);
  }
  cider::arch::x86_64::machine::SysctlValue value{};
  if (!cider::arch::x86_64::machine::sysctl(mib_native, mib_len, value) ||
      !value.valid()) {
    return 1;
  }
  const void* data = value.data();
  if (data == nullptr) {
    return 1;
  }
  *out_size = static_cast<uint64_t>(value.size);
  if (out != nullptr && cap > 0 && value.size > 0) {
    const std::size_t copy_size =
        value.size < cap ? value.size : static_cast<std::size_t>(cap);
    std::memcpy(out, data, copy_size);
  }
  return 0;
}

}  // namespace

int execute_loaded_phase1b(LoadedImage& loaded) {
  if (loaded.memory == nullptr) {
    std::fprintf(stderr, "cider: internal error: image memory is not loaded\n");
    return kExitImageError;
  }
  if (loaded.root.empty()) {
    std::fprintf(stderr, "cider: internal error: Phase 1B root is empty\n");
    return kExitImageError;
  }

  // 1. B3: install the read-only 4 KiB x86_64 Commpage at 0x7FFFFFE00000.
  {
    cider::arch::x86_64::machine::CommpageError commpage_error{};
    const cider::arch::x86_64::machine::CommpageStatus commpage_status =
        cider::arch::x86_64::machine::install_commpage(&commpage_error);
    if (commpage_status != cider::arch::x86_64::machine::CommpageStatus::ok) {
      std::fprintf(stderr,
                   "cider: B3 install_commpage failed: status=%d host_errno=%d\n",
                   static_cast<int>(commpage_status), commpage_error.host_errno);
      return kExitExecutionError;
    }
  }

  // 2. B5: DarwinBridge rooted at --root, with B3-sourced clock and sysctl
  //    and a machdep TSD callback that updates the live guest %gs base.
  bridge::darwin::BridgeConfig config{};
  config.host_root = loaded.root.c_str();
  config.guest_cwd = "/";
  config.guest_address_space_end = host::linuxvm::kGuestAddressSpaceEnd;
  config.process = bridge::darwin::PosixHostCallbacks::process();
  config.file = bridge::darwin::PosixHostCallbacks::file();
  config.clock.context = nullptr;
  config.clock.monotonic_ns = &phase1b_clock_monotonic_ns;
  config.clock.absolute_time_ticks = nullptr;
  config.clock.timebase_numer = bridge::darwin::kDefaultTimebaseNumer;
  config.clock.timebase_denom = bridge::darwin::kDefaultTimebaseDenom;
  config.thread.context = nullptr;
  config.thread.set_tsd = &phase1b_thread_set_tsd;
  config.thread.get_tsd = &phase1b_thread_get_tsd;
  config.sysctl.context = nullptr;
  config.sysctl.lookup = &phase1b_sysctl_lookup;

  bridge::darwin::DarwinBridge bridge(
      bridge::darwin::make_guest_memory_view(*loaded.memory), config);

  TrapLoopContext context{};
  context.memory = loaded.memory.get();
  context.bridge = &bridge;
  context.dispatch = &dispatch_darwin_bridge;
  context.initial_stack_pointer = loaded.plan.stack.initial_rsp;
  context.return_stub =
      cider::arch::x86_64::entry::guest_return_stub_address();

  // 3. B4: per-thread lifecycle (dedicated TSD page + A6 %gs bind + A2 SUD).
  cider::arch::x86_64::threads::ThreadLifecycle lifecycle;
  cider::arch::x86_64::threads::ThreadLifecycleOptions lifecycle_options{};
  lifecycle_options.sud_handler = &cider_sud_trap_handler;
  lifecycle_options.sud_user_data = &context;
  cider::arch::x86_64::threads::LifecycleError lifecycle_error{};
  const cider::arch::x86_64::threads::LifecycleStatus lifecycle_status =
      lifecycle.prepare(lifecycle_options, lifecycle_error);
  if (lifecycle_status != cider::arch::x86_64::threads::LifecycleStatus::ok) {
    std::fprintf(stderr,
                 "cider: B4 ThreadLifecycle prepare failed: status=%d(%s) "
                 "stage=%u sud=%d/%d exec=%d host_errno=%d detail=0x%llx\n",
                 static_cast<int>(lifecycle_status),
                 cider::arch::x86_64::threads::lifecycle_status_name(
                     lifecycle_status),
                 lifecycle_error.stage, lifecycle_error.sud_status,
                 lifecycle_error.sud_errno, lifecycle_error.exec_status,
                 lifecycle_error.host_errno,
                 static_cast<unsigned long long>(lifecycle_error.detail));
    return kExitExecutionError;
  }
  const uint64_t tsd_base = lifecycle.tsd_base();

  // 4. A1 entry request + ABI-level initial context bound to the B4 TSD base.
  api::EnterRequest enter_request{};
  enter_request.contract_version = api::kExecContractVersion;
  enter_request.arch_slice = loaded.plan.arch_slice;
  enter_request.flags = api::kEnterFlagNone;
  enter_request.entry_rip = loaded.plan.entry_rip;
  enter_request.stack_pointer = loaded.plan.stack.initial_rsp;
  enter_request.status_flags = 0x2;  // reserved RFLAGS bit 1; arithmetic flags clear
  enter_request.tsd_base = tsd_base;
  enter_request.args = {};

  api::GuestContext initial_context =
      make_initial_guest_context(loaded.plan, tsd_base);
  (void)initial_context;  // Seam metadata for backend/ExecBackend adapters.

  // 5. Enable SUD in BLOCK mode and enter the guest via A1; immediately allow
  //    host syscalls once control returns.
  cider::sud::set_selector(cider::sud::Selector::block);
  cider::arch::x86_64::entry::GuestExit guest_exit{};
  api::ExecError enter_error{};
  const api::ExecStatus enter_status =
      cider::arch::x86_64::entry::enter_guest(
          enter_request, guest_exit, enter_error,
          cider::arch::x86_64::entry::EntryMode::process_start);
  cider::sud::set_selector(cider::sud::Selector::allow);

  // 6. B4 teardown: SUD -> %gs unbind -> TSD unmap; release guest memory.
  cider::arch::x86_64::threads::LifecycleError teardown_error{};
  const cider::arch::x86_64::threads::LifecycleStatus teardown_status =
      lifecycle.teardown(teardown_error);
  loaded.memory.reset();
  loaded.stack_backing.clear();

  if (enter_status != api::ExecStatus::ok) {
    std::fprintf(stderr,
                 "cider: A1 enter_guest failed: status=%d host_errno=%d "
                 "detail=0x%llx\n",
                 static_cast<int>(enter_status), enter_error.host_errno,
                 static_cast<unsigned long long>(enter_error.detail));
    return kExitExecutionError;
  }
  if (context.rejected) {
    std::fprintf(stderr,
                 "cider: guest trap rejected: status=%d detail=0x%llx "
                 "(traps=%llu)\n",
                 context.reject_status,
                 static_cast<unsigned long long>(context.reject_detail),
                 static_cast<unsigned long long>(context.trap_count));
    return kExitExecutionError;
  }
  if (teardown_status != cider::arch::x86_64::threads::LifecycleStatus::ok) {
    std::fprintf(stderr,
                 "cider: B4 ThreadLifecycle teardown failed: status=%d(%s) "
                 "stage=%u sud=%d/%d exec=%d host_errno=%d detail=0x%llx\n",
                 static_cast<int>(teardown_status),
                 cider::arch::x86_64::threads::lifecycle_status_name(
                     teardown_status),
                 teardown_error.stage, teardown_error.sud_status,
                 teardown_error.sud_errno, teardown_error.exec_status,
                 teardown_error.host_errno,
                 static_cast<unsigned long long>(teardown_error.detail));
    return kExitExecutionError;
  }

  if (context.exit_requested) {
    return static_cast<int>(context.exit_code) & 0xFF;
  }
  // Guest returned normally via `ret` without SYS_exit: use its RAX low byte.
  return static_cast<int>(guest_exit.v0 & 0xFFu);
}

int cider_main(int argc, char** argv) {
  // Startup banner always goes to stderr so guest stdout stays pristine.
  if (!print_banner(stderr)) {
    std::fprintf(stderr, "cider: failed to write startup banner\n");
    return kExitImageError;
  }

  constexpr const char* kUsage =
      "Usage: cider [--load-only] [--root <rootfs-dir>] <macho-path>\n";
  bool load_only = false;
  bool has_root = false;
  std::string root_arg;
  std::string macho_path;
  for (int i = 1; i < argc; ++i) {
    const char* raw = argv[i];
    if (raw == nullptr) {
      continue;
    }
    const std::string_view arg(raw);
    if (arg == "--help" || arg == "-h") {
      std::fprintf(stderr, "%s", kUsage);
      return kExitOk;
    }
    if (arg == "--load-only") {
      load_only = true;
      continue;
    }
    if (arg == "--root") {
      if (i + 1 >= argc || argv[i + 1] == nullptr) {
        std::fprintf(stderr, "cider: --root requires a directory argument\n");
        std::fprintf(stderr, "%s", kUsage);
        return kExitUsage;
      }
      root_arg = argv[++i];
      has_root = true;
      continue;
    }
    if (arg.rfind("--root=", 0) == 0) {
      root_arg = std::string(arg.substr(7));
      has_root = true;
      continue;
    }
    if (arg == "--") {
      for (++i; i < argc; ++i) {
        if (argv[i] == nullptr) {
          continue;
        }
        if (!macho_path.empty()) {
          std::fprintf(stderr, "cider: expected exactly one Mach-O path\n");
          return kExitUsage;
        }
        macho_path = argv[i];
      }
      break;
    }
    if (!arg.empty() && arg[0] == '-') {
      std::fprintf(stderr, "cider: unknown option: %s\n", raw);
      std::fprintf(stderr, "%s", kUsage);
      return kExitUsage;
    }
    if (!macho_path.empty()) {
      std::fprintf(stderr, "cider: expected exactly one Mach-O path\n");
      return kExitUsage;
    }
    macho_path = arg;
  }

  if (macho_path.empty()) {
    std::fprintf(stderr, "cider: missing Mach-O path\n");
    std::fprintf(stderr, "%s", kUsage);
    return kExitUsage;
  }

  std::string root_path;
  if (has_root) {
    if (root_arg.empty()) {
      std::fprintf(stderr, "cider: --root requires a non-empty directory\n");
      std::fprintf(stderr, "%s", kUsage);
      return kExitUsage;
    }
    char resolved[PATH_MAX] = {};
    if (::realpath(root_arg.c_str(), resolved) == nullptr) {
      std::fprintf(stderr, "cider: invalid --root %s: %s\n", root_arg.c_str(),
                   std::strerror(errno));
      return kExitUsage;
    }
    struct stat root_stat {};
    if (::stat(resolved, &root_stat) != 0 || !S_ISDIR(root_stat.st_mode)) {
      std::fprintf(stderr, "cider: --root is not a directory: %s\n",
                   root_arg.c_str());
      return kExitUsage;
    }
    root_path = resolved;
  }

  LoadedImage loaded{};
  std::string error;
  const bool loaded_ok =
      has_root ? load_image_file_phase1b(macho_path, root_path, loaded, error)
               : load_image_file(macho_path, loaded, error);
  if (!loaded_ok) {
    std::fprintf(stderr, "cider: %s: %s\n", macho_path.c_str(), error.c_str());
    return kExitImageError;
  }

  if (load_only) {
    return kExitOk;
  }
  return has_root ? execute_loaded_phase1b(loaded) : execute_loaded(loaded);
}

}  // namespace cider::runner
