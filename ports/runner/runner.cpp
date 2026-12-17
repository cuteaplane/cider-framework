// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A `cider` runner implementation.

#include "runner/runner.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <limits>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#include "arch/x86_64/cache/dsc_mapper.h"
#include "arch/x86_64/entry/state.h"
#include "arch/x86_64/image/dyld_bootstrap.h"
#include "arch/x86_64/image/dyld_load.h"
#include "arch/x86_64/image/fat.h"
#include "arch/x86_64/machine/commpage.h"
#include "arch/x86_64/machine/sysctl.h"
#include "arch/x86_64/threads/thread_lifecycle.h"
#include "arch/x86_64/trap/regs.h"
#include "bridge/darwin/bsd_startup/bridge_hook.h"
#include "bridge/darwin/bsd_startup/bsd_startup.h"
#include "bridge/darwin/bsd_startup/startup_services.h"
#include "bridge/darwin/darwin_bridge.h"
#include "bridge/darwin/guest_memory_view.h"
#include "bridge/darwin/host_services.h"
#include "bridge/darwin/mach_startup/mach_startup.h"
#include "bridge/darwin/rootfs.h"
#include "bridge/darwin/shell/bridge_hook.h"
#include "bridge/darwin/shell/shell_support.h"
#include "bridge/darwin/thread_startup/thread_startup.h"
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

// Preallocated fixed-size diagnostic trace ring for --dyld launches. The
// SIGSYS handler performs only plain stores + one lock-free atomic increment
// (zero heap allocation, zero locks); records are formatted after exit.
inline constexpr uint32_t kDyldTraceCapacity = 256;

struct DyldTraceRecord {
  uint64_t relative_pc = 0;
  uint64_t result = 0;
  uint32_t call_number = 0;
  uint8_t image = 0;       // 0=other, 1=main, 2=dyld, 3=shared_cache
  uint8_t trap_class = 0;  // api::TrapClass raw value, 0xFF=unknown
  uint8_t carry = 0;
  uint8_t action = 0;      // api::TrapAction raw value, 0xFF=rejected
  int32_t status = 0;      // reject code / errno / 0
  uint32_t reserved0 = 0;
};
static_assert(sizeof(DyldTraceRecord) == 32, "DyldTraceRecord layout changed");

struct DyldTraceRing {
  std::array<DyldTraceRecord, kDyldTraceCapacity> records{};
  std::atomic<uint32_t> next{0};

  void push(const DyldTraceRecord& record) noexcept {
    const uint32_t index = next.fetch_add(1, std::memory_order_relaxed);
    records[index % kDyldTraceCapacity] = record;
  }
  uint32_t total() const noexcept {
    return next.load(std::memory_order_relaxed);
  }
};
static_assert(std::atomic<uint32_t>::is_always_lock_free,
              "diagnostic ring must stay lock-free in the signal handler");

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
  // Optional dyld diagnostic trace (null outside --dyld execution).
  DyldTraceRing* trace = nullptr;
  uint64_t trace_main_start = 0;
  uint64_t trace_main_end = 0;
  uint64_t trace_dyld_start = 0;
  uint64_t trace_dyld_end = 0;
  uint64_t trace_cache_base = 0;
  uint64_t trace_cache_size = 0;
  bool trace_cache_ready = false;
};

uint8_t classify_trace_pc(const TrapLoopContext& ctx, uint64_t pc,
                          uint64_t& relative_pc) noexcept {
  relative_pc = 0;
  if (ctx.trace_dyld_end > ctx.trace_dyld_start && pc >= ctx.trace_dyld_start &&
      pc < ctx.trace_dyld_end) {
    relative_pc = pc - ctx.trace_dyld_start;
    return static_cast<uint8_t>(bridge::darwin::LaunchImage::dyld);
  }
  if (ctx.trace_main_end > ctx.trace_main_start && pc >= ctx.trace_main_start &&
      pc < ctx.trace_main_end) {
    relative_pc = pc - ctx.trace_main_start;
    return static_cast<uint8_t>(bridge::darwin::LaunchImage::main);
  }
  if (ctx.trace_cache_ready && ctx.trace_cache_size > 0 &&
      pc >= ctx.trace_cache_base && pc - ctx.trace_cache_base < ctx.trace_cache_size) {
    relative_pc = pc - ctx.trace_cache_base;
    return static_cast<uint8_t>(bridge::darwin::LaunchImage::shared_cache);
  }
  return static_cast<uint8_t>(bridge::darwin::LaunchImage::other);
}

void record_trap_trace(TrapLoopContext& ctx, uint64_t pc, uint8_t trap_class,
                       uint32_t call_number, uint64_t result_value,
                       uint8_t carry, uint8_t action, int32_t status) noexcept {
  if (ctx.trace == nullptr) {
    return;
  }
  DyldTraceRecord record{};
  record.image = classify_trace_pc(ctx, pc, record.relative_pc);
  record.trap_class = trap_class;
  record.call_number = call_number;
  record.result = result_value;
  record.carry = carry;
  record.action = action;
  record.status = status;
  ctx.trace->push(record);
}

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
    const uint8_t raw_class = static_cast<uint8_t>(
        (frame.rax >> api::kSyscallClassShift) & api::kSyscallClassMask);
    uint8_t mapped_class = 0xFF;
    api::TrapClass decoded_class = api::TrapClass::bsd;
    if (api::trap_class_from_code(raw_class, decoded_class)) {
      mapped_class = static_cast<uint8_t>(decoded_class);
    }
    record_trap_trace(*ctx, frame.rip, mapped_class,
                      static_cast<uint32_t>(frame.rax & api::kSyscallNumberMask),
                      frame.rax, 0, 0xFF, static_cast<int32_t>(decode_status));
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
    record_trap_trace(*ctx, request.resume_rip,
                      static_cast<uint8_t>(request.trap_class),
                      request.call_number, 0, 0, 0xFF, dispatch_status);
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
    const uint64_t trace_result =
        result.carry != 0
            ? static_cast<uint64_t>(static_cast<uint32_t>(result.errno_value))
            : result.v0;
    record_trap_trace(*ctx, request.resume_rip,
                      static_cast<uint8_t>(request.trap_class),
                      request.call_number, trace_result, result.carry,
                      static_cast<uint8_t>(result.action),
                      static_cast<int32_t>(encode_status));
    reject_and_exit_guest(*ctx, frame, static_cast<int32_t>(encode_status),
                          static_cast<uint64_t>(request.raw_call_number));
    return;
  }

  {
    const uint64_t trace_result =
        result.carry != 0
            ? static_cast<uint64_t>(static_cast<uint32_t>(result.errno_value))
            : result.v0;
    record_trap_trace(*ctx, request.resume_rip,
                      static_cast<uint8_t>(request.trap_class),
                      request.call_number, trace_result, result.carry,
                      static_cast<uint8_t>(result.action),
                      result.carry != 0 ? result.errno_value : 0);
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

api::CpuProfile make_b3_cpu_profile() {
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
  return cpu;
}

bool resolve_guest_file(const std::string& root,
                        const std::string& raw_guest_path,
                        std::string& guest_norm_out,
                        std::string& host_real_out, std::string& error) {
  if (raw_guest_path.empty() || raw_guest_path[0] != '/') {
    error = "guest path must be absolute: " + raw_guest_path;
    return false;
  }
  bridge::darwin::Rootfs rootfs;
  if (!rootfs.init(root.c_str(), "/")) {
    error = "invalid guest root directory";
    return false;
  }
  char guest_buf[bridge::darwin::kLaunchGuestPathMax] = {};
  const int32_t norm_status = bridge::darwin::Rootfs::normalize_guest_path(
      "/", raw_guest_path.c_str(), guest_buf, sizeof(guest_buf));
  if (norm_status != 0) {
    char buf[256];
    std::snprintf(buf, sizeof(buf),
                  "guest path rejected (errno=%d): %s",
                  static_cast<int>(norm_status), raw_guest_path.c_str());
    error = buf;
    return false;
  }
  char host_candidate[PATH_MAX] = {};
  const int32_t res_status = rootfs.resolve_host_path(
      "/", guest_buf, host_candidate, sizeof(host_candidate));
  if (res_status != 0) {
    char buf[256];
    std::snprintf(buf, sizeof(buf),
                  "guest path cannot be rooted (errno=%d): %s",
                  static_cast<int>(res_status), raw_guest_path.c_str());
    error = buf;
    return false;
  }
  char host_real[PATH_MAX] = {};
  const bridge::darwin::FileCallbacks file_callbacks =
      bridge::darwin::PosixHostCallbacks::file();
  if (file_callbacks.canonicalize == nullptr ||
      file_callbacks.canonicalize(nullptr, host_candidate, true, host_real,
                                  sizeof(host_real)) != 0) {
    const int err = errno;
    error = std::string("cannot resolve guest path ") + raw_guest_path + ": " +
            std::string(std::strerror(err));
    return false;
  }
  std::string root_norm = root;
  while (root_norm.size() > 1 && root_norm.back() == '/') {
    root_norm.pop_back();
  }
  if (root_norm != "/") {
    const std::size_t rlen = root_norm.size();
    if (std::strncmp(host_real, root_norm.c_str(), rlen) != 0 ||
        (host_real[rlen] != '\0' && host_real[rlen] != '/')) {
      error = "guest path escapes --root: " + raw_guest_path;
      return false;
    }
  }
  struct stat st {};
  if (::stat(host_real, &st) != 0 || !S_ISREG(st.st_mode)) {
    error = "guest path is not a regular file: " + raw_guest_path;
    return false;
  }
  guest_norm_out = guest_buf;
  host_real_out = host_real;
  return true;
}

bool fill_random_values(uint64_t* out, std::size_t count) noexcept {
  if (count == 0) {
    return true;
  }
  const std::size_t bytes = count * sizeof(uint64_t);
  std::size_t got = 0;
  while (got < bytes) {
    const ssize_t n = ::getrandom(reinterpret_cast<uint8_t*>(out) + got,
                                  bytes - got, 0);
    if (n > 0) {
      got += static_cast<std::size_t>(n);
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
  if (got == bytes) {
    return true;
  }
  struct timespec ts {};
  (void)::clock_gettime(CLOCK_MONOTONIC, &ts);
  uint64_t mix = (static_cast<uint64_t>(ts.tv_sec) << 32) ^
                 static_cast<uint64_t>(ts.tv_nsec) ^
                 (static_cast<uint64_t>(::getpid()) << 16) ^
                 static_cast<uint64_t>(reinterpret_cast<uintptr_t>(out));
  for (std::size_t i = 0; i < count; ++i) {
    mix ^= mix << 13;
    mix ^= mix >> 7;
    mix ^= mix << 17;
    out[i] = mix;
  }
  return true;
}

// Locate a shared cache inside --root. Prefers x86_64h when the host profile
// permits it, otherwise falls back to x86_64; returns false when neither
// exists (synthetic roots without a cache keep cache_ready=0).
bool find_shared_cache_in_root(const std::string& root,
                               const api::CpuProfile& cpu,
                               std::string& host_path_out,
                               std::string& guest_path_out) {
  const char* x86_64h_path = "/System/Library/dyld/dyld_shared_cache_x86_64h";
  const char* x86_64_path = "/System/Library/dyld/dyld_shared_cache_x86_64";
  const char* candidates[2] = {nullptr, x86_64_path};
  if (cider::image::cpu_prefers_x86_64h(cpu)) {
    candidates[0] = x86_64h_path;
  }
  for (const char* candidate : candidates) {
    if (candidate == nullptr) {
      continue;
    }
    std::string guest_norm;
    std::string host_real;
    std::string ignored_error;
    if (resolve_guest_file(root, candidate, guest_norm, host_real,
                           ignored_error)) {
      host_path_out = host_real;
      guest_path_out = guest_norm;
      return true;
    }
  }
  return false;
}

const char* launch_image_name(uint8_t image) noexcept {
  switch (image) {
    case 0:
      return "other";
    case 1:
      return "main";
    case 2:
      return "dyld";
    case 3:
      return "cache";
    default:
      return "other";
  }
}

const char* trace_class_name(uint8_t trap_class) noexcept {
  switch (trap_class) {
    case 0:
      return "bsd";
    case 1:
      return "mach";
    case 2:
      return "machdep";
    default:
      return "unknown";
  }
}

void format_uuid_hex(const uint8_t uuid[16], bool has_uuid, char* out,
                     std::size_t cap) noexcept {
  if (out == nullptr || cap < 40) {
    return;
  }
  if (!has_uuid) {
    std::snprintf(out, cap, "none");
    return;
  }
  std::snprintf(out, cap,
                "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6],
                uuid[7], uuid[8], uuid[9], uuid[10], uuid[11], uuid[12],
                uuid[13], uuid[14], uuid[15]);
}

bridge::darwin::BridgeConfig make_phase1b_bridge_config(
    const std::string& root) {
  bridge::darwin::BridgeConfig config{};
  config.host_root = root.c_str();
  config.guest_cwd = "/";
  config.guest_address_space_end = host::linuxvm::kGuestAddressSpaceEnd;
  config.process = bridge::darwin::PosixHostCallbacks::process();
  config.file = bridge::darwin::PosixHostCallbacks::file();
  config.clock.context = nullptr;
  config.clock.monotonic_ns = nullptr;
  config.clock.absolute_time_ticks = nullptr;
  config.clock.timebase_numer = bridge::darwin::kDefaultTimebaseNumer;
  config.clock.timebase_denom = bridge::darwin::kDefaultTimebaseDenom;
  config.thread.context = nullptr;
  config.thread.set_tsd = nullptr;
  config.thread.get_tsd = nullptr;
  config.sysctl.context = nullptr;
  config.sysctl.lookup = nullptr;
  return config;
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
  const api::CpuProfile cpu = make_b3_cpu_profile();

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

// The dyld shared cache reserves a trailing "dynamic data" region (header
// dynamicDataOffset/dynamicDataMaxSize at 0x1f0/0x1f8) that dyld probes and
// updates at runtime. D2 maps the declared cache mappings; this helper maps
// that reserved region as anonymous RW zero-filled memory so the probe is
// backed by A4 guest memory instead of faulting at the end of the cache span.
bool map_shared_cache_dynamic_data(host::linuxvm::GuestMemory& memory,
                                   const std::string& cache_host_path,
                                   const std::string& cache_guest_path,
                                   uint64_t cache_base, int32_t& out_fsid,
                                   uint64_t& out_ino, std::string& error) {
  uint64_t fields[2] = {0, 0};
  std::ifstream in(cache_host_path, std::ios::binary);
  if (!in) {
    return true;
  }
  in.seekg(static_cast<std::streamoff>(0x1f0));
  in.read(reinterpret_cast<char*>(fields), sizeof(fields));
  if (!in) {
    return true;  // older cache header without dynamic data fields
  }
  const uint64_t offset = fields[0];
  const uint64_t max_size = fields[1];
  if (offset == 0 || max_size == 0) {
    return true;
  }
  const uint64_t page = api::kGuestPageSize;
  if ((offset & (page - 1)) != 0 || (max_size & (page - 1)) != 0) {
    error = "shared cache dynamic data region is not page aligned";
    return false;
  }
  if (cache_base > std::numeric_limits<uint64_t>::max() - offset ||
      cache_base + offset > std::numeric_limits<uint64_t>::max() - max_size) {
    error = "shared cache dynamic data region overflows 64-bit address space";
    return false;
  }
  const uint64_t start = cache_base + offset;
  const uint64_t end = start + max_size;
  if (start >= host::linuxvm::kGuestAddressSpaceEnd ||
      end > host::linuxvm::kGuestAddressSpaceEnd) {
    error = "shared cache dynamic data region exceeds guest address space";
    return false;
  }
  ReserveRequest request{};
  request.contract_version = api::kVmContractVersion;
  request.range = GuestRange{start, end};
  request.alignment = static_cast<uint32_t>(page);
  request.protection = MemoryProtection::read | MemoryProtection::write;
  request.flags = api::kReserveFlagFixedNoreplace |
                  api::kReserveFlagAnonymous | api::kReserveFlagZeroFill;
  api::Reservation reservation{};
  VmError vm_error{};
  const VmStatus reserve_status =
      memory.reserve_exact(request, reservation, vm_error);
  if (reserve_status != VmStatus::ok) {
    error = format_vm_error("D2 shared cache dynamic data reserve_exact",
                            request.range, reserve_status, vm_error);
    return false;
  }
  const VmStatus protect_status =
      memory.protect(request.range, request.protection, vm_error);
  if (protect_status != VmStatus::ok) {
    error = format_vm_error("D2 shared cache dynamic data protect",
                            request.range, protect_status, vm_error);
    return false;
  }

  // Initialize the dyld_cache_dynamic_data_header (magic "dyld_data    v3",
  // FileIdTuple for the main cache file, cachePath at offset 0x50) so dyld's
  // reuseExistingCache / DynamicRegion path treats the pre-mapped cache as a
  // valid existing shared region.
  struct stat cache_stat {};
  if (::stat(cache_host_path.c_str(), &cache_stat) != 0) {
    error = "cannot stat shared cache for dynamic data header";
    return false;
  }
  const size_t path_len = cache_guest_path.size();
  if (path_len == 0 || path_len + 1 > static_cast<size_t>(max_size) - 0x50) {
    error = "shared cache guest path too long for dynamic data region";
    return false;
  }
  const uint8_t magic[16] = {'d', 'y', 'l', 'd', '_', 'd', 'a', 't',
                             'a', ' ', ' ', ' ', ' ', 'v', '3', '\0'};
  const int32_t fsid = bridge::darwin::dev_from_linux(
      static_cast<uint64_t>(cache_stat.st_dev));
  const uint64_t ino = static_cast<uint64_t>(cache_stat.st_ino);
  out_fsid = fsid;
  out_ino = ino;
  uint8_t header[0x50] = {};
  std::memcpy(header, magic, sizeof(magic));
  std::memcpy(header + 0x10, &fsid, sizeof(fsid));
  std::memcpy(header + 0x18, &ino, sizeof(ino));
  const uint32_t cache_path_offset = 0x50;
  std::memcpy(header + 0x24, &cache_path_offset, sizeof(cache_path_offset));
  const VmStatus header_status =
      memory.copy_out(start, header, sizeof(header), vm_error);
  if (header_status != VmStatus::ok) {
    error = format_vm_error("D2 dynamic data header copy_out",
                            GuestRange{start, start + sizeof(header)},
                            header_status, vm_error);
    return false;
  }
  const VmStatus path_status = memory.copy_out(
      start + 0x50, cache_guest_path.c_str(), path_len + 1, vm_error);
  if (path_status != VmStatus::ok) {
    error = format_vm_error(
        "D2 dynamic data cache path copy_out",
        GuestRange{start + 0x50, start + 0x50 + path_len + 1}, path_status,
        vm_error);
    return false;
  }
  return true;
}

// Applies dyld_cache_slide_info v2 rebase chains to a mapped cache file's
// segments. The kernel normally performs this in its dyld pager while sliding
// the shared region; since D2 maps raw file pages at the preferred base
// (slide 0), the rebase chains still need decoding to turn encoded kernel-cache
// pointers into real guest addresses.
bool apply_slide_mappings_from_file(
    host::linuxvm::GuestMemory& memory, const std::string& path,
    const std::vector<cider::cache::DscSlideMapping>& mappings, uint64_t slide,
    std::string& error) {
  for (const cider::cache::DscSlideMapping& mapping : mappings) {
    if (mapping.slide_info_size == 0) {
      continue;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      error = "cannot open shared cache for slide info: " + path;
      return false;
    }
    in.seekg(static_cast<std::streamoff>(mapping.slide_info_offset));
    std::vector<uint8_t> blob(static_cast<size_t>(mapping.slide_info_size));
    in.read(reinterpret_cast<char*>(blob.data()),
            static_cast<std::streamsize>(blob.size()));
    if (!in || blob.size() < 40) {
      error = "cannot read shared cache slide info: " + path;
      return false;
    }
    uint32_t version = 0, page_size = 0, page_starts_offset = 0,
             page_starts_count = 0, page_extras_offset = 0,
             page_extras_count = 0;
    uint64_t delta_mask = 0, value_add = 0;
    std::memcpy(&version, blob.data() + 0, 4);
    std::memcpy(&page_size, blob.data() + 4, 4);
    std::memcpy(&page_starts_offset, blob.data() + 8, 4);
    std::memcpy(&page_starts_count, blob.data() + 12, 4);
    std::memcpy(&page_extras_offset, blob.data() + 16, 4);
    std::memcpy(&page_extras_count, blob.data() + 20, 4);
    std::memcpy(&delta_mask, blob.data() + 24, 8);
    std::memcpy(&value_add, blob.data() + 32, 8);
    (void)page_extras_offset;
    if (version != 2 || page_size == 0 || (page_size & (page_size - 1)) != 0 ||
        page_extras_count != 0 || delta_mask == 0) {
      error = "unsupported shared cache slide info version/format";
      return false;
    }
    if (page_starts_offset > blob.size() ||
        page_starts_count >
            (blob.size() - page_starts_offset) / sizeof(uint16_t)) {
      error = "shared cache slide info page_starts table out of bounds";
      return false;
    }
    if (mapping.vm_size !=
        static_cast<uint64_t>(page_starts_count) * page_size) {
      error = "shared cache slide info page count does not match mapping";
      return false;
    }
    const uint64_t start = mapping.vm_addr;
    if (start >= host::linuxvm::kGuestAddressSpaceEnd ||
        mapping.vm_size >
            host::linuxvm::kGuestAddressSpaceEnd - start) {
      error = "shared cache slide info mapping exceeds guest address space";
      return false;
    }
    const uint64_t end = start + mapping.vm_size;
    VmError vm_error{};
    VmStatus status = memory.protect(
        GuestRange{start, end},
        MemoryProtection::read | MemoryProtection::write, vm_error);
    if (status != VmStatus::ok) {
      error = format_vm_error("shared cache slide info protect RW",
                              GuestRange{start, end}, status, vm_error);
      return false;
    }
    const unsigned delta_shift = static_cast<unsigned>(__builtin_ctzll(delta_mask));
    std::vector<uint8_t> page(page_size);
    const uint8_t* starts = blob.data() + page_starts_offset;
    for (uint32_t i = 0; i < page_starts_count; ++i) {
      uint16_t entry = 0;
      std::memcpy(&entry, starts + static_cast<size_t>(i) * 2, 2);
      if ((entry & 0x4000u) != 0) {
        continue;  // DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE
      }
      if ((entry & 0x8000u) != 0) {
        error = "shared cache slide info page_extras are unsupported";
        return false;
      }
      const uint64_t page_addr =
          start + static_cast<uint64_t>(i) * page_size;
      status = memory.copy_in(page.data(), page_addr, page_size, vm_error);
      if (status != VmStatus::ok) {
        error = format_vm_error(
            "shared cache slide info copy_in",
            GuestRange{page_addr, page_addr + page_size}, status, vm_error);
        return false;
      }
      uint64_t offset = static_cast<uint64_t>(entry) * 4u;
      const uint32_t max_steps = page_size / 4u + 2u;
      bool chain_ok = false;
      for (uint32_t step = 0; step < max_steps; ++step) {
        if (offset + 8 > page_size) {
          break;
        }
        uint64_t raw = 0;
        std::memcpy(&raw, page.data() + offset, 8);
        const uint64_t delta = (raw & delta_mask) >> delta_shift;
        uint64_t new_value = raw & ~delta_mask;
        if (new_value != 0) {
          new_value += value_add + slide;
        }
        if (new_value != raw) {
          std::memcpy(page.data() + offset, &new_value, 8);
        }
        if (delta == 0) {
          chain_ok = true;
          break;
        }
        offset += delta * 4u;
      }
      if (!chain_ok) {
        error = "shared cache slide info chain did not terminate";
        return false;
      }
      status = memory.copy_out(page_addr, page.data(), page_size, vm_error);
      if (status != VmStatus::ok) {
        error = format_vm_error(
            "shared cache slide info copy_out",
            GuestRange{page_addr, page_addr + page_size}, status, vm_error);
        return false;
      }
    }
    status = memory.protect(GuestRange{start, end}, mapping.initial_protection,
                            vm_error);
    if (status != VmStatus::ok) {
      error = format_vm_error("shared cache slide info restore protection",
                              GuestRange{start, end}, status, vm_error);
      return false;
    }
  }
  return true;
}

bool apply_shared_cache_slide_info(
    host::linuxvm::GuestMemory& memory,
    const cider::cache::DscSharedCache& cache, uint64_t cache_base,
    std::string& error) {
  const uint64_t shared_start = cache.main.header.shared_region_start;
  if (cache_base < shared_start) {
    error = "shared cache base is below shared region start";
    return false;
  }
  const uint64_t slide = cache_base - shared_start;
  if (!apply_slide_mappings_from_file(memory, cache.main.path,
                                      cache.main.slide_mappings, slide,
                                      error)) {
    return false;
  }
  for (const cider::cache::DscSubcache& sub : cache.subcaches) {
    if (!sub.loaded) {
      continue;
    }
    if (!apply_slide_mappings_from_file(memory, sub.path, sub.slide_mappings,
                                        slide, error)) {
      return false;
    }
  }
  return true;
}

bool load_dyld_image(const std::string& root, const std::string& guest_path,
                     const std::vector<std::string>& guest_args,
                     LoadedImage& out, std::string& error) {
  out = LoadedImage{};
  error.clear();

  std::string guest_norm;
  std::string main_host_path;
  if (!resolve_guest_file(root, guest_path, guest_norm, main_host_path,
                          error)) {
    return false;
  }
  std::vector<uint8_t> main_bytes;
  if (!read_file_bytes(main_host_path, main_bytes, error)) {
    return false;
  }

  const api::CpuProfile cpu = make_b3_cpu_profile();

  // 1. Parse the guest MH_EXECUTE (thin or FAT x86_64 slice).
  if (guest_norm.size() >= cider::image::kDynamicPathMax) {
    error = "guest path too long for dynamic Mach-O plan";
    return false;
  }
  cider::image::DynamicLoadPlan main_dyn{};
  cider::image::DynamicLoadError main_plan_error{};
  const ImageStatus main_status = cider::image::parse_dynamic_macho(
      main_bytes.data(), main_bytes.size(), cpu, guest_norm.c_str(), main_dyn,
      &main_plan_error);
  if (main_status != ImageStatus::ok) {
    char buffer[384];
    std::snprintf(
        buffer, sizeof(buffer),
        "guest image rejected by B2: status=%d(%s) command=0x%x detail=0x%llx",
        static_cast<int>(main_status), image_status_name(main_status),
        main_plan_error.command,
        static_cast<unsigned long long>(main_plan_error.detail));
    error = buffer;
    return false;
  }
  if ((main_dyn.flags & cider::image::kDynamicFlagHasDylinker) == 0 ||
      main_dyn.dylinker_path[0] != '/') {
    error = "guest image has no absolute LC_LOAD_DYLINKER interpreter path";
    return false;
  }
  if (main_dyn.slice_offset > main_bytes.size() ||
      main_dyn.slice_size > main_bytes.size() - main_dyn.slice_offset) {
    error = "guest image slice range escaped the input file";
    return false;
  }

  // 2. Resolve the declared interpreter inside --root and check identity.
  char interpreter_buf[bridge::darwin::kLaunchGuestPathMax] = {};
  const int32_t interp_norm_status = bridge::darwin::Rootfs::normalize_guest_path(
      "/", main_dyn.dylinker_path, interpreter_buf, sizeof(interpreter_buf));
  if (interp_norm_status != 0) {
    error = "LC_LOAD_DYLINKER path rejected: " +
            std::string(main_dyn.dylinker_path);
    return false;
  }
  const std::string interpreter_norm = interpreter_buf;
  std::string dyld_host_path;
  std::string dyld_guest_norm;
  if (!resolve_guest_file(root, interpreter_norm, dyld_guest_norm,
                          dyld_host_path, error)) {
    return false;
  }
  std::vector<uint8_t> dyld_bytes;
  if (!read_file_bytes(dyld_host_path, dyld_bytes, error)) {
    return false;
  }

  // 3. Parse the on-disk MH_DYLINKER (LC_UNIXTHREAD x86_THREAD_STATE64).
  cider::image::DyldLinkerPlan linker{};
  cider::image::DynamicLoadError linker_error{};
  const ImageStatus linker_status = cider::image::parse_dyld_linker(
      dyld_bytes.data(), dyld_bytes.size(), cpu, linker, &linker_error);
  if (linker_status != ImageStatus::ok) {
    char buffer[384];
    std::snprintf(
        buffer, sizeof(buffer),
        "interpreter rejected by B2: status=%d(%s) command=0x%x detail=0x%llx",
        static_cast<int>(linker_status), image_status_name(linker_status),
        linker_error.command,
        static_cast<unsigned long long>(linker_error.detail));
    error = buffer;
    return false;
  }
  if ((linker.flags & cider::image::kDyldLinkerFlagHasId) == 0) {
    error = "interpreter is missing LC_ID_DYLINKER identity";
    return false;
  }
  char id_norm_buf[bridge::darwin::kLaunchGuestPathMax] = {};
  const int32_t id_norm_status = bridge::darwin::Rootfs::normalize_guest_path(
      "/", linker.id_path, id_norm_buf, sizeof(id_norm_buf));
  if (id_norm_status != 0 || interpreter_norm != id_norm_buf) {
    error = "interpreter identity mismatch: LC_LOAD_DYLINKER=" +
            interpreter_norm + " LC_ID_DYLINKER=" +
            std::string(linker.id_path);
    return false;
  }
  if (linker.slice_offset > dyld_bytes.size() ||
      linker.slice_size > dyld_bytes.size() - linker.slice_offset) {
    error = "interpreter slice range escaped the input file";
    return false;
  }

  // 4. Slide the interpreter into the high user window when linked at 0.
  cider::image::DyldSlideInfo slide_info{};
  const ImageStatus place_status =
      cider::image::place_dyld_linker(linker, &slide_info, &linker_error);
  if (place_status != ImageStatus::ok) {
    char buffer[384];
    std::snprintf(
        buffer, sizeof(buffer),
        "interpreter slide rejected: status=%d(%s) command=0x%x detail=0x%llx",
        static_cast<int>(place_status), image_status_name(place_status),
        linker_error.command,
        static_cast<unsigned long long>(linker_error.detail));
    error = buffer;
    return false;
  }
  api::ImagePlan dyld_plan{};
  const ImageStatus dyld_plan_status =
      cider::image::make_dyld_image_plan(linker, dyld_plan, &linker_error);
  if (dyld_plan_status != ImageStatus::ok) {
    error = "cannot build interpreter ImagePlan";
    return false;
  }

  // 5. Build guest argv and the XNU load_dylinker KernelArgs stack.
  std::vector<std::string> argv_storage;
  argv_storage.reserve(1 + guest_args.size());
  argv_storage.push_back(guest_norm);
  for (const std::string& arg : guest_args) {
    argv_storage.push_back(arg);
  }
  if (argv_storage.size() > std::numeric_limits<uint32_t>::max()) {
    error = "too many guest arguments";
    return false;
  }
  std::vector<const char*> argv_ptrs;
  argv_ptrs.reserve(argv_storage.size());
  for (const std::string& arg : argv_storage) {
    argv_ptrs.push_back(arg.c_str());
  }

  uint64_t random_values[4] = {};
  (void)fill_random_values(random_values, 4);

  struct stat main_stat {};
  struct stat dyld_stat {};
  if (::stat(main_host_path.c_str(), &main_stat) != 0 ||
      ::stat(dyld_host_path.c_str(), &dyld_stat) != 0) {
    error = "cannot stat guest executable or interpreter for file identity";
    return false;
  }

  std::vector<uint8_t> stack_backing(
      static_cast<std::size_t>(kDefaultGuestStackSize), 0);
  cider::image::KernelArgsSpec stack_spec{};
  stack_spec.stack_base = kDefaultGuestStackBase;
  stack_spec.stack_size = kDefaultGuestStackSize;
  stack_spec.guard_size = kDefaultGuestStackGuardSize;
  stack_spec.main_mh = main_dyn.mach_header_addr;
  stack_spec.executable_path = guest_norm.c_str();
  stack_spec.argc = static_cast<uint32_t>(argv_ptrs.size());
  stack_spec.envc = 0;
  stack_spec.argv = argv_ptrs.data();
  stack_spec.envp = nullptr;
  stack_spec.ptr_munge = random_values[0];
  stack_spec.stack_guard = random_values[1] & ~uint64_t{0xFF};
  stack_spec.malloc_entropy_0 = random_values[2];
  stack_spec.malloc_entropy_1 = random_values[3];
  stack_spec.executable_file_dev = static_cast<uint64_t>(main_stat.st_dev);
  stack_spec.executable_file_ino = static_cast<uint64_t>(main_stat.st_ino);
  stack_spec.dyld_file_dev = static_cast<uint64_t>(dyld_stat.st_dev);
  stack_spec.dyld_file_ino = static_cast<uint64_t>(dyld_stat.st_ino);
  stack_spec.main_thread_port = bridge::darwin::kLaunchDefaultMainThreadPort;
  stack_spec.stack_backing = stack_backing.data();
  stack_spec.stack_backing_size = stack_backing.size();

  cider::image::KernelArgsLayout stack_layout{};
  cider::image::DynamicLoadError stack_error{};
  const ImageStatus stack_status = cider::image::build_kernel_args_stack(
      stack_spec, dyld_plan.stack, &stack_layout, &stack_error);
  if (stack_status != ImageStatus::ok) {
    char buffer[384];
    std::snprintf(
        buffer, sizeof(buffer),
        "KernelArgs stack rejected: status=%d(%s) detail=0x%llx",
        static_cast<int>(stack_status), image_status_name(stack_status),
        static_cast<unsigned long long>(stack_error.detail));
    error = buffer;
    return false;
  }

  // 6. Combine main + interpreter slice bytes and segments for one A4 atomic
  //    reservation/copy/protect pass, reusing the shared map_plan_to_memory.
  api::ImagePlan main_plan_image{};
  main_plan_image.contract_version = api::kImageContractVersion;
  main_plan_image.arch_slice = main_dyn.arch_slice;
  main_plan_image.segment_count = main_dyn.segment_count;
  for (uint32_t i = 0; i < main_dyn.segment_count; ++i) {
    main_plan_image.segments[i] = main_dyn.segments[i];
  }
  main_plan_image.entry_rip = main_dyn.entry_rip;

  const uint8_t* main_slice =
      main_bytes.data() + static_cast<std::size_t>(main_dyn.slice_offset);
  const std::size_t main_slice_size =
      static_cast<std::size_t>(main_dyn.slice_size);
  const uint8_t* dyld_slice =
      dyld_bytes.data() + static_cast<std::size_t>(linker.slice_offset);
  const std::size_t dyld_slice_size =
      static_cast<std::size_t>(linker.slice_size);
  if (main_slice_size > std::numeric_limits<std::size_t>::max() -
                            dyld_slice_size) {
    error = "combined image byte size overflow";
    return false;
  }
  std::vector<uint8_t> combined;
  combined.reserve(main_slice_size + dyld_slice_size);
  combined.insert(combined.end(), main_slice, main_slice + main_slice_size);
  combined.insert(combined.end(), dyld_slice, dyld_slice + dyld_slice_size);

  api::ImagePlan combined_plan{};
  combined_plan.contract_version = api::kImageContractVersion;
  combined_plan.arch_slice = main_dyn.arch_slice;
  combined_plan.flags = api::kImagePlanFlagNone;
  combined_plan.cache_dependency_count = 0;

  uint32_t mapped_count = 0;
  uint64_t main_range_start = 0, main_range_end = 0;
  uint64_t dyld_range_start = 0, dyld_range_end = 0;
  bool main_has_range = false;
  bool dyld_has_range = false;

  auto append_segments = [&](const api::ImagePlan& src, bool shift_offsets,
                             uint64_t& range_start, uint64_t& range_end,
                             bool& has_range) -> bool {
    for (uint32_t i = 0; i < src.segment_count; ++i) {
      if (combined_plan.segment_count >= api::kImageMaxSegments) {
        error = "combined main + interpreter segment count exceeds limit";
        return false;
      }
      api::ImageSegment seg = src.segments[i];
      if (shift_offsets) {
        if (seg.file_offset >
            std::numeric_limits<uint64_t>::max() - main_slice_size) {
          error = "combined segment file offset overflow";
          return false;
        }
        seg.file_offset += main_slice_size;
      }
      seg.segment_index = static_cast<uint16_t>(combined_plan.segment_count);
      combined_plan.segments[combined_plan.segment_count++] = seg;
      if (seg.vmsize == 0) {
        continue;
      }
      const bool pagezero = is_darwin_pagezero(seg);
      if (pagezero) {
        continue;
      }
      ++mapped_count;
      const uint64_t seg_end = seg.vm_addr + seg.vmsize;
      if (!has_range) {
        range_start = seg.vm_addr;
        range_end = seg_end;
        has_range = true;
      } else {
        if (seg.vm_addr < range_start) range_start = seg.vm_addr;
        if (seg_end > range_end) range_end = seg_end;
      }
    }
    return true;
  };
  if (!append_segments(main_plan_image, false, main_range_start,
                       main_range_end, main_has_range)) {
    return false;
  }
  if (!append_segments(dyld_plan, true, dyld_range_start, dyld_range_end,
                       dyld_has_range)) {
    return false;
  }
  combined_plan.entry_rip = dyld_plan.entry_rip;
  combined_plan.stack = dyld_plan.stack;

  if (!map_plan_to_memory(combined.data(), combined.size(),
                          std::move(combined_plan), std::move(stack_backing),
                          out, error)) {
    return false;
  }

  // The shared mapper verified the interpreter entry (combined entry_rip);
  // independently verify the guest main entry and header are mapped exec.
  SparseRegion main_entry_region{};
  if (out.memory == nullptr ||
      !out.memory->find_region(main_dyn.entry_rip, main_entry_region) ||
      main_entry_region.state != api::RegionState::mapped ||
      !api::has_protection(main_entry_region.protection,
                           MemoryProtection::execute) ||
      !main_entry_region.range.contains(main_dyn.entry_rip)) {
    error = "main entry rip is not mapped executable in A4 guest memory";
    return false;
  }
  SparseRegion main_mh_region{};
  if (!out.memory->find_region(main_dyn.mach_header_addr, main_mh_region) ||
      main_mh_region.state != api::RegionState::mapped ||
      !api::has_protection(main_mh_region.protection,
                           MemoryProtection::read)) {
    error = "main mach_header_64 is not mapped readable in A4 guest memory";
    return false;
  }

  out.dyld_mode = true;
  out.phase1b = true;
  out.dynamic_image = true;
  out.from_fat = main_dyn.selected_from_fat != 0 || linker.selected_from_fat != 0;
  out.root = root;
  out.dylinker_path = interpreter_norm;
  out.mapped_segment_count = mapped_count;
  out.dyld_argc = static_cast<uint32_t>(argv_ptrs.size());
  out.dyld_apple_count = stack_layout.apple_count;
  out.stack_check_ok =
      out.plan.stack.initial_rsp == stack_layout.initial_rsp &&
      (stack_layout.initial_rsp & 15u) == 0;

  // 7. D2: map the shared cache (main + subcaches) as real file pages into the
  //    same A4 GuestMemory when a cache exists under --root. Failure here is
  //    fatal (atomic D2 rollback; out.memory destructor releases main/dyld).
  bool cache_mapped = false;
  cider::cache::DscCacheFacts cache_facts{};
  {
    std::string cache_host_path;
    std::string cache_guest_path;
    if (find_shared_cache_in_root(root, cpu, cache_host_path, cache_guest_path)) {
      cider::cache::DscMapReport map_report{};
      cider::cache::DscError cache_error{};
      cider::cache::DscSharedCache cache_obj{};
      const cider::cache::DscStatus cache_status =
          cider::cache::load_and_map_shared_cache(
              cache_host_path, *out.memory, cache_facts, &map_report,
              &cache_obj, &cache_error);
      if (cache_status != cider::cache::DscStatus::ok || !cache_facts.ready ||
          cache_facts.mapping_count == 0 || cache_facts.base_address == 0) {
        char buffer[512];
        std::snprintf(
            buffer, sizeof(buffer),
            "shared cache rejected by D2: status=%d(%s) index=%u "
            "offset=0x%llx size=0x%llx vm_status=%d host_errno=%d",
            static_cast<int>(cache_status),
            cider::cache::status_name(cache_status), cache_error.index,
            static_cast<unsigned long long>(cache_error.offset),
            static_cast<unsigned long long>(cache_error.size),
            static_cast<int>(map_report.vm_status), map_report.host_errno);
        error = buffer;
        return false;
      }
      cache_mapped = true;
      if (!map_shared_cache_dynamic_data(
              *out.memory, cache_host_path, cache_guest_path,
              cache_facts.base_address, out.cache_fsid, out.cache_ino,
              error)) {
        return false;
      }
      out.cache_guest_path = cache_guest_path;
      if (!apply_shared_cache_slide_info(*out.memory, cache_obj,
                                         cache_facts.base_address, error)) {
        return false;
      }
    }
  }

  bridge::darwin::LaunchFacts facts{};
  facts.contract_version = bridge::darwin::kLaunchFactsVersion;
  facts.flags = bridge::darwin::kLaunchFactDiskDyld;
  if (slide_info.slid) {
    facts.flags |= bridge::darwin::kLaunchFactSlidDyld;
  }
  if (!bridge::darwin::set_launch_guest_path(facts, guest_norm.c_str(), false) ||
      !bridge::darwin::set_launch_guest_path(facts, interpreter_norm.c_str(),
                                             true) ||
      !bridge::darwin::set_launch_host_root(facts, root.c_str())) {
    error = "launch path or host root too long for LaunchFacts";
    return false;
  }
  facts.main_mh = main_dyn.mach_header_addr;
  facts.main_entry_rip = main_dyn.entry_rip;
  facts.main_slide = 0;
  facts.main_range_start = main_range_start;
  facts.main_range_end = main_range_end;
  facts.dyld_mh = linker.mach_header_addr;
  facts.dyld_entry_rip = linker.entry_rip;
  facts.dyld_slide = slide_info.slide;
  facts.dyld_range_start = dyld_range_start;
  facts.dyld_range_end = dyld_range_end;
  facts.cache_base = 0;
  facts.cache_size = 0;
  facts.cache_mapping_count = 0;
  if (cache_mapped) {
    facts.cache_base = cache_facts.base_address;
    facts.cache_size = cache_facts.span_size;
    facts.cache_mapping_count = cache_facts.mapping_count;
    std::memcpy(facts.cache_uuid, cache_facts.uuid.data(),
                sizeof(facts.cache_uuid));
    facts.flags |= bridge::darwin::kLaunchFactCacheReady |
                   bridge::darwin::kLaunchFactCacheUuid;
  }
  facts.executable_dev = static_cast<uint64_t>(main_stat.st_dev);
  facts.executable_ino = static_cast<uint64_t>(main_stat.st_ino);
  facts.dyld_dev = static_cast<uint64_t>(dyld_stat.st_dev);
  facts.dyld_ino = static_cast<uint64_t>(dyld_stat.st_ino);
  facts.main_thread_port = stack_spec.main_thread_port;
  out.launch_facts = facts;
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
  bridge::darwin::BridgeConfig config =
      make_phase1b_bridge_config(loaded.root);
  config.clock.monotonic_ns = &phase1b_clock_monotonic_ns;
  config.thread.set_tsd = &phase1b_thread_set_tsd;
  config.thread.get_tsd = &phase1b_thread_get_tsd;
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

void print_dyld_preflight(const LoadedImage& loaded) {
  const bridge::darwin::LaunchFacts& facts = loaded.launch_facts;
  uint64_t first_rel = 0;
  const bridge::darwin::LaunchImage first_image =
      facts.classify(facts.dyld_entry_rip, first_rel);
  char uuid_buf[40] = {};
  format_uuid_hex(facts.cache_uuid, facts.has_cache_uuid(), uuid_buf,
                  sizeof(uuid_buf));
  std::fprintf(stderr,
               "cider[dyld-preflight]: guest=%s interpreter=%s\n",
               facts.guest_path, facts.interpreter_path);
  std::fprintf(stderr,
               "cider[dyld-preflight]: main_image=MH_EXECUTE main_mh=0x%llx "
               "main_entry=0x%llx main_slide=0x%llx\n",
               static_cast<unsigned long long>(facts.main_mh),
               static_cast<unsigned long long>(facts.main_entry_rip),
               static_cast<unsigned long long>(facts.main_slide));
  std::fprintf(stderr,
               "cider[dyld-preflight]: interpreter_image=MH_DYLINKER "
               "dyld_mh=0x%llx first_rip=0x%llx first_rip_image=%s "
               "first_rip_rel=0x%llx dyld_slide=0x%llx\n",
               static_cast<unsigned long long>(facts.dyld_mh),
               static_cast<unsigned long long>(facts.dyld_entry_rip),
               launch_image_name(static_cast<uint8_t>(first_image)),
               static_cast<unsigned long long>(first_rel),
               static_cast<unsigned long long>(facts.dyld_slide));
  std::fprintf(stderr,
               "cider[dyld-preflight]: cache_ready=%d cache_base=0x%llx "
               "cache_size=0x%llx cache_mapping_count=%llu cache_uuid=%s\n",
               facts.cache_ready() ? 1 : 0,
               static_cast<unsigned long long>(facts.cache_base),
               static_cast<unsigned long long>(facts.cache_size),
               static_cast<unsigned long long>(facts.cache_mapping_count),
               uuid_buf);
  std::fprintf(stderr,
               "cider[dyld-preflight]: mapped_segments=%u stack_check=%s "
               "initial_rsp=0x%llx argc=%u apple_count=%u\n",
               loaded.mapped_segment_count,
               loaded.stack_check_ok ? "ok" : "fail",
               static_cast<unsigned long long>(loaded.plan.stack.initial_rsp),
               loaded.dyld_argc, loaded.dyld_apple_count);
}

namespace {

// D3 NarrowPathCallbacks bound to B5's Rootfs + canonicalize confinement.
struct PathBinding {
  std::string canonical_root;
  bridge::darwin::Rootfs rootfs;
  bridge::darwin::FileCallbacks canon;

  bool init(const std::string& root) {
    char resolved[PATH_MAX] = {};
    if (::realpath(root.c_str(), resolved) == nullptr) {
      return false;
    }
    canonical_root = resolved;
    canon = bridge::darwin::PosixHostCallbacks::file();
    return rootfs.init(canonical_root.c_str(), "/");
  }

  bool inside_root(const std::string& path) const {
    if (canonical_root == "/") {
      return !path.empty() && path[0] == '/';
    }
    if (path.size() < canonical_root.size()) {
      return false;
    }
    if (path.compare(0, canonical_root.size(), canonical_root) != 0) {
      return false;
    }
    return path.size() == canonical_root.size() ||
           path[canonical_root.size()] == '/';
  }

  int32_t resolve(const char* base_guest, const char* raw_guest,
                  bool follow_final, char* host_out, size_t host_cap,
                  char* guest_out, size_t guest_cap) const {
    char host[bridge::darwin::kDarwinHostPathMax] = {};
    char guest[bridge::darwin::kDarwinPathMax] = {};
    int32_t st = rootfs.resolve_host_path(base_guest ? base_guest : "/",
                                          raw_guest, host, sizeof(host), guest,
                                          sizeof(guest));
    if (st != 0) {
      return st;
    }
    char resolved[bridge::darwin::kDarwinHostPathMax] = {};
    if (canon.canonicalize != nullptr) {
      errno = 0;
      if (canon.canonicalize(canon.context, host, follow_final, resolved,
                             sizeof(resolved)) != 0) {
        return bridge::darwin::darwin_errno_from_linux(
            errno != 0 ? errno : EACCES);
      }
    } else {
      std::strncpy(resolved, host, sizeof(resolved) - 1);
    }
    if (!inside_root(resolved)) {
      return bridge::darwin::kDarwinEACCES;
    }
    const size_t len = std::strlen(resolved);
    if (len + 1 > host_cap) {
      return bridge::darwin::kDarwinENAMETOOLONG;
    }
    std::memcpy(host_out, resolved, len + 1);
    if (guest_out != nullptr && guest_cap > 0) {
      const size_t glen = std::strlen(guest);
      if (glen + 1 > guest_cap) {
        return bridge::darwin::kDarwinENAMETOOLONG;
      }
      std::memcpy(guest_out, guest, glen + 1);
    }
    return 0;
  }

  static int32_t resolve_cb(void* context, const char* base_guest,
                            const char* raw_guest, bool follow_final,
                            char* host_out, size_t host_cap, char* guest_out,
                            size_t guest_cap) {
    return static_cast<const PathBinding*>(context)->resolve(
        base_guest, raw_guest, follow_final, host_out, host_cap, guest_out,
        guest_cap);
  }

  static int32_t guest_from_host_cb(void* context, const char* host_path,
                                    char* guest_out, size_t guest_cap) {
    return static_cast<const PathBinding*>(context)
        ->rootfs.guest_path_from_host(host_path, guest_out, guest_cap);
  }
};

struct ForwardContext {
  bridge::darwin::DarwinBridge* bridge = nullptr;
};

bool d3_forward_cb(void* context, uint32_t /*mapped_call_number*/,
                   const api::TrapRequest& request,
                   api::TrapResult& out) {
  auto* fwd = static_cast<ForwardContext*>(context);
  if (fwd == nullptr || fwd->bridge == nullptr) {
    return false;
  }
  const bridge::darwin::BridgeDispatchResult r = fwd->bridge->dispatch(request);
  if (r.status != bridge::darwin::BridgeDispatchStatus::ok) {
    return false;
  }
  out = r.trap;
  return true;
}

int32_t d3_executable_path_cb(void* context, char* out, size_t cap) {
  auto* facts = static_cast<const bridge::darwin::LaunchFacts*>(context);
  if (facts == nullptr || out == nullptr || cap == 0) {
    return bridge::darwin::kDarwinEFAULT;
  }
  const size_t len = std::strlen(facts->guest_path);
  if (len + 1 > cap) {
    return bridge::darwin::kDarwinENAMETOOLONG;
  }
  std::memcpy(out, facts->guest_path, len + 1);
  return 0;
}

int32_t d3_fsgetpath_lookup_cb(void* context, int32_t fsid0, uint64_t objid,
                               char* guest_out, size_t cap) {
  auto* facts = static_cast<const bridge::darwin::LaunchFacts*>(context);
  if (facts == nullptr || guest_out == nullptr || cap == 0) {
    return bridge::darwin::kDarwinENOENT;
  }
  const char* path = nullptr;
  if (fsid0 == bridge::darwin::dev_from_linux(facts->executable_dev) &&
      objid == facts->executable_ino) {
    path = facts->guest_path;
  } else if (fsid0 == bridge::darwin::dev_from_linux(facts->dyld_dev) &&
             objid == facts->dyld_ino) {
    path = facts->interpreter_path;
  }
  if (path == nullptr || path[0] != '/') {
    return bridge::darwin::kDarwinENOENT;
  }
  const size_t len = std::strlen(path);
  if (len + 1 > cap) {
    return bridge::darwin::kDarwinENAMETOOLONG;
  }
  std::memcpy(guest_out, path, len + 1);
  return 0;
}

struct CwdSyncContext {
  bridge::darwin::startup::BsdStartup* startup = nullptr;
  bridge::darwin::DarwinBridge* bridge = nullptr;
};

void d3_cwd_changed_cb(void* context, const char* guest_cwd) {
  auto* c = static_cast<CwdSyncContext*>(context);
  if (c == nullptr || guest_cwd == nullptr) {
    return;
  }
  if (c->startup != nullptr) {
    c->startup->set_guest_cwd(guest_cwd);
  }
  if (c->bridge != nullptr) {
    c->bridge->set_guest_cwd(guest_cwd);
  }
}

struct D4HookContext {
  bridge::darwin::mach_startup::MachStartup* mach = nullptr;
  bridge::darwin::thread_startup::ThreadStartup* threads = nullptr;
};

bool d4_extension_hook(void* context, const api::TrapRequest& request,
                       api::TrapResult& result,
                       const bridge::darwin::LaunchFacts&) noexcept {
  auto* c = static_cast<D4HookContext*>(context);
  if (c == nullptr) {
    return false;
  }
  if (request.trap_class == api::TrapClass::mach && c->mach != nullptr &&
      bridge::darwin::mach_startup::MachStartup::is_handled_call(
          request.call_number)) {
    // dyld uses VM_PROT_COPY (0x10) on Mach vm_protect to make its own
    // __DATA_CONST/__TPRO_CONST pages writable; D4 models the resulting
    // read/write protection without copy-on-write bookkeeping.
    api::TrapRequest normalized = request;
    if (normalized.call_number ==
            bridge::darwin::mach_startup::kTrapMachVmProtect &&
        normalized.has_arg(4)) {
      normalized.args[4] &= ~uint64_t{0x10};
    }
    const bridge::darwin::BridgeDispatchResult r =
        c->mach->dispatch(normalized);
    if (r.status != bridge::darwin::BridgeDispatchStatus::ok) {
      return false;
    }
    result = r.trap;
    return true;
  }
  if (request.trap_class == api::TrapClass::bsd && c->threads != nullptr &&
      bridge::darwin::thread_startup::ThreadStartup::is_handled_call(
          request.call_number)) {
    const bridge::darwin::BridgeDispatchResult r =
        c->threads->dispatch(request);
    if (r.status != bridge::darwin::BridgeDispatchStatus::ok) {
      return false;
    }
    result = r.trap;
    return true;
  }
  return false;
}

uint32_t d4_mach_reply_port_cb(void* context) {
  auto* mach =
      static_cast<bridge::darwin::mach_startup::MachStartup*>(context);
  if (mach == nullptr) {
    return 0;
  }
  return mach->ports().allocate(
      bridge::darwin::mach_startup::kMachPortRightReceive);
}

uint32_t d4_mach_thread_self_cb(void* context) {
  auto* mach =
      static_cast<bridge::darwin::mach_startup::MachStartup*>(context);
  return mach != nullptr ? mach->config().thread_self_port : 0;
}

uint32_t d4_mach_task_self_cb(void* context) {
  auto* mach =
      static_cast<bridge::darwin::mach_startup::MachStartup*>(context);
  return mach != nullptr ? mach->config().task_self_port : 0;
}

uint32_t d4_mach_host_self_cb(void* context) {
  auto* mach =
      static_cast<bridge::darwin::mach_startup::MachStartup*>(context);
  return mach != nullptr ? mach->config().host_self_port : 0;
}

void print_dyld_trace(const LoadedImage& loaded, const DyldTraceRing& ring) {
  const bridge::darwin::LaunchFacts& facts = loaded.launch_facts;
  uint64_t first_rel = 0;
  const bridge::darwin::LaunchImage first_image =
      facts.classify(facts.dyld_entry_rip, first_rel);
  const uint32_t total = ring.total();
  const uint32_t stored =
      total < kDyldTraceCapacity ? total : kDyldTraceCapacity;
  const uint32_t dropped = total > kDyldTraceCapacity
                               ? total - kDyldTraceCapacity
                               : 0;
  std::fprintf(stderr,
               "cider[dyld-trace]: first_rip=0x%llx first_rip_image=%s "
               "first_rip_rel=0x%llx guest=%s cache_ready=%d "
               "mapped_segments=%u traps=%u dropped=%u\n",
               static_cast<unsigned long long>(facts.dyld_entry_rip),
               launch_image_name(static_cast<uint8_t>(first_image)),
               static_cast<unsigned long long>(first_rel), facts.guest_path,
               facts.cache_ready() ? 1 : 0, loaded.mapped_segment_count, total,
               dropped);
  const uint32_t oldest =
      total > kDyldTraceCapacity ? total - kDyldTraceCapacity : 0;
  for (uint32_t i = 0; i < stored; ++i) {
    const DyldTraceRecord& record =
        ring.records[(oldest + i) % kDyldTraceCapacity];
    std::fprintf(stderr,
                 "cider[dyld-trace]: #%u img=%s+0x%llx class=%s call=%u "
                 "result=0x%llx cf=%u action=%u status=%d\n",
                 i, launch_image_name(record.image),
                 static_cast<unsigned long long>(record.relative_pc),
                 trace_class_name(record.trap_class), record.call_number,
                 static_cast<unsigned long long>(record.result), record.carry,
                 record.action, record.status);
  }
}

}  // namespace

int execute_loaded_dyld(LoadedImage& loaded) {
  if (loaded.memory == nullptr) {
    std::fprintf(stderr, "cider: internal error: image memory is not loaded\n");
    return kExitImageError;
  }
  if (loaded.root.empty() || !loaded.dyld_mode) {
    std::fprintf(stderr, "cider: internal error: dyld bootstrap state missing\n");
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

  // 2. D3/D4/B5: bind startup services to B5's rootfs confinement, wire the
  //    D3 BSD/shell and D4 Mach/thread extension hooks and unify the Mach
  //    port name space (thread/task/host self + reply ports).
  const bridge::darwin::GuestMemoryView view =
      bridge::darwin::make_guest_memory_view(*loaded.memory);

  PathBinding path_binding;
  if (!path_binding.init(loaded.root)) {
    std::fprintf(stderr, "cider: D3 path binding failed for --root %s\n",
                 loaded.root.c_str());
    return kExitExecutionError;
  }

  const bridge::darwin::LaunchFacts& facts = loaded.launch_facts;

  bridge::darwin::startup::StartupServices services{};
  services.path.context = &path_binding;
  services.path.resolve_guest_path = &PathBinding::resolve_cb;
  services.path.guest_path_from_host = &PathBinding::guest_from_host_cb;
  services.file = bridge::darwin::PosixHostCallbacks::file();
  services.process = bridge::darwin::PosixHostCallbacks::process();
  services.host_fs = bridge::darwin::startup::posix_host_fs_callbacks();
  services.proc.context = const_cast<bridge::darwin::LaunchFacts*>(&facts);
  services.proc.executable_path = &d3_executable_path_cb;
  services.proc.platform = bridge::darwin::startup::kProcPlatformMacOS;
  services.proc.start_time_sec =
      static_cast<uint64_t>(std::time(nullptr));
  ForwardContext forward_ctx{};
  services.forward.context = &forward_ctx;
  services.forward.forward = &d3_forward_cb;
  services.fsgetpath.context = const_cast<bridge::darwin::LaunchFacts*>(&facts);
  services.fsgetpath.lookup = &d3_fsgetpath_lookup_cb;

  auto startup =
      std::make_unique<bridge::darwin::startup::BsdStartup>(view, services);
  if (facts.executable_ino != 0 && facts.guest_path[0] == '/') {
    startup->record_inode_path(
        bridge::darwin::dev_from_linux(facts.executable_dev),
        facts.executable_ino, facts.guest_path);
  }
  if (facts.has_disk_dyld() && facts.dyld_ino != 0 &&
      facts.interpreter_path[0] == '/') {
    startup->record_inode_path(bridge::darwin::dev_from_linux(facts.dyld_dev),
                               facts.dyld_ino, facts.interpreter_path);
  }
  if (loaded.cache_ino != 0 && !loaded.cache_guest_path.empty()) {
    startup->record_inode_path(loaded.cache_fsid, loaded.cache_ino,
                               loaded.cache_guest_path.c_str());
  }

  CwdSyncContext cwd_ctx{startup.get(), nullptr};
  bridge::darwin::shell::ShellServices shell_services{};
  shell_services.path = services.path;
  shell_services.file = services.file;
  shell_services.process = services.process;
  shell_services.context = &cwd_ctx;
  shell_services.getpgrp = nullptr;
  shell_services.getrlimit = nullptr;
  shell_services.on_cwd_changed = &d3_cwd_changed_cb;
  auto shell = std::make_unique<bridge::darwin::shell::ShellSupport>(
      view, shell_services);

  const cider::arch::x86_64::machine::MachineInfo& machine =
      cider::arch::x86_64::machine::machine_info();
  const uint32_t main_thread_port =
      facts.main_thread_port != 0
          ? facts.main_thread_port
          : bridge::darwin::kLaunchDefaultMainThreadPort;
  bridge::darwin::mach_startup::MachStartupConfig mach_config{};
  mach_config.task_self_port = 0x101;
  mach_config.host_self_port = 0x102;
  mach_config.thread_self_port = main_thread_port;
  mach_config.reply_port = 0;
  mach_config.guest_address_space_end = host::linuxvm::kGuestAddressSpaceEnd;
  mach_config.mmap_min_address = 0x10000;
  mach_config.mmap_hint = 0x200000000ull;
  mach_config.ncpu = machine.logical_cpus;
  mach_config.memsize = machine.memory_size;
  mach_config.pid = static_cast<int32_t>(::getpid());
  bridge::darwin::mach_startup::MachStartup mach(view, mach_config);

  bridge::darwin::thread_startup::ThreadStartupConfig thread_config{};
  thread_config.memory = view;
  thread_config.ncpu = machine.logical_cpus;
  bridge::darwin::thread_startup::ThreadStartup threads(thread_config);

  D4HookContext d4_ctx{&mach, &threads};

  bridge::darwin::BridgeConfig config =
      make_phase1b_bridge_config(loaded.root);
  config.clock.monotonic_ns = &phase1b_clock_monotonic_ns;
  config.thread.set_tsd = &phase1b_thread_set_tsd;
  config.thread.get_tsd = &phase1b_thread_get_tsd;
  config.sysctl.lookup = &phase1b_sysctl_lookup;
  config.launch_facts = facts;
  config.mach.context = &mach;
  config.mach.reply_port = &d4_mach_reply_port_cb;
  config.mach.thread_self_port = &d4_mach_thread_self_cb;
  config.mach.task_self_port = &d4_mach_task_self_cb;
  config.mach.host_self_port = &d4_mach_host_self_cb;
  config.extension_hooks[0].context = startup.get();
  config.extension_hooks[0].dispatch =
      &bridge::darwin::startup::bsd_startup_extension_hook;
  config.extension_hooks[1].context = shell.get();
  config.extension_hooks[1].dispatch =
      &bridge::darwin::shell::shell_extension_hook;
  config.extension_hooks[2].context = &d4_ctx;
  config.extension_hooks[2].dispatch = &d4_extension_hook;
  config.extension_hook_count = 3;

  bridge::darwin::DarwinBridge bridge(view, config);
  forward_ctx.bridge = &bridge;
  cwd_ctx.bridge = &bridge;
  const uint32_t bridge_main_port = bridge.main_thread_port();
  if (bridge_main_port != main_thread_port) {
    std::fprintf(stderr,
                 "cider: B5 main thread port mismatch: bridge=0x%x stack=0x%x\n",
                 bridge_main_port, main_thread_port);
    return kExitExecutionError;
  }

  // Preallocated trace ring is armed before entering the guest; the SIGSYS
  // handler only writes fixed records via a lock-free atomic index.
  DyldTraceRing trace_ring{};
  TrapLoopContext context{};
  context.memory = loaded.memory.get();
  context.bridge = &bridge;
  context.dispatch = &dispatch_darwin_bridge;
  context.initial_stack_pointer = loaded.plan.stack.initial_rsp;
  context.return_stub =
      cider::arch::x86_64::entry::guest_return_stub_address();
  context.trace = &trace_ring;
  context.trace_main_start = loaded.launch_facts.main_range_start;
  context.trace_main_end = loaded.launch_facts.main_range_end;
  context.trace_dyld_start = loaded.launch_facts.dyld_range_start;
  context.trace_dyld_end = loaded.launch_facts.dyld_range_end;
  context.trace_cache_base = loaded.launch_facts.cache_base;
  context.trace_cache_size = loaded.launch_facts.cache_size;
  context.trace_cache_ready = loaded.launch_facts.cache_ready();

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

  // 4. A1 entry request points at the disk MH_DYLINKER entry (first RIP owner
  //    is the interpreter, never the guest LC_MAIN entry).
  api::EnterRequest enter_request{};
  enter_request.contract_version = api::kExecContractVersion;
  enter_request.arch_slice = loaded.plan.arch_slice;
  enter_request.flags = api::kEnterFlagNone;
  enter_request.entry_rip = loaded.plan.entry_rip;
  enter_request.stack_pointer = loaded.plan.stack.initial_rsp;
  enter_request.status_flags = 0x2;
  enter_request.tsd_base = tsd_base;
  enter_request.args = {};

  api::GuestContext initial_context =
      make_initial_guest_context(loaded.plan, tsd_base);
  (void)initial_context;

  // 5. Enter guest in process_start mode with rsp == KernelArgs table.
  cider::sud::set_selector(cider::sud::Selector::block);
  cider::arch::x86_64::entry::GuestExit guest_exit{};
  api::ExecError enter_error{};
  const api::ExecStatus enter_status =
      cider::arch::x86_64::entry::enter_guest(
          enter_request, guest_exit, enter_error,
          cider::arch::x86_64::entry::EntryMode::process_start);
  cider::sud::set_selector(cider::sud::Selector::allow);

  // 6. B4 teardown then release guest memory; emit the trace ring afterwards.
  cider::arch::x86_64::threads::LifecycleError teardown_error{};
  const cider::arch::x86_64::threads::LifecycleStatus teardown_status =
      lifecycle.teardown(teardown_error);
  loaded.memory.reset();
  loaded.stack_backing.clear();

  print_dyld_trace(loaded, trace_ring);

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
  return static_cast<int>(guest_exit.v0 & 0xFFu);
}

int cider_main(int argc, char** argv) {
  // Startup banner always goes to stderr so guest stdout stays pristine.
  if (!print_banner(stderr)) {
    std::fprintf(stderr, "cider: failed to write startup banner\n");
    return kExitImageError;
  }

  constexpr const char* kUsage =
      "Usage: cider [--load-only] [--root <rootfs-dir>] [--dyld] <macho-path>\n"
      "       cider --root <rootfs-dir> --dyld [--load-only] -- <guest-path> [args...]\n";
  bool load_only = false;
  bool has_root = false;
  bool dyld_mode = false;
  bool raw_args = false;
  std::string root_arg;
  std::vector<std::string> positional;
  for (int i = 1; i < argc; ++i) {
    const char* raw = argv[i];
    if (raw == nullptr) {
      continue;
    }
    if (raw_args) {
      positional.emplace_back(raw);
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
    if (arg == "--dyld") {
      dyld_mode = true;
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
      raw_args = true;
      continue;
    }
    if (!arg.empty() && arg[0] == '-') {
      std::fprintf(stderr, "cider: unknown option: %s\n", raw);
      std::fprintf(stderr, "%s", kUsage);
      return kExitUsage;
    }
    positional.emplace_back(raw);
    if (dyld_mode) {
      // Remaining tokens after the guest path belong verbatim to the guest.
      raw_args = true;
    }
  }

  if (positional.empty()) {
    std::fprintf(stderr, "cider: missing %s\n",
                 dyld_mode ? "guest path" : "Mach-O path");
    std::fprintf(stderr, "%s", kUsage);
    return kExitUsage;
  }

  std::string macho_path;
  std::string guest_path;
  std::vector<std::string> guest_args;
  if (dyld_mode) {
    if (!has_root) {
      std::fprintf(stderr, "cider: --dyld requires --root <rootfs-dir>\n");
      std::fprintf(stderr, "%s", kUsage);
      return kExitUsage;
    }
    guest_path = positional.front();
    if (guest_path.empty() || guest_path[0] != '/') {
      std::fprintf(stderr,
                   "cider: --dyld requires an absolute guest path after --\n");
      std::fprintf(stderr, "%s", kUsage);
      return kExitUsage;
    }
    guest_args.assign(positional.begin() + 1, positional.end());
  } else {
    if (positional.size() != 1) {
      std::fprintf(stderr, "cider: expected exactly one Mach-O path\n");
      return kExitUsage;
    }
    macho_path = positional.front();
    if (macho_path.empty()) {
      std::fprintf(stderr, "cider: missing Mach-O path\n");
      std::fprintf(stderr, "%s", kUsage);
      return kExitUsage;
    }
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
  bool loaded_ok = false;
  if (dyld_mode) {
    loaded_ok =
        load_dyld_image(root_path, guest_path, guest_args, loaded, error);
  } else if (has_root) {
    loaded_ok = load_image_file_phase1b(macho_path, root_path, loaded, error);
  } else {
    loaded_ok = load_image_file(macho_path, loaded, error);
  }
  if (!loaded_ok) {
    const std::string& display_path = dyld_mode ? guest_path : macho_path;
    std::fprintf(stderr, "cider: %s: %s\n", display_path.c_str(), error.c_str());
    return kExitImageError;
  }

  if (load_only) {
    if (dyld_mode) {
      print_dyld_preflight(loaded);
    }
    return kExitOk;
  }
  if (dyld_mode) {
    return execute_loaded_dyld(loaded);
  }
  return has_root ? execute_loaded_phase1b(loaded) : execute_loaded(loaded);
}

}  // namespace cider::runner
