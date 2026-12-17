// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B (dyld): XNU load_dylinker bootstrap helpers.

#include "arch/x86_64/image/dyld_bootstrap.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace cider::image {
namespace {

using cider::api::ImageStatus;

constexpr uint64_t kPageSize = cider::api::kGuestPageSize;
constexpr uint64_t kGuestAddressLimit = uint64_t{1} << 47;

ImageStatus fail(DynamicLoadError* error, ImageStatus status,
                 uint32_t command, uint64_t detail) {
  if (error != nullptr) {
    error->status = status;
    error->command = command;
    error->detail = detail;
  }
  return status;
}

void write_u64(uint8_t* base, uint64_t offset, uint64_t value) {
  std::memcpy(base + static_cast<std::size_t>(offset), &value, sizeof(value));
}

bool format_apple(std::vector<std::string>& out, const char* fmt, ...) {
  char buffer[256] = {};
  va_list args;
  va_start(args, fmt);
  const int n = std::vsnprintf(buffer, sizeof(buffer), fmt, args);
  va_end(args);
  if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(buffer)) {
    return false;
  }
  out.emplace_back(buffer, static_cast<std::size_t>(n));
  return true;
}

}  // namespace

ImageStatus build_kernel_args_stack(const KernelArgsSpec& spec,
                                    cider::api::ImageStack& out,
                                    KernelArgsLayout* layout,
                                    DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  out = cider::api::ImageStack{};
  if (layout != nullptr) {
    *layout = KernelArgsLayout{};
  }

  auto stack_fail = [&](uint64_t detail) -> ImageStatus {
    return fail(error, ImageStatus::stack_invalid, 0, detail);
  };

  if (spec.stack_base == 0 || (spec.stack_base & (kPageSize - 1)) != 0) {
    return stack_fail(1);
  }
  if (spec.stack_size == 0 || (spec.stack_size & (kPageSize - 1)) != 0) {
    return stack_fail(2);
  }
  if ((spec.guard_size & (kPageSize - 1)) != 0) {
    return stack_fail(3);
  }
  if (spec.stack_base < spec.guard_size) {
    return stack_fail(4);
  }
  if (spec.stack_size >
      std::numeric_limits<uint64_t>::max() - spec.stack_base) {
    return stack_fail(5);
  }
  if (spec.stack_size > static_cast<uint64_t>(SIZE_MAX)) {
    return stack_fail(6);
  }
  if (spec.stack_base + spec.stack_size > kGuestAddressLimit) {
    return stack_fail(7);
  }
  if (spec.stack_backing == nullptr) {
    return stack_fail(8);
  }
  if (spec.stack_backing_size < spec.stack_size) {
    return stack_fail(9);
  }
  if (spec.main_mh == 0) {
    return stack_fail(10);
  }
  if (spec.executable_path == nullptr || spec.executable_path[0] == '\0') {
    return stack_fail(11);
  }
  if (spec.executable_path[0] != '/') {
    return stack_fail(12);
  }
  if (spec.argc == 0 || spec.argv == nullptr) {
    return stack_fail(13);
  }
  if (spec.envc > 0 && spec.envp == nullptr) {
    return stack_fail(14);
  }

  // Build apple[] entries from caller-supplied launch material (no host env).
  std::vector<std::string> apple;
  apple.reserve(12);
  {
    char path_entry[kDynamicAppleEntryMax] = {};
    const int n = std::snprintf(path_entry, sizeof(path_entry),
                                "executable_path=%s", spec.executable_path);
    if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(path_entry)) {
      return fail(error, ImageStatus::bounds_violation, 0,
                  static_cast<uint64_t>(n));
    }
    apple.emplace_back(path_entry, static_cast<std::size_t>(n));
  }
  if (!format_apple(apple, "ptr_munge=0x%llx",
                    static_cast<unsigned long long>(spec.ptr_munge))) {
    return stack_fail(20);
  }
  if (!format_apple(apple, "main_stack=0x%llx,0x%llx,0x%llx,0x%llx",
                    static_cast<unsigned long long>(spec.stack_base +
                                                    spec.stack_size),
                    static_cast<unsigned long long>(spec.stack_size),
                    static_cast<unsigned long long>(spec.stack_base),
                    0ull)) {
    return stack_fail(21);
  }
  if (!format_apple(apple, "executable_file=0x%llx,0x%llx",
                    static_cast<unsigned long long>(spec.executable_file_dev),
                    static_cast<unsigned long long>(spec.executable_file_ino))) {
    return stack_fail(22);
  }
  if (!format_apple(apple, "dyld_file=0x%llx,0x%llx",
                    static_cast<unsigned long long>(spec.dyld_file_dev),
                    static_cast<unsigned long long>(spec.dyld_file_ino))) {
    return stack_fail(23);
  }
  if (!format_apple(apple, "executable_cdhash=%040llx", 0ull)) {
    return stack_fail(24);
  }
  if (!format_apple(apple, "executable_boothash=%040llx", 0ull)) {
    return stack_fail(25);
  }
  if (!format_apple(apple, "th_port=0x%x", spec.main_thread_port)) {
    return stack_fail(26);
  }
  if (!format_apple(apple, "stack_guard=0x%llx",
                    static_cast<unsigned long long>(spec.stack_guard &
                                                    ~uint64_t{0xFF}))) {
    return stack_fail(27);
  }
  if (!format_apple(apple, "malloc_entropy=0x%llx,0x%llx",
                    static_cast<unsigned long long>(spec.malloc_entropy_0),
                    static_cast<unsigned long long>(spec.malloc_entropy_1))) {
    return stack_fail(28);
  }

  // Validate strings and compute total bytes.
  uint64_t total_strings = 0;
  auto accumulate = [&](const char* text) -> bool {
    if (text == nullptr) {
      return false;
    }
    const uint64_t len = static_cast<uint64_t>(std::strlen(text));
    if (len == std::numeric_limits<uint64_t>::max()) {
      return false;
    }
    const uint64_t nbytes = len + 1;
    if (nbytes > std::numeric_limits<uint64_t>::max() - total_strings) {
      return false;
    }
    total_strings += nbytes;
    return true;
  };
  for (uint32_t i = 0; i < spec.argc; ++i) {
    if (!accumulate(spec.argv[i])) {
      return stack_fail(30);
    }
  }
  for (uint32_t i = 0; i < spec.envc; ++i) {
    if (!accumulate(spec.envp[i])) {
      return stack_fail(30);
    }
  }
  for (const std::string& entry : apple) {
    if (!accumulate(entry.c_str())) {
      return stack_fail(30);
    }
  }

  // KernelArgs layout: [main_mh][argc][argv...][NULL][envp...][NULL][apple...][NULL]
  const uint64_t apple_total = static_cast<uint64_t>(apple.size());
  const uint64_t words = 2ull + static_cast<uint64_t>(spec.argc) + 1ull +
                         static_cast<uint64_t>(spec.envc) + 1ull +
                         apple_total + 1ull;
  if (words > std::numeric_limits<uint64_t>::max() / 8ull) {
    return stack_fail(31);
  }
  const uint64_t table_bytes = words * 8ull;
  const uint64_t top = spec.stack_base + spec.stack_size;
  if (total_strings > spec.stack_size) {
    return stack_fail(32);
  }
  const uint64_t after_strings = top - total_strings;
  if (after_strings < spec.stack_base) {
    return stack_fail(33);
  }
  const uint64_t avail = after_strings - spec.stack_base;
  if (table_bytes > avail) {
    return stack_fail(34);
  }
  const uint64_t raw_table = after_strings - table_bytes;
  const uint64_t table_addr = raw_table & ~uint64_t{15};
  if (table_addr < spec.stack_base) {
    return stack_fail(35);
  }
  if (table_addr - spec.stack_base < kKernelArgsRedZone) {
    return stack_fail(36);
  }
  if (top - table_addr < 8) {
    return stack_fail(37);
  }

  std::memset(spec.stack_backing, 0, static_cast<std::size_t>(spec.stack_size));

  uint64_t sp = top;
  auto push_string = [&](const char* text) -> uint64_t {
    const std::size_t len = std::strlen(text);
    const uint64_t nbytes = static_cast<uint64_t>(len) + 1;
    sp -= nbytes;
    const uint64_t off = sp - spec.stack_base;
    std::memcpy(spec.stack_backing + static_cast<std::size_t>(off), text, len);
    spec.stack_backing[static_cast<std::size_t>(off + len)] = 0;
    return sp;
  };

  uint64_t slot = table_addr;
  auto put_slot = [&](uint64_t value) {
    write_u64(spec.stack_backing, slot - spec.stack_base, value);
    slot += 8;
  };

  put_slot(spec.main_mh);
  const uint64_t argc_slot = slot;
  put_slot(static_cast<uint64_t>(spec.argc));
  const uint64_t argv_slot = slot;
  for (uint32_t i = 0; i < spec.argc; ++i) {
    put_slot(push_string(spec.argv[i]));
  }
  put_slot(0);
  const uint64_t envp_slot = slot;
  for (uint32_t i = 0; i < spec.envc; ++i) {
    put_slot(push_string(spec.envp[i]));
  }
  put_slot(0);
  const uint64_t apple_slot = slot;
  for (const std::string& entry : apple) {
    put_slot(push_string(entry.c_str()));
  }
  put_slot(0);

  if (slot - table_addr != table_bytes) {
    return stack_fail(38);
  }

  out.contract_version = cider::api::kImageContractVersion;
  out.flags = cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill;
  out.base = spec.stack_base;
  out.size = spec.stack_size;
  out.guard_size = spec.guard_size;
  out.initial_rsp = table_addr;
  out.reserved0 = 0;

  if (layout != nullptr) {
    layout->initial_rsp = table_addr;
    layout->main_mh_slot = table_addr;
    layout->argc_slot = argc_slot;
    layout->argv_slot = argv_slot;
    layout->envp_slot = envp_slot;
    layout->apple_slot = apple_slot;
    layout->argc = spec.argc;
    layout->envc = spec.envc;
    layout->apple_count = static_cast<uint32_t>(apple_total);
    layout->reserved0 = 0;
  }
  return ImageStatus::ok;
}

ImageStatus place_dyld_linker(DyldLinkerPlan& plan, DyldSlideInfo* info,
                              DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  if (info != nullptr) {
    *info = DyldSlideInfo{};
  }
  if (plan.contract_version != kDyldLinkerPlanVersion) {
    return fail(error, ImageStatus::invalid_argument, 0, plan.contract_version);
  }
  const bool linked_zero = plan.raw_mach_header_addr == 0;
  const uint64_t target_slide =
      linked_zero ? kDyldPreferredLoadBase : plan.slide;
  const ImageStatus slide_status = apply_dyld_slide(plan, target_slide, error);
  if (slide_status != ImageStatus::ok) {
    return slide_status;
  }
  if (plan.mach_header_addr == 0) {
    return fail(error, ImageStatus::no_entry, 0, 0);
  }
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    const cider::api::ImageSegment& seg = plan.segments[i];
    if (seg.vmsize == 0) {
      continue;
    }
    if (seg.vmsize > kGuestAddressLimit - seg.vm_addr) {
      return fail(error, ImageStatus::bounds_violation, 0, i);
    }
  }
  if (info != nullptr) {
    info->slide = plan.slide;
    info->placed_mach_header = plan.mach_header_addr;
    info->placed_entry_rip = plan.entry_rip;
    info->slid = plan.slide != 0;
  }
  return ImageStatus::ok;
}

ImageStatus make_dyld_image_plan(const DyldLinkerPlan& linker,
                                 cider::api::ImagePlan& out,
                                 DynamicLoadError* error) {
  if (error != nullptr) {
    *error = DynamicLoadError{};
  }
  out = cider::api::ImagePlan{};
  if (linker.contract_version != kDyldLinkerPlanVersion) {
    return fail(error, ImageStatus::invalid_argument, 0, linker.contract_version);
  }
  if (linker.segment_count > cider::api::kImageMaxSegments) {
    return fail(error, ImageStatus::too_many_segments, 0, linker.segment_count);
  }
  out.contract_version = cider::api::kImageContractVersion;
  out.arch_slice = linker.arch_slice;
  out.flags = cider::api::kImagePlanFlagNone;
  out.segment_count = linker.segment_count;
  bool has_zero_fill = false;
  for (uint32_t i = 0; i < linker.segment_count; ++i) {
    out.segments[i] = linker.segments[i];
    if (out.segments[i].vmsize > out.segments[i].file_size) {
      has_zero_fill = true;
    }
  }
  if (has_zero_fill) {
    out.flags |= cider::api::kImagePlanFlagHasZeroFill;
  }
  out.cache_dependency_count = 0;
  out.entry_rip = linker.entry_rip;
  bool entry_in_exec = false;
  for (uint32_t i = 0; i < out.segment_count; ++i) {
    const cider::api::ImageSegment& seg = out.segments[i];
    if (seg.vmsize > 0 && out.entry_rip >= seg.vm_addr &&
        out.entry_rip - seg.vm_addr < seg.vmsize) {
      if (!cider::api::has_protection(seg.initial_protection,
                                      cider::api::MemoryProtection::execute)) {
        return fail(error, ImageStatus::non_executable_entry, 0, out.entry_rip);
      }
      entry_in_exec = true;
      break;
    }
  }
  if (!entry_in_exec) {
    return fail(error, ImageStatus::no_entry, 0, out.entry_rip);
  }
  return ImageStatus::ok;
}

}  // namespace cider::image
