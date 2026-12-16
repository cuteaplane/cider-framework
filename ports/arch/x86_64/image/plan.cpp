// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: x86_64 image load plan validation and assembly.
//
// Module API mirrors macho.cpp (see the comment at the top of macho.cpp).

#include <cstddef>
#include <cstdint>

#include "api/image.h"

namespace cider::image {

struct ImageError {
  cider::api::ImageStatus status = cider::api::ImageStatus::ok;
  uint32_t command = 0;
  int32_t reserved = 0;
  uint64_t detail = 0;
};
static_assert(sizeof(ImageError) == 24, "ImageError layout changed");

struct StackSpec {
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t guard_size = 4096;
  uint32_t argc = 0;
  uint32_t envc = 0;
  uint32_t apple_count = 0;
  uint32_t reserved = 0;
  const char* const* argv = nullptr;
  const char* const* envp = nullptr;
  const char* const* apple = nullptr;
};
static_assert(sizeof(StackSpec) == 64, "StackSpec layout changed");

struct BuildOptions {
  StackSpec stack{};
  uint8_t* stack_backing = nullptr;
  uint64_t stack_backing_size = 0;
};
static_assert(sizeof(BuildOptions) == 80, "BuildOptions layout changed");

cider::api::ImageStatus parse_macho(const uint8_t* bytes, std::size_t size,
                                    cider::api::ImagePlan& out,
                                    ImageError* error = nullptr);
cider::api::ImageStatus validate_image_plan(cider::api::ImagePlan& plan,
                                            ImageError* error = nullptr);
cider::api::ImageStatus build_initial_stack(const StackSpec& spec, uint8_t* backing,
                                            std::size_t backing_size,
                                            cider::api::ImageStack& out,
                                            ImageError* error = nullptr);
cider::api::ImageStatus build_image_plan(const uint8_t* bytes, std::size_t size,
                                         const BuildOptions& options,
                                         cider::api::ImagePlan& out,
                                         ImageError* error = nullptr);

namespace {

using cider::api::ArchSlice;
using cider::api::ImagePlan;
using cider::api::ImageSegment;
using cider::api::ImageStack;
using cider::api::ImageStatus;
using cider::api::MemoryProtection;

constexpr uint64_t kPageSize = cider::api::kGuestPageSize;
constexpr uint64_t kRedZone = 128;
constexpr uint32_t kStackAllowedFlags =
    cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill;

ImageStatus fail(ImageError* error, ImageStatus status, uint32_t command,
                 uint64_t detail) {
  if (error != nullptr) {
    error->status = status;
    error->command = command;
    error->detail = detail;
  }
  return status;
}

ImageStatus validate_stack(const ImageStack& stack, ImageError* error) {
  if (stack.contract_version != cider::api::kImageContractVersion) {
    return fail(error, ImageStatus::stack_invalid, 0, 0);
  }
  if ((stack.flags & ~kStackAllowedFlags) != 0) {
    return fail(error, ImageStatus::stack_invalid, 0, 1);
  }
  if (stack.size == 0 || (stack.base & (kPageSize - 1)) != 0 ||
      (stack.size & (kPageSize - 1)) != 0) {
    return fail(error, ImageStatus::stack_invalid, 0, 2);
  }
  if ((stack.guard_size & (kPageSize - 1)) != 0) {
    return fail(error, ImageStatus::stack_invalid, 0, 3);
  }
  const bool has_guard = (stack.flags & cider::api::kStackFlagGuardBelow) != 0;
  if (has_guard) {
    if (stack.base < stack.guard_size) {
      return fail(error, ImageStatus::stack_invalid, 0, 4);
    }
  } else if (stack.guard_size != 0) {
    return fail(error, ImageStatus::stack_invalid, 0, 5);
  }
  if (stack.size > UINT64_MAX - stack.base) {
    return fail(error, ImageStatus::stack_invalid, 0, 6);
  }
  if ((stack.initial_rsp & 15ull) != 0) {
    return fail(error, ImageStatus::stack_invalid, 0, 7);
  }
  const uint64_t top = stack.base + stack.size;
  if (stack.initial_rsp < stack.base) {
    return fail(error, ImageStatus::stack_invalid, 0, 8);
  }
  if (stack.initial_rsp - stack.base < kRedZone) {
    return fail(error, ImageStatus::stack_invalid, 0, 9);
  }
  if (stack.initial_rsp >= top) {
    return fail(error, ImageStatus::stack_invalid, 0, 10);
  }
  if (top - stack.initial_rsp < 8) {
    return fail(error, ImageStatus::stack_invalid, 0, 11);
  }
  return ImageStatus::ok;
}

}  // namespace

ImageStatus validate_image_plan(ImagePlan& plan, ImageError* error) {
  if (error != nullptr) {
    *error = ImageError{};
  }
  if (plan.contract_version != cider::api::kImageContractVersion) {
    return fail(error, ImageStatus::invalid_argument, 0, plan.contract_version);
  }
  if (plan.arch_slice != ArchSlice::x86_64 && plan.arch_slice != ArchSlice::x86_64h) {
    return fail(error, ImageStatus::unsupported_arch, 0,
                static_cast<uint64_t>(plan.arch_slice));
  }
  if (plan.segment_count > cider::api::kImageMaxSegments) {
    return fail(error, ImageStatus::too_many_segments, 0, plan.segment_count);
  }
  if (plan.cache_dependency_count > cider::api::kImageMaxCacheDependencies) {
    return fail(error, ImageStatus::invalid_argument, 0, plan.cache_dependency_count);
  }

  bool has_zero_fill = false;
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    ImageSegment& seg = plan.segments[i];
    if (seg.contract_version != cider::api::kImageContractVersion) {
      return fail(error, ImageStatus::invalid_argument, 0, i);
    }
    if (!cider::api::is_valid_protection(seg.initial_protection) ||
        !cider::api::is_valid_protection(seg.maximum_protection)) {
      return fail(error, ImageStatus::invalid_argument, 0, i);
    }
    if ((static_cast<uint32_t>(seg.initial_protection) &
         ~static_cast<uint32_t>(seg.maximum_protection)) != 0) {
      return fail(error, ImageStatus::invalid_argument, 0, i);
    }
    if ((seg.vm_addr & (kPageSize - 1)) != 0 ||
        (seg.vmsize & (kPageSize - 1)) != 0 ||
        (seg.file_size > 0 && (seg.file_offset & (kPageSize - 1)) != 0)) {
      return fail(error, ImageStatus::misaligned_segment, 0, i);
    }
    if (seg.file_size > seg.vmsize) {
      return fail(error, ImageStatus::invalid_zero_fill, 0, i);
    }
    if (seg.vmsize > UINT64_MAX - seg.vm_addr) {
      return fail(error, ImageStatus::bounds_violation, 0, i);
    }

    const bool zero_fill = seg.vmsize > seg.file_size;
    const bool zero_fill_flag =
        (seg.flags & cider::api::kSegmentFlagZeroFill) != 0;
    if (zero_fill != zero_fill_flag) {
      return fail(error, ImageStatus::invalid_zero_fill, 0, i);
    }

    // Recompute derived descriptor bits and index so a validated plan is
    // canonical.
    uint32_t flags = seg.flags & ~(cider::api::kSegmentFlagZeroFill |
                                   cider::api::kSegmentFlagReadOnly |
                                   cider::api::kSegmentFlagExecutable);
    if (zero_fill) {
      flags |= cider::api::kSegmentFlagZeroFill;
    }
    if (cider::api::has_protection(seg.initial_protection, MemoryProtection::read) &&
        !cider::api::has_protection(seg.initial_protection,
                                    MemoryProtection::write)) {
      flags |= cider::api::kSegmentFlagReadOnly;
    }
    if (cider::api::has_protection(seg.initial_protection,
                                   MemoryProtection::execute)) {
      flags |= cider::api::kSegmentFlagExecutable;
    }
    seg.flags = flags;
    seg.segment_index = static_cast<uint16_t>(i);

    if (seg.vmsize > 0) {
      const uint64_t seg_end = seg.vm_addr + seg.vmsize;
      for (uint32_t j = 0; j < i; ++j) {
        const ImageSegment& prev = plan.segments[j];
        if (prev.vmsize == 0) {
          continue;
        }
        const uint64_t prev_end = prev.vm_addr + prev.vmsize;
        if (seg.vm_addr < prev_end && prev.vm_addr < seg_end) {
          return fail(error, ImageStatus::segment_overlap, 0, i);
        }
      }
    }
    if (zero_fill) {
      has_zero_fill = true;
    }
  }

  plan.flags |= cider::api::kImagePlanFlagStatic;
  if (has_zero_fill) {
    plan.flags |= cider::api::kImagePlanFlagHasZeroFill;
  } else {
    plan.flags &= ~cider::api::kImagePlanFlagHasZeroFill;
  }

  if (plan.entry_rip == 0) {
    return fail(error, ImageStatus::no_entry, 0, 0);
  }
  bool entry_executable = false;
  for (uint32_t i = 0; i < plan.segment_count; ++i) {
    const ImageSegment& seg = plan.segments[i];
    if (seg.vmsize == 0) {
      continue;
    }
    const uint64_t seg_end = seg.vm_addr + seg.vmsize;
    if (plan.entry_rip >= seg.vm_addr && plan.entry_rip < seg_end) {
      if (cider::api::has_protection(seg.initial_protection,
                                     MemoryProtection::execute)) {
        entry_executable = true;
      }
    }
  }
  if (!entry_executable) {
    return fail(error, ImageStatus::non_executable_entry, 0, plan.entry_rip);
  }

  if (plan.stack.size != 0 || plan.stack.base != 0 || plan.stack.initial_rsp != 0) {
    const ImageStatus stack_status = validate_stack(plan.stack, error);
    if (stack_status != ImageStatus::ok) {
      return stack_status;
    }
  }
  return ImageStatus::ok;
}

ImageStatus build_image_plan(const uint8_t* bytes, std::size_t size,
                             const BuildOptions& options, ImagePlan& out,
                             ImageError* error) {
  if (error != nullptr) {
    *error = ImageError{};
  }
  out = ImagePlan{};
  ImageStatus status = parse_macho(bytes, size, out, error);
  if (status != ImageStatus::ok) {
    return status;
  }
  status = validate_image_plan(out, error);
  if (status != ImageStatus::ok) {
    return status;
  }
  if (options.stack_backing_size > static_cast<uint64_t>(SIZE_MAX)) {
    return fail(error, ImageStatus::stack_invalid, 0, 0);
  }
  ImageStack stack{};
  status = build_initial_stack(options.stack, options.stack_backing,
                               static_cast<std::size_t>(options.stack_backing_size),
                               stack, error);
  if (status != ImageStatus::ok) {
    return status;
  }
  out.stack = stack;
  status = validate_image_plan(out, error);
  if (status != ImageStatus::ok) {
    return status;
  }
  return ImageStatus::ok;
}

}  // namespace cider::image
