// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: declarations for the verified A5 image module.
//
// A5 owns ports/arch/x86_64/image/{macho,plan,stack}.cpp and intentionally
// exposes this small module API without adding a shared header in its own
// directory. The declarations below are token-identical to the module API
// documented in macho.cpp/plan.cpp/stack.cpp and the A5 test.

#pragma once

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

}  // namespace cider::image
