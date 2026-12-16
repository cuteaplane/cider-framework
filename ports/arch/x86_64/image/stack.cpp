// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: Darwin x86_64 initial guest stack construction.
//
// Stack layout (growing downward from base + size, all words 64-bit little
// endian):
//
//   [ argc ][ argv[0] ... argv[argc-1] ][ NULL ]
//   [ envp[0] ... envp[envc-1] ][ NULL ]
//   [ apple[0] ... apple[apple_count-1] ][ NULL ]
//
// Strings live above the pointer table near the top of the stack. initial_rsp
// points at argc, is 16-byte aligned, and leaves the 128-byte SysV red zone
// available below it inside the stack mapping.
//
// Module API mirrors macho.cpp (see the comment at the top of macho.cpp).

#include <cstddef>
#include <cstdint>
#include <cstring>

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

cider::api::ImageStatus build_initial_stack(const StackSpec& spec, uint8_t* backing,
                                            std::size_t backing_size,
                                            cider::api::ImageStack& out,
                                            ImageError* error = nullptr);

namespace {

using cider::api::ImageStack;
using cider::api::ImageStatus;

constexpr uint64_t kPageSize = cider::api::kGuestPageSize;
constexpr uint64_t kRedZone = 128;

ImageStatus fail(ImageError* error, uint64_t detail) {
  if (error != nullptr) {
    error->status = ImageStatus::stack_invalid;
    error->command = 0;
    error->detail = detail;
  }
  return ImageStatus::stack_invalid;
}

void write_u64_le(uint8_t* p, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    p[i] = static_cast<uint8_t>(value >> (8u * i));
  }
}

bool accumulate_strings(const char* const* strings, uint32_t count, uint64_t& total) {
  for (uint32_t i = 0; i < count; ++i) {
    if (strings[i] == nullptr) {
      return false;
    }
    const uint64_t len = static_cast<uint64_t>(std::strlen(strings[i]));
    if (len == UINT64_MAX) {
      return false;
    }
    const uint64_t nbytes = len + 1;
    if (nbytes > UINT64_MAX - total) {
      return false;
    }
    total += nbytes;
  }
  return true;
}

}  // namespace

ImageStatus build_initial_stack(const StackSpec& spec, uint8_t* backing,
                                std::size_t backing_size, ImageStack& out,
                                ImageError* error) {
  if (error != nullptr) {
    *error = ImageError{};
  }
  out = ImageStack{};

  if ((spec.base & (kPageSize - 1)) != 0) {
    return fail(error, 1);
  }
  if (spec.base == 0) {
    return fail(error, 2);
  }
  if (spec.size == 0 || (spec.size & (kPageSize - 1)) != 0) {
    return fail(error, 3);
  }
  if ((spec.guard_size & (kPageSize - 1)) != 0) {
    return fail(error, 4);
  }
  if (spec.base < spec.guard_size) {
    return fail(error, 5);
  }
  if (spec.size > UINT64_MAX - spec.base) {
    return fail(error, 6);
  }
  if (spec.size > static_cast<uint64_t>(SIZE_MAX)) {
    return fail(error, 7);
  }
  if (backing == nullptr) {
    return fail(error, 8);
  }
  if (static_cast<uint64_t>(backing_size) < spec.size) {
    return fail(error, 9);
  }
  if ((spec.argc > 0 && spec.argv == nullptr) ||
      (spec.envc > 0 && spec.envp == nullptr) ||
      (spec.apple_count > 0 && spec.apple == nullptr)) {
    return fail(error, 10);
  }

  uint64_t total_strings = 0;
  if (!accumulate_strings(spec.argv, spec.argc, total_strings) ||
      !accumulate_strings(spec.envp, spec.envc, total_strings) ||
      !accumulate_strings(spec.apple, spec.apple_count, total_strings)) {
    return fail(error, 11);
  }

  // argc, argv[], NULL, envp[], NULL, apple[], NULL.
  const uint64_t words = 1ull + static_cast<uint64_t>(spec.argc) + 1ull +
                         static_cast<uint64_t>(spec.envc) + 1ull +
                         static_cast<uint64_t>(spec.apple_count) + 1ull;
  if (words > UINT64_MAX / 8ull) {
    return fail(error, 12);
  }
  const uint64_t table_bytes = words * 8ull;
  const uint64_t top = spec.base + spec.size;

  if (total_strings > spec.size) {
    return fail(error, 13);
  }
  const uint64_t after_strings = top - total_strings;
  const uint64_t avail = after_strings - spec.base;
  if (table_bytes > avail) {
    return fail(error, 14);
  }
  const uint64_t raw_table = after_strings - table_bytes;
  const uint64_t table_addr = raw_table & ~uint64_t(15);
  if (table_addr < spec.base) {
    return fail(error, 15);
  }
  if (table_addr - spec.base < kRedZone) {
    return fail(error, 16);
  }
  if (top - table_addr < 8) {
    return fail(error, 17);
  }

  // kStackFlagZeroFill: initialize the whole guest stack range to zero so
  // padding, red zone and untouched stack pages are deterministic.
  std::memset(backing, 0, static_cast<std::size_t>(spec.size));

  uint64_t sp = top;
  auto push_string = [&](const char* text, uint64_t slot_addr) {
    const std::size_t len = std::strlen(text);
    const uint64_t nbytes = static_cast<uint64_t>(len) + 1;
    sp -= nbytes;
    const uint64_t off = sp - spec.base;
    std::memcpy(backing + static_cast<std::size_t>(off), text, len);
    backing[static_cast<std::size_t>(off + len)] = 0;
    const uint64_t slot_off = slot_addr - spec.base;
    write_u64_le(backing + static_cast<std::size_t>(slot_off), sp);
  };

  uint64_t slot = table_addr;
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base),
               static_cast<uint64_t>(spec.argc));
  slot += 8;
  for (uint32_t i = 0; i < spec.argc; ++i) {
    push_string(spec.argv[i], slot);
    slot += 8;
  }
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base), 0);
  slot += 8;
  for (uint32_t i = 0; i < spec.envc; ++i) {
    push_string(spec.envp[i], slot);
    slot += 8;
  }
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base), 0);
  slot += 8;
  for (uint32_t i = 0; i < spec.apple_count; ++i) {
    push_string(spec.apple[i], slot);
    slot += 8;
  }
  write_u64_le(backing + static_cast<std::size_t>(slot - spec.base), 0);
  slot += 8;

  out.contract_version = cider::api::kImageContractVersion;
  out.flags = cider::api::kStackFlagGuardBelow | cider::api::kStackFlagZeroFill;
  out.base = spec.base;
  out.size = spec.size;
  out.guard_size = spec.guard_size;
  out.initial_rsp = table_addr;
  out.reserved0 = 0;
  return ImageStatus::ok;
}

}  // namespace cider::image
