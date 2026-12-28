// SPDX-License-Identifier: GPL-3.0-or-later
#include "bulk_memory.h"

#include "native_memory.h"

namespace cider::unrosetta2::native {
namespace {

Result invoke(NativeStack& stack, uintptr_t entry, const Borrow& out, uint64_t arg,
              uint64_t dst) {
  const auto ptr = reinterpret_cast<uintptr_t>(out.host);
  const auto result = stack.call(entry, {ptr, arg, out.size});
  if (result.status == NativeStack::Status::declined) return {};
  if (result.status != NativeStack::Status::returned || result.rax != ptr)
    return {Status::invalid_return};
  return {Status::completed, dst};
}

}  // namespace

Result bulk_move(const IntelImage& image, NativeStack& stack, Guest& guest,
                 uint64_t dst, uint64_t src, uint64_t size) {
  if (!size) return {Status::completed, dst};
  auto out = borrow(guest, dst, size, Write);
  auto in = borrow(guest, src, size, Read);
  if (!out.host || !in.host || out.overlaps(in)) return {};
  return invoke(stack, image.move_entry(), out, reinterpret_cast<uintptr_t>(in.host), dst);
}

Result bulk_fill(const IntelImage& image, NativeStack& stack, Guest& guest,
                 uint64_t dst, int byte, uint64_t size) {
  if (!size) return {Status::completed, dst};
  auto out = borrow(guest, dst, size, Write);
  if (!out.host) return {};
  return invoke(stack, image.fill_entry(), out, static_cast<uint8_t>(byte), dst);
}

}  // namespace cider::unrosetta2::native
