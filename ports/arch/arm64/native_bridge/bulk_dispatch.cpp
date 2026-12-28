// SPDX-License-Identifier: GPL-3.0-or-later
#include "bulk_dispatch.h"

#include "native_memory.h"

#include <cstring>

namespace cider::unrosetta2::native {

Status dispatch_move(NativeBridge& bridge, LoopPath path, Guest& guest, uint64_t dst,
                     uint64_t src, uint8_t* out, const uint8_t* in, uint64_t bytes) {
  if (path == LoopPath::intel) return bridge.move(guest, dst, src, bytes).status;
  std::memmove(out, in, bytes);
  return Status::completed;
}

Status dispatch_fill(NativeBridge& bridge, LoopPath path, Guest& guest, uint64_t dst,
                     const Borrow& out, uint8_t byte, uint64_t bytes) {
  if (path == LoopPath::intel) return bridge.fill(guest, dst, byte, bytes).status;
  std::memset(out.host, byte, bytes);
  return Status::completed;
}

}  // namespace cider::unrosetta2::native
