// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/vm/guest_memory_view.h"
#include "darwin.h"

#include <cstring>
#include <new>

namespace cider::unrosetta2::thread::memory {

using Mode = api::MemoryProtection;

// For validation-only calls (e.g. an arbitrary-sized signal stack) no host
// allocation should depend on the size or number of guest mappings.
inline bool accessible(const Guest& guest, uint64_t addr, uint64_t size, uint32_t access) {
  if (access == 0 || (access & ~(Read | Write)) || (size && !addr) ||
      size > UINT64_MAX - addr) return false;
  const auto view = guest_memory_view(guest);
  for (Mode mode : {Mode::read, Mode::write}) {
    if (!(access & static_cast<uint32_t>(mode))) continue;
    auto pos = addr;
    auto left = size;
    while (left) {
      auto span = api::checked_guest_span(view, pos, left, mode);
      if (!span.size) return false;
      pos += span.size;
      left -= span.size;
    }
  }
  return true;
}

inline int prepare(api::GuestCopyRange& out, const Guest& guest, uint64_t addr,
                   uint64_t size, Mode mode) {
  if (size && !addr) {
    out = {};
    return idroid::darwin::EFAULT_;
  }
  try {
    if (!out.prepare(guest_memory_view(guest), addr, size, mode))
      return idroid::darwin::EFAULT_;
  } catch (const std::bad_alloc&) {
    return idroid::darwin::ENOMEM_;
  }
  return 0;
}

// Workloop mirrors and wait words usually fit one page. Borrow the entire
// checked range only for this copy. A page can still contain split mappings,
// so a failed translation must fall back to validating all spans first.
inline int read(const Guest& guest, uint64_t addr, void* dst, size_t size) {
  if (!size) return 0;
  if (!addr || !dst) return idroid::darwin::EFAULT_;
  if (size <= kPageSize - addr % kPageSize) {
    if (const auto* host = guest.translate(addr, size, Read)) {
      std::memcpy(dst, host, size);
      return 0;
    }
  }
  api::GuestCopyRange range;
  if (int err = prepare(range, guest, addr, size, Mode::read)) return err;
  return range.copy_in(dst, size) ? 0 : idroid::darwin::EFAULT_;
}
inline int write(const Guest& guest, uint64_t addr, const void* src, size_t size) {
  if (!size) return 0;
  if (!addr || !src) return idroid::darwin::EFAULT_;
  if (size <= kPageSize - addr % kPageSize) {
    if (auto* host = guest.translate(addr, size, Write)) {
      std::memcpy(host, src, size);
      return 0;
    }
  }
  api::GuestCopyRange range;
  if (int err = prepare(range, guest, addr, size, Mode::write)) return err;
  return range.copy_out(src, size) ? 0 : idroid::darwin::EFAULT_;
}

// Executability is intentionally outside the data-only GuestMemoryView.
// Test a complete A64 instruction even in a synthetic split mapping; never
// require a data read from executable-only guest text.
inline bool instruction(const Guest& guest, uint64_t addr) {
  if (!addr || (addr & 3) || addr > UINT64_MAX - 4) return false;
  if (guest.translate(addr, 4, Execute)) return true;
  for (unsigned i = 0; i < 4; ++i)
    if (!guest.translate(addr + i, 1, Execute)) return false;
  return true;
}

}  // namespace cider::unrosetta2::thread::memory
