// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "vm.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <span>
#include <string>
#include <vector>

namespace cider::api {

// A narrower, page-size-independent guest data access capability. Unlike the
// reservation API, this assumes neither direct host mapping nor a particular
// page size. Each provider resolves *only* addresses belonging to its guest,
// validates the requested permissions, and limits the returned span to one
// contiguous backing range (at most requested bytes). Providers may return
// an empty span on failure; never cast an untrusted guest address to a pointer.
struct GuestSpan {
  uint8_t* data = nullptr;
  size_t size = 0;
};
struct GuestMemoryView {
  const void* context = nullptr;
  GuestSpan (*resolve)(const void*, uint64_t, size_t, MemoryProtection) = nullptr;
};

// A provider/context and any returned backing spans must remain alive and
// unchanged for the entire prepared range's lifetime. The caller owns that
// lifetime (e.g. serialized trap dispatch or a VM read lock). Do not retain a
// prepared range across a VM mutation, guest resume, or release of that lock.
// Keep these helpers host-only; the guest never receives a provider or span.
inline GuestSpan checked_guest_span(const GuestMemoryView& view, uint64_t addr,
                                    size_t limit, MemoryProtection access) {
  if (!view.resolve || !limit || addr == UINT64_MAX ||
      (access != MemoryProtection::read && access != MemoryProtection::write)) return {};
  const size_t bounded = static_cast<size_t>(std::min<uint64_t>(limit, UINT64_MAX - addr));
  GuestSpan span = view.resolve(view.context, addr, bounded, access);
  if (!span.data || !span.size || span.size > bounded) return {};
  return span;
}

// All requested guest bytes and permissions are checked before copying. A
// failed prepare invalidates the range, so even a subsequent accidental copy
// cannot modify a validated prefix. Copying a shorter prefix is intentional:
// host I/O may short-read or short-write after a full range validation.
class GuestCopyRange {
 public:
  bool prepare(const GuestMemoryView& view, uint64_t addr, uint64_t n,
               MemoryProtection access) {
    parts_.clear();
    length_ = 0;
    access_ = MemoryProtection::none;
    if (n > UINT64_MAX - addr || n > SIZE_MAX ||
        (access != MemoryProtection::read && access != MemoryProtection::write)) return false;
    std::vector<GuestSpan> parts;
    used_ = 0;
    uint64_t remaining = n;
    while (remaining) {
      const auto span = checked_guest_span(view, addr, static_cast<size_t>(remaining), access);
      if (!span.size) return false;
      if (used_ < std::size(local_)) {
        local_[used_++] = span;
      } else {
        if (parts.empty()) {
          parts.reserve(2 * std::size(local_));
          parts.assign(local_, local_ + used_);
        }
        parts.push_back(span);
      }
      addr += span.size;
      remaining -= span.size;
    }
    parts_.swap(parts);
    length_ = static_cast<size_t>(n);
    access_ = access;
    return true;
  }

  // dst/src are trusted, non-overlapping host staging buffers of n bytes.
  bool copy_in(void* dst, size_t n) const {
    if (access_ != MemoryProtection::read || n > length_ || (n && !dst)) return false;
    auto* out = static_cast<uint8_t*>(dst);
    for (auto part : spans()) {
      if (!n) break;
      const size_t take = std::min(part.size, n);
      std::memcpy(out, part.data, take);
      out += take; n -= take;
    }
    return true;
  }
  bool copy_out(const void* src, size_t n) const {
    if (access_ != MemoryProtection::write || n > length_ || (n && !src)) return false;
    const auto* in = static_cast<const uint8_t*>(src);
    for (auto part : spans()) {
      if (!n) break;
      const size_t take = std::min(part.size, n);
      std::memcpy(part.data, in, take);
      in += take; n -= take;
    }
    return true;
  }

 private:
  // Keep the common single backing and a message straddling a mapping
  // boundary inline. Copies stop at the validated byte count, including
  // short host I/O. Never retain a pointer into this object across moves.
  std::span<const GuestSpan> spans() const {
    if (parts_.empty()) return {local_, used_};
    return parts_;
  }
  GuestSpan local_[2];
  std::vector<GuestSpan> parts_;
  size_t length_ = 0;
  uint8_t used_ = 0;
  MemoryProtection access_ = MemoryProtection::none;
};

// Copy-operation capability for backends that cannot lend stable raw spans.
// The backend executes each whole operation under its own ownership/VM
// synchronization. No address is translated by this interface. In particular,
// do not compose a span from a native backend's transient region query.
// A provider borrows its backend; the caller must ensure backend lifetime and
// synchronization requirements are met through each operation. This is not a
// multi-operation transaction or a cross-I/O pin.
struct GuestCopyOperations {
  void* context = nullptr;
  VmStatus (*read)(void*, void*, uint64_t, size_t, VmError&) = nullptr;
  VmStatus (*write)(void*, uint64_t, const void*, size_t, VmError&) = nullptr;

  VmStatus copy_in(void* dst, uint64_t addr, size_t n, VmError& error) const {
    if (!context || !read) return fail(VmStatus::invalid_argument, addr, n, error);
    return read(context, dst, addr, n, error);
  }
  VmStatus copy_out(uint64_t addr, const void* src, size_t n, VmError& error) const {
    if (!context || !write) return fail(VmStatus::invalid_argument, addr, n, error);
    return write(context, addr, src, n, error);
  }

  static VmStatus fail(VmStatus status, uint64_t addr, size_t n, VmError& error) {
    error = {};
    error.status = status;
    error.failing_start = addr;
    error.failing_size = n;
    return status;
  }
};

// Type-erase the existing VmStatus/VmError copy operations, not the region
// table or host pointers. The backend owns validation and error semantics.
template<class Memory>
GuestCopyOperations bind_guest_copy_operations(Memory& memory) {
  return {&memory,
      [](void* context, void* dst, uint64_t addr, size_t n, VmError& error) {
        return static_cast<Memory*>(context)->copy_in(dst, addr, n, error);
      },
      [](void* context, uint64_t addr, const void* src, size_t n, VmError& error) {
        return static_cast<Memory*>(context)->copy_out(addr, src, n, error);
      }};
}

// Span-backed callers must already have a stable guest boundary (e.g. the ARM
// trap runner). Resolve/check/copy in one operation without retaining a span
// in the provider. The span interface does not distinguish causes of failed
// resolution; expose them as unmapped to the data-copy caller. Native backends
// that do have a more precise VmStatus/VmError retain their own results.
class SpanGuestCopy {
 public:
  explicit SpanGuestCopy(GuestMemoryView memory) : memory_(memory) {}
  VmStatus copy_in(void* dst, uint64_t addr, size_t n, VmError& error) const {
    if (n && !dst) return GuestCopyOperations::fail(VmStatus::invalid_argument, addr, n, error);
    if (n > UINT64_MAX - addr) return GuestCopyOperations::fail(VmStatus::overflow, addr, n, error);
    GuestCopyRange range;
    if (!range.prepare(memory_, addr, n, MemoryProtection::read))
      return GuestCopyOperations::fail(VmStatus::unmapped, addr, n, error);
    if (!range.copy_in(dst, n))
      return GuestCopyOperations::fail(VmStatus::invalid_argument, addr, n, error);
    error = {};
    return VmStatus::ok;
  }
  VmStatus copy_out(uint64_t addr, const void* src, size_t n, VmError& error) const {
    if (n && !src) return GuestCopyOperations::fail(VmStatus::invalid_argument, addr, n, error);
    if (n > UINT64_MAX - addr) return GuestCopyOperations::fail(VmStatus::overflow, addr, n, error);
    GuestCopyRange range;
    if (!range.prepare(memory_, addr, n, MemoryProtection::write))
      return GuestCopyOperations::fail(VmStatus::unmapped, addr, n, error);
    if (!range.copy_out(src, n))
      return GuestCopyOperations::fail(VmStatus::invalid_argument, addr, n, error);
    error = {};
    return VmStatus::ok;
  }
 private:
  GuestMemoryView memory_;
};

enum class GuestStringStatus { ok, fault, too_long };

// max_bytes includes the terminating NUL. Stop at the first NUL without
// resolving further guest memory. On failure the caller receives no string.
inline GuestStringStatus copy_guest_string(const GuestMemoryView& view, uint64_t addr,
                                           size_t max_bytes, std::string& out) {
  out.clear();
  std::string value;
  while (value.size() < max_bytes) {
    const auto span = checked_guest_span(view, addr, max_bytes - value.size(),
                                         MemoryProtection::read);
    if (!span.size) return GuestStringStatus::fault;
    const auto* nul = static_cast<const uint8_t*>(std::memchr(span.data, 0, span.size));
    value.append(reinterpret_cast<const char*>(span.data),
                 nul ? static_cast<size_t>(nul - span.data) : span.size);
    if (nul) {
      out.swap(value);
      return GuestStringStatus::ok;
    }
    addr += span.size;
  }
  return GuestStringStatus::too_long;
}

}  // namespace cider::api
