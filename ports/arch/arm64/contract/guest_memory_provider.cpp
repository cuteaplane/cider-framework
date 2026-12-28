// SPDX-License-Identifier: GPL-3.0-or-later
#include "guest_memory_provider.h"
#include "arch/arm64/vm/layout.h"

#include "darwin.h"

#include <algorithm>
#include <limits>
#include <sys/mman.h>
#include <unistd.h>

namespace cider::unrosetta2::contract {
namespace {
using S = api::VmStatus;
namespace d = idroid::darwin;
namespace layout = cider::arch::arm64;

S failure(S status, uint64_t address, uint64_t length, api::VmError& error) {
  error = {};
  error.status = status;
  error.failing_start = address;
  error.failing_size = length;
  return status;
}

S placement(const Guest& guest, uint64_t hint, size_t length, api::MemoryProtection protection,
            bool exact, uint64_t& rounded, api::VmError& error) {
  if (!guest.memory_consistent()) return failure(S::host_error, hint, length, error);
  if (!length || !api::is_valid_protection(protection))
    return failure(S::invalid_argument, hint, length, error);
  if (length > UINT64_MAX - (layout::kPageSize - 1))
    return failure(S::overflow, hint, length, error);
  rounded = (static_cast<uint64_t>(length) + layout::kPageSize - 1) & ~(layout::kPageSize - 1);
  if (rounded > layout::kGuestAddressLimit - layout::kMinimumAddress)
    return failure(S::out_of_memory, hint, length, error);
  if (hint >= layout::kGuestAddressLimit)
    return failure(S::invalid_argument, hint, length, error);
  if (exact) {
    if (hint & (layout::kPageSize - 1))
      return failure(S::misaligned, hint, length, error);
    if (hint < layout::kMinimumAddress || rounded > layout::kGuestAddressLimit - hint)
      return failure(S::invalid_argument, hint, length, error);
    const api::GuestRange wanted{hint, hint + rounded};
    for (const auto& m : guest.mappings) {
      const api::GuestRange existing{m.begin, m.end};
      if (wanted.overlaps(existing)) {
        failure(S::overlap, hint, rounded, error);
        error.conflict_range = existing;
        return S::overlap;
      }
    }
  }
  return S::ok;
}

// Fresh Guest maps publish a single real backing descriptor. Receipt lookup
// does not require READ permission, so even a PROT_NONE allocation can be
// released by its host owner. No guest VA is ever cast to a host pointer.
S receipt(const Guest& guest, uint64_t base, uint64_t size,
          api::GuestAllocation& allocation, api::VmError& error) {
  const auto it = std::lower_bound(guest.mappings.begin(), guest.mappings.end(), base,
      [](const Mapping& m, uint64_t address) { return m.begin < address; });
  if (size > UINT64_MAX - base || it == guest.mappings.end() || it->begin != base ||
      it->end != base + size || !it->epoch || !it->host) {
    // The underlying fresh-map invariant was violated. Never invent a
    // receipt, or release a range whose backing identity is unknown.
    return failure(S::rollback_failed, base, size, error);
  }
  allocation = {{it->begin, it->end}, {it->epoch}};
  error = {};
  return S::ok;
}

S file_error(const Guest& guest, int err, uint64_t hint, uint64_t length, api::VmError& error) {
  if (!guest.memory_consistent()) return failure(S::rollback_failed, hint, length, error);
  switch (err) {
    case d::EINVAL_: case d::EBADF_: case d::ENODEV_:
      return failure(S::invalid_argument, hint, length, error);
    case d::EOVERFLOW_: return failure(S::overflow, hint, length, error);
    case d::EPERM_: case d::EACCES_:
      return failure(S::permission_denied, hint, length, error);
    case d::ENOMEM_: return failure(S::out_of_memory, hint, length, error);
    default: return failure(S::host_error, hint, length, error);
  }
}

}  // namespace

uint64_t ArmGuestMemoryProvider::page_size() const noexcept { return layout::kPageSize; }

api::VmStatus ArmGuestMemoryProvider::accessible(uint64_t address, size_t length,
                                                api::MemoryProtection access,
                                                api::VmError& error) const {
  return memory_.check(address, length, access, error);
}
api::VmStatus ArmGuestMemoryProvider::copy_in(void* dst, uint64_t address, size_t length,
                                             api::VmError& error) {
  return memory_.copy_in(dst, address, length, error);
}
api::VmStatus ArmGuestMemoryProvider::copy_out(uint64_t address, const void* src, size_t length,
                                              api::VmError& error) {
  return memory_.copy_out(address, src, length, error);
}

api::VmStatus ArmGuestMemoryProvider::allocate_anonymous(
    uint64_t hint, size_t length, api::MemoryProtection protection, bool fixed_no_replace,
    api::GuestAllocation& allocation, api::VmError& error) {
  uint64_t rounded = 0;
  if (auto status = placement(guest_, hint, length, protection, fixed_no_replace, rounded, error);
      status != S::ok) return status;

  uint64_t chosen = 0;
  if (fixed_no_replace) {
    api::Reservation reservation{};
    api::ReserveRequest request{};
    request.flags = api::kReserveFlagFixedNoreplace | api::kReserveFlagAnonymous | api::kReserveFlagZeroFill;
    request.protection = protection;
    request.alignment = static_cast<uint32_t>(page_size());
    request.range = {hint, hint + rounded};
    if (auto status = memory_.reserve_exact(request, reservation, error); status != S::ok) return status;
    chosen = reservation.range.start;
  } else {
    // Existing Guest allocator chooses a guest VA, with independent host
    // backing and observer publication. It never treats hint as a host VA.
    if (guest_.map_anonymous(hint, rounded, static_cast<uint32_t>(protection), false, &chosen) != 0)
      return failure(S::host_error, hint, length, error);
  }
  return receipt(guest_, chosen, rounded, allocation, error);
}

api::VmStatus ArmGuestMemoryProvider::map_file(
    uint64_t hint, size_t length, api::MemoryProtection protection, int read_only_fd,
    uint64_t file_size, uint64_t offset, bool fixed_no_replace,
    api::GuestAllocation& allocation, api::VmError& error) {
  uint64_t rounded = 0;
  if (auto status = placement(guest_, hint, length, protection, fixed_no_replace, rounded, error);
      status != S::ok) return status;
  if (read_only_fd < 0) return failure(S::invalid_argument, hint, length, error);
  if (offset & (layout::kPageSize - 1)) return failure(S::misaligned, hint, length, error);
  if (offset > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) ||
      rounded > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) - offset)
    return failure(S::overflow, hint, length, error);

  // The prior exact placement check, on this same stopped/serialized Guest,
  // guarantees that fixed mapping cannot replace any existing mapping. Guest
  // checks read-only regular FD, file bounds and snapshot semantics.
  uint64_t chosen = 0;
  const int err = guest_.map_file(hint, rounded, static_cast<uint32_t>(protection),
                                  fixed_no_replace, read_only_fd, file_size, offset, &chosen);
  if (err) return file_error(guest_, err, hint, length, error);
  return receipt(guest_, chosen, rounded, allocation, error);
}

api::VmStatus ArmGuestMemoryProvider::map_host_shared(
    const api::HostOwnedSharedBuffer& backing, uint64_t hint, api::MemoryProtection protection,
    bool fixed_no_replace, api::GuestAllocation& allocation, api::VmError& error) {
  uint64_t chosen = 0;
  if (auto status = guest_.map_host_shared(backing, hint, protection, fixed_no_replace, chosen, error);
      status != S::ok) return status;
  return receipt(guest_, chosen, backing.size(), allocation, error);
}

bool ArmGuestMemoryProvider::region(uint64_t address, uint64_t residency_limit,
                                    idroid::vm::TranslatedRegion& out) const noexcept {
  if (!guest_.memory_consistent()) return false;
  const auto& mappings = guest_.mappings;
  const auto it = std::lower_bound(mappings.begin(), mappings.end(), address,
      [](const Mapping& m, uint64_t a) { return m.end <= a; });
  if (it == mappings.end()) return false;
  out = {it->begin, it->end, it->object_offset, it->object_id, it->protection,
         it->maximum, 0, it->shared, it->external};
  if (!residency_limit) return true;

  // mincore sees only our backing. Count a guest page once if any constituent
  // host page is resident, including for mappings without read permission.
  const size_t host_page = ::getpagesize();
  if (kPageSize % host_page) return true;
  const size_t per = kPageSize / host_page;
  unsigned char vec[1024];
  const size_t chunk = sizeof(vec) / per * kPageSize;
  const uint64_t length = std::min(it->end - it->begin, residency_limit);
  for (uint64_t pos = 0; pos < length; pos += chunk) {
    const size_t bytes = std::min<uint64_t>(chunk, length - pos);
    if (::mincore(it->host + pos, bytes, vec)) break;
    for (size_t i = 0; i + per <= bytes / host_page; i += per) {
      if (std::any_of(vec + i, vec + i + per, [](unsigned char v) { return v & 1; }))
        ++out.resident;
    }
  }
  return true;
}

int ArmGuestMemoryProvider::remap(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags,
                                  uint64_t src, bool copy, int* cur, int* max, bool prot_inout) {
  return guest_.remap(addr, size, mask, flags, src, copy, cur, max, prot_inout);
}

api::VmStatus ArmGuestMemoryProvider::protect(api::GuestRange range, api::MemoryProtection protection,
                                             api::VmError& error) {
  return memory_.protect(range, protection, error);
}
api::VmStatus ArmGuestMemoryProvider::deallocate(api::GuestRange range, api::VmError& error) {
  return guest_.deallocate_checked(range, error);
}
api::VmStatus ArmGuestMemoryProvider::release(const api::GuestAllocation& allocation,
                                             api::VmError& error) {
  if (!allocation.lifetime)
    return failure(S::not_reserved, allocation.range.start, allocation.range.size(), error);
  return guest_.deallocate_checked(allocation.range, error, allocation.lifetime.epoch);
}

api::MappingLifetime ArmGuestMemoryProvider::mapping_lifetime(
    uint64_t address, uint64_t length, api::MemoryProtection access) const noexcept {
  return memory_.mapping_lifetime(address, length, access);
}

}  // namespace cider::unrosetta2::contract
