// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: Mach anonymous VM backed by A4 GuestMemory.

#include "bridge/darwin/mach_startup/mach_startup.h"

#include <limits>

namespace cider::bridge::darwin::mach_startup {

namespace {

using api::GuestRange;
using api::MemoryProtection;
using api::Reservation;
using api::ReserveRequest;
using api::SparseRegion;
using api::VmError;
using api::VmStatus;

constexpr uint64_t kPage = api::kGuestPageSize;

bool align_up(uint64_t value, uint64_t alignment, uint64_t& out) noexcept {
  if (alignment == 0 || (alignment & (alignment - 1)) != 0) {
    return false;
  }
  if (value > std::numeric_limits<uint64_t>::max() - (alignment - 1)) {
    return false;
  }
  out = (value + (alignment - 1)) & ~(alignment - 1);
  return true;
}

bool is_valid_prot(uint64_t raw) noexcept { return (raw & ~uint64_t{7}) == 0; }

MemoryProtection to_memory_protection(uint64_t raw) noexcept {
  MemoryProtection prot = MemoryProtection::none;
  if ((raw & kVmProtRead) != 0) {
    prot = prot | MemoryProtection::read;
  }
  if ((raw & kVmProtWrite) != 0) {
    prot = prot | MemoryProtection::write;
  }
  if ((raw & kVmProtExecute) != 0) {
    prot = prot | MemoryProtection::execute;
  }
  return prot;
}

uint64_t status_to_kern(VmStatus status) noexcept {
  switch (status) {
    case VmStatus::ok:
      return kKernSuccess;
    case VmStatus::invalid_argument:
    case VmStatus::misaligned:
      return kKernInvalidArgument;
    case VmStatus::overflow:
      return kKernNoSpace;
    case VmStatus::overlap:
    case VmStatus::address_conflict:
    case VmStatus::out_of_memory:
      return kKernNoSpace;
    case VmStatus::not_reserved:
    case VmStatus::unmapped:
      return kKernInvalidAddress;
    case VmStatus::permission_denied:
      return kKernProtectionFailure;
    case VmStatus::host_error:
    case VmStatus::rollback_failed:
    default:
      return kKernFailure;
  }
}

uint64_t mask_to_alignment(uint64_t mask) noexcept {
  if (mask == 0) {
    return kPage;
  }
  uint64_t spread = mask;
  spread |= spread >> 1;
  spread |= spread >> 2;
  spread |= spread >> 4;
  spread |= spread >> 8;
  spread |= spread >> 16;
  spread |= spread >> 32;
  if (spread == std::numeric_limits<uint64_t>::max()) {
    return 0;  // overflow
  }
  const uint64_t align = spread + 1;
  return align < kPage ? kPage : align;
}

}  // namespace

uint64_t MachStartup::read_address_ptr(uint64_t addr_ptr,
                                       uint64_t& out_addr) noexcept {
  out_addr = 0;
  if (addr_ptr == 0 || !memory_.valid()) {
    return kKernInvalidAddress;
  }
  VmError error{};
  if (memory_.copy_in(&out_addr, addr_ptr, sizeof(out_addr), error) !=
      VmStatus::ok) {
    out_addr = 0;
    return kKernInvalidAddress;
  }
  return kKernSuccess;
}

uint64_t MachStartup::write_address_ptr(uint64_t addr_ptr,
                                        uint64_t addr) noexcept {
  if (addr_ptr == 0 || !memory_.valid()) {
    return kKernInvalidAddress;
  }
  VmError error{};
  if (memory_.copy_out(addr_ptr, &addr, sizeof(addr), error) != VmStatus::ok) {
    return kKernInvalidAddress;
  }
  return kKernSuccess;
}

uint64_t MachStartup::vm_map(uint64_t in_addr, uint64_t size, uint64_t mask,
                             uint64_t flags, uint64_t offset, bool copy,
                             uint64_t cur_prot_raw, uint64_t max_prot_raw,
                             uint64_t inheritance, uint64_t& out_addr) noexcept {
  (void)copy;
  (void)inheritance;
  out_addr = 0;
  if (!is_valid_prot(cur_prot_raw) || !is_valid_prot(max_prot_raw)) {
    return kKernInvalidArgument;
  }
  if ((cur_prot_raw & ~max_prot_raw) != 0) {
    return kKernInvalidArgument;
  }
  // Only anonymous mappings are modelled; object-backed maps require a memory
  // entry port and a non-zero object offset.
  if (offset != 0) {
    return kKernInvalidArgument;
  }
  if (!memory_.valid()) {
    return kKernFailure;
  }
  if (size == 0) {
    return kKernInvalidArgument;
  }
  if (size > std::numeric_limits<uint64_t>::max() - (kPage - 1)) {
    return kKernInvalidArgument;
  }
  const uint64_t length = (size + (kPage - 1)) & ~(kPage - 1);
  if (length == 0) {
    return kKernInvalidArgument;
  }

  const uint64_t align = mask_to_alignment(mask);
  if (align == 0) {
    return kKernNoSpace;
  }
  const uint64_t space_end = config_.guest_address_space_end != 0
                                 ? config_.guest_address_space_end
                                 : (uint64_t{1} << 47);
  uint64_t min_addr = kPage;
  if (config_.mmap_min_address > min_addr) {
    if (!align_up(config_.mmap_min_address, kPage, min_addr)) {
      return kKernNoSpace;
    }
  }
  if (min_addr >= space_end) {
    return kKernNoSpace;
  }

  const bool anywhere = (flags & kVmFlagsAnywhere) != 0;
  if (!anywhere) {
    if (in_addr < min_addr || (in_addr & (kPage - 1)) != 0) {
      return kKernInvalidAddress;
    }
    if (in_addr >= space_end || length > space_end - in_addr) {
      return kKernNoSpace;
    }
    if ((flags & kVmFlagsOverwrite) != 0) {
      // VM_FLAGS_OVERWRITE: remove every existing mapped chunk intersecting
      // [in_addr, in_addr + length) before placing the new mapping.
      const uint64_t range_end = in_addr + length;
      uint64_t cursor = in_addr;
      while (cursor < range_end) {
        SparseRegion existing{};
        if (!memory_.find_region(cursor, existing)) {
          cursor += kPage;
          continue;
        }
        if (existing.state != api::RegionState::mapped) {
          cursor += kPage;
          continue;
        }
        const uint64_t chunk_end =
            existing.range.end < range_end ? existing.range.end : range_end;
        if (chunk_end <= cursor) {
          cursor += kPage;
          continue;
        }
        VmError unmap_error{};
        const VmStatus unmap_status =
            memory_.unmap(GuestRange{cursor, chunk_end}, unmap_error);
        if (unmap_status != VmStatus::ok &&
            unmap_status != VmStatus::not_reserved &&
            unmap_status != VmStatus::unmapped) {
          return status_to_kern(unmap_status);
        }
        cursor = chunk_end;
      }
    }
    ReserveRequest request{};
    request.flags = api::kReserveFlagFixedNoreplace |
                    api::kReserveFlagAnonymous | api::kReserveFlagZeroFill;
    request.protection = to_memory_protection(cur_prot_raw);
    request.alignment = static_cast<uint32_t>(kPage);
    request.range = GuestRange{in_addr, in_addr + length};
    Reservation reservation{};
    VmError error{};
    const VmStatus status = memory_.reserve_exact(request, reservation, error);
    if (status != VmStatus::ok) {
      return status_to_kern(status);
    }
    out_addr = in_addr;
    if (next_vm_hint_ < in_addr + length) {
      next_vm_hint_ = in_addr + length;
    }
    return kKernSuccess;
  }

  // VM_FLAGS_ANYWHERE: place at an aligned, unoccupied range, preferring the
  // caller's hint/allocate hint and then advancing past conflicts.
  uint64_t hint = in_addr;
  if (hint < min_addr || hint >= space_end) {
    hint = next_vm_hint_;
  }
  uint64_t candidate = 0;
  if (!align_up(hint, align, candidate) || candidate < min_addr) {
    if (!align_up(min_addr, align, candidate)) {
      return kKernNoSpace;
    }
  }
  bool wrapped = false;
  constexpr int kMaxIterations = 200000;
  for (int iteration = 0; iteration < kMaxIterations; ++iteration) {
    if (candidate < min_addr) {
      if (!align_up(min_addr, align, candidate)) {
        return kKernNoSpace;
      }
    }
    if (candidate >= space_end || length > space_end - candidate) {
      if (!wrapped) {
        wrapped = true;
        if (!align_up(min_addr, align, candidate)) {
          return kKernNoSpace;
        }
        continue;
      }
      return kKernNoSpace;
    }

    SparseRegion existing{};
    if (memory_.find_region(candidate, existing)) {
      uint64_t next = 0;
      if (!align_up(existing.range.end, align, next) || next <= candidate) {
        if (candidate > std::numeric_limits<uint64_t>::max() - kPage ||
            !align_up(candidate + kPage, align, next)) {
          return kKernNoSpace;
        }
      }
      candidate = next;
      continue;
    }

    ReserveRequest request{};
    request.flags = api::kReserveFlagFixedNoreplace |
                    api::kReserveFlagAnonymous | api::kReserveFlagZeroFill;
    request.protection = to_memory_protection(cur_prot_raw);
    request.alignment = static_cast<uint32_t>(kPage);
    request.range = GuestRange{candidate, candidate + length};
    Reservation reservation{};
    VmError error{};
    const VmStatus status = memory_.reserve_exact(request, reservation, error);
    if (status == VmStatus::ok) {
      out_addr = candidate;
      if (next_vm_hint_ < candidate + length) {
        next_vm_hint_ = candidate + length;
      }
      return kKernSuccess;
    }
    if (status == VmStatus::overlap || status == VmStatus::address_conflict) {
      uint64_t base = candidate + kPage;
      if (error.conflict_range.end > candidate) {
        base = error.conflict_range.end;
      }
      if (base <= candidate) {
        if (candidate > std::numeric_limits<uint64_t>::max() - kPage) {
          return kKernNoSpace;
        }
        base = candidate + kPage;
      }
      uint64_t next = 0;
      if (!align_up(base, align, next) || next <= candidate) {
        if (candidate > std::numeric_limits<uint64_t>::max() - kPage ||
            !align_up(candidate + kPage, align, next)) {
          return kKernNoSpace;
        }
      }
      candidate = next;
      continue;
    }
    return status_to_kern(status);
  }
  return kKernNoSpace;
}

uint64_t MachStartup::vm_allocate(uint64_t in_addr, uint64_t size,
                                  uint64_t mask, uint64_t flags,
                                  uint64_t prot_raw,
                                  uint64_t& out_addr) noexcept {
  return vm_map(in_addr, size, mask, flags, 0, false, prot_raw, kVmProtAll, 0,
                out_addr);
}

uint64_t MachStartup::vm_deallocate(uint64_t addr, uint64_t size) noexcept {
  if (size == 0) {
    return kKernSuccess;
  }
  if (addr > std::numeric_limits<uint64_t>::max() - size) {
    return kKernInvalidArgument;
  }
  uint64_t end = 0;
  if (!align_up(addr + size, kPage, end)) {
    return kKernInvalidArgument;
  }
  const uint64_t start = addr & ~(kPage - 1);
  const uint64_t space_end = config_.guest_address_space_end != 0
                                 ? config_.guest_address_space_end
                                 : (uint64_t{1} << 47);
  uint64_t min_addr = kPage;
  if (config_.mmap_min_address > min_addr) {
    if (!align_up(config_.mmap_min_address, kPage, min_addr)) {
      return kKernInvalidAddress;
    }
  }
  if (start < min_addr || start >= space_end || end > space_end || end <= start) {
    return kKernInvalidAddress;
  }
  if (!memory_.valid()) {
    return kKernFailure;
  }

  VmError error{};
  const VmStatus whole = memory_.unmap(GuestRange{start, end}, error);
  if (whole == VmStatus::ok) {
    return kKernSuccess;
  }
  if (whole != VmStatus::not_reserved && whole != VmStatus::unmapped) {
    return status_to_kern(whole);
  }

  // Idempotent deallocate: remove every mapped chunk inside the range and
  // ignore gaps/unallocated pages (matching vm_map_remove).
  uint64_t cursor = start;
  const uint64_t pages = (end - start) / kPage;
  for (uint64_t page = 0; page < pages && cursor < end; ++page) {
    SparseRegion region{};
    if (memory_.find_region(cursor, region) &&
        region.state == api::RegionState::mapped) {
      const uint64_t chunk_end = region.range.end < end ? region.range.end : end;
      if (chunk_end > cursor) {
        VmError chunk_error{};
        const VmStatus chunk_status =
            memory_.unmap(GuestRange{cursor, chunk_end}, chunk_error);
        if (chunk_status != VmStatus::ok &&
            chunk_status != VmStatus::not_reserved &&
            chunk_status != VmStatus::unmapped) {
          return status_to_kern(chunk_status);
        }
        cursor = chunk_end;
        continue;
      }
    }
    cursor += kPage;
  }
  return kKernSuccess;
}

uint64_t MachStartup::vm_protect(uint64_t addr, uint64_t size,
                                 bool set_maximum,
                                 uint64_t prot_raw) noexcept {
  if (!is_valid_prot(prot_raw)) {
    return kKernInvalidArgument;
  }
  if (size == 0) {
    return kKernSuccess;
  }
  if (addr > std::numeric_limits<uint64_t>::max() - size) {
    return kKernInvalidArgument;
  }
  uint64_t end = 0;
  if (!align_up(addr + size, kPage, end)) {
    return kKernInvalidArgument;
  }
  const uint64_t start = addr & ~(kPage - 1);
  const uint64_t space_end = config_.guest_address_space_end != 0
                                 ? config_.guest_address_space_end
                                 : (uint64_t{1} << 47);
  uint64_t min_addr = kPage;
  if (config_.mmap_min_address > min_addr) {
    if (!align_up(config_.mmap_min_address, kPage, min_addr)) {
      return kKernInvalidAddress;
    }
  }
  if (start < min_addr || start >= space_end || end > space_end || end <= start) {
    return kKernInvalidAddress;
  }
  if (!memory_.valid()) {
    return kKernFailure;
  }
  // XNU tracks maximum protections separately; the minimal A4 sparse map keeps
  // max_protection untouched, so a set_maximum-only request succeeds as-is.
  if (set_maximum) {
    return kKernSuccess;
  }
  VmError error{};
  const VmStatus status =
      memory_.protect(GuestRange{start, end}, to_memory_protection(prot_raw),
                      error);
  return status_to_kern(status);
}

}  // namespace cider::bridge::darwin::mach_startup
