// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A contract: guest address space and memory ownership.
//
// All guest ranges are half-open [start, end), page-aligned to 4096 bytes.
// Exact reservations MUST use host MAP_FIXED_NOREPLACE semantics: an existing
// mapping is never replaced. A failed reservation or batch leaves pre-existing
// mappings untouched and rolls back every mapping created by that operation.

#pragma once

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>

#include "cpu.h"

namespace cider::api {

inline constexpr uint32_t kVmContractVersion = 1;
inline constexpr uint64_t kGuestPageMask = kGuestPageSize - 1;
inline constexpr uint32_t kMaxReserveBatch = 64;

enum class VmStatus : int32_t {
  ok = 0,
  invalid_argument = 1,
  misaligned = 2,
  overflow = 3,
  overlap = 4,
  address_conflict = 5,  // exact reservation hit an existing host mapping (EEXIST)
  not_reserved = 6,
  unmapped = 7,
  permission_denied = 8,
  out_of_memory = 9,
  host_error = 10,
  rollback_failed = 11,
};

// Protection bits. Values are fixed by contract.
enum class MemoryProtection : uint32_t {
  none = 0,
  read = 1u << 0,
  write = 1u << 1,
  execute = 1u << 2,
};

inline constexpr MemoryProtection operator|(MemoryProtection lhs, MemoryProtection rhs) noexcept {
  return static_cast<MemoryProtection>(static_cast<uint32_t>(lhs) | static_cast<uint32_t>(rhs));
}

inline constexpr MemoryProtection operator&(MemoryProtection lhs, MemoryProtection rhs) noexcept {
  return static_cast<MemoryProtection>(static_cast<uint32_t>(lhs) & static_cast<uint32_t>(rhs));
}

inline constexpr MemoryProtection& operator|=(MemoryProtection& lhs, MemoryProtection rhs) noexcept {
  lhs = lhs | rhs;
  return lhs;
}

inline constexpr bool has_protection(MemoryProtection mask, MemoryProtection bit) noexcept {
  return (static_cast<uint32_t>(mask) & static_cast<uint32_t>(bit)) == static_cast<uint32_t>(bit);
}

inline constexpr uint32_t kAllProtectionBits =
    static_cast<uint32_t>(MemoryProtection::read) |
    static_cast<uint32_t>(MemoryProtection::write) |
    static_cast<uint32_t>(MemoryProtection::execute);

inline constexpr bool is_valid_protection(MemoryProtection protection) noexcept {
  return (static_cast<uint32_t>(protection) & ~kAllProtectionBits) == 0;
}

// Reservation flags. MAP_FIXED_NOREPLACE is mandatory for exact placement and
// is never combined with overwrite semantics.
inline constexpr uint32_t kReserveFlagNone = 0;
inline constexpr uint32_t kReserveFlagFixedNoreplace = 1u << 0;
inline constexpr uint32_t kReserveFlagAnonymous = 1u << 1;
inline constexpr uint32_t kReserveFlagNoAccess = 1u << 2;
inline constexpr uint32_t kReserveFlagZeroFill = 1u << 3;

// Half-open address range [start, end).
struct GuestRange {
  static constexpr uint32_t kVersion = kVmContractVersion;
  uint64_t start = 0;
  uint64_t end = 0;

  constexpr bool empty() const noexcept { return start >= end; }
  constexpr uint64_t size() const noexcept { return end > start ? end - start : 0; }

  constexpr bool contains(uint64_t address) const noexcept {
    return address >= start && address < end;
  }

  constexpr bool contains_range(uint64_t address, uint64_t length) const noexcept {
    if (address < start || address > end) {
      return false;
    }
    return length <= end - address;
  }

  constexpr bool overlaps(const GuestRange& other) const noexcept {
    if (empty() || other.empty()) {
      return false;
    }
    return start < other.end && other.start < end;
  }

  constexpr bool is_aligned(uint64_t alignment) const noexcept {
    if (alignment == 0 || (alignment & (alignment - 1)) != 0) {
      return false;
    }
    const uint64_t mask = alignment - 1;
    return (start & mask) == 0 && (end & mask) == 0;
  }
};

enum class RegionState : uint8_t {
  reserved = 0,  // guest address range claimed, no backing mapped yet
  mapped = 1,    // backing mapping present
};

// Sparse region descriptor. The address space is tracked as a list of these
// half-open ranges rather than a linear page bitmap.
struct SparseRegion {
  static constexpr uint32_t kVersion = kVmContractVersion;

  uint32_t contract_version = kVmContractVersion;
  uint32_t region_id = 0;
  uint32_t flags = 0;
  RegionState state = RegionState::reserved;
  uint8_t reserved0 = 0;
  uint16_t reserved1 = 0;
  GuestRange range{};  // half-open [start, end), page aligned
  MemoryProtection protection = MemoryProtection::none;
  MemoryProtection max_protection = MemoryProtection::none;
};

struct ReserveRequest {
  static constexpr uint32_t kVersion = kVmContractVersion;

  uint32_t contract_version = kVmContractVersion;
  uint32_t flags = kReserveFlagFixedNoreplace;
  MemoryProtection protection = MemoryProtection::read | MemoryProtection::write;
  uint32_t alignment = static_cast<uint32_t>(kGuestPageSize);
  GuestRange range{};
};

// Returned on successful exact reservation. The implementation owns the host
// mapping backing [range.start, range.end) until unmap() or rollback.
struct Reservation {
  static constexpr uint32_t kVersion = kVmContractVersion;

  uint32_t contract_version = kVmContractVersion;
  uint32_t region_id = 0;
  uint32_t flags = 0;
  MemoryProtection protection = MemoryProtection::none;
  GuestRange range{};
  uint64_t reserved0 = 0;
};

struct RollbackReport {
  uint32_t attempted = 0;   // reservations created by this operation before failure
  uint32_t rolled_back = 0;
  uint32_t failed = 0;      // nonzero => VmStatus::rollback_failed
  uint32_t reserved0 = 0;
};

struct VmError {
  static constexpr uint32_t kVersion = kVmContractVersion;

  uint32_t contract_version = kVmContractVersion;
  VmStatus status = VmStatus::ok;
  int32_t host_errno = 0;
  GuestRange conflict_range{};  // overlapping existing mapping; empty if not applicable
  uint64_t failing_start = 0;
  uint64_t failing_size = 0;
  RollbackReport rollback{};
};

// All-or-nothing batch request. On any failure, every reservation created by
// this batch is released (never pre-existing mappings), and the original
// conflict is preserved in VmError.
struct ReserveBatchRequest {
  static constexpr uint32_t kVersion = kVmContractVersion;
  static constexpr uint32_t kMaxRequests = kMaxReserveBatch;

  uint32_t contract_version = kVmContractVersion;
  uint32_t request_count = 0;
  std::array<ReserveRequest, kMaxReserveBatch> requests{};
};

struct ReserveBatchResult {
  static constexpr uint32_t kVersion = kVmContractVersion;

  uint32_t contract_version = kVmContractVersion;
  uint32_t reserved_count = 0;
  RollbackReport rollback{};
  std::array<Reservation, kMaxReserveBatch> reservations{};
};

// Contract for the guest memory manager.
//
// Required semantics:
// - reserve_exact/reserve_batch enforce half-open [start, end), 4096-byte page
//   alignment, overflow rejection, overlap rejection against sparse regions,
//   and exact placement via host MAP_FIXED_NOREPLACE. Existing host or guest
//   mappings are never overwritten; EEXIST maps to VmStatus::address_conflict
//   with conflict_range populated.
// - reserve_batch is transactional: on failure it unmaps only reservations
//   created in this batch, reports them in RollbackReport, and restores prior
//   region metadata. On rollback failure it returns VmStatus::rollback_failed
//   while retaining the original failure details.
// - protect/unmap operate on page-aligned ranges; copy_in/out validate guest
//   ownership and bounds and never access host memory directly.
template <typename Memory>
concept GuestMemory = requires(
    Memory& memory,
    const Memory& const_memory,
    const ReserveRequest& request,
    Reservation& reservation,
    const ReserveBatchRequest& batch_request,
    ReserveBatchResult& batch_result,
    const GuestRange& range,
    MemoryProtection protection,
    uint64_t guest_addr,
    void* host_dst,
    const void* host_src,
    std::size_t length,
    SparseRegion& region,
    VmError& error) {
  { memory.reserve_exact(request, reservation, error) } -> std::same_as<VmStatus>;
  { memory.reserve_batch(batch_request, batch_result, error) } -> std::same_as<VmStatus>;
  { memory.protect(range, protection, error) } -> std::same_as<VmStatus>;
  { memory.unmap(range, error) } -> std::same_as<VmStatus>;
  { const_memory.find_region(guest_addr, region) } -> std::same_as<bool>;
  { memory.copy_in(host_dst, guest_addr, length, error) } -> std::same_as<VmStatus>;
  { memory.copy_out(guest_addr, host_src, length, error) } -> std::same_as<VmStatus>;
};

static_assert(sizeof(GuestRange) == 16, "GuestRange layout changed without version bump");
static_assert(sizeof(SparseRegion) == 40, "SparseRegion layout changed without version bump");
static_assert(sizeof(ReserveRequest) == 32, "ReserveRequest layout changed without version bump");
static_assert(sizeof(Reservation) == 40, "Reservation layout changed without version bump");
static_assert(sizeof(RollbackReport) == 16, "RollbackReport layout changed without version bump");
static_assert(sizeof(VmError) == 64, "VmError layout changed without version bump");
static_assert(sizeof(ReserveBatchRequest) == 2056, "ReserveBatchRequest layout changed");
static_assert(sizeof(ReserveBatchResult) == 2584, "ReserveBatchResult layout changed");
static_assert(kGuestPageSize == 4096, "Phase 1A guest page size is 4096");

}  // namespace cider::api
