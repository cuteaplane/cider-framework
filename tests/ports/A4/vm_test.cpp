// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A A4(vm) unit tests.
// Covers 4 KiB alignment, sparse low/high reservations, overflow/overlap and
// bounds rejection, R/W/X permission changes, copy_in/copy_out validation, and
// atomic batch rollback with a pre-existing sentinel host page.

#include <sys/mman.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <set>
#include <string>
#include <vector>

#include "api/vm.h"
#include "host/linux/vm/layout.h"

namespace {

using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::api::RegionState;
using cider::api::Reservation;
using cider::api::ReserveBatchRequest;
using cider::api::ReserveBatchResult;
using cider::api::ReserveRequest;
using cider::api::SparseRegion;
using cider::api::VmError;
using cider::api::VmStatus;
using cider::host::linuxvm::GuestMemory;

static_assert(cider::api::GuestMemory<GuestMemory>);

constexpr uint64_t kPage = cider::api::kGuestPageSize;

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
      return false;                                                            \
    }                                                                          \
  } while (0)

struct MapEntry {
  uint64_t start = 0;
  uint64_t end = 0;
  std::string perms;
};

bool find_map_for(uint64_t address, MapEntry& out) {
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return false;
  }
  char line[512];
  bool found = false;
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long start = 0;
    unsigned long long end = 0;
    char perms[16] = {};
    if (std::sscanf(line, "%llx-%llx %15s", &start, &end, perms) != 3) {
      continue;
    }
    if (address >= static_cast<uint64_t>(start) &&
        address < static_cast<uint64_t>(end)) {
      out.start = static_cast<uint64_t>(start);
      out.end = static_cast<uint64_t>(end);
      out.perms = perms;
      found = true;
      break;
    }
  }
  std::fclose(maps);
  return found;
}

bool host_maps_overlap(const GuestRange& range) {
  FILE* maps = std::fopen("/proc/self/maps", "re");
  if (maps == nullptr) {
    return true;
  }
  char line[512];
  bool overlap = false;
  while (std::fgets(line, sizeof(line), maps) != nullptr) {
    unsigned long long start = 0;
    unsigned long long end = 0;
    if (std::sscanf(line, "%llx-%llx", &start, &end) != 2) {
      continue;
    }
    if (static_cast<uint64_t>(end) <= range.start ||
        static_cast<uint64_t>(start) >= range.end) {
      continue;
    }
    overlap = true;
    break;
  }
  std::fclose(maps);
  return overlap;
}

ReserveRequest make_request(uint64_t start, uint64_t end) {
  ReserveRequest request{};
  request.contract_version = cider::api::kVmContractVersion;
  request.flags = cider::api::kReserveFlagFixedNoreplace;
  request.protection = MemoryProtection::read | MemoryProtection::write;
  request.alignment = static_cast<uint32_t>(kPage);
  request.range = GuestRange{start, end};
  return request;
}

std::vector<uint8_t> make_pattern(std::size_t size, uint8_t seed) {
  std::vector<uint8_t> bytes(size);
  for (std::size_t i = 0; i < size; ++i) {
    bytes[i] = static_cast<uint8_t>((i * 37u + seed * 17u + 11u) & 0xffu);
  }
  return bytes;
}

bool test_alignment_and_request_validation() {
  GuestMemory memory;
  Reservation reservation{};
  VmError error{};

  REQUIRE(memory.region_count() == 0);

  // Misaligned start/page and end/page.
  ReserveRequest request = make_request(0x20000100ull, 0x20002000ull);
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::misaligned);
  REQUIRE(error.status == VmStatus::misaligned);
  REQUIRE(error.failing_start == 0x20000100ull);
  REQUIRE(reservation.region_id == 0);
  REQUIRE(memory.region_count() == 0);

  request = make_request(0x20000000ull, 0x20001100ull);
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::misaligned);
  REQUIRE(error.status == VmStatus::misaligned);
  REQUIRE(memory.region_count() == 0);

  // Invalid alignment, protection, flags and contract version.
  request = make_request(0x20000000ull, 0x20001000ull);
  request.alignment = 0;
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);
  request.alignment = 3000;
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);
  request.alignment = 2048;
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);

  request = make_request(0x20000000ull, 0x20001000ull);
  request.flags = cider::api::kReserveFlagFixedNoreplace | (1u << 30);
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);
  request.flags = cider::api::kReserveFlagAnonymous;
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);

  request = make_request(0x20000000ull, 0x20001000ull);
  request.protection = static_cast<MemoryProtection>(1u << 9);
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);

  request = make_request(0x20000000ull, 0x20001000ull);
  request.contract_version = 2;
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);

  // Empty and overflowing ranges.
  request = make_request(0x20000000ull, 0x20000000ull);
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::invalid_argument);
  request = make_request(0x20002000ull, 0x20000000ull);
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::overflow);
  request = make_request(0x800000000000ull, 0x800000001000ull);
  REQUIRE(memory.reserve_exact(request, reservation, error) ==
          VmStatus::overflow);
  REQUIRE(memory.region_count() == 0);

  // Valid three-page reservation.
  request = make_request(0x20000000ull, 0x20003000ull);
  REQUIRE(memory.reserve_exact(request, reservation, error) == VmStatus::ok);
  REQUIRE(error.status == VmStatus::ok);
  REQUIRE(reservation.contract_version == cider::api::kVmContractVersion);
  REQUIRE(reservation.region_id != 0);
  REQUIRE(reservation.range.start == 0x20000000ull);
  REQUIRE(reservation.range.end == 0x20003000ull);
  REQUIRE(reservation.protection ==
          (MemoryProtection::read | MemoryProtection::write));
  REQUIRE(memory.region_count() == 1);

  SparseRegion region{};
  REQUIRE(memory.find_region(0x20000000ull, region));
  REQUIRE(region.contract_version == cider::api::kVmContractVersion);
  REQUIRE(region.region_id == reservation.region_id);
  REQUIRE(region.state == RegionState::mapped);
  REQUIRE(region.range.start == 0x20000000ull);
  REQUIRE(region.range.end == 0x20003000ull);
  REQUIRE(cider::api::has_protection(region.protection,
                                     MemoryProtection::read));
  REQUIRE(cider::api::has_protection(region.protection,
                                     MemoryProtection::write));
  REQUIRE(memory.find_region(0x20002ff0ull, region));
  REQUIRE(memory.find_region(0x20002fffull, region));
  // Half-open end is not part of the region.
  REQUIRE(!memory.find_region(0x20003000ull, region));
  REQUIRE(!memory.find_region(0x1fffffffull, region));

  // Alignment larger than a page is honored.
  ReserveRequest aligned8k = make_request(0x21000000ull, 0x21002000ull);
  aligned8k.alignment = 8192;
  Reservation aligned_res{};
  REQUIRE(memory.reserve_exact(aligned8k, aligned_res, error) ==
          VmStatus::ok);
  REQUIRE(memory.region_count() == 2);
  ReserveRequest misaligned8k = make_request(0x21000000ull, 0x21001000ull);
  misaligned8k.alignment = 8192;
  REQUIRE(memory.reserve_exact(misaligned8k, reservation, error) ==
          VmStatus::misaligned);

  REQUIRE(memory.unmap(GuestRange{0x20000000ull, 0x20003000ull}, error) ==
          VmStatus::ok);
  REQUIRE(memory.unmap(GuestRange{0x21000000ull, 0x21002000ull}, error) ==
          VmStatus::ok);
  REQUIRE(memory.region_count() == 0);
  return true;
}

bool test_sparse_low_high_protect_copy_and_bounds() {
  GuestMemory memory;
  Reservation low_res{};
  Reservation high_res{};
  VmError error{};

  constexpr uint64_t kLow = 0x20000000ull;
  constexpr uint64_t kHigh = 0x400000000000ull;
  const GuestRange low_range{kLow, kLow + 2 * kPage};
  const GuestRange high_range{kHigh, kHigh + 2 * kPage};

  ReserveRequest low_req = make_request(low_range.start, low_range.end);
  ReserveRequest high_req = make_request(high_range.start, high_range.end);
  REQUIRE(memory.reserve_exact(low_req, low_res, error) == VmStatus::ok);
  REQUIRE(memory.reserve_exact(high_req, high_res, error) == VmStatus::ok);
  REQUIRE(memory.region_count() == 2);
  REQUIRE(low_res.region_id != high_res.region_id);

  SparseRegion region{};
  REQUIRE(memory.find_region(kLow, region));
  REQUIRE(memory.find_region(kLow + 2 * kPage - 1, region));
  REQUIRE(!memory.find_region(kLow + 2 * kPage, region));
  REQUIRE(memory.find_region(kHigh, region));
  REQUIRE(memory.find_region(kHigh + 2 * kPage - 1, region));
  REQUIRE(!memory.find_region(kHigh + 2 * kPage, region));
  REQUIRE(!memory.find_region(0x1000000000ull, region));

  // Verify backing host mappings are sparse, page-exact, and not linear.
  MapEntry low_map{};
  MapEntry high_map{};
  REQUIRE(find_map_for(kLow, low_map));
  REQUIRE(low_map.start == low_range.start && low_map.end == low_range.end);
  REQUIRE(find_map_for(kHigh, high_map));
  REQUIRE(high_map.start == high_range.start && high_map.end == high_range.end);
  MapEntry gap_map{};
  REQUIRE(!find_map_for(0x1000000000ull, gap_map));

  // Fill both sparse regions and copy back.
  std::vector<uint8_t> low_pattern = make_pattern(2 * kPage, 1);
  std::vector<uint8_t> high_pattern = make_pattern(2 * kPage, 2);
  REQUIRE(memory.copy_out(kLow, low_pattern.data(), low_pattern.size(),
                          error) == VmStatus::ok);
  REQUIRE(memory.copy_out(kHigh, high_pattern.data(), high_pattern.size(),
                          error) == VmStatus::ok);

  std::vector<uint8_t> readback(2 * kPage, 0);
  REQUIRE(memory.copy_in(readback.data(), kLow, readback.size(), error) ==
          VmStatus::ok);
  REQUIRE(readback == low_pattern);
  REQUIRE(memory.copy_in(readback.data(), kHigh, readback.size(), error) ==
          VmStatus::ok);
  REQUIRE(readback == high_pattern);

  // Unaligned guest address and shorter copy within a region.
  std::vector<uint8_t> slice(456, 0);
  std::vector<uint8_t> slice_src = make_pattern(456, 3);
  REQUIRE(memory.copy_out(kHigh + 123, slice_src.data(), slice_src.size(),
                          error) == VmStatus::ok);
  REQUIRE(memory.copy_in(slice.data(), kHigh + 123, slice.size(), error) ==
          VmStatus::ok);
  REQUIRE(slice == slice_src);

  // R/W/X permissions through protect and metadata.
  REQUIRE(memory.protect(low_range, MemoryProtection::read, error) ==
          VmStatus::ok);
  REQUIRE(memory.find_region(kLow, region));
  REQUIRE(region.protection == MemoryProtection::read);
  REQUIRE(find_map_for(kLow, low_map));
  REQUIRE(low_map.perms.size() >= 3);
  REQUIRE(low_map.perms[0] == 'r');
  REQUIRE(low_map.perms[1] == '-');

  // copy_in (guest -> host) still works; copy_out (host -> guest) is denied
  // and leaves guest memory untouched.
  REQUIRE(memory.copy_in(readback.data(), kLow, readback.size(), error) ==
          VmStatus::ok);
  REQUIRE(readback == low_pattern);
  std::vector<uint8_t> blocked = make_pattern(2 * kPage, 9);
  REQUIRE(memory.copy_out(kLow, blocked.data(), blocked.size(), error) ==
          VmStatus::permission_denied);
  REQUIRE(error.status == VmStatus::permission_denied);
  REQUIRE(memory.copy_in(readback.data(), kLow, readback.size(), error) ==
          VmStatus::ok);
  REQUIRE(readback == low_pattern);

  REQUIRE(memory.protect(low_range, MemoryProtection::none, error) ==
          VmStatus::ok);
  REQUIRE(memory.copy_in(readback.data(), kLow, 16, error) ==
          VmStatus::permission_denied);
  REQUIRE(memory.copy_out(kLow, blocked.data(), 16, error) ==
          VmStatus::permission_denied);

  REQUIRE(memory.protect(
              low_range,
              MemoryProtection::read | MemoryProtection::write |
                  MemoryProtection::execute,
              error) == VmStatus::ok);
  REQUIRE(memory.find_region(kLow, region));
  REQUIRE(cider::api::has_protection(region.protection,
                                     MemoryProtection::execute));
  REQUIRE(find_map_for(kLow, low_map));
  REQUIRE(low_map.perms.size() >= 3);
  REQUIRE(low_map.perms[0] == 'r');
  REQUIRE(low_map.perms[1] == 'w');
  REQUIRE(low_map.perms[2] == 'x');
  REQUIRE(memory.copy_out(kLow, blocked.data(), blocked.size(), error) ==
          VmStatus::ok);
  REQUIRE(memory.copy_in(readback.data(), kLow, readback.size(), error) ==
          VmStatus::ok);
  REQUIRE(readback == blocked);

  // Subrange protect splits the sparse region without losing other pages.
  const GuestRange second_page{kLow + kPage, kLow + 2 * kPage};
  REQUIRE(memory.protect(second_page, MemoryProtection::read, error) ==
          VmStatus::ok);
  REQUIRE(memory.find_region(kLow, region));
  REQUIRE(cider::api::has_protection(region.protection,
                                     MemoryProtection::write));
  REQUIRE(memory.find_region(kLow + kPage, region));
  REQUIRE(region.protection == MemoryProtection::read);
  REQUIRE(memory.copy_out(kLow + kPage, blocked.data(), 16, error) ==
          VmStatus::permission_denied);
  REQUIRE(memory.copy_out(kLow, blocked.data(), 16, error) == VmStatus::ok);
  // Reading across the split still works when both sides are readable.
  REQUIRE(memory.copy_in(readback.data(), kLow, readback.size(), error) ==
          VmStatus::ok);

  // Unmap one page of the split region; the other page and high mapping stay.
  REQUIRE(memory.unmap(GuestRange{kLow, kLow + kPage}, error) == VmStatus::ok);
  REQUIRE(!memory.find_region(kLow, region));
  REQUIRE(memory.find_region(kLow + kPage, region));
  REQUIRE(memory.find_region(kHigh, region));
  REQUIRE(!host_maps_overlap(GuestRange{kLow, kLow + kPage}));

  // Bounds / arithmetic validation for copy_in/copy_out.
  std::vector<uint8_t> host_guard = make_pattern(0x3000, 7);
  const std::vector<uint8_t> host_guard_original = host_guard;
  REQUIRE(memory.copy_in(host_guard.data(), kLow + kPage, 2 * kPage, error) ==
          VmStatus::not_reserved);
  REQUIRE(host_guard == host_guard_original);
  REQUIRE(memory.copy_in(host_guard.data(), kHigh, 2 * kPage + 1, error) ==
          VmStatus::not_reserved);
  REQUIRE(host_guard == host_guard_original);  // validation precedes memcpy
  REQUIRE(memory.copy_out(kHigh + 2 * kPage - 8, host_guard.data(), 16,
                          error) == VmStatus::not_reserved);
  REQUIRE(memory.copy_out(kHigh - 16, host_guard.data(), 16, error) ==
          VmStatus::not_reserved);
  REQUIRE(memory.copy_out(0x10000000ull, host_guard.data(), 16, error) ==
          VmStatus::not_reserved);

  REQUIRE(memory.copy_in(host_guard.data(),
                         std::numeric_limits<uint64_t>::max() - 8, 16,
                         error) == VmStatus::overflow);
  REQUIRE(memory.copy_out(0x1000, host_guard.data(),
                          std::numeric_limits<std::size_t>::max(),
                          error) == VmStatus::overflow);
  REQUIRE(memory.copy_out(0x800000000000ull, host_guard.data(), 16, error) ==
          VmStatus::overflow);
  REQUIRE(memory.copy_in(nullptr, kHigh, 16, error) ==
          VmStatus::invalid_argument);
  REQUIRE(memory.copy_out(kHigh, nullptr, 16, error) ==
          VmStatus::invalid_argument);

  // protect/unmap argument validation.
  REQUIRE(memory.protect(GuestRange{kHigh + 1, kHigh + 2 * kPage},
                         MemoryProtection::read, error) ==
          VmStatus::misaligned);
  REQUIRE(memory.protect(GuestRange{kHigh, kHigh + kPage},
                         static_cast<MemoryProtection>(1u << 8),
                         error) == VmStatus::invalid_argument);
  REQUIRE(memory.protect(GuestRange{0x5000000000ull, 0x5000001000ull},
                         MemoryProtection::read, error) ==
          VmStatus::not_reserved);
  REQUIRE(memory.protect(GuestRange{kHigh, kHigh}, MemoryProtection::read,
                         error) == VmStatus::invalid_argument);
  REQUIRE(memory.protect(GuestRange{kHigh + 2 * kPage, kHigh},
                         MemoryProtection::read, error) ==
          VmStatus::overflow);
  REQUIRE(memory.unmap(GuestRange{kHigh + 1, kHigh + 2 * kPage}, error) ==
          VmStatus::misaligned);
  REQUIRE(memory.unmap(GuestRange{0x5000000000ull, 0x5000001000ull}, error) ==
          VmStatus::not_reserved);
  REQUIRE(memory.unmap(GuestRange{kHigh, kHigh}, error) ==
          VmStatus::invalid_argument);
  REQUIRE(memory.unmap(GuestRange{kHigh + 2 * kPage, kHigh}, error) ==
          VmStatus::overflow);

  REQUIRE(memory.unmap(GuestRange{kLow + kPage, kLow + 2 * kPage}, error) ==
          VmStatus::ok);
  REQUIRE(memory.unmap(high_range, error) == VmStatus::ok);
  REQUIRE(memory.region_count() == 0);
  return true;
}

bool test_batch_atomic_rollback_with_sentinel() {
  GuestMemory memory;
  VmError error{};

  // Existing managed mapping that must survive unrelated failed batches.
  const GuestRange existing_range{0x28000000ull, 0x28001000ull};
  Reservation existing_res{};
  ReserveRequest existing_req =
      make_request(existing_range.start, existing_range.end);
  REQUIRE(memory.reserve_exact(existing_req, existing_res, error) ==
          VmStatus::ok);
  std::vector<uint8_t> existing_pattern = make_pattern(kPage, 21);
  REQUIRE(memory.copy_out(existing_range.start, existing_pattern.data(),
                          existing_pattern.size(), error) == VmStatus::ok);

  // Pre-place an untracked sentinel host page, then fill it with a pattern
  // that must remain byte-for-byte intact across the failed batch.
  constexpr uint64_t kSentinel = 0x30000000ull;
  void* sentinel = ::mmap(reinterpret_cast<void*>(kSentinel), kPage,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                          -1, 0);
  REQUIRE(sentinel != MAP_FAILED);
  REQUIRE(reinterpret_cast<uint64_t>(sentinel) == kSentinel);
  std::vector<uint8_t> sentinel_original = make_pattern(kPage, 42);
  std::memcpy(sentinel, sentinel_original.data(), sentinel_original.size());

  const GuestRange new_low{0x24000000ull, 0x24002000ull};
  const GuestRange new_high{0x400000000000ull, 0x400000001000ull};
  const GuestRange sentinel_range{kSentinel, kSentinel + kPage};
  const GuestRange unreached{0x200000000000ull, 0x200000001000ull};

  ReserveBatchRequest batch{};
  batch.contract_version = cider::api::kVmContractVersion;
  batch.request_count = 4;
  batch.requests[0] = make_request(new_low.start, new_low.end);
  batch.requests[1] = make_request(new_high.start, new_high.end);
  batch.requests[2] = make_request(sentinel_range.start, sentinel_range.end);
  batch.requests[3] = make_request(unreached.start, unreached.end);

  ReserveBatchResult result{};
  REQUIRE(memory.reserve_batch(batch, result, error) ==
          VmStatus::address_conflict);
  REQUIRE(error.status == VmStatus::address_conflict);
  REQUIRE(error.host_errno == EEXIST);
  REQUIRE(error.failing_start == kSentinel);
  REQUIRE(error.failing_size == kPage);
  REQUIRE(error.conflict_range.start == sentinel_range.start);
  REQUIRE(error.conflict_range.end == sentinel_range.end);
  REQUIRE(error.rollback.attempted == 2);
  REQUIRE(error.rollback.rolled_back == 2);
  REQUIRE(error.rollback.failed == 0);
  REQUIRE(result.contract_version == cider::api::kVmContractVersion);
  REQUIRE(result.reserved_count == 0);
  REQUIRE(result.rollback.attempted == 2);
  REQUIRE(result.rollback.rolled_back == 2);
  REQUIRE(result.rollback.failed == 0);
  REQUIRE(result.reservations[0].range.empty());

  // Only the pre-existing managed region remains; all batch reservations gone.
  REQUIRE(memory.region_count() == 1);
  SparseRegion region{};
  REQUIRE(!memory.find_region(new_low.start, region));
  REQUIRE(!memory.find_region(new_high.start, region));
  REQUIRE(!memory.find_region(unreached.start, region));
  REQUIRE(memory.find_region(existing_range.start, region));

  // Existing managed mapping content is intact.
  std::vector<uint8_t> existing_readback(kPage, 0);
  REQUIRE(memory.copy_in(existing_readback.data(), existing_range.start,
                         existing_readback.size(), error) == VmStatus::ok);
  REQUIRE(existing_readback == existing_pattern);

  // Sentinel page content is byte-for-byte intact and still mapped.
  std::vector<uint8_t> sentinel_readback(kPage, 0);
  std::memcpy(sentinel_readback.data(), sentinel, kPage);
  REQUIRE(sentinel_readback == sentinel_original);
  MapEntry sentinel_map{};
  REQUIRE(find_map_for(kSentinel, sentinel_map));
  REQUIRE(sentinel_map.start == sentinel_range.start);
  REQUIRE(sentinel_map.end == sentinel_range.end);

  // Every mapping created by this failed batch was munmapped from the host.
  REQUIRE(!host_maps_overlap(new_low));
  REQUIRE(!host_maps_overlap(new_high));
  REQUIRE(!host_maps_overlap(unreached));
  REQUIRE(host_maps_overlap(sentinel_range));
  REQUIRE(host_maps_overlap(existing_range));

  // Re-reserving the rolled-back addresses succeeds, proving both metadata
  // and host mappings were released.
  Reservation retry_low{};
  Reservation retry_high{};
  ReserveRequest retry_low_req = make_request(new_low.start, new_low.end);
  ReserveRequest retry_high_req = make_request(new_high.start, new_high.end);
  REQUIRE(memory.reserve_exact(retry_low_req, retry_low, error) ==
          VmStatus::ok);
  REQUIRE(memory.reserve_exact(retry_high_req, retry_high, error) ==
          VmStatus::ok);
  REQUIRE(retry_low.region_id != retry_high.region_id);
  REQUIRE(memory.find_region(new_low.start, region));
  REQUIRE(memory.find_region(new_high.start, region));
  REQUIRE(memory.unmap(new_low, error) == VmStatus::ok);
  REQUIRE(memory.unmap(new_high, error) == VmStatus::ok);

  // Rollback also triggers when a later segment is misaligned.
  const GuestRange rollback_low{0x25000000ull, 0x25001000ull};
  ReserveBatchRequest misaligned_batch{};
  misaligned_batch.request_count = 2;
  misaligned_batch.requests[0] =
      make_request(rollback_low.start, rollback_low.end);
  misaligned_batch.requests[1] =
      make_request(0x25001080ull, 0x25002080ull);
  result = {};
  error = {};
  REQUIRE(memory.reserve_batch(misaligned_batch, result, error) ==
          VmStatus::misaligned);
  REQUIRE(error.rollback.attempted == 1);
  REQUIRE(error.rollback.rolled_back == 1);
  REQUIRE(error.rollback.failed == 0);
  REQUIRE(result.reserved_count == 0);
  REQUIRE(!memory.find_region(rollback_low.start, region));
  REQUIRE(!host_maps_overlap(rollback_low));

  // A later segment overlapping an earlier one in the same batch rolls back
  // the first segment as well.
  const GuestRange overlap_low{0x26000000ull, 0x26001000ull};
  ReserveBatchRequest overlap_batch{};
  overlap_batch.request_count = 2;
  overlap_batch.requests[0] =
      make_request(overlap_low.start, overlap_low.end);
  overlap_batch.requests[1] =
      make_request(overlap_low.start, overlap_low.end);
  result = {};
  error = {};
  REQUIRE(memory.reserve_batch(overlap_batch, result, error) ==
          VmStatus::overlap);
  REQUIRE(error.conflict_range.overlaps(overlap_low));
  REQUIRE(error.rollback.attempted == 1);
  REQUIRE(error.rollback.rolled_back == 1);
  REQUIRE(error.rollback.failed == 0);
  REQUIRE(!memory.find_region(overlap_low.start, region));
  REQUIRE(!host_maps_overlap(overlap_low));

  // A batch that collides with an already tracked region creates nothing and
  // leaves existing mappings untouched.
  ReserveBatchRequest existing_conflict{};
  existing_conflict.request_count = 1;
  existing_conflict.requests[0] =
      make_request(existing_range.start, existing_range.end);
  result = {};
  error = {};
  REQUIRE(memory.reserve_batch(existing_conflict, result, error) ==
          VmStatus::overlap);
  REQUIRE(error.rollback.attempted == 0);
  REQUIRE(error.rollback.rolled_back == 0);
  REQUIRE(error.rollback.failed == 0);
  REQUIRE(memory.find_region(existing_range.start, region));
  REQUIRE(memory.copy_in(existing_readback.data(), existing_range.start,
                         existing_readback.size(), error) == VmStatus::ok);
  REQUIRE(existing_readback == existing_pattern);

  REQUIRE(::munmap(sentinel, kPage) == 0);
  REQUIRE(memory.unmap(existing_range, error) == VmStatus::ok);
  REQUIRE(memory.region_count() == 0);
  return true;
}

bool test_batch_success_and_limits() {
  GuestMemory memory;
  VmError error{};
  ReserveBatchResult result{};

  ReserveBatchRequest batch{};
  batch.request_count = 0;
  REQUIRE(memory.reserve_batch(batch, result, error) ==
          VmStatus::invalid_argument);
  batch.request_count = cider::api::kMaxReserveBatch + 1;
  REQUIRE(memory.reserve_batch(batch, result, error) ==
          VmStatus::invalid_argument);
  REQUIRE(memory.region_count() == 0);

  // Five non-contiguous segments reserve atomically.
  constexpr uint32_t kCount = 5;
  constexpr uint64_t kBase = 0x60000000ull;
  batch = {};
  batch.request_count = kCount;
  for (uint32_t i = 0; i < kCount; ++i) {
    const uint64_t start = kBase + static_cast<uint64_t>(i) * 0x10000ull;
    batch.requests[i] = make_request(start, start + kPage);
  }
  result = {};
  error = {};
  REQUIRE(memory.reserve_batch(batch, result, error) == VmStatus::ok);
  REQUIRE(error.status == VmStatus::ok);
  REQUIRE(result.contract_version == cider::api::kVmContractVersion);
  REQUIRE(result.reserved_count == kCount);
  REQUIRE(result.rollback.attempted == 0);
  REQUIRE(result.rollback.rolled_back == 0);
  REQUIRE(result.rollback.failed == 0);
  REQUIRE(memory.region_count() == kCount);

  std::set<uint32_t> region_ids;
  SparseRegion region{};
  for (uint32_t i = 0; i < kCount; ++i) {
    const uint64_t start = kBase + static_cast<uint64_t>(i) * 0x10000ull;
    REQUIRE(result.reservations[i].range.start == start);
    REQUIRE(result.reservations[i].range.end == start + kPage);
    REQUIRE(result.reservations[i].region_id != 0);
    REQUIRE(region_ids.insert(result.reservations[i].region_id).second);
    REQUIRE(memory.find_region(start, region));
    REQUIRE(region.region_id == result.reservations[i].region_id);
    REQUIRE(region.state == RegionState::mapped);

    std::vector<uint8_t> pattern = make_pattern(kPage, static_cast<uint8_t>(i));
    REQUIRE(memory.copy_out(start, pattern.data(), pattern.size(), error) ==
            VmStatus::ok);
    std::vector<uint8_t> readback(kPage, 0);
    REQUIRE(memory.copy_in(readback.data(), start, readback.size(), error) ==
            VmStatus::ok);
    REQUIRE(readback == pattern);
  }

  // Unmap one reservation; the rest remain.
  const GuestRange first_range{kBase, kBase + kPage};
  REQUIRE(memory.unmap(first_range, error) == VmStatus::ok);
  REQUIRE(!memory.find_region(kBase, region));
  REQUIRE(memory.find_region(kBase + 0x10000ull, region));
  REQUIRE(memory.region_count() == kCount - 1);

  // Maximum-sized batch is accepted.
  GuestMemory max_memory;
  ReserveBatchRequest max_batch{};
  max_batch.request_count = cider::api::kMaxReserveBatch;
  constexpr uint64_t kMaxBase = 0x64000000ull;
  for (uint32_t i = 0; i < max_batch.request_count; ++i) {
    const uint64_t start =
        kMaxBase + static_cast<uint64_t>(i) * 0x2000ull;
    max_batch.requests[i] = make_request(start, start + kPage);
  }
  ReserveBatchResult max_result{};
  VmError max_error{};
  REQUIRE(max_memory.reserve_batch(max_batch, max_result, max_error) ==
          VmStatus::ok);
  REQUIRE(max_result.reserved_count == cider::api::kMaxReserveBatch);
  REQUIRE(max_memory.region_count() == cider::api::kMaxReserveBatch);
  REQUIRE(max_memory.find_region(kMaxBase, region));
  REQUIRE(max_memory.find_region(
      kMaxBase + static_cast<uint64_t>(max_batch.request_count - 1) * 0x2000ull,
      region));
  return true;
}

bool test_fast_ledger_queries_and_page_bitmap() {
  GuestMemory memory;
  Reservation r1{};
  Reservation r2{};
  VmError error{};
  const uint64_t a = 0x3000000000ull;
  const uint64_t b = 0x3400000000ull;
  ReserveRequest request = make_request(a, a + 3 * kPage);
  REQUIRE(memory.reserve_exact(request, r1, error) == VmStatus::ok);
  request = make_request(b, b + kPage);
  REQUIRE(memory.reserve_exact(request, r2, error) == VmStatus::ok);

  REQUIRE(memory.page_owned_unlocked(a));
  REQUIRE(memory.page_owned_unlocked(a + 3 * kPage - 1));
  REQUIRE(!memory.page_owned_unlocked(a + 3 * kPage));
  REQUIRE(memory.page_owned_unlocked(b));
  REQUIRE(!memory.page_owned_unlocked(b + kPage));

  REQUIRE(memory.overlaps(a, a + kPage));
  REQUIRE(!memory.overlaps(a + 3 * kPage, b));
  REQUIRE(memory.fully_covered(a, a + 3 * kPage));
  REQUIRE(!memory.fully_covered(a, a + 4 * kPage));
  REQUIRE(!memory.fully_covered(a, b));

  cider::host::linuxvm::RegionView view{};
  REQUIRE(memory.find_covering(a + kPage, a + 2 * kPage, view));
  REQUIRE(view.region.range.start == a &&
          view.region.range.end == a + 3 * kPage);
  cider::host::linuxvm::RegionView ignored{};
  REQUIRE(!memory.find_covering(a + 2 * kPage, b, ignored));

  std::vector<cider::host::linuxvm::RegionView> views;
  REQUIRE(memory.collect_overlapping(a - kPage, a + kPage, views));
  REQUIRE(views.size() == 1 && views[0].region.range.start == a);
  REQUIRE(memory.collect_overlapping(a + 2 * kPage, b + kPage, views));
  REQUIRE(views.size() == 2);
  REQUIRE(views[0].region.range.start == a);
  REQUIRE(views[1].region.range.start == b);

  uint64_t gap = 0;
  REQUIRE(memory.find_gap(a, b, kPage, kPage, gap));
  REQUIRE(gap == a + 3 * kPage);
  REQUIRE(memory.find_gap(b + kPage, b + 3 * kPage, kPage, kPage, gap));
  REQUIRE(gap == b + kPage);
  REQUIRE(memory.find_gap(a + 3 * kPage, b, 2 * kPage, kPage, gap));
  REQUIRE(gap == a + 4 * kPage);
  REQUIRE(!memory.find_gap(a, a + 3 * kPage, kPage, kPage, gap));

  REQUIRE(memory.unmap(GuestRange{a + kPage, a + 2 * kPage}, error) ==
          VmStatus::ok);
  REQUIRE(memory.page_owned_unlocked(a));
  REQUIRE(!memory.page_owned_unlocked(a + kPage));
  REQUIRE(memory.page_owned_unlocked(a + 2 * kPage));
  REQUIRE(!memory.fully_covered(a, a + 3 * kPage));

  std::vector<GuestRange> kept{GuestRange{b, b + kPage}};
  memory.clear_except(kept);
  REQUIRE(memory.region_count() == 1);
  REQUIRE(!memory.page_owned_unlocked(a));
  REQUIRE(!memory.page_owned_unlocked(a + 2 * kPage));
  REQUIRE(memory.page_owned_unlocked(b));
  return true;
}

}  // namespace

int main() {
  struct TestCase {
    const char* name;
    bool (*fn)();
  };
  const TestCase tests[] = {
      {"alignment_and_request_validation",
       test_alignment_and_request_validation},
      {"sparse_low_high_protect_copy_and_bounds",
       test_sparse_low_high_protect_copy_and_bounds},
      {"batch_atomic_rollback_with_sentinel",
       test_batch_atomic_rollback_with_sentinel},
      {"batch_success_and_limits", test_batch_success_and_limits},
      {"fast_ledger_queries_and_page_bitmap",
       test_fast_ledger_queries_and_page_bitmap},
  };

  int failed = 0;
  for (const TestCase& test : tests) {
    if (test.fn()) {
      std::printf("[PASS] %s\n", test.name);
    } else {
      std::printf("[FAIL] %s\n", test.name);
      ++failed;
    }
  }
  if (failed != 0) {
    std::fprintf(stderr, "a4_vm_test: %d test(s) failed\n", failed);
    return 1;
  }
  std::printf("a4_vm_test: all %zu tests passed\n",
              sizeof(tests) / sizeof(tests[0]));
  return 0;
}
