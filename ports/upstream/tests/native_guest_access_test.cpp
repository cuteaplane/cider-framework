// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the real native sparse VM through the copy-operation capability;
// only private anonymous synthetic memory, no runtime or system material.
#include "upstream/memory/native_guest_access.h"

#include <array>
#include <cassert>
#include <cstdio>

namespace a = cider::api;
namespace h = cider::host::linuxvm;
namespace m = cider::upstream::memory;

int main() {
  h::GuestMemory memory, other;
  auto copy = m::native_guest_copy_operations(memory);
  const auto other_copy = m::native_guest_copy_operations(other);
  constexpr uint64_t page = a::kGuestPageSize;
  a::VmError error{};
  a::ReserveRequest request{};
  request.flags = a::kReserveFlagFixedNoreplace | a::kReserveFlagAnonymous | a::kReserveFlagZeroFill;
  request.protection = a::MemoryProtection::read | a::MemoryProtection::write;
  a::Reservation reservation{};
  uint64_t base = 0;
  // Exact fresh mapping only: the native manager refuses existing host
  // mappings instead of replacing them. Try a few disjoint synthetic ranges.
  for (uint64_t candidate = 0x10000000000ULL; candidate < 0x11000000000ULL;
       candidate += 0x100000000ULL) {
    request.range = {candidate, candidate + 2 * page};
    if (memory.reserve_exact(request, reservation, error) == a::VmStatus::ok) {
      base = candidate;
      break;
    }
  }
  assert(base != 0);
  std::array<uint8_t, 8> values{1,2,3,4,5,6,7,8}, readback{};
  const uint64_t across = base + page - 4;
  assert(copy.copy_out(across, values.data(), values.size(), error) == a::VmStatus::ok);
  assert(copy.copy_in(readback.data(), across, readback.size(), error) == a::VmStatus::ok);
  assert(readback == values);
  // A distinct manager has no authority over these bytes, even though the
  // address is inside the native guest address range in the same process.
  assert(other_copy.copy_in(readback.data(), across, readback.size(), error) == a::VmStatus::not_reserved);
  assert(readback == values);
  // Split into two permissions and ensure whole-range refusal is atomic.
  assert(memory.protect({base + page, base + page * 2}, a::MemoryProtection::read, error) == a::VmStatus::ok);
  const std::array<uint8_t, 8> changed{9,9,9,9,9,9,9,9};
  const auto failure = copy.copy_out(across, changed.data(), changed.size(), error);
  assert(failure == a::VmStatus::permission_denied);
  const a::VmError forwarded = error;
  assert(memory.copy_out(across, changed.data(), changed.size(), error) == failure);
  assert(error.status == forwarded.status && error.failing_start == forwarded.failing_start &&
         error.failing_size == forwarded.failing_size && error.host_errno == forwarded.host_errno);
  assert(copy.copy_in(readback.data(), across, readback.size(), error) == a::VmStatus::ok);
  assert(readback == values);
  assert(memory.protect({base + page, base + page * 2}, a::MemoryProtection::none, error) == a::VmStatus::ok);
  assert(copy.copy_in(readback.data(), across, readback.size(), error) == a::VmStatus::permission_denied);
  assert(readback == values);
  assert(memory.unmap({base, base + page * 2}, error) == a::VmStatus::ok);
  assert(copy.copy_in(readback.data(), across, readback.size(), error) == a::VmStatus::not_reserved);
  assert(copy.copy_out(across, changed.data(), changed.size(), error) == a::VmStatus::not_reserved);
  // Keep native VM semantics; do not accidentally inherit ARM zero-length
  // handling for addresses outside the native address ceiling.
  assert(copy.copy_out(UINT64_MAX, nullptr, 0, error) == a::VmStatus::overflow);
  assert(copy.copy_out(h::kGuestAddressSpaceEnd, nullptr, 0, error) == a::VmStatus::ok);
  assert(copy.copy_in(nullptr, base, 1, error) == a::VmStatus::invalid_argument);
  assert(copy.copy_in(readback.data(), UINT64_MAX, 1, error) == a::VmStatus::overflow);
  std::puts("PASS native guest copy operations: real sparse VM, ownership, cross-range atomicity, exact status");
}
