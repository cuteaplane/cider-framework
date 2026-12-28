// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic host-created shared backing only; no system, device, or GPU files.
#include "api/host_shared_buffer.h"
#include "api/host_shared_window.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "darwin.h"

#include <fcntl.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <vector>

namespace idroid::darwin {
// Only the synthetic Guest's ordinary host error conversion is needed.
int err(int e) { return e == ENOMEM ? ENOMEM_ : EIO_; }
}

namespace {
using namespace cider;
using namespace cider::unrosetta2;
using MP = api::MemoryProtection;
using S = api::VmStatus;
constexpr uint64_t P = arch::arm64::kPageSize;
constexpr uint64_t base = 0x100000000ULL;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " << #x << '\n'; std::exit(1); } } while (false)

struct TestObserver final : MemoryObserver {
  std::map<uint64_t, uint64_t> pages;
  bool refuse = false;
  bool map(const Mapping& m) override {
    CHECK(m.epoch && m.begin < m.end && !(m.protection & Execute));
    if (refuse) { refuse = false; return false; }
    for (auto addr = m.begin; addr < m.end; addr += P)
      if (pages.contains(addr)) return false;
    for (auto addr = m.begin; addr < m.end; addr += P)
      pages.emplace(addr, m.epoch);
    return true;
  }
  bool unmap(uint64_t address, uint64_t size) override {
    for (auto a = address; a < address + size; a += P)
      if (!pages.contains(a)) return false;
    for (auto a = address; a < address + size; a += P) pages.erase(a);
    return true;
  }
  bool protect(uint64_t, uint64_t, uint32_t flags) override {
    CHECK(!(flags & Execute));
    return true;
  }
};
bool same_mapping(const Mapping& a, const Mapping& b) {
  return a.begin == b.begin && a.end == b.end && a.protection == b.protection &&
         a.maximum == b.maximum && a.host == b.host && a.epoch == b.epoch;
}

int exercise() {
  std::unique_ptr<api::HostOwnedSharedBuffer> owner;
  api::VmError error{};
  const auto created = api::HostOwnedSharedBuffer::create(2 * P, owner, error);
  if (created == S::host_error &&
      (error.host_errno == ENOTSUP || error.host_errno == ENOSYS || error.host_errno == EINVAL)) {
    std::cout << "UNSUPPORTED: host cannot create verified sealed nonexecutable backing\n";
    return 77;
  }
  CHECK(created == S::ok && owner && owner->size() == 2 * P);
  TestObserver observer;
  Guest guest; guest.observer = &observer;
  contract::ArmGuestMemoryProvider memory(guest);
  api::GuestHostSharedMappingProvider& shared = memory;

  api::GuestAllocation occupied{}, alias{}, readonly{}, later{};
  CHECK(memory.allocate_anonymous(base, P, MP::read | MP::write, true, occupied, error) == S::ok);
  api::GuestAllocation unchanged = occupied;
  CHECK(shared.map_host_shared(*owner, base, MP::read | MP::write, true, unchanged, error) == S::overlap);
  CHECK(unchanged.range.start == occupied.range.start && unchanged.lifetime == occupied.lifetime);
  CHECK(shared.map_host_shared(*owner, base + P, MP::execute, true, unchanged, error) ==
        S::permission_denied);
  CHECK(shared.map_host_shared(*owner, base + P + 1, MP::read, true, unchanged, error) == S::misaligned);

  CHECK(shared.map_host_shared(*owner, base + P, MP::read | MP::write, true, alias, error) == S::ok);
  CHECK(alias.range.start == base + P && alias.range.size() == owner->size() && alias.lifetime);
  CHECK(guest.mappings.size() == 2 && guest.mappings[1].host != owner->host_bytes().data());
  CHECK(guest.mappings[1].maximum == (Read | Write));
  CHECK(observer.pages.at(base + P) == alias.lifetime.epoch);
  const std::array<uint8_t, 8> from_host{1, 2, 3, 4, 5, 6, 7, 8};
  const std::array<uint8_t, 8> from_guest{11, 12, 13, 14, 15, 16, 17, 18};
  std::array<uint8_t, 8> out{};
  // Deliberately straddle the 16 KiB page boundary on the SAME backing.
  std::memcpy(owner->host_bytes().data() + P - 4, from_host.data(), 8);
  CHECK(memory.copy_in(out.data(), alias.range.start + P - 4, 8, error) == S::ok && out == from_host);
  CHECK(memory.copy_out(alias.range.start + P - 4, from_guest.data(), 8, error) == S::ok);
  CHECK(!std::memcmp(owner->host_bytes().data() + P - 4, from_guest.data(), 8));
  CHECK(memory.protect(alias.range, MP::read | MP::execute, error) == S::permission_denied);

  // Remapping part of a device/shared view must alias the same file offset.
  uint64_t mirror = base + 6 * P;
  int cur = 0, max = 0;
  CHECK(memory.remap(&mirror, P, 0, 0, alias.range.start + P, false, &cur, &max, false) == 0);
  CHECK(memory.copy_out(mirror + 32, from_guest.data(), 8, error) == S::ok);
  CHECK(!std::memcmp(owner->host_bytes().data() + P + 32, from_guest.data(), 8));
  CHECK(memory.protect({mirror, mirror + P}, MP::execute, error) == S::permission_denied);
  CHECK(memory.deallocate({mirror, mirror + P}, error) == S::ok);
  CHECK(memory.copy_in(out.data(), alias.range.start + P + 32, 8, error) == S::ok && out == from_guest);

  // Another guest VA alias of the same host-created bytes can be readonly;
  // no later write/execute elevation beyond its requested maximum.
  CHECK(shared.map_host_shared(*owner, base + 3 * P, MP::read, true, readonly, error) == S::ok);
  CHECK(readonly.lifetime != alias.lifetime && readonly.range.size() == 2 * P);
  CHECK(memory.copy_in(out.data(), readonly.range.start + P - 4, 8, error) == S::ok && out == from_guest);
  CHECK(memory.copy_out(readonly.range.start + P - 4, from_host.data(), 8, error) == S::permission_denied);
  CHECK(memory.protect(readonly.range, MP::read | MP::write, error) == S::permission_denied);
  CHECK(memory.protect(readonly.range, MP::read | MP::execute, error) == S::permission_denied);
  CHECK(!std::memcmp(owner->host_bytes().data() + P - 4, from_guest.data(), 8));

  // Refusal of an unused exact mapping must preserve every old descriptor,
  // observer registration, backing and caller-owned allocation receipt.
  const auto old = guest.mappings;
  const auto pages = observer.pages;
  observer.refuse = true;
  CHECK(shared.map_host_shared(*owner, base + 5 * P, MP::read, true, unchanged, error) == S::host_error);
  CHECK(unchanged.range.start == occupied.range.start && unchanged.lifetime == occupied.lifetime);
  CHECK(guest.memory_consistent() && guest.mappings.size() == old.size() && observer.pages == pages);
  for (size_t i = 0; i < old.size(); ++i) CHECK(same_mapping(guest.mappings[i], old[i]));

  CHECK(memory.release(readonly, error) == S::ok);
  CHECK(memory.release(alias, error) == S::ok);
  CHECK(!std::memcmp(owner->host_bytes().data() + P - 4, from_guest.data(), 8));
  CHECK(memory.allocate_anonymous(alias.range.start, alias.range.size(), MP::read, true, later, error) == S::ok);
  CHECK(later.lifetime != alias.lifetime);
  CHECK(memory.release(alias, error) == S::not_reserved);
  CHECK(memory.release(later, error) == S::ok);
  CHECK(memory.release(occupied, error) == S::ok && observer.pages.empty() && guest.mappings.empty());

  // None-access mapping still has a real receipt and cannot gain execute.
  CHECK(shared.map_host_shared(*owner, 0, MP::none, false, later, error) == S::ok);
  CHECK(memory.mapping_lifetime(later.range.start, 4, MP::none) == later.lifetime);
  CHECK(!memory.mapping_lifetime(later.range.start, 4, MP::read));
  CHECK(memory.protect(later.range, MP::read, error) == S::permission_denied);
  CHECK(memory.release(later, error) == S::ok);

  // Closing the host owner does not invalidate Linux's independent guest
  // alias. Its receipt remains necessary to revoke/release the guest mapping.
  CHECK(shared.map_host_shared(*owner, 0, MP::read, false, alias, error) == S::ok);
  owner.reset();
  CHECK(memory.copy_in(out.data(), alias.range.start + P - 4, 8, error) == S::ok && out == from_guest);
  CHECK(memory.release(alias, error) == S::ok && guest.mappings.empty() && observer.pages.empty());
  // Cross both the anonymous allocation limit and a 4 KiB host page
  // boundary in the last 16 KiB guest page.
  using Buffer = api::HostOwnedSharedBuffer;
  constexpr size_t length = Buffer::kMaxBytes + P;
  char name[] = "/tmp/cider-shared-data-XXXXXX";
  const int rw = mkstemp(name);
  CHECK(rw >= 0);
  const int ro = open(name, O_RDONLY | O_CLOEXEC);
  CHECK(unlink(name) == 0 && ro >= 0);
  CHECK(pwrite(rw, "A", 1, Buffer::kMaxBytes) == 1);
  CHECK(Buffer::create_from_file(rw, length, owner, error) == S::invalid_argument);
  CHECK(Buffer::create_from_file(ro, length, owner, error) == S::ok);
  close(ro);
  CHECK(shared.map_host_shared(*owner, 0, MP::write, false, alias, error) == S::permission_denied);
  CHECK(shared.map_host_shared(*owner, 0, MP::read, false, alias, error) == S::ok);
  CHECK(pwrite(rw, "B", 1, Buffer::kMaxBytes) == 1);
  close(rw);
  CHECK(owner->host_bytes().back() == 0);
  uint8_t byte = 1;
  CHECK(memory.copy_in(&byte, alias.range.start + Buffer::kMaxBytes, 1, error) == S::ok && byte == 'B');
  CHECK(memory.copy_in(&byte, alias.range.start + length - 1, 1, error) == S::ok && !byte);
  CHECK(memory.release(alias, error) == S::ok);

  // Device range: create_device_range maps a nonzero file offset and the real
  // ARM Guest accepts its shared alias up to the larger device bound.
  char device_name[] = "/tmp/cider-provider-device-XXXXXX";
  const int device_fd = mkstemp(device_name);
  CHECK(device_fd >= 0);
  const int device_ro = open(device_name, O_RDONLY | O_CLOEXEC);
  CHECK(device_ro >= 0 && unlink(device_name) == 0);
  const uint64_t device_offset = P, device_len = 2 * P;
  CHECK(ftruncate(device_fd, static_cast<off_t>(4 * P)) == 0);
  const std::array<uint8_t, 8> device_marker{31, 32, 33, 34, 35, 36, 37, 38};
  CHECK(pwrite(device_fd, device_marker.data(), device_marker.size(),
               static_cast<off_t>(device_offset)) == 8);
  CHECK(Buffer::create_device_range(device_ro, device_offset, device_len, owner, error) ==
        S::permission_denied);
  std::unique_ptr<Buffer> device_owner;
  CHECK(Buffer::create_device_range(device_fd, device_offset, device_len, device_owner, error) ==
            S::ok &&
        device_owner && device_owner->device_range());
  CHECK(shared.map_host_shared(*device_owner, 0, MP::read | MP::write, false, alias, error) ==
        S::ok);
  std::array<uint8_t, 8> device_out{};
  CHECK(memory.copy_in(device_out.data(), alias.range.start, 8, error) == S::ok &&
        device_out == device_marker);
  CHECK(memory.copy_out(alias.range.start + P - 4, from_host.data(), 8, error) == S::ok);
  CHECK(pread(device_fd, device_out.data(), 8,
              static_cast<off_t>(device_offset + P - 4)) == 8 &&
        device_out == from_host);
  CHECK(memory.release(alias, error) == S::ok);
  device_owner.reset();
  // The device capability also covers ranges past the ordinary 64 MiB read-only cap.
  CHECK(ftruncate(device_fd, static_cast<off_t>(Buffer::kMaxDeviceBytes)) == 0);
  std::unique_ptr<Buffer> large_owner;
  CHECK(Buffer::create_device_range(device_fd, 0, Buffer::kMaxDeviceBytes, large_owner, error) ==
            S::ok &&
        large_owner && large_owner->size() == Buffer::kMaxDeviceBytes);
  Guest large_guest;
  contract::ArmGuestMemoryProvider large_memory(large_guest);
  api::GuestAllocation large_alias{};
  CHECK(large_memory.map_host_shared(*large_owner, 0, MP::read | MP::write, false, large_alias,
                                     error) == S::ok);
  CHECK(large_alias.range.size() == Buffer::kMaxDeviceBytes);
  CHECK(large_memory.release(large_alias, error) == S::ok);
  large_owner.reset();

  // Translated window helper: reserve, map a region block at its offset,
  // release to placeholder, reject stale revisits, and close cleanly.
  Guest window_guest;
  contract::ArmGuestMemoryProvider window_memory(window_guest);
  api::HostSharedDeviceWindow window;
  CHECK(window.reserve(window_memory, 4 * P, error) == S::ok);
  CHECK(window.active() && window.base() != 0 && window.size() == 4 * P);
  const uint64_t guest_window_base = window.base();
  bool already = false;
  CHECK(window.map_block(window_memory, device_fd, P, 2 * P, already, error) == S::ok &&
        !already && window.live(window_memory));
  CHECK(window.map_block(window_memory, device_fd, P, 2 * P, already, error) == S::ok &&
        already);
  std::array<uint8_t, 8> window_out{};
  CHECK(window_memory.copy_in(window_out.data(), guest_window_base + P, 8, error) == S::ok &&
        window_out == device_marker);
  CHECK(window_memory.copy_out(guest_window_base + P, from_host.data(), 8, error) == S::ok);
  CHECK(window.unmap_block(window_memory, P, error) == S::ok);
  CHECK(window_memory.accessible(guest_window_base + P, 1, MP::read, error) ==
        S::permission_denied);
  // A stale block receipt must never release a replacement guest mapping.
  CHECK(window.map_block(window_memory, device_fd, P, 2 * P, already, error) == S::ok && !already);
  api::GuestAllocation replacement{};
  CHECK(window_memory.deallocate({guest_window_base + P, guest_window_base + 3 * P}, error) == S::ok);
  CHECK(window_memory.allocate_anonymous(guest_window_base + P, 2 * P, MP::read | MP::write,
                                         true, replacement, error) == S::ok);
  CHECK(window.unmap_block(window_memory, P, error) == S::not_reserved);
  CHECK(window_memory.mapping_lifetime(guest_window_base + P, 2 * P, MP::read | MP::write) ==
        replacement.lifetime);
  CHECK(window_memory.release(replacement, error) == S::ok);
  window.close(&window_memory);
  CHECK(!window.active() && window_guest.mappings.empty());
  close(device_ro);
  close(device_fd);

  std::cout << "PASS real host-owned shared backing: bidirectional aliases, bounded permissions, observer rollback, lifetime/release, owner teardown\n";
  return 0;
}
}  // namespace
int main() { return exercise(); }
