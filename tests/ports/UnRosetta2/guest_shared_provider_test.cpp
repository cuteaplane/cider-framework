// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic host-created shared backing only; no system, device, or GPU files.
#include "api/host_shared_buffer.h"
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
  std::cout << "PASS real host-owned shared backing: bidirectional aliases, bounded permissions, observer rollback, lifetime/release, owner teardown\n";
  return 0;
}
}  // namespace
int main() { return exercise(); }
