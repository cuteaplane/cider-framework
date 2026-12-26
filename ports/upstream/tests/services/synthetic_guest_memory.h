// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Test-only, non-identity implementation of the public guest memory provider.
// A tiny independently backed page model, never linked into the guest runner.
#include "api/guest_memory_provider.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <new>

namespace cider::tests {

class SyntheticGuestMemory final : public api::GuestMemoryProvider {
 public:
  static constexpr uint64_t kPage = 16384;
  static constexpr uint64_t kBase = 0x2'0000'0000ULL;
  static constexpr uint64_t kEnd = kBase + 128 * kPage;
  using P = api::MemoryProtection;
  using S = api::VmStatus;

  uint64_t page_size() const noexcept override { return kPage; }
  size_t owned_pages() const { return pages_.size(); }
  // Deterministic ordinary resource failures for staging/rollback tests.
  bool fail_next_allocate = false;
  bool fail_next_copyout = false;
  // Test-only simulated staging failure on the Nth following successful
  // allocation's first copyout, rather than on an unrelated receive buffer.
  unsigned fail_copyout_on_allocation = 0;
  unsigned allocations = 0, releases = 0;

  S accessible(uint64_t address, size_t length, P access, api::VmError& error) const override {
    if (!api::is_valid_protection(access)) return result(S::invalid_argument, address, length, error);
    if (length > UINT64_MAX - address) return result(S::overflow, address, length, error);
    // Coverage and permissions are determined solely by the fixture's own
    // pages. No guest address is interpreted as a host pointer.
    uint64_t remain = length, addr = address;
    while (remain) {
      const auto it = pages_.find(addr & ~(kPage - 1));
      if (it == pages_.end()) return result(S::unmapped, address, length, error);
      if (!api::has_protection(it->second.prot, access))
        return result(S::permission_denied, address, length, error);
      const auto chunk = std::min(remain, kPage - (addr & (kPage - 1)));
      addr += chunk; remain -= chunk;
    }
    return result(S::ok, address, length, error);
  }
  S copy_in(void* dst, uint64_t address, size_t length, api::VmError& error) override {
    if (length && !dst) return result(S::invalid_argument, address, length, error);
    const auto status = accessible(address, length, P::read, error);
    if (status != S::ok) return status;
    auto* out = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < length; ++i)
      out[i] = pages_.at((address+i)&~(kPage-1)).bytes[(address+i)&(kPage-1)];
    return S::ok;
  }
  S copy_out(uint64_t address, const void* src, size_t length, api::VmError& error) override {
    if (length && !src) return result(S::invalid_argument, address, length, error);
    const auto status = accessible(address, length, P::write, error);
    if (status != S::ok) return status;
    if (fail_next_copyout || (fail_copyout_address_ && length && address == fail_copyout_address_)) {
      fail_next_copyout = false;
      fail_copyout_address_ = 0;
      return result(S::host_error, address, length, error);
    }
    const auto* in = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < length; ++i)
      pages_.at((address+i)&~(kPage-1)).bytes[(address+i)&(kPage-1)] = in[i];
    return S::ok;
  }
  S allocate_anonymous(uint64_t hint, size_t length, P protection, bool fixed_no_replace,
                       api::GuestAllocation& allocation, api::VmError& error) override {
    if (!length || !api::is_valid_protection(protection))
      return result(S::invalid_argument, hint, length, error);
    if (length > UINT64_MAX - (kPage-1)) return result(S::overflow, hint, length, error);
    const uint64_t n = (length + kPage-1) & ~(kPage-1);
    if (n > kEnd-kBase) return result(S::out_of_memory, hint, length, error);
    auto free = [&](uint64_t base) {
      if (base < kBase || base > kEnd-n) return false;
      const auto it = pages_.lower_bound(base);
      return it == pages_.end() || it->first >= base+n;
    };
    uint64_t base = hint;
    if (fixed_no_replace) {
      if (base & (kPage-1)) return result(S::misaligned, hint, length, error);
      if (!free(base)) return result(S::overlap, hint, length, error);
    } else {
      base = std::max(kBase, hint & ~(kPage-1));
      if (!free(base)) {
        for (base = kBase; base <= kEnd-n && !free(base); base += kPage) {}
        if (base > kEnd-n) return result(S::out_of_memory, hint, length, error);
      }
    }
    if (fail_next_allocate) {
      fail_next_allocate = false;
      return result(S::out_of_memory, hint, length, error);
    }
    const uint64_t epoch = next_epoch_.fetch_add(1, std::memory_order_relaxed);
    std::map<uint64_t, Page> staged;
    try {
      for (uint64_t a = base; a < base+n; a += kPage)
        staged.emplace(a, Page{{}, protection, protection, epoch});
    } catch (const std::bad_alloc&) {
      return result(S::out_of_memory, hint, length, error);
    }
    pages_.merge(staged);
    allocation = {{base, base+n}, {epoch}};
    if (fail_copyout_on_allocation && --fail_copyout_on_allocation == 0)
      fail_copyout_address_ = base;
    ++allocations;
    return result(S::ok, base, n, error);
  }
  S map_file(uint64_t hint, size_t length, P, int, uint64_t, uint64_t,
             bool, api::GuestAllocation&, api::VmError& error) override {
    // File mapping is deliberately outside this in-memory reference model;
    // the real ARM provider regression exercises readonly file backing.
    return result(S::host_error, hint, length, error);
  }
  S protect(api::GuestRange range, P protection, api::VmError& error) override {
    if (!valid(range) || !api::is_valid_protection(protection))
      return result(S::invalid_argument, range.start, range.size(), error);
    if (const auto status = accessible(range.start,range.size(),P::none,error); status != S::ok) return status;
    for (uint64_t a = range.start; a < range.end; a += kPage)
      if (!api::has_protection(pages_.at(a).maximum, protection))
        return result(S::permission_denied, range.start, range.size(), error);
    for (uint64_t a = range.start; a < range.end; a += kPage) pages_.at(a).prot = protection;
    return result(S::ok, range.start, range.size(), error);
  }
  S deallocate(api::GuestRange range, api::VmError& error) override {
    if (!valid(range)) return result(S::invalid_argument, range.start, range.size(), error);
    if (const auto status = accessible(range.start,range.size(),P::none,error); status != S::ok) return status;
    for (uint64_t a = range.start; a < range.end; a += kPage) pages_.erase(a);
    return result(S::ok, range.start, range.size(), error);
  }
  S release(const api::GuestAllocation& allocation, api::VmError& error) override {
    const auto range = allocation.range;
    if (!valid(range) || !allocation.lifetime)
      return result(S::invalid_argument, range.start, range.size(), error);
    const auto status = accessible(range.start,range.size(),P::none,error);
    if (status != S::ok) return status;
    for (uint64_t a = range.start; a < range.end; a += kPage)
      if (pages_.at(a).epoch != allocation.lifetime.epoch)
        return result(S::not_reserved, range.start, range.size(), error);
    const auto released = deallocate(range,error);
    if (released == S::ok) ++releases;
    return released;
  }
  api::MappingLifetime mapping_lifetime(uint64_t address, uint64_t length,
                                        P access) const noexcept override {
    if (!length || length > UINT64_MAX-address || !api::is_valid_protection(access)) return {};
    uint64_t epoch = 0, remain = length, addr = address;
    while (remain) {
      const auto it = pages_.find(addr & ~(kPage-1));
      if (it == pages_.end() || !api::has_protection(it->second.prot, access)) return {};
      if (!epoch) epoch = it->second.epoch;
      if (it->second.epoch != epoch) return {};
      const auto chunk = std::min(remain, kPage - (addr & (kPage-1)));
      addr += chunk; remain -= chunk;
    }
    return {epoch};
  }

 private:
  struct Page {
    std::array<uint8_t,kPage> bytes{};
    P prot, maximum;
    uint64_t epoch;
  };
  std::map<uint64_t, Page> pages_;
  inline static std::atomic<uint64_t> next_epoch_{1};
  uint64_t fail_copyout_address_ = 0;
  static bool valid(api::GuestRange r) {
    return !r.empty() && r.start >= kBase && r.end <= kEnd && r.is_aligned(kPage);
  }
  static S result(S status, uint64_t address, uint64_t length, api::VmError& error) {
    error = {};
    error.status = status;
    error.failing_start = address;
    error.failing_size = length;
    return status;
  }
};

}  // namespace cider::tests
