// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "guest_memory.h"
#include "vm_identity.h"

namespace cider::api {

// Synchronous host-only guest data capability. No caller can obtain raw
// backing pointers through this interface. The provider validates every
// byte and required protection before copying any prefix; it owns its
// backend synchronization or is called at a stopped guest boundary.
class GuestAccess {
 public:
  virtual ~GuestAccess() = default;
  virtual VmStatus accessible(uint64_t address, size_t length, MemoryProtection access,
                              VmError& error) const = 0;
  virtual VmStatus copy_in(void* dst, uint64_t address, size_t length, VmError& error) = 0;
  virtual VmStatus copy_out(uint64_t address, const void* src, size_t length, VmError& error) = 0;

  GuestCopyOperations copy_operations() { return bind_guest_copy_operations(*this); }
};

// Host-owned receipt for a newly allocated private range. Never serialize it
// into a guest message; the guest receives only the address it is entitled to
// receive. The opaque lifetime disambiguates later reuse of the same VA.
struct GuestAllocation {
  GuestRange range{};
  MappingLifetime lifetime{};
};

// One address space. An allocation publishes its aligned range/receipt only
// after complete success; failure leaves caller outputs unchanged. Fixed
// placement means exact no-replace, NEVER implicit overwrite. File maps below
// are snapshots of a caller-authorized read-only regular file descriptor, not
// shared storage, a persistent pin, device mappings, or GPU buffer aliases.
// A backend incapable of a requested operation fails explicitly. Callers
// choose Mach/BSD/IOKit error translations and handle non-memory ownership.
class GuestMemoryProvider : public GuestAccess {
 public:
  virtual uint64_t page_size() const noexcept = 0;
  virtual VmStatus allocate_anonymous(uint64_t hint, size_t length, MemoryProtection protection,
                                      bool fixed_no_replace, GuestAllocation& allocation,
                                      VmError& error) = 0;
  virtual VmStatus map_file(uint64_t hint, size_t length, MemoryProtection protection,
                            int read_only_fd, uint64_t file_size, uint64_t offset,
                            bool fixed_no_replace, GuestAllocation& allocation,
                            VmError& error) = 0;
  virtual VmStatus protect(GuestRange range, MemoryProtection protection, VmError& error) = 0;
  // Strict aligned, fully mapped range; this is not BSD munmap's hole policy.
  virtual VmStatus deallocate(GuestRange range, VmError& error) = 0;
  // Roll back a still-owned receipt. Validate the entire range and backing
  // lifetime before freeing anything, including after protection splits.
  // A stale receipt must not deallocate a different mapping at a reused VA.
  virtual VmStatus release(const GuestAllocation& allocation, VmError& error) = 0;
  virtual MappingLifetime mapping_lifetime(uint64_t address, uint64_t length,
                                           MemoryProtection access) const noexcept = 0;
};

namespace detail {
inline thread_local GuestMemoryProvider* scoped_guest_memory_provider = nullptr;
}  // namespace detail

// Bind around one synchronous dispatch for the current stopped guest on the
// current host thread. Nested scopes restore the previous provider. Neither
// this pointer nor allocation receipts authorize use by an async worker;
// do not retain them beyond the guest's lifetime or across guest execution.
class ScopedGuestMemoryProvider {
 public:
  explicit ScopedGuestMemoryProvider(GuestMemoryProvider& provider) noexcept
      : previous_(detail::scoped_guest_memory_provider) {
    detail::scoped_guest_memory_provider = &provider;
  }
  ~ScopedGuestMemoryProvider() { detail::scoped_guest_memory_provider = previous_; }
  ScopedGuestMemoryProvider(const ScopedGuestMemoryProvider&) = delete;
  ScopedGuestMemoryProvider& operator=(const ScopedGuestMemoryProvider&) = delete;
  ScopedGuestMemoryProvider(ScopedGuestMemoryProvider&&) = delete;
  ScopedGuestMemoryProvider& operator=(ScopedGuestMemoryProvider&&) = delete;

 private:
  GuestMemoryProvider* previous_;
};

inline GuestMemoryProvider* current_guest_memory_provider() noexcept {
  return detail::scoped_guest_memory_provider;
}
inline GuestAccess* current_guest_access() noexcept { return current_guest_memory_provider(); }

// An explicitly supplied native fallback is selected only when no scoped
// provider exists. An active provider's permission/error result is final:
// it never falls back to host identity mapping. Callers with legacy native
// vm/trap helpers may instead branch on the nullable provider directly.
inline GuestAccess& guest_access_or(GuestAccess& native_fallback) noexcept {
  if (auto* active = current_guest_access()) return *active;
  return native_fallback;
}
inline GuestMemoryProvider& guest_memory_provider_or(GuestMemoryProvider& native_fallback) noexcept {
  if (auto* active = current_guest_memory_provider()) return *active;
  return native_fallback;
}

class GuestHostSharedMappingProvider;

// Resolves the optional second-base capability of a provider without requiring
// every provider translation unit to enable RTTI. Returns nullptr if this
// provider does not implement host-shared guest mappings.
GuestHostSharedMappingProvider* guest_host_shared_mapping_provider(
    GuestMemoryProvider* provider) noexcept;

}  // namespace cider::api
