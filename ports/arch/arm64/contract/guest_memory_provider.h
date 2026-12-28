// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/guest_memory_provider.h"
#include "api/host_shared_buffer.h"
#include "upstream/memory/translated_remap.h"
#include "adapter.h"

namespace cider::unrosetta2::contract {

// This adapter borrows one stopped translated Guest. The same Guest owns
// all mappings, epochs and observer transitions; there is no second ledger.
// Bind around synchronous kernel dispatch only (not a persistent GPU pin).
class ArmGuestMemoryProvider final : public api::GuestMemoryProvider,
                                     public api::GuestHostSharedMappingProvider,
                                     public idroid::vm::TranslatedRemap {
 public:
  explicit ArmGuestMemoryProvider(Guest& guest) : guest_(guest), memory_(guest) {}

  uint64_t page_size() const noexcept override;
  api::VmStatus accessible(uint64_t address, size_t length, api::MemoryProtection access,
                           api::VmError& error) const override;
  api::VmStatus copy_in(void* dst, uint64_t address, size_t length, api::VmError& error) override;
  api::VmStatus copy_out(uint64_t address, const void* src, size_t length, api::VmError& error) override;
  api::VmStatus allocate_anonymous(uint64_t hint, size_t length, api::MemoryProtection protection,
                                  bool fixed_no_replace, api::GuestAllocation& allocation,
                                  api::VmError& error) override;
  api::VmStatus map_file(uint64_t hint, size_t length, api::MemoryProtection protection,
                        int read_only_fd, uint64_t file_size, uint64_t offset, bool fixed_no_replace,
                        api::GuestAllocation& allocation, api::VmError& error) override;
  api::VmStatus map_host_shared(const api::HostOwnedSharedBuffer& backing, uint64_t hint,
                                 api::MemoryProtection protection, bool fixed_no_replace,
                                 api::GuestAllocation& allocation, api::VmError& error) override;
  api::VmStatus promote_local_aliases(const api::HostOwnedSharedBuffer& backing, uint64_t address,
                                      std::vector<api::SharedAlias>& aliases, api::VmError& error) override {
    return guest_.promote_local_aliases(backing, address, aliases, error);
  }
  api::VmStatus protect(api::GuestRange range, api::MemoryProtection protection,
                       api::VmError& error) override;
  api::VmStatus deallocate(api::GuestRange range, api::VmError& error) override;
  api::VmStatus release(const api::GuestAllocation& allocation, api::VmError& error) override;
  api::MappingLifetime mapping_lifetime(uint64_t address, uint64_t length,
                                        api::MemoryProtection access) const noexcept override;
  bool region(uint64_t address, uint64_t residency_limit,
              idroid::vm::TranslatedRegion& out) const noexcept override;
  int remap(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags, uint64_t src,
            bool copy, int* cur, int* max, bool prot_inout) override;

 private:
  Guest& guest_;
  MemoryBridge memory_;
};

}  // namespace cider::unrosetta2::contract
