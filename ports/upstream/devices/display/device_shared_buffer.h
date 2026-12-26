// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/host_shared_buffer.h"

#include <concepts>
#include <limits>

namespace cider::devices::display {

// Host-only, stopped-guest resource. The guest VA and host byte view are
// different capabilities; neither is obtained by casting the other. The
// translated display adapter owns these slots and synchronizes scanout with
// g_scanout_mu; DeviceSharedFramebuffer below supplies the FbState callbacks.
//
// No provider pointer is kept. The caller must present the intended memory
// provider again at a safe point to release the mapping; its epoch-checked
// receipt prevents freeing an unrelated mapping. Destruction only drops the
// HOST owner/view. It never claims guest unmap success; any surviving guest
// alias belongs to the Guest ledger until explicit release or guest teardown.
class DeviceSharedBuffer {
 public:
  DeviceSharedBuffer() = default;
  DeviceSharedBuffer(const DeviceSharedBuffer&) = delete;
  DeviceSharedBuffer& operator=(const DeviceSharedBuffer&) = delete;

  // Require one typed provider implementing both capabilities so creation
  // cannot mix the address-space owner with another provider's mapping API.
  template<class Provider>
    requires std::derived_from<Provider, api::GuestMemoryProvider> &&
             std::derived_from<Provider, api::GuestHostSharedMappingProvider>
  api::VmStatus create(Provider& provider, size_t length, api::MemoryProtection protection,
                       uint64_t hint, bool fixed_no_replace, api::VmError& error) {
    return create_with_mapper(provider, length, protection, hint, fixed_no_replace, error);
  }

  // Runtime path: the caller must pass a capability resolved from the same
  // provider whose address-space receipt will own the range.
  api::VmStatus create_with_mapper(api::GuestHostSharedMappingProvider& mapper, size_t length,
                                   api::MemoryProtection protection, uint64_t hint,
                                   bool fixed_no_replace, api::VmError& error) {
    using S=api::VmStatus;
    if (owner_) {
      error = {};
      error.status = S::invalid_argument;
      return error.status; // release the previous receipt explicitly
    }
    if (!api::is_valid_protection(protection) ||
        api::has_protection(protection, api::MemoryProtection::execute)) {
      error = {};
      error.status = S::permission_denied;
      return error.status;
    }

    std::unique_ptr<api::HostOwnedSharedBuffer> staged;
    if (auto s = api::HostOwnedSharedBuffer::create(length, staged, error); s != S::ok)
      return s;
    api::GuestAllocation mapped{};
    if (auto s = mapper.map_host_shared(*staged, hint, protection,
                                       fixed_no_replace, mapped, error); s != S::ok)
      return s;  // staged owner destroyed; provider promises rollback
    // A successful provider map owns its address range and valid receipt.
    // Publish together, with no allocation between map success and ownership.
    receipt_ = mapped;
    requested_ = protection;
    owner_ = std::move(staged);
    return S::ok;
  }

  // Holding a receipt is not proof its guest mapping is still live.
  bool has_receipt() const noexcept { return bool(owner_); }
  // Expose a guest address only after checking that this provider still
  // owns the entire same lifetime. This also rejects another Guest whose
  // address happens to be numerically equal.
  uint64_t guest_address(const api::GuestMemoryProvider& provider) const noexcept {
    // Lifetime queries require a nonempty access mode, not VM ownership
    // alone. Revalidate the actual requested access; if permissions were
    // narrowed, do not advertise an address until they are restored.
    if (!owner_ || !receipt_.lifetime || requested_ == api::MemoryProtection::none ||
        provider.mapping_lifetime(receipt_.range.start, receipt_.range.size(),
                                  requested_) != receipt_.lifetime)
      return 0;
    return receipt_.range.start;
  }
  size_t size() const noexcept { return owner_ ? owner_->size() : 0; }
  const api::GuestAllocation& receipt() const noexcept { return receipt_; }

  // Borrow only at a stopped guest boundary; no access after explicit
  // release or destruction, no implicit use by an async display worker.
  std::span<uint8_t> host_bytes() noexcept {
    return owner_ ? owner_->host_bytes() : std::span<uint8_t>{};
  }

  // An active/wrong/stale provider failure retains BOTH ownership records.
  // Only successful release invalidates the guest address and drops the host
  // alias. The owner is never made to free another Guest's mapping by guess.
  api::VmStatus release_at_safe_point(api::GuestMemoryProvider& provider, api::VmError& error) {
    if (!owner_) {
      error = {};
      error.status = api::VmStatus::not_reserved;
      return error.status;
    }
    const auto s = provider.release(receipt_, error);
    if (s == api::VmStatus::ok) {
      receipt_ = {};
      requested_ = api::MemoryProtection::none;
      owner_.reset();
    }
    return s;
  }

 private:
  std::unique_ptr<api::HostOwnedSharedBuffer> owner_;
  api::GuestAllocation receipt_{};
  api::MemoryProtection requested_ = api::MemoryProtection::none;
};

// Stopped-guest framebuffer backing manager for the translated IOFramebuffer.
// Each slot owns one host-created sealed buffer plus its guest mapping receipt.
// Guest-visible addresses are always provider range starts; host scanout/header
// views are borrowed only through host_bytes() and never serialized to guest.
// The 16 KiB host/guest page alignment is applied to the backing while the
// framebuffer keeps its 4 KiB-rounded logical size.
class DeviceSharedFramebuffer {
 public:
  static constexpr size_t kSlots = 4;
  using MP = api::MemoryProtection;
  using S = api::VmStatus;

  struct Slot {
    DeviceSharedBuffer buffer;
    uint64_t guest = 0;
    size_t requested = 0;
  };

  static size_t alined_backing_size(size_t bytes) noexcept {
    constexpr size_t a = api::HostOwnedSharedBuffer::kAlignment;
    static_assert((a & (a - 1)) == 0);
    if (!bytes || bytes > api::HostOwnedSharedBuffer::kMaxBytes) return 0;
    constexpr size_t max = std::numeric_limits<size_t>::max();
    if (bytes > max - (a - 1)) return 0;
    const size_t alined = (bytes + a - 1) & ~(a - 1);
    return alined <= api::HostOwnedSharedBuffer::kMaxBytes ? alined : 0;
  }

  // Allocates one host-shared read|write buffer and maps it into the current
  // Guest through the host-shared capability. On failure outputs are unchanged.
  S alloc(uint64_t bytes, uint64_t* out_guest) {
    if (!out_guest || !bytes) return S::invalid_argument;
    const size_t alined = alined_backing_size(static_cast<size_t>(bytes));
    if (!alined) return S::out_of_memory;
    auto* provider = api::current_guest_memory_provider();
    if (!provider) return S::host_error;
    auto* mapper = api::guest_host_shared_mapping_provider(provider);
    if (!mapper) return S::host_error;
    for (size_t i = 0; i < kSlots; ++i) {
      Slot& slot = slots_[i];
      if (slot.buffer.has_receipt()) continue;
      api::VmError error{};
      const auto mapped = slot.buffer.create_with_mapper(
          *mapper, alined, MP::read | MP::write, 0, false, error);
      if (mapped != S::ok) return mapped;
      const uint64_t guest = slot.buffer.guest_address(*provider);
      if (!guest) {
        api::VmError rollback{};
        slot.buffer.release_at_safe_point(*provider, rollback);
        return S::host_error;
      }
      slot.guest = guest;
      slot.requested = static_cast<size_t>(bytes);
      *out_guest = guest;
      return S::ok;
    }
    return S::out_of_memory;
  }

  // Borrow the host view for the exact mapped slot. Do not call after release.
  uint8_t* view(uint64_t guest, uint64_t bytes) noexcept {
    Slot* slot = find(guest, bytes);
    if (!slot) return nullptr;
    const auto host = slot->buffer.host_bytes();
    return host.data();
  }

  // The current provider must still own the same receipt and requested access.
  bool valid(uint64_t guest, uint64_t bytes) const noexcept {
    const Slot* slot = find_const(guest, bytes);
    auto* provider = api::current_guest_memory_provider();
    return slot && provider && slot->buffer.guest_address(*provider) == guest;
  }

  // Release only through the same Guest provider receipt. A wrong/stale
  // provider keeps both records intact; a successful release frees the slot.
  S release_at_safe_point(uint64_t guest, uint64_t bytes) {
    auto* provider = api::current_guest_memory_provider();
    if (!provider) return S::host_error;
    Slot* slot = find(guest, bytes);
    if (!slot) return S::not_reserved;
    api::VmError error{};
    const auto released = slot->buffer.release_at_safe_point(*provider, error);
    if (released == S::ok) {
      slot->guest = 0;
      slot->requested = 0;
    }
    return released;
  }

  void release_all_at_safe_point() {
    auto* provider = api::current_guest_memory_provider();
    if (!provider) return;
    for (size_t i = 0; i < kSlots; ++i) {
      Slot& slot = slots_[i];
      if (!slot.buffer.has_receipt()) continue;
      api::VmError error{};
      if (slot.buffer.release_at_safe_point(*provider, error) == S::ok) {
        slot.guest = 0;
        slot.requested = 0;
      }
    }
  }

  bool has_receipt() const noexcept {
    for (size_t i = 0; i < kSlots; ++i)
      if (slots_[i].buffer.has_receipt()) return true;
    return false;
  }

  size_t mapped_size(uint64_t guest, uint64_t bytes) const noexcept {
    const Slot* slot = find_const(guest, bytes);
    return slot ? slot->buffer.size() : 0;
  }

 private:
  Slot* find(uint64_t guest, uint64_t bytes) noexcept {
    for (size_t i = 0; i < kSlots; ++i) {
      Slot& slot = slots_[i];
      if (slot.buffer.has_receipt() && slot.guest == guest && slot.requested == bytes)
        return &slot;
    }
    return nullptr;
  }
  const Slot* find_const(uint64_t guest, uint64_t bytes) const noexcept {
    for (size_t i = 0; i < kSlots; ++i) {
      const Slot& slot = slots_[i];
      if (slot.buffer.has_receipt() && slot.guest == guest && slot.requested == bytes)
        return &slot;
    }
    return nullptr;
  }

  Slot slots_[kSlots]{};
};

}  // namespace cider::devices::display
