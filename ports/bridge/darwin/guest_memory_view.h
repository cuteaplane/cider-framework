// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: type-erased view over cider::api::GuestMemory.
//
// The Darwin bridge core depends only on this view and the api/vm.h contract,
// not on any concrete runner memory manager. make_guest_memory_view() adapts
// any type modeling cider::api::GuestMemory.

#pragma once

#include <cstddef>
#include <cstdint>

#include "api/vm.h"

namespace cider::bridge::darwin {

struct GuestMemoryView {
  using ReserveExactFn = api::VmStatus (*)(void* context,
                                           const api::ReserveRequest& request,
                                           api::Reservation& reservation,
                                           api::VmError& error);
  using ReserveBatchFn = api::VmStatus (*)(void* context,
                                           const api::ReserveBatchRequest& request,
                                           api::ReserveBatchResult& result,
                                           api::VmError& error);
  using ProtectFn = api::VmStatus (*)(void* context, const api::GuestRange& range,
                                      api::MemoryProtection protection,
                                      api::VmError& error);
  using UnmapFn = api::VmStatus (*)(void* context, const api::GuestRange& range,
                                    api::VmError& error);
  using FindRegionFn = bool (*)(const void* context, uint64_t guest_address,
                                api::SparseRegion& region);
  using CopyInFn = api::VmStatus (*)(void* context, void* host_dst,
                                     uint64_t guest_address, std::size_t length,
                                     api::VmError& error);
  using CopyOutFn = api::VmStatus (*)(void* context, uint64_t guest_address,
                                      const void* host_src, std::size_t length,
                                      api::VmError& error);

  void* context = nullptr;
  ReserveExactFn reserve_exact_fn = nullptr;
  ReserveBatchFn reserve_batch_fn = nullptr;
  ProtectFn protect_fn = nullptr;
  UnmapFn unmap_fn = nullptr;
  FindRegionFn find_region_fn = nullptr;
  CopyInFn copy_in_fn = nullptr;
  CopyOutFn copy_out_fn = nullptr;

  bool valid() const noexcept {
    return context != nullptr && reserve_exact_fn != nullptr &&
           protect_fn != nullptr && unmap_fn != nullptr &&
           find_region_fn != nullptr && copy_in_fn != nullptr &&
           copy_out_fn != nullptr;
  }

  api::VmStatus reserve_exact(const api::ReserveRequest& request,
                              api::Reservation& reservation,
                              api::VmError& error) const noexcept {
    if (reserve_exact_fn == nullptr) {
      return api::VmStatus::host_error;
    }
    return reserve_exact_fn(context, request, reservation, error);
  }

  api::VmStatus protect(const api::GuestRange& range,
                        api::MemoryProtection protection,
                        api::VmError& error) const noexcept {
    if (protect_fn == nullptr) {
      return api::VmStatus::host_error;
    }
    return protect_fn(context, range, protection, error);
  }

  api::VmStatus unmap(const api::GuestRange& range,
                      api::VmError& error) const noexcept {
    if (unmap_fn == nullptr) {
      return api::VmStatus::host_error;
    }
    return unmap_fn(context, range, error);
  }

  bool find_region(uint64_t guest_address,
                   api::SparseRegion& region) const noexcept {
    if (find_region_fn == nullptr) {
      return false;
    }
    return find_region_fn(context, guest_address, region);
  }

  api::VmStatus copy_in(void* host_dst, uint64_t guest_address,
                        std::size_t length, api::VmError& error) const noexcept {
    if (copy_in_fn == nullptr) {
      return api::VmStatus::host_error;
    }
    return copy_in_fn(context, host_dst, guest_address, length, error);
  }

  api::VmStatus copy_out(uint64_t guest_address, const void* host_src,
                         std::size_t length, api::VmError& error) const noexcept {
    if (copy_out_fn == nullptr) {
      return api::VmStatus::host_error;
    }
    return copy_out_fn(context, guest_address, host_src, length, error);
  }

  bool copy_in_ok(void* host_dst, uint64_t guest_address,
                  std::size_t length) const noexcept {
    if (length == 0) {
      return true;
    }
    api::VmError error{};
    return copy_in(host_dst, guest_address, length, error) == api::VmStatus::ok;
  }

  bool copy_out_ok(uint64_t guest_address, const void* host_src,
                   std::size_t length) const noexcept {
    if (length == 0) {
      return true;
    }
    api::VmError error{};
    return copy_out(guest_address, host_src, length, error) == api::VmStatus::ok;
  }
};

template <typename Memory>
  requires cider::api::GuestMemory<Memory>
GuestMemoryView make_guest_memory_view(Memory& memory) noexcept {
  GuestMemoryView view{};
  view.context = static_cast<void*>(&memory);
  view.reserve_exact_fn =
      [](void* ctx, const api::ReserveRequest& request,
         api::Reservation& reservation, api::VmError& error) -> api::VmStatus {
    return static_cast<Memory*>(ctx)->reserve_exact(request, reservation, error);
  };
  view.reserve_batch_fn =
      [](void* ctx, const api::ReserveBatchRequest& request,
         api::ReserveBatchResult& result, api::VmError& error) -> api::VmStatus {
    return static_cast<Memory*>(ctx)->reserve_batch(request, result, error);
  };
  view.protect_fn =
      [](void* ctx, const api::GuestRange& range,
         api::MemoryProtection protection, api::VmError& error) -> api::VmStatus {
    return static_cast<Memory*>(ctx)->protect(range, protection, error);
  };
  view.unmap_fn =
      [](void* ctx, const api::GuestRange& range,
         api::VmError& error) -> api::VmStatus {
    return static_cast<Memory*>(ctx)->unmap(range, error);
  };
  view.find_region_fn =
      [](const void* ctx, uint64_t guest_address,
         api::SparseRegion& region) -> bool {
    return static_cast<const Memory*>(ctx)->find_region(guest_address, region);
  };
  view.copy_in_fn =
      [](void* ctx, void* host_dst, uint64_t guest_address, std::size_t length,
         api::VmError& error) -> api::VmStatus {
    return static_cast<Memory*>(ctx)->copy_in(host_dst, guest_address, length,
                                              error);
  };
  view.copy_out_fn =
      [](void* ctx, uint64_t guest_address, const void* host_src,
         std::size_t length, api::VmError& error) -> api::VmStatus {
    return static_cast<Memory*>(ctx)->copy_out(guest_address, host_src, length,
                                               error);
  };
  return view;
}

}  // namespace cider::bridge::darwin
