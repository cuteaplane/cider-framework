// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: A6 x86_64 %gs (Darwin guest TSD) interface header.
//
// The Phase 1A A6 component (ports/arch/x86_64/tsd/gs.cpp) exposes these
// symbols without a public header. Kernel adapters that need to bind or read
// the guest %gs TSD base include this header instead of re-declaring the
// contract locally. Declarations match arch/x86_64/threads/thread_lifecycle.h
// exactly so both headers may be included across translation units.

#pragma once

#include <cstdint>

namespace cider::arch::x86_64::tsd {

enum class GsBackend : uint8_t {
  auto_select = 0,
  fsgsbase = 1,
  arch_prctl = 2,
};

bool read_gs_base(uint64_t& out, int* host_errno = nullptr,
                  GsBackend requested = GsBackend::auto_select) noexcept;
bool write_gs_base(uint64_t base, int* host_errno = nullptr,
                   GsBackend requested = GsBackend::auto_select) noexcept;
bool read_fs_base(uint64_t& out, int* host_errno = nullptr) noexcept;

// Binds the calling host thread's guest %gs base to `guest_tsd_base`,
// remembering the previous host GS base in *saved_host_gs (when non-null).
// Returns false and stores the host errno in *host_errno on failure.
inline bool bind_guest_gs(uint64_t guest_tsd_base, uint64_t* saved_host_gs = nullptr,
                          int* host_errno = nullptr) noexcept {
  uint64_t previous = 0;
  int err = 0;
  if (!read_gs_base(previous, &err)) {
    if (host_errno != nullptr) *host_errno = err;
    return false;
  }
  if (!write_gs_base(guest_tsd_base, &err)) {
    if (host_errno != nullptr) *host_errno = err;
    return false;
  }
  if (saved_host_gs != nullptr) *saved_host_gs = previous;
  if (host_errno != nullptr) *host_errno = 0;
  return true;
}

// Restores a previously saved host GS base (best effort).
inline bool restore_host_gs(uint64_t saved_host_gs, int* host_errno = nullptr) noexcept {
  int err = 0;
  const bool ok = write_gs_base(saved_host_gs, &err);
  if (host_errno != nullptr) *host_errno = err;
  return ok;
}

}  // namespace cider::arch::x86_64::tsd
