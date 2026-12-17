// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: guest rootfs path normalization and mapping.
//
// Guest paths are lexically normalized against the guest cwd or a directory
// base. A ".." component that would climb above the guest root is rejected
// with EACCES, so a guest path can never address a host path outside the
// configured root prefix.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "bridge/darwin/darwin_abi.h"

namespace cider::bridge::darwin {

class Rootfs {
 public:
  Rootfs() = default;

  // Initialize with an absolute host root directory and guest cwd.
  // Returns false on invalid configuration.
  bool init(const char* host_root, const char* guest_cwd = "/") noexcept;

  // Normalize raw_path relative to base_guest (both guest absolute, or raw
  // absolute). On success returns 0 and writes a NUL-terminated normalized
  // guest path (always starting with '/') into guest_out.
  static int32_t normalize_guest_path(const char* base_guest,
                                      const char* raw_path, char* guest_out,
                                      size_t guest_cap) noexcept;

  // Resolve raw_path relative to base_guest and prefix it with the host root.
  // Returns 0 or a Darwin errno (EFAULT/ENAMETOOLONG/EACCES/EINVAL).
  int32_t resolve_host_path(const char* base_guest, const char* raw_path,
                            char* host_out, size_t host_cap,
                            char* guest_out = nullptr,
                            size_t guest_cap = 0) const noexcept;

  // Strip the configured host root prefix from host_path, yielding the guest
  // path. Returns EACCES when host_path is outside the root.
  int32_t guest_path_from_host(const char* host_path, char* guest_out,
                               size_t guest_cap) const noexcept;

  const char* host_root() const noexcept { return root_.c_str(); }
  const char* guest_cwd() const noexcept { return cwd_.c_str(); }

 private:
  std::string root_;
  std::string cwd_;
};

}  // namespace cider::bridge::darwin
