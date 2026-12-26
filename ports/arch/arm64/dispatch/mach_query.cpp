// SPDX-License-Identifier: GPL-3.0-or-later

#include "mach_query.h"

#include "arch/arm64/machine/darwin_info.h"

namespace cider::unrosetta2::mach_query {

bool read_kernel_version(const void*, char* out, uint32_t capacity,
                         uint32_t& length) noexcept {
  length = 0;
  // Reuse the guest's existing kern.version profile. Never read the host
  // kernel version, another process's metadata, or guest-supplied pointers.
  if (out == nullptr || capacity == 0 ||
      capacity > api::mig::kKernelVersionCapacity) return false;
  size_t size = capacity;
  if (darwin_info::sysctlbyname("kern.version", out, &size, nullptr, 0) != 0 ||
      size > capacity) return false;
  length = static_cast<uint32_t>(size);
  return true;
}

}  // namespace cider::unrosetta2::mach_query
