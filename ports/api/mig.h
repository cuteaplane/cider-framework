// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace cider::api::mig {

inline constexpr uint32_t kHostInfoContractVersion = 1;
inline constexpr uint32_t kKernelVersionCapacity = 512;

// Host-only metadata provider. This interface has no guest pointers, IPC
// rights, message IDs or register state. kernel_version receives a bounded
// host buffer and reports its initialized length (including the final NUL).
struct HostInfoProvider {
  uint32_t contract_version = kHostInfoContractVersion;
  const void* context = nullptr;
  bool (*kernel_version)(const void* context, char* out, uint32_t capacity,
                         uint32_t& length) noexcept = nullptr;
  // Zero means no override. Otherwise, use the guest VM's ABI page size,
  // not a Linux host page size or a caller-provided value.
  uint64_t page_size = 0;
  // A scoped guest can own this query without yet knowing its slice. In
  // that case, a missing CPU type is explicitly unsupported, never native.
  bool handles_preferred_arch = false;
  uint32_t preferred_cpu_type = 0;
  uint32_t preferred_cpu_subtype = 0;
};

namespace detail {
inline thread_local HostInfoProvider scoped_host_info{};
}  // namespace detail

// Install only around one synchronous guest dispatch on the current host
// thread. Nested calls restore their caller's provider. A provider and its
// context must outlive the scope; a scope must be destroyed on its own thread
// in reverse construction order. There is no process-wide guest selector.
class ScopedHostInfoProvider {
 public:
  explicit ScopedHostInfoProvider(HostInfoProvider provider) noexcept
      : previous_(detail::scoped_host_info) {
    detail::scoped_host_info = provider;
  }

  ~ScopedHostInfoProvider() { detail::scoped_host_info = previous_; }

  ScopedHostInfoProvider(const ScopedHostInfoProvider&) = delete;
  ScopedHostInfoProvider& operator=(const ScopedHostInfoProvider&) = delete;
  ScopedHostInfoProvider(ScopedHostInfoProvider&&) = delete;
  ScopedHostInfoProvider& operator=(ScopedHostInfoProvider&&) = delete;

 private:
  HostInfoProvider previous_;
};

inline HostInfoProvider current_host_info_provider() noexcept {
  return detail::scoped_host_info;
}

}  // namespace cider::api::mig
