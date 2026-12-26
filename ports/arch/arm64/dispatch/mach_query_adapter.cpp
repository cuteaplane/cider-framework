// SPDX-License-Identifier: GPL-3.0-or-later

#include "mach_query.h"
#include "arch/arm64/vm/layout.h"
#include "api/guest_machine.h"

namespace cider::unrosetta2::mach_query {

api::mig::HostInfoProvider host_info_provider(api::ArchSlice guest_slice) noexcept {
  api::mig::HostInfoProvider provider;
  provider.kernel_version = read_kernel_version;
  // The VM itself has a known page geometry even before a slice is loaded.
  provider.page_size = arch::arm64::kPageSize;
  provider.handles_preferred_arch = true;
  const auto profile = api::guest_machine_profile(guest_slice);
  if (profile.valid() && profile.page_size == arch::arm64::kPageSize &&
      (guest_slice == api::ArchSlice::arm64 || guest_slice == api::ArchSlice::arm64e)) {
    provider.page_size = profile.page_size;
    provider.preferred_cpu_type = profile.darwin_cpu_type;
    provider.preferred_cpu_subtype = profile.darwin_cpu_subtype;
  }
  return provider;
}

}  // namespace cider::unrosetta2::mach_query
