// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "api/mig.h"
#include "api/cpu.h"

namespace cider::unrosetta2::mach_query {

// A provider for this runtime's own guest profile. Install in a scoped
// synchronous dispatch, rather than routing on a numerical guest port name.
api::mig::HostInfoProvider host_info_provider(api::ArchSlice guest_slice) noexcept;

bool read_kernel_version(const void* context, char* out, uint32_t capacity,
                         uint32_t& length) noexcept;

}  // namespace cider::unrosetta2::mach_query
