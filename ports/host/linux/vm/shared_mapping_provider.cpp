// SPDX-License-Identifier: GPL-3.0-or-later
#include "api/host_shared_buffer.h"

// Isolate the capability query from the -fno-rtti kernel adapters.
namespace cider::api {
GuestHostSharedMappingProvider* guest_host_shared_mapping_provider(
    GuestMemoryProvider* provider) noexcept {
  return dynamic_cast<GuestHostSharedMappingProvider*>(provider);
}
}  // namespace cider::api
