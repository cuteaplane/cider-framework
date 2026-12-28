// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace cider::api {
class GuestMemoryProvider;
}

namespace idroid::vm {

// No host addresses cross the provider boundary. object_id identifies a
// backing within this task; it is not a capability to access that backing.
struct TranslatedRegion {
  uint64_t begin, end, offset, object_id;
  uint32_t protection, maximum, resident;
  bool shared, external;
};

// Optional capability implemented by a translated address-space provider.
// The parameter contract follows memobj::remap: addr/size/mask/flags/src/copy
// with in/out cur/max when prot_inout is set. Returns a Darwin kern_return_t.
class TranslatedRemap {
 public:
  virtual ~TranslatedRemap() = default;
  virtual bool region(uint64_t address, uint64_t residency_limit,
                      TranslatedRegion& out) const noexcept = 0;
  virtual int remap(uint64_t* addr, uint64_t size, uint64_t mask, uint32_t flags, uint64_t src,
                    bool copy, int* cur, int* max, bool prot_inout) = 0;
};

// A stopped provider may lack this capability. Resolve it alongside shared
// mappings in the RTTI-enabled adapter, never through a host identity mapping.
TranslatedRemap* translated_remap_provider(cider::api::GuestMemoryProvider* provider) noexcept;

}  // namespace idroid::vm
