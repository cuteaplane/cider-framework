// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic host-created anonymous data; no guest code, files or devices.
#include "api/host_shared_buffer.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <cerrno>

#include <sys/mman.h>

using namespace cider::api;
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr,"line %d: %s\n",__LINE__,#expr); return 1; } } while (false)

int main() {
  using S=VmStatus;
  using P=MemoryProtection;
  constexpr size_t Page=HostOwnedSharedBuffer::kAlignment;
  VmError error{};
  std::unique_ptr<HostOwnedSharedBuffer> owner;

  CHECK(HostOwnedSharedBuffer::create(0,owner,error)==S::invalid_argument && !owner);
  CHECK(HostOwnedSharedBuffer::create(Page+1,owner,error)==S::misaligned && !owner);
  CHECK(HostOwnedSharedBuffer::create(HostOwnedSharedBuffer::kMaxBytes+Page,owner,error)
        ==S::invalid_argument && !owner);
  const auto created=HostOwnedSharedBuffer::create(2*Page,owner,error);
  // Older kernels without nonexecute-seal support must fail explicitly; do
  // not claim shared mapping success or silently use weaker backing.
  if (created==S::host_error && (error.host_errno==ENOTSUP || error.host_errno==EINVAL ||
                                  error.host_errno==ENOSYS)) {
    std::fprintf(stderr,"host shared buffer unavailable without required Linux seals (errno=%d)\n",
                 error.host_errno);
    return 77;
  }
  CHECK(created==S::ok && owner && owner->size()==2*Page);
  CHECK(std::all_of(owner->host_bytes().begin(),owner->host_bytes().end(),
                    [](auto b){return b==0;}));

  HostOwnedSharedBuffer* saved=owner.get();
  CHECK(HostOwnedSharedBuffer::create(1,owner,error)==S::misaligned && owner.get()==saved);
  HostSharedView guest_backing, readonly;
  CHECK(owner->map_guest_view(P::read|P::write,guest_backing,error)==S::ok);
  CHECK(owner->map_guest_view(P::read,readonly,error)==S::ok);
  CHECK(guest_backing.data()!=owner->host_bytes().data() &&
        readonly.data()!=guest_backing.data() && readonly.size()==2*Page);

  // Real shared physical bytes, both directions across host page boundaries.
  const std::array<uint8_t,8> from_host{1,2,3,4,5,6,7,8}, from_guest{9,10,11,12,13,14,15,16};
  std::memcpy(owner->host_bytes().data()+Page-4,from_host.data(),8);
  CHECK(std::memcmp(guest_backing.data()+Page-4,from_host.data(),8)==0);
  CHECK(std::memcmp(readonly.data()+Page-4,from_host.data(),8)==0);
  std::memcpy(guest_backing.data()+Page-4,from_guest.data(),8);
  CHECK(std::memcmp(owner->host_bytes().data()+Page-4,from_guest.data(),8)==0);
  CHECK(std::memcmp(readonly.data()+Page-4,from_guest.data(),8)==0);

  auto* previous=guest_backing.data();
  CHECK(owner->map_guest_view(P::read|P::execute,guest_backing,error)==S::permission_denied &&
        guest_backing.data()==previous && guest_backing.size()==2*Page);
  CHECK(owner->map_guest_view(static_cast<P>(8),guest_backing,error)==S::permission_denied &&
        guest_backing.data()==previous);

  // Independent alias lifetime: even when the original owner closes its
  // private fd and releases its own alias, the two mappings still share bytes.
  owner.reset();
  CHECK(std::memcmp(readonly.data()+Page-4,from_guest.data(),8)==0);
  guest_backing.data()[Page+4]=0xab;
  CHECK(readonly.data()[Page+4]==0xab);

  // Model the backend taking responsibility for exactly the alias mapping.
  const size_t mapped=guest_backing.size();
  uint8_t* transferred=guest_backing.release();
  CHECK(transferred==previous && !guest_backing.data() && guest_backing.size()==0);
  CHECK(munmap(transferred,mapped)==0 && readonly.data()[Page+4]==0xab);
  std::puts("host_shared_buffer: actual sealed anonymous shared aliases, bidirectional bytes and lifetime passed");
}
