// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic host-created anonymous data; no guest code, files or devices.
#include "api/host_shared_buffer.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <cerrno>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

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

  // Device range: a nonzero file offset maps that same range into host_bytes
  // and map_guest_view; ordinary bounds and no-exec checks stay intact.
  char device_name[]="/tmp/cider-device-range-XXXXXX";
  const int device_fd=mkstemp(device_name);
  CHECK(device_fd>=0);
  const int device_ro=open(device_name,O_RDONLY|O_CLOEXEC);
  CHECK(device_ro>=0 && unlink(device_name)==0);
  const size_t dev_offset=2*Page, dev_len=2*Page, dev_total=5*Page;
  CHECK(ftruncate(device_fd,static_cast<off_t>(dev_total))==0);
  const std::array<uint8_t,8> marker{21,22,23,24,25,26,27,28};
  CHECK(pwrite(device_fd,marker.data(),marker.size(),static_cast<off_t>(dev_offset))==8);
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset+1,dev_len,owner,error)
        ==S::misaligned);
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset,dev_len+1,owner,error)
        ==S::misaligned);
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset,
        HostOwnedSharedBuffer::kMaxDeviceBytes+Page,owner,error)==S::invalid_argument);
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset,dev_len*2,owner,error)
        ==S::invalid_argument);
  CHECK(HostOwnedSharedBuffer::create_device_range(device_ro,dev_offset,dev_len,owner,error)
        ==S::permission_denied);
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset,0,owner,error)
        ==S::invalid_argument);
  CHECK(fchmod(device_fd,0755)==0);
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset,dev_len,owner,error)
        ==S::permission_denied);
  CHECK(fchmod(device_fd,0600)==0);

  std::unique_ptr<HostOwnedSharedBuffer> device_owner;
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset,dev_len,device_owner,error)
        ==S::ok && device_owner && device_owner->size()==dev_len && device_owner->device_range());
  HostOwnedSharedBuffer* saved_device=device_owner.get();
  CHECK(HostOwnedSharedBuffer::create_device_range(device_fd,dev_offset+1,dev_len,device_owner,error)
        ==S::misaligned && device_owner.get()==saved_device);
  CHECK(std::memcmp(device_owner->host_bytes().data(),marker.data(),marker.size())==0);
  std::memcpy(device_owner->host_bytes().data()+Page-4,from_guest.data(),8);
  uint8_t disk[8]{};
  CHECK(pread(device_fd,disk,8,static_cast<off_t>(dev_offset+Page-4))==8 &&
        std::memcmp(disk,from_guest.data(),8)==0);
  HostSharedView device_view;
  CHECK(device_owner->map_guest_view(P::read|P::write,device_view,error)==S::ok &&
        device_view.size()==dev_len);
  CHECK(std::memcmp(device_view.data(),marker.data(),marker.size())==0);
  CHECK(device_owner->map_guest_view(P::read|P::execute,device_view,error)==S::permission_denied &&
        device_view.size()==dev_len);
  device_owner.reset();
  CHECK(device_view.data()[Page-4]==from_guest[0]);

  CHECK(ftruncate(device_fd,static_cast<off_t>(HostOwnedSharedBuffer::kMaxDeviceBytes))==0);
  std::unique_ptr<HostOwnedSharedBuffer> max_device;
  CHECK(HostOwnedSharedBuffer::create_device_range(
         device_fd,0,HostOwnedSharedBuffer::kMaxDeviceBytes,max_device,error)==S::ok &&
        max_device && max_device->size()==HostOwnedSharedBuffer::kMaxDeviceBytes);
  max_device.reset();
  CHECK(close(device_ro)==0 && close(device_fd)==0);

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
  std::puts("host_shared_buffer: actual sealed anonymous shared aliases, device ranges and lifetime passed");
}
