// SPDX-License-Identifier: GPL-3.0-or-later
// Same synthetic data-only AArch64 fixture for either execution engine.
// No OS images, IOKit device, GPU, guest syscall dispatch or host executable.
#include "api/host_shared_buffer.h"
#include "upstream/devices/display/device_shared_buffer.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <span>

using namespace cider;
using namespace cider::unrosetta2;
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr,"line %d: %s\n",__LINE__,#expr); return 1; } } while (false)

int main() {
  using P=api::MemoryProtection;
  using S=api::VmStatus;
  constexpr uint64_t Page=api::HostOwnedSharedBuffer::kAlignment;
  constexpr uint64_t Code=0x1'0000'0000ull, Stack=Code+Page;
  constexpr uint64_t FromHost=0x1020304050607080ull, FromCpu=0x8877665544332211ull;

  // ldr x2,[x0]; str x1,[x0,#8]; svc #0x80. The SVC only returns a
  // bounded execution quantum; this test never dispatches a syscall.
  const std::array<uint32_t,3> instructions{0xf9400002u,0xf9000401u,0xd4001001u};

  Guest guest;
  std::vector<Segment> segments{
    {Code,Page,Read|Execute,std::as_bytes(std::span(instructions)),-1,0,Read|Execute},
    {Stack,Page,Read|Write,{},-1,0,Read|Write}
  };
  std::string why;
  CHECK(guest.install(segments,why));
  guest.pc=Code; guest.sp=Stack+Page-16;

  // Install the concrete engine observer first. The subsequent provider map
  // must publish in that engine and the same Guest ledger, not merely leave
  // host-visible bytes in a second unobserved address space.
  auto engine=create_engine(guest);
  CHECK(engine && guest.observer);

  api::VmError error{};
  contract::ArmGuestMemoryProvider provider(guest);
  devices::display::DeviceSharedBuffer device;
  const auto created=device.create(provider,2*Page,P::read|P::write,0,false,error);
  if (created==S::host_error && (error.host_errno==ENOTSUP || error.host_errno==EINVAL ||
                                error.host_errno==ENOSYS)) {
    std::fprintf(stderr,"host nonexec sealed shared backing unavailable (errno=%d)\n",error.host_errno);
    return 77;
  }
  CHECK(created==S::ok && device.has_receipt() && device.size()==2*Page);
  CHECK(device.guest_address(provider) &&
        device.guest_address(provider)!=reinterpret_cast<uint64_t>(device.host_bytes().data()));
  std::memcpy(device.host_bytes().data()+Page-8,&FromHost,8);
  const api::GuestAllocation mapping=device.receipt();
  CHECK(mapping.range.size()==2*Page && mapping.lifetime);
  CHECK(provider.protect(mapping.range,P::execute,error)==S::permission_denied);
  CHECK(provider.protect(mapping.range,P::read,error)==S::ok);
  CHECK(!device.guest_address(provider) && device.has_receipt());
  CHECK(provider.protect(mapping.range,P::read|P::write,error)==S::ok);
  CHECK(device.guest_address(provider)==mapping.range.start);
  CHECK(device.create(provider,Page,P::read,0,false,error)==S::invalid_argument &&
        device.receipt().lifetime==mapping.lifetime);

  // A second, unrelated Guest may reuse the same numerical address. It
  // must not be released through the first device's receipt.
  {
    Guest wrong;
    contract::ArmGuestMemoryProvider other(wrong);
    api::GuestAllocation other_mapping{};
    CHECK(other.allocate_anonymous(mapping.range.start,2*Page,P::read|P::write,true,
                                   other_mapping,error)==S::ok);
    CHECK(other_mapping.range.start==mapping.range.start &&
          other_mapping.lifetime!=mapping.lifetime);
    CHECK(!device.guest_address(other) &&
          device.release_at_safe_point(other,error)!=S::ok && device.has_receipt());
    CHECK(other.accessible(other_mapping.range.start,Page,P::read,error)==S::ok);
    CHECK(other.release(other_mapping,error)==S::ok);
  }

  thread::CpuContext cpu{};
  auto run_copy = [&](const api::GuestAllocation& range, uint64_t written) {
    cpu = {};
    // Each quantum intentionally starts a new copy from the test entry.
    // Engines may advance the Guest PC to the instruction after SVC.
    cpu.pc=Code; cpu.sp=Stack+Page-16;
    cpu.x[0]=range.range.start+Page-8; cpu.x[1]=written;
    if (const char* reason=engine->prepare_context(cpu)) {
      std::fprintf(stderr,"synthetic engine setup: %s\n",reason);
      return false;
    }
    const auto run=engine->run(guest,cpu,100);
    if (run.stop!=api::ExecutionStop::Syscall) {
      std::fprintf(stderr,"synthetic quantum did not stop at SVC: pc=%#llx error=%s\n",
                   static_cast<unsigned long long>(run.pc),run.error?run.error:"none");
      return false;
    }
    return true;
  };
  CHECK(run_copy(mapping,FromCpu));
  uint64_t observed=0;
  std::memcpy(&observed,device.host_bytes().data()+Page,8);
  CHECK(cpu.x[2]==FromHost && observed==FromCpu);
  CHECK(device.release_at_safe_point(provider,error)==S::ok);
  CHECK(!device.has_receipt() && !device.guest_address(provider) && device.host_bytes().empty());
  CHECK(provider.accessible(mapping.range.start,1,P::read,error)==S::unmapped);

  // Reuse the same guest VA with DIFFERENT host-created backing while the
  // engine remains installed. A stale receipt may not remove it, and
  // destroying only the host resource must not impersonate guest release.
  constexpr uint64_t OtherHost=0x9123456789abcdefull, OtherCpu=0x123456789abcdef0ull;
  api::GuestAllocation replacement{};
  {
    devices::display::DeviceSharedBuffer new_device;
    CHECK(new_device.create(provider,2*Page,P::read|P::write,
                            mapping.range.start,true,error)==S::ok);
    replacement=new_device.receipt();
    std::memcpy(new_device.host_bytes().data()+Page-8,&OtherHost,8);
    CHECK(replacement.range.start==mapping.range.start && replacement.lifetime!=mapping.lifetime);
    CHECK(provider.release(mapping,error)!=S::ok);
    // new_device's destructor only drops the host-owned view. The receipt
    // below remains valid for the actual mapped Guest and is released later.
  }
  CHECK(run_copy(replacement,OtherCpu));
  CHECK(cpu.x[2]==OtherHost);
  CHECK(provider.copy_in(&observed,replacement.range.start+Page,8,error)==S::ok &&
        observed==OtherCpu);
  CHECK(provider.release(replacement,error)==S::ok);
  CHECK(provider.accessible(replacement.range.start,1,P::read,error)==S::unmapped);
  std::puts("arm_shared_backend: actual engine observed host→CPU load and CPU→host store across pages; owner release, VA remap and stale receipt passed");
}
