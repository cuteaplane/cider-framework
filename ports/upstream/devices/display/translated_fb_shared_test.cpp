// SPDX-License-Identifier: GPL-3.0-or-later
// Focused translated IOFramebuffer VRAM/cursor shared-backing lifecycle test.
// Uses the real ARM Guest + ArmGuestMemoryProvider + HostOwnedSharedBuffer; no
// kernel objects, desktop, or system image are linked or started.
#include "api/host_shared_buffer.h"
#include "arch/arm64/contract/guest_memory_provider.h"
#include "upstream/devices/display/device_shared_buffer.h"
#include "upstream/devices/display/intel_display.h"
#include "darwin.h"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <limits>

namespace idroid::darwin {
// Only the synthetic Guest's ordinary host error conversion is needed.
int err(int e) { return e == ENOMEM ? ENOMEM_ : EIO_; }
}

namespace {
using namespace cider;
using namespace cider::unrosetta2;
using namespace cider::devices::display;
using api::ScopedGuestMemoryProvider;
using MP = api::MemoryProtection;
using S = api::VmStatus;
constexpr uint64_t kPage = arch::arm64::kPageSize;
constexpr uint64_t kAlign = api::HostOwnedSharedBuffer::kAlignment;
static_assert(kPage == kAlign);
#define CHECK(x)                                                                 \
  do {                                                                           \
    if (!(x)) {                                                                  \
      std::cerr << __LINE__ << ": " << #x << '\n';                              \
      return 1;                                                                  \
    }                                                                            \
  } while (false)

int32_t fb_alloc(void* ctx, uint64_t bytes, uint64_t* addr) {
  auto* shared = static_cast<DeviceSharedFramebuffer*>(ctx);
  if (!shared) return kIOReturnNoMemory;
  const auto s = shared->alloc(bytes, addr);
  if (s == S::ok) return kIOReturnSuccess;
  return s == S::invalid_argument ? kIOReturnBadArgument : kIOReturnNoMemory;
}

void fb_free(void* ctx, uint64_t addr, uint64_t bytes) {
  auto* shared = static_cast<DeviceSharedFramebuffer*>(ctx);
  if (shared) (void)shared->release_at_safe_point(addr, bytes);
}

uint8_t* fb_view(void* ctx, uint64_t addr, uint64_t bytes) {
  auto* shared = static_cast<DeviceSharedFramebuffer*>(ctx);
  return shared ? shared->view(addr, bytes) : nullptr;
}

bool fb_valid(void* ctx, uint64_t addr, uint64_t bytes) {
  auto* shared = static_cast<DeviceSharedFramebuffer*>(ctx);
  return shared && shared->valid(addr, bytes);
}

int exercise() {
  api::VmError error{};
  std::unique_ptr<api::HostOwnedSharedBuffer> probe;
  const auto probed = api::HostOwnedSharedBuffer::create(kAlign, probe, error);
  if (probed == S::host_error &&
      (error.host_errno == ENOTSUP || error.host_errno == ENOSYS ||
       error.host_errno == EINVAL)) {
    std::cout << "UNSUPPORTED: host cannot create verified sealed nonexecutable backing\n";
    return 77;
  }
  CHECK(probed == S::ok && probe && probe->size() == kAlign);
  probe.reset();

  Guest guest;
  contract::ArmGuestMemoryProvider memory(guest);
  CHECK(api::guest_host_shared_mapping_provider(&memory) == &memory);
  ScopedGuestMemoryProvider scope(memory);

  DeviceSharedFramebuffer backend;
  FbState fb;
  fb.memory.ctx = &backend;
  fb.memory.alloc = fb_alloc;
  fb.memory.free = fb_free;
  fb.memory.view = fb_view;
  fb.memory.valid = fb_valid;

  // The Guest receives a guest VA; host scanout reads the same host-owned bytes
  // through a separate host view and never through a cast guest address.
  CHECK(fb_ensure(fb, 32, 32) == kIOReturnSuccess);
  CHECK(fb.vram_addr != 0 && fb.vram_bytes == 4096 && fb.vram_view != nullptr);
  CHECK(fb.vram_addr != reinterpret_cast<uint64_t>(fb.vram_view));
  CHECK(backend.mapped_size(fb.vram_addr, fb.vram_bytes) == kAlign);
  CHECK(backend.valid(fb.vram_addr, fb.vram_bytes));
  CHECK(guest.mappings.size() == 1 && guest.mappings[0].begin == fb.vram_addr &&
        guest.mappings[0].end == fb.vram_addr + kAlign);
  CHECK(guest.mappings[0].host != fb.vram_view);
  CHECK(guest.mappings[0].maximum == static_cast<uint32_t>(MP::read | MP::write));

  // Bidirectional visibility across a 4 KiB logical boundary in the same
  // 16 KiB shared backing.
  const std::array<uint8_t, 8> from_guest{11, 12, 13, 14, 15, 16, 17, 18};
  const std::array<uint8_t, 8> from_host{1, 2, 3, 4, 5, 6, 7, 8};
  const uint64_t edge = fb.vram_addr + 4096 - 4;
  CHECK(memory.copy_out(edge, from_guest.data(), 8, error) == S::ok);
  CHECK(std::memcmp(fb.vram_view + 4096 - 4, from_guest.data(), 8) == 0);
  std::memcpy(fb.vram_view + 4096 - 4, from_host.data(), 8);
  std::array<uint8_t, 8> read_guest{};
  CHECK(memory.copy_in(read_guest.data(), edge, 8, error) == S::ok && read_guest == from_host);

  // Scanout uses the host view and sees guest writes immediately.
  FbPicture pic;
  CHECK(fb_lock(fb, &pic) && pic.pixels == fb.vram_view && pic.width == 32 &&
        pic.height == 32 && pic.bytes_per_row == 128 && !pic.rgba16f);
  const std::array<uint8_t, 4> pixel{0x33, 0x22, 0x11, 0};
  CHECK(memory.copy_out(fb.vram_addr + 128 + 8, pixel.data(), 4, error) == S::ok);
  CHECK(std::memcmp(pic.pixels + 128 + 8, pixel.data(), 4) == 0);

  uint64_t addr = 0, size = 0;
  CHECK(fb_map_memory(fb, kFbVramMemory, &addr, &size) == kIOReturnSuccess &&
        addr == fb.vram_addr && size == fb.vram_bytes);
  CHECK(addr != reinterpret_cast<uint64_t>(fb.vram_view));
  CHECK(fb_map_memory(fb, 0, &addr, &size) == kIOReturnSuccess && addr == fb.vram_addr &&
        size == fb.vram_bytes);
  CHECK(fb_map_memory(fb, 1, &addr, &size) == kIOReturnUnsupported);

  // Only implemented selector paths are served; unverified selectors stay
  // Unsupported, including through the shared-backed state.
  FbReply reply;
  CHECK(fb_method(fb, 2, {}, {}, 0, 2, reply) == kIOReturnSuccess &&
        reply.scalars.size() == 2 && reply.scalars[0] == 1);
  CHECK(fb_method(fb, 17, {1}, {}, 0, 1, reply) == kIOReturnUnsupported);
  CHECK(fb_method(fb, 999, {1}, {}, 0, 1, reply) == kIOReturnUnsupported);

  // Cursor allocation also uses a real shared backing; header updates through
  // fb_method are visible to the guest mapping and VBL updates use the host view.
  CHECK(fb_method(fb, 0, {7, 16, 16}, {}, 0, 0, reply) == kIOReturnSuccess);
  CHECK(fb.cursor_addr != 0 && fb.cursor_bytes == 36864 && fb.cursor_view != nullptr);
  CHECK(fb.cursor_addr != reinterpret_cast<uint64_t>(fb.cursor_view));
  CHECK(backend.mapped_size(fb.cursor_addr, fb.cursor_bytes) == 3 * kAlign);
  std::vector<uint64_t> no_scalars;
  std::vector<uint8_t> bounds(16, 0);
  CHECK(fb_method(fb, 9, no_scalars, bounds, 0, 0, reply) == kIOReturnSuccess);
  FbBounds seen{};
  CHECK(memory.copy_in(&seen, fb.cursor_addr + kFbCursorScreenBoundsOffset, sizeof seen, error) ==
            S::ok &&
        seen.min_x == 0 && seen.max_x == 0 && seen.min_y == 0 && seen.max_y == 0);
  CHECK(fb_map_memory(fb, kFbCursorMemory, &addr, &size) == kIOReturnSuccess &&
        addr == fb.cursor_addr && size == fb.cursor_bytes);
  CHECK(addr != reinterpret_cast<uint64_t>(fb.cursor_view));

  // Error paths: over-bound allocations and execute shared mappings fail
  // without publishing a partial guest mapping.
  uint64_t unused = 0;
  CHECK(backend.alloc(api::HostOwnedSharedBuffer::kMaxBytes + 1, &unused) == S::out_of_memory);
  DeviceSharedBuffer exec_test;
  CHECK(exec_test.create_with_mapper(memory, kAlign, MP::read | MP::execute, 0, false,
                                     error) == S::permission_denied);
  CHECK(!exec_test.has_receipt());
  CHECK(guest.mappings.size() == 2);

  // Fixed placement overlap and misalignment are refused by the real provider;
  // no existing guest mapping is replaced.
  std::unique_ptr<api::HostOwnedSharedBuffer> owner;
  CHECK(api::HostOwnedSharedBuffer::create(kAlign, owner, error) == S::ok);
  api::GuestAllocation unchanged{};
  CHECK(memory.map_host_shared(*owner, fb.vram_addr, MP::read, true, unchanged, error) ==
        S::overlap);
  CHECK(!unchanged.lifetime);
  CHECK(memory.map_host_shared(*owner, 0x1001, MP::read, true, unchanged, error) ==
        S::misaligned);
  CHECK(memory.map_host_shared(*owner, 0, MP::execute, false, unchanged, error) ==
        S::permission_denied);
  CHECK(guest.mappings.size() == 2);

  // A wrong Guest/provider cannot validate or release the receipt.
  {
    Guest wrong_guest;
    contract::ArmGuestMemoryProvider wrong_memory(wrong_guest);
    ScopedGuestMemoryProvider wrong_scope(wrong_memory);
    CHECK(!backend.valid(fb.vram_addr, fb.vram_bytes));
    CHECK(backend.release_at_safe_point(fb.vram_addr, fb.vram_bytes) != S::ok);
    CHECK(backend.has_receipt() && guest.mappings.size() == 2);
  }
  CHECK(backend.valid(fb.vram_addr, fb.vram_bytes));
  CHECK(backend.valid(fb.cursor_addr, fb.cursor_bytes));

  // Explicit release at a safe point releases both guest mappings and drops
  // host-owned views; repeated release is a no-op.
  fb_release(fb);
  CHECK(!backend.has_receipt());
  CHECK(fb.vram_addr == 0 && fb.cursor_addr == 0 && fb.vram_view == nullptr &&
        fb.cursor_view == nullptr);
  CHECK(guest.mappings.empty());
  CHECK(memory.accessible(edge, 1, MP::read, error) == S::unmapped);
  fb_release(fb);
  CHECK(!backend.has_receipt());

  // A fresh map can reuse the same backend slots and must get a new receipt.
  CHECK(fb_ensure(fb, 32, 32) == kIOReturnSuccess && fb.vram_addr != 0);
  const api::MappingLifetime first = backend.view(fb.vram_addr, fb.vram_bytes)
                                         ? memory.mapping_lifetime(fb.vram_addr, 4, MP::read)
                                         : api::MappingLifetime{};
  CHECK(first);
  backend.release_all_at_safe_point();
  CHECK(!backend.has_receipt() && guest.mappings.empty());
  fb_release(fb);
  CHECK(fb.vram_addr == 0 && fb.vram_view == nullptr);
  CHECK(fb_ensure(fb, 32, 32) == kIOReturnSuccess);
  const auto second = memory.mapping_lifetime(fb.vram_addr, 4, MP::read);
  CHECK(second && second != first);
  fb_release(fb);
  CHECK(!backend.has_receipt() && guest.mappings.empty());

  std::cout << "PASS translated IOFramebuffer VRAM/cursor: real host-shared guest alias, host scanout view, error rollback and release lifecycle\n";
  return 0;
}
}  // namespace

int main() { return exercise(); }
