// SPDX-License-Identifier: GPL-3.0-or-later
//
// Intel x86_64 display device prototype for Cider Phase 2 (task D).
//
// This file is the *portable* half of the Intel IOFramebuffer / AppleGPUWrangler
// support: it implements the exact external-method byte tables and the VRAM /
// cursor bookkeeping without touching kernel/ or depending on the Cider kernel
// link.  A kernel integrator wraps these calls in a MIG 2800..2899 pre-dispatch
// (see README.md); the unit test (intel_fb_test.cpp) checks every byte.
//
// The selectors and the field offsets follow IOGraphicsFamily's
// IOFramebufferUserClient.cpp / IOGraphicsTypes.h / IOFramebufferShared.h and
// the AppleGPUWrangler client interface as sampled by the reference Intel
// desktop work (Apfelkern, commit f80b051).  This is an independent
// implementation of the observed ABI, not a copy of those files.

#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace cider::devices::display {

// IOReturn values used below (IOKit/IOReturn.h, sys_iokit|sub_iokit_common).
enum : int32_t {
  kIOReturnSuccess = 0,
  kIOReturnError = static_cast<int32_t>(0xe00002bc),
  kIOReturnNoMemory = static_cast<int32_t>(0xe00002bd),
  kIOReturnNoResources = static_cast<int32_t>(0xe00002be),
  kIOReturnBadArgument = static_cast<int32_t>(0xe00002c2),
  kIOReturnUnsupported = static_cast<int32_t>(0xe00002c7),
  kIOReturnNotReady = static_cast<int32_t>(0xe00002d8),
  kIOReturnTimeout = static_cast<int32_t>(0xe00002d6),
  kIOReturnNoSpace = static_cast<int32_t>(0xe00002db),
  kIOReturnNotFound = static_cast<int32_t>(0xe00002f0),
};

// ---------------------------------------------------------------------------
// Display description: default built-in 1440x900 60 Hz panel (legacy mode);
// the kernel adapter selects the active geometry from --panel / g_panel_* and
// the refresh rate from hostlink::g_refresh_hz.  VRAM is 32-bit BGRX.
// ---------------------------------------------------------------------------

inline constexpr uint32_t kIntelDisplayWidth = 1440;
inline constexpr uint32_t kIntelDisplayHeight = 900;
inline constexpr uint32_t kIntelDisplayRefreshHz = 60;
inline constexpr uint32_t kIntelDisplayPixelClockHz = 106500000;
inline constexpr uint32_t kIntelDisplayBytesPerPixel = 4;  // 32-bit BGRX

// 1440 * 900 * 4 = 5,184,000, rounded up to a whole 4 KiB page.
inline constexpr uint64_t kIntelVramBytes =
    (static_cast<uint64_t>(kIntelDisplayWidth) * kIntelDisplayHeight *
         kIntelDisplayBytesPerPixel +
     0xfff) &
    ~static_cast<uint64_t>(0xfff);

// IOFramebuffer memory types (IOGraphicsTypes.h):
//   kIOFBMemoryTypeVRAM   = 110 (also selected by 0)
//   kIOFBMemoryTypeCursor = 100
inline constexpr uint32_t kFbCursorMemory = 100;
inline constexpr uint32_t kFbVramMemory = 110;

// The one display mode's ID.
inline constexpr int32_t kFbModeId = 1;

// StdFBShmem_t header and cursor picture layout (IOFramebufferShared.h):
// 236-byte header, then up to 32 32-bit cursor frames and one mask.
inline constexpr uint64_t kFbCursorHeaderBytes = 236;
inline constexpr uint64_t kFbCursorFrameCount = 33;  // 32 frames + mask
inline constexpr uint32_t kFbCursorMaxSide = 256;
inline constexpr std::size_t kFbCursorScreenBoundsOffset = 48;  // {minx, maxx, miny, maxy}: int16 x4
inline constexpr std::size_t kFbCursorVersionOffset = 56;
inline constexpr std::size_t kFbCursorStructSizeOffset = 60;
// StdFBShmem_t 中的 VBL 时间戳与周期字段（IOFramebufferShared.h）：
// vblTime（+64, 8B AbsoluteTime）与 vblDelta（+72, 8B AbsoluteTime）。
inline constexpr std::size_t kFbCursorVblTimeOffset = 64;
inline constexpr std::size_t kFbCursorVblDeltaOffset = 72;

// IOPixelInformation is at least 172 bytes.
inline constexpr uint32_t kFbPixelInformationMinBytes = 172;

// IOFBDisplayModeDescription is 204 bytes (0xcc): 36-byte
// IODisplayModeInformation followed by 168-byte IOTimingInformation.
// CoreDisplay IOFBCreateDisplayModeInformation rejects shorter replies with
// kIOReturnUnderrun (0xe00002e7) and drops the display mode.
inline constexpr uint32_t kFbDisplayModeInformationBytes = 204;

// AppleGPUWrangler external methods.
inline constexpr uint32_t kGpuWranglerSetVersion = 0xa0000001;
inline constexpr uint32_t kGpuWranglerCards = 0xa0000002;
inline constexpr uint32_t kGpuWranglerWaitForPublish = 0xa0000004;
inline constexpr uint32_t kGpuWranglerCardRecordSize = 568;
inline constexpr uint32_t kGpuWranglerCardCount = 16;
inline constexpr uint32_t kGpuWranglerFirstRecordOffset = 60;
// GPUWrangler 卡记录中加速器服务 IORegistryEntryID 的偏移（CoreDisplay
// 通过 kIORegistryEntryIDMatching 读取该值并打开 RgfxAccelerator）。
inline constexpr uint32_t kGpuWranglerAccelRegistryIdOffset = 0x220;
inline constexpr uint32_t kGpuWranglerFlagsIntegrated = 0x10;
inline constexpr uint32_t kGpuWranglerCardsBytes =
    kGpuWranglerFirstRecordOffset + kGpuWranglerCardRecordSize * kGpuWranglerCardCount;  // 0x23bc
static_assert(kGpuWranglerCardsBytes == 0x23bc, "AppleGPUWrangler card table is 0x23bc bytes");

// 根据目标分辨率与刷新率计算 CVT 像素时钟（Hz）；默认 1440x900@60Hz 对应 106.5 MHz。
// 使用 64 位中间量避免尺寸相加与乘法回绕，超过 uint32_t 表示范围时饱和到 UINT32_MAX。
inline constexpr uint32_t intel_pixel_clock_for_refresh(uint32_t width, uint32_t height, uint32_t refresh_hz) {
  const uint64_t hz = refresh_hz ? static_cast<uint64_t>(refresh_hz)
                                 : static_cast<uint64_t>(kIntelDisplayRefreshHz);
  if (width == kIntelDisplayWidth && height == kIntelDisplayHeight && hz == kIntelDisplayRefreshHz)
    return kIntelDisplayPixelClockHz;
  const uint64_t clock = (static_cast<uint64_t>(width) + 464ull) *
                         (static_cast<uint64_t>(height) + 34ull) * hz;
  constexpr uint64_t kMax = std::numeric_limits<uint32_t>::max();
  return clock > kMax ? static_cast<uint32_t>(kMax) : static_cast<uint32_t>(clock);
}

// Builds the 128-byte EDID 1.4 block of the built-in display: Display P3
// primaries, one CVT detailed timing, the display name and a correct checksum.
// A zero pixel_clock_hz selects the 60 Hz clock for width x height.  Returns an
// empty vector when the mode cannot be represented by the detailed-timing
// 12-bit active fields or the 16-bit 10 kHz pixel-clock field.
std::vector<uint8_t> make_intel_edid(uint32_t width = kIntelDisplayWidth,
                                     uint32_t height = kIntelDisplayHeight,
                                     uint32_t pixel_clock_hz = 0);

// ---------------------------------------------------------------------------
// IOFramebuffer prototype.
// ---------------------------------------------------------------------------

// Allocation seam.  In the kernel adapter `alloc` calls vm::map_anon and `free`
// vm::deallocate; the returned address is directly dereferenceable in Cider's
// host process (guest memory is mapped into it), so the ABI code uses plain
// integer addresses like IOFramebuffer's own kernel object does.  The unit test
// installs a calloc/free allocator and reaches the bytes through the address.
using FbAllocFn = int32_t (*)(void* ctx, uint64_t bytes, uint64_t* addr);
using FbFreeFn = void (*)(void* ctx, uint64_t addr, uint64_t bytes);
// Optional host-side view of an allocation. When absent, the allocated address
// itself is directly dereferenceable (native/unit-test allocator). A translated
// backend installs this so guest VAs are never cast to host pointers.
using FbViewFn = uint8_t* (*)(void* ctx, uint64_t addr, uint64_t bytes);
// Optional lifetime check for an already allocated guest address.
using FbValidFn = bool (*)(void* ctx, uint64_t addr, uint64_t bytes);

struct FbMemory {
  void* ctx = nullptr;
  FbAllocFn alloc = nullptr;
  FbFreeFn free = nullptr;
  FbViewFn view = nullptr;
  FbValidFn valid = nullptr;
};

// A zeroed default allocator (posix_memalign/free) for unit tests.
int32_t fb_default_alloc(void* ctx, uint64_t bytes, uint64_t* addr);
void fb_default_free(void* ctx, uint64_t addr, uint64_t bytes);

// IOGraphicsTypes.h 中的 IOGBounds 和 IOFramebufferShared.h 的共享头布局。
struct FbBounds {
  int16_t min_x, max_x, min_y, max_y;
};
static_assert(sizeof(FbBounds) == 8);
inline constexpr std::size_t kFbCursorSaveRectOffset = 12;

// IOFramebuffer attribute selectors (IOGraphicsTypes.h): WindowServer 的显示接管状态与硬件光标能力。
inline constexpr uint32_t kFbWindowServerActiveAttribute = 0x77737276u;  // 'wsrv'
inline constexpr uint32_t kFbHardwareCursorAttribute = 0x68637273u;      // 'hcrs'

struct FbState {
  FbBounds virtual_bounds{};
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t refresh_hz = kIntelDisplayRefreshHz;
  // Guest-visible addresses (native host identity only when memory.view is null).
  uint64_t vram_addr = 0;
  uint64_t vram_bytes = 0;
  uint64_t cursor_addr = 0;
  uint64_t cursor_bytes = 0;
  // Host-only views used by scanout and shared cursor-header updates. Never
  // returned to the guest and never derived by casting a guest VA.
  uint8_t* vram_view = nullptr;
  uint8_t* cursor_view = nullptr;
  uint32_t cursor_version = 0;
  uint32_t cursor_width = 0;
  uint32_t cursor_height = 0;
  uint32_t window_server_active = 0;
  bool watched = false;
  FbMemory memory{nullptr, fb_default_alloc, fb_default_free};
  uint32_t vram_maps = 0;
  uint32_t cursor_maps = 0;
};

// Result of one external method.
struct FbReply {
  int32_t ret = kIOReturnSuccess;
  std::vector<uint8_t> bytes;
  std::vector<uint64_t> scalars;
};

// Fills width/height and allocates the VRAM (zeroed, 4 KiB-rounded).
// Rejects zero dimensions, dimensions above 8192, and multiplication overflow.
int32_t fb_ensure(FbState& fb, uint32_t width, uint32_t height);

// Releases the VRAM and cursor memory through fb.memory.free.
void fb_release(FbState& fb);

// Computes the 4 KiB-rounded cursor allocation for the largest cursor size.
// Returns 0 and sets *ok=false for a size over 256 or arithmetic overflow.
uint64_t fb_cursor_bytes(uint32_t max_width, uint32_t max_height, bool* ok);
// Computes the 4 KiB-rounded VRAM allocation.  Returns 0 and sets *ok=false for
// zero/oversized dimensions or arithmetic overflow.
uint64_t fb_vram_bytes(uint32_t width, uint32_t height, bool* ok);

// IOFramebuffer 外部方法，已支持 0、1、2、5、6、7、8 和 9。
// `inband_cap` / `scalar_cap` are the number of bytes / scalars the caller
// provided.  Short output buffers are rejected with kIOReturnBadArgument, never
// silently truncated.  Selectors outside the implemented set, including 17/18,
// return kIOReturnUnsupported (an unverified selector is never a blanket success).
int32_t fb_method(FbState& fb, uint32_t selector, const std::vector<uint64_t>& scalars,
                  const std::vector<uint8_t>& inband, uint32_t inband_cap, uint32_t scalar_cap,
                  FbReply& reply);

// io_connect_map_memory_into_task(2863): 100 -> cursor, 110 or 0 -> VRAM.
// Other memory types are rejected as kIOReturnUnsupported.  Cursor before a
// successful create is kIOReturnNoMemory.  Both mappings are idempotent.
int32_t fb_map_memory(FbState& fb, uint32_t memory_type, uint64_t* addr, uint64_t* size);

// The scanout picture: BGRX rows at width*4 bytes each (X is ignored/opaque).
// False while the VRAM is not allocated.
struct FbPicture {
  const uint8_t* pixels = nullptr;
  uint32_t width = 0;
  uint32_t height = 0;
  uint64_t bytes_per_row = 0;
  bool rgba16f = false;
};
bool fb_lock(FbState& fb, FbPicture* out);

// The 32x32 BGRX test frame is exactly one 4 KiB page: 32 * 32 * 4 = 4096.
inline constexpr uint32_t kFbSmallTestWidth = 32;
inline constexpr uint32_t kFbSmallTestHeight = 32;

// ---------------------------------------------------------------------------
// AppleGPUWrangler prototype.
// ---------------------------------------------------------------------------

struct GpuWranglerState {
  bool published = true;
  // The PCI device's registry ID (IOPCIDevice under PCI0), never a port name.
  uint64_t card_registry_id = 0;
  // The frame buffer's registry ID (IONDRVFramebuffer).
  uint64_t fb_registry_id = 0;
  // The accelerator service's registry ID (RgfxAccelerator / IOAccelerator).
  uint64_t accel_registry_id = 0;
  uint32_t card_record_id = 0x100;
  uint32_t card_flags = kGpuWranglerFlagsIntegrated;
  uint32_t fb_count = 1;
};

// Output size an external method needs, 0 for a method with scalar/no output.
uint32_t gpu_wrangler_output_size(uint32_t selector);

// AppleGPUWrangler external method:
//   0xa0000001 (u32 version): echoes the version.
//   0xa0000002: the 0x23bc-byte card table (count, then 16 x 568-byte records).
//   0xa0000004 (u64 deadline): success once the cards are published, otherwise
//                              kIOReturnTimeout.
// Anything else is kIOReturnUnsupported.
int32_t gpu_wrangler_method(const GpuWranglerState& state, uint32_t selector,
                            const std::vector<uint8_t>& inband, uint32_t inband_cap,
                            uint32_t scalar_cap, FbReply& reply);

}  // namespace cider::devices::display
