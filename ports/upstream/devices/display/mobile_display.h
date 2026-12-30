// SPDX-License-Identifier: GPL-3.0-or-later
//
// ARM IOMobileFramebufferShim display submission core.
//
// This is the independent mobile half of the translated display adapter. It
// owns no kernel header, no host pointer cast and no guest-address translation:
// guest bytes enter/leave only through the active GuestMemoryProvider and a
// surface source presents host-owned pixel bytes, never a guest VA.
//
// Issued-selector audit (macOS 27 boot log, WindowServer pid 64):
//   verified by replies/log or kernel ABI+tests:
//     4 SwapBegin, 5 SwapEnd, 6 SwapWait, 8 GetDisplaySize, 12 RequestPowerChange,
//     18 IsMainDisplay, 25 GetPowerState, 28 GetDotPitch, 29 GetDisplayArea,
//     55 IOMobileFramebufferSetMatrix(9, m), 72/73/74 frame info (type 3)
//   observed on the same connection but without a verified protocol meaning:
//     15, 22, 33, 57, 83, 88, and 72 with scalar[2] 9/1, 2867 types 7/9/1.
// Those are refused with kIOReturnUnsupported (never a fabricated zero reply).
// Selectors 0/1 observed in the same boot log belong to IOHIDSystem, AppleSMC
// and HID clients, not IOMobileFramebufferShim; they are refused here too.
//
// A SwapEnd state names IOSurface ids. Resolving those ids belongs to a
// translated IOSurface owner, which kernel/iosurface.cpp deliberately refuses
// while a translated Guest provider is active. MobileSurfaceSource is that
// interface. Until a real owner is supplied, SwapEnd fails explicitly rather
// than claiming the picture was shown.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <vector>

#include "api/guest_memory_provider.h"
#include "api/host_shared_buffer.h"

namespace cider::devices::display::mobile {

inline constexpr int32_t kIOReturnSuccess = 0;
inline constexpr int32_t kIOReturnNoMemory = static_cast<int32_t>(0xe00002bd);
inline constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xe00002c2);
inline constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xe00002c7);
inline constexpr int32_t kIOReturnNotReady = static_cast<int32_t>(0xe00002d8);
inline constexpr int32_t kIOReturnTimeout = static_cast<int32_t>(0xe00002d6);
inline constexpr int32_t kIOReturnNoSpace = static_cast<int32_t>(0xe00002db);

// Verified IOMobileFramebufferShim external-method selectors.
inline constexpr uint32_t kSelSwapBegin = 4;
inline constexpr uint32_t kSelSwapEnd = 5;
inline constexpr uint32_t kSelSwapWait = 6;
inline constexpr uint32_t kSelGetDisplaySize = 8;
inline constexpr uint32_t kSelRequestPowerChange = 12;
inline constexpr uint32_t kSelIsMainDisplay = 18;
inline constexpr uint32_t kSelGetPowerState = 25;
inline constexpr uint32_t kSelGetDotPitch = 28;
inline constexpr uint32_t kSelGetDisplayArea = 29;
inline constexpr uint32_t kSelSetMatrix = 55;
inline constexpr uint32_t kSelFrameInfoEnable = 72;
inline constexpr uint32_t kSelFrameInfoWanted = 73;
inline constexpr uint32_t kSelFrameInfoName = 74;

// Frame-info queue (IODataQueueMemory): u32 size, u32 head, u32 tail, entries
// {u32 entry_size, words...}, then a 28-byte appendix.
inline constexpr uint32_t kFrameInfoType = 3;
inline constexpr uint64_t kFrameInfoQueueBytes = 0x4000;  // == HostOwnedSharedBuffer::kAlignment
inline constexpr uint32_t kFrameInfoQueueSize = 0x4000 - 12 - 28;
inline constexpr uint32_t kFrameInfoCount = 2;
inline constexpr uint64_t kFramePresentation = 1u << 0;
inline constexpr uint64_t kFrameRequested = 1u << 1;

inline constexpr size_t kMaxScalars = 128;
inline constexpr uint64_t kMaxInband = 64ull << 20;

struct MobileConfig {
  uint32_t width = 1440;
  uint32_t height = 900;
  uint32_t ppi = 227;
  uint32_t refresh_hz = 60;
  uint64_t clock_frequency = 24000000;  // commpage::kFrequency on arm64
  bool mac = true;
  bool panel_on = true;
};

struct MobileRect {
  int32_t x = 0, y = 0, width = 0, height = 0;
};

// Host-owned view of one surface's pixels. `pixels` must point into a
// HostOwnedSharedBuffer host_bytes() span or an equally stable host-owned
// mapped view; it is never a translated guest address. The source promises the
// view stays valid until release(id) is called by this module.
struct MobilePicture {
  const uint8_t* pixels = nullptr;
  uint32_t width = 0, height = 0;
  uint64_t bytes_per_row = 0;
  uint32_t pixel_format = 0;
  uint16_t bytes_per_element = 0;
  uint32_t plane_count = 0;
  uint64_t offset = 0;
  uint8_t element_width = 1, element_height = 1;
  uint64_t pixel_bytes = 0;
  bool rgba16f = false;
};

bool valid_picture_layout(const MobilePicture& p);

// The sink serializes updates. The publisher consumes the RGBA bytes
// synchronously. Position and visibility are independent of the bitmap.
class CursorImage {
 public:
  bool update(const MobilePicture& picture, void (*publish)(uint32_t, uint32_t, const uint8_t*));
  void invalidate() { width_ = 0; }

 private:
  std::vector<uint8_t> pixels_;
  uint32_t width_ = 0, height_ = 0;
  bool bgra_ = false;
};

struct MobileEvent {
  uint32_t port = 0;
  uint64_t value = 0;
};

struct MobileLayer {
  uint32_t surface = 0;
  MobileRect src{}, dst{};
};

struct MobileSwap {
  uint32_t id = 0;
  uint64_t requested = 0;
  uint32_t active_mask = 0;
  bool cursor_only = false;
  uint32_t layer_ids[4] = {};       // ids[1..4] in the guest state
  uint32_t cursor_surface = 0;      // ids[2] (layer 1 on mac)
  MobileRect cursor_dst{};
  std::vector<MobileLayer> layers;  // bottom first, rects when the state carries them
  std::vector<MobileEvent> waits, signals;
};

// Supplies pixels for a surface id. It owns the translated IOSurface state.
// hold() returns a host-owned picture and pins it until release(id).
class MobileSurfaceSource {
 public:
  virtual ~MobileSurfaceSource() = default;
  virtual bool hold(uint32_t id, MobilePicture& out) = 0;
  virtual void release(uint32_t id) = 0;
};

// The host display/cursor/event sink. All methods return false when the action
// could not be performed, so this module never reports a presented swap that no
// real display accepted. Pixel buffers stay valid until the next present(),
// cursor(), blank() or reset() call.
class MobileSink {
 public:
  virtual ~MobileSink() = default;
  virtual bool power(bool on) = 0;
  virtual bool blank() = 0;
  virtual void color_matrix(const float m[9]) = 0;
  // Wait before consuming any layer. Release only after the entire swap
  // succeeds, including swaps that leave the front unchanged.
  virtual bool wait_events(const MobileSwap& swap) = 0;
  virtual void signal_events(const MobileSwap& swap) = 0;
  // surface is the id of the picture that becomes the front (the layer the
  // guest named, not necessarily the first nonzero id in swap.layer_ids).
  virtual bool present(const MobileSwap& swap, uint32_t surface,
                       const MobilePicture& picture) = 0;
  // picture is null when the cursor is hidden; surface is 0 then as well.
  virtual bool cursor(const MobileSwap& swap, uint32_t surface, const MobileRect& dst,
                      const MobilePicture* picture) = 0;
  // Wake the guest notification port after the frame-info queue went 0 -> 1.
  virtual void notify_port(uint32_t port) = 0;
  // Guest mach ticks (commpage::kFrequency units) for the opt-in frame-info beat.
  virtual uint64_t now_ticks() const { return 0; }
};

struct MobileCall {
  uint32_t id = 2865;  // 2863, 2865, 2866, 2818/2867
  const uint8_t* data = nullptr;
  size_t data_size = 0;
  uint32_t nports = 0;
  const uint32_t* ports = nullptr;
};

struct MobileReply {
  int32_t ret = kIOReturnSuccess;
  bool handled = true;  // false: not a mobile request, caller should fall through
  bool map_result = false;  // 2863: map_address/map_size are the payload
  uint64_t map_address = 0;
  uint64_t map_size = 0;
  bool use_ool = false;  // 2865 OOL output copied, inband is empty
  uint64_t ool_written = 0;
  std::vector<uint8_t> inband;
  std::vector<uint64_t> scalars;
};

class MobileDisplay {
 public:
  explicit MobileDisplay(const MobileConfig& config = {});
  ~MobileDisplay();
  MobileDisplay(const MobileDisplay&) = delete;
  MobileDisplay& operator=(const MobileDisplay&) = delete;

  void configure(const MobileConfig& config);
  const MobileConfig& config() const { return config_; }

  // Handles one IOMobileFramebufferShim request. `provider`/`mapper` are needed
  // only for 2863 memory type 3 (the frame-info queue).
  bool handle(const MobileCall& call, cider::api::GuestMemoryProvider* provider,
              cider::api::GuestHostSharedMappingProvider* mapper, MobileSink* sink,
              MobileSurfaceSource* source, MobileReply& out);

  // Releases this process's front reference and forgets the queue host owner.
  // A guest mapping of the queue belongs to the Guest ledger until its explicit
  // release or guest teardown; no provider pointer is retained here for that.
  void reset(MobileSurfaceSource* source, MobileSink* sink);

 private:
  bool method(const MobileCall& call, MobileSink* sink, MobileSurfaceSource* source,
              MobileReply& out);
  bool map_memory(const MobileCall& call, cider::api::GuestMemoryProvider* provider,
                  cider::api::GuestHostSharedMappingProvider* mapper, MobileReply& out);
  bool set_notification(const MobileCall& call, MobileReply& out);
  bool swap_end(const MobileSwap& swap, MobileSink* sink, MobileSurfaceSource* source,
                MobileReply& out);
  void queue_put(const MobileSwap& swap, uint64_t requested, uint64_t now);
  void drop_front(MobileSurfaceSource* source);
  void queue_reset();

  MobileConfig config_;
  uint32_t next_swap_id_ = 0;
  // Cursor-only swaps share the desktop's ID sequence. A waiter can lag
  // arbitrarily far behind them; keep successful runs, not the last N IDs.
  struct CompletedRun { uint32_t first, last; };
  std::vector<CompletedRun> completed_;
  void complete(uint32_t id);
  bool completed(uint32_t id) const;
  uint32_t front_surface_ = 0;
  bool front_held_ = false;
  std::unique_ptr<cider::api::HostOwnedSharedBuffer> queue_;
  uint64_t queue_guest_addr_ = 0;
  uint64_t queue_size_ = 0;
  uint32_t queue_notify_port_ = 0;
  uint32_t queue_mask_ = 0;
  bool queue_on_ = false;
  uint64_t queue_told_ = 0;
};

// True only for selectors that appear in the ARM boot evidence but whose
// semantics are not established. Exposed for the focused selector audit test.
bool observed_unverified_selector(uint32_t selector);

}  // namespace cider::devices::display::mobile
