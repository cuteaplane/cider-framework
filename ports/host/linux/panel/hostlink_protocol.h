// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 Linux panel protocol.
//
// This is the shared client side of kernel/hostlink.h (IDFB/IDPW/IDSR
// server->client, IDKY/IDPT/IDCR client->server).  Both the headless verifier
// (`panel`) and the Wayland window (`cider-panel-wayland`) use it, so the byte
// layout and the input state machine have exactly one implementation.
//
// All integers on the link are little-endian.  The decoder accepts arbitrary
// read boundaries: a header may arrive one byte at a time and a frame payload
// may be split anywhere.

#pragma once

#include <array>
#include <bit>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cider::panel {

// ---------------------------------------------------------------------------
// Wire constants (the u32 value of the little-endian magic bytes in the stream)
// ---------------------------------------------------------------------------

inline constexpr uint32_t kMagicFrame = 0x42464449u;         // 'IDFB'
inline constexpr uint32_t kMagicPower = 0x57504449u;         // 'IDPW'
inline constexpr uint32_t kMagicSensorRate = 0x52534449u;    // 'IDSR'
inline constexpr uint32_t kMagicKey = 0x594b4449u;           // 'IDKY'
inline constexpr uint32_t kMagicPointer = 0x54504449u;       // 'IDPT'
inline constexpr uint32_t kMagicWheel = 0x52434449u;         // 'IDCR'

// Server->client cursor messages.  Phase 2 never sends IDCU, so a conforming
// server never sends these; the decoder reports them as unsupported if they do.
inline constexpr uint32_t kMagicCursorImage = 0x42434449u;    // 'IDCB'
inline constexpr uint32_t kMagicCursorPosition = 0x50434449u; // 'IDCP'
inline constexpr uint32_t kMagicCursorOptIn = 0x55434449u;    // 'IDCU'

// Unix-socket shared-memory zero-copy extension ('IDHS' -> 'IDSM' + SCM_RIGHTS fd + 'IDSF').
inline constexpr uint32_t kMagicShmOptIn = 0x53484449u;       // 'IDHS'
inline constexpr uint32_t kMagicShmInit = 0x4d534449u;        // 'IDSM'
inline constexpr uint32_t kMagicShmFrame = 0x46534449u;       // 'IDSF'

// 画面过滤协商（'IDNP'）：word1=1 表示不接收 GPU host 直出的画面；word1=0 表示接收全部帧。
inline constexpr uint32_t kMagicNoPicturesOptIn = 0x504e4449u; // 'IDNP'

inline constexpr uint16_t kHidPageGenericDesktop = 0x01;
inline constexpr uint16_t kHidPageKeyboard = 0x07;
inline constexpr uint16_t kHidPageConsumer = 0x0C;

// Every client->server input record is 20 bytes (five little-endian u32s).
inline constexpr size_t kInputRecordBytes = 20;
inline constexpr size_t kWireHeaderBytes = 16;

// ---------------------------------------------------------------------------
// Little-endian scalar helpers (portable, independent of host byte order)
// ---------------------------------------------------------------------------

inline uint32_t load_le32(const uint8_t* p) noexcept {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t value) noexcept {
  p[0] = static_cast<uint8_t>(value);
  p[1] = static_cast<uint8_t>(value >> 8);
  p[2] = static_cast<uint8_t>(value >> 16);
  p[3] = static_cast<uint8_t>(value >> 24);
}

inline float load_le_f32(const uint8_t* p) noexcept {
  return std::bit_cast<float>(load_le32(p));
}

inline void store_le_f32(uint8_t* p, float value) noexcept {
  store_le32(p, std::bit_cast<uint32_t>(value));
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

// The first version's frame limit (P2-2: 4096 x 2160).
struct FrameLimits {
  uint32_t max_width = 4096;
  uint32_t max_height = 2160;
};

struct FrameHeader {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t sequence = 0;
};

struct PowerMessage {
  bool on = true;
  uint32_t refresh_hz = 0;
  uint32_t brightness_slider_plus1 = 0;  // 0: unavailable, else 1..65537
};

struct SensorRateMessage {
  uint32_t sensor = 0;       // 1 accelerometer ... 5 orientation
  uint32_t interval_us = 0;  // 0: sensor off
};

struct ShmInitMessage {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t stride = 0;
  uint32_t slots = 0;
};

struct ShmFrameMessage {
  uint32_t slot = 0;
  uint32_t sequence = 0;
  uint32_t dirty_x = 0;
  uint32_t dirty_y = 0;
  uint32_t dirty_w = 0;
  uint32_t dirty_h = 0;
};

// A frame format.  Phase 2 sends only CPU pixels; the DMA-BUF value and the
// extension slot are reserved now so the Phase 3 importer can be added without
// changing the producer interface.
enum class FrameFormat : uint32_t {
  kRgba8888 = 1,    // CPU: R,G,B,A byte order; row stride may contain padding
  kXrgb8888 = 2,    // CPU: little-endian B,G,R,X byte order
  kDmaBuf = 0x100u, // Phase 3: DmaBufExtension below describes the planes
};

struct DmaBufPlane {
  int fd = -1;
  uint32_t offset = 0;
  uint32_t stride = 0;
  uint64_t modifier = 0;
};

// Optional Phase 3 extension: up to four DMA-BUF planes, their ownership and
// fences.  Phase 2 callers leave FrameDescriptor::dmabuf null and use pixels.
struct DmaBufExtension {
  uint32_t fourcc = 0;
  uint64_t modifier = 0;
  uint32_t plane_count = 0;
  std::array<DmaBufPlane, 4> planes{};
  int acquire_fence_fd = -1;
  int release_fence_fd = -1;
};

using FrameReleaseFn = void (*)(void* user_data, uint64_t token);

// A complete picture or, in Phase 3, a device-memory description.  The owner
// invokes `release` exactly once when it is done with the frame.  For CPU
// frames, `pixels` points at `stride * height` readable bytes.
struct FrameDescriptor {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t stride = 0;  // bytes per row
  FrameFormat format = FrameFormat::kRgba8888;
  uint32_t sequence = 0;
  uint64_t timestamp_ns = 0;  // CLOCK_MONOTONIC when the frame was completed
  const uint8_t* pixels = nullptr;
  size_t pixel_bytes = 0;
  FrameReleaseFn release = nullptr;
  void* release_user = nullptr;
  uint64_t release_token = 0;
  const DmaBufExtension* dmabuf = nullptr;  // null in Phase 2

  bool is_cpu() const noexcept {
    return format == FrameFormat::kRgba8888 || format == FrameFormat::kXrgb8888;
  }
  bool has_dmabuf() const noexcept { return dmabuf != nullptr; }
};

void release_frame(const FrameDescriptor& frame) noexcept;
bool validate_frame_descriptor(const FrameDescriptor& frame, std::string* error = nullptr);

// A pure CPU verifier / converter helper: copies RGBA8888 with an optional
// source row stride (row padding) into little-endian XRGB8888 at an optional
// destination stride.  X is written as 0xFF (opaque; Wayland ignores it).
bool convert_frame_to_xrgb(const FrameDescriptor& frame, uint8_t* dst, size_t dst_size,
                           uint32_t dst_stride) noexcept;

// ---------------------------------------------------------------------------
// Streaming decoder
// ---------------------------------------------------------------------------

enum class DecodeError : uint32_t {
  kNone = 0,
  kUnsupportedMagic,  // a record this client did not ask for (e.g. IDCB/IDCP)
  kZeroDimension,     // IDFB with width == 0 or height == 0
  kIntegerOverflow,   // width * height * 4 does not fit in size_t/uint64
  kOverLimit,         // IDFB above FrameLimits
  kAlreadyFailed,     // feed() after an error without reset()
};

const char* decode_error_name(DecodeError error) noexcept;

// Push-style decoder.  `on_frame` receives a descriptor whose `pixels` is valid
// only for the duration of the callback; a consumer that keeps the picture must
// copy it.  Control messages are consumed whole before the next header is
// parsed, so a payload byte sequence that looks like IDPW/IDSR cannot shift the
// stream.
class FrameDecoder {
 public:
  struct Sink {
    virtual ~Sink() = default;
    virtual void on_frame(const FrameDescriptor& frame) = 0;
    virtual void on_power(const PowerMessage& power) { (void)power; }
    virtual void on_sensor_rate(const SensorRateMessage& rate) { (void)rate; }
    virtual void on_shm_init(const ShmInitMessage& init) { (void)init; }
    virtual void on_shm_frame(const ShmFrameMessage& frame) { (void)frame; }
  };

  explicit FrameDecoder(FrameLimits limits = {});
  FrameDecoder(const FrameDecoder&) = delete;
  FrameDecoder& operator=(const FrameDecoder&) = delete;

  // Feeds bytes.  Returns kNone normally, or the first protocol error.  Once
  // failed() is true, reset() must be called before feeding more data.
  DecodeError feed(const uint8_t* data, size_t size, Sink& sink);
  DecodeError feed(std::span<const uint8_t> data, Sink& sink) {
    return feed(data.data(), data.size(), sink);
  }

  // Drop any partial header/payload (a disconnect) and clear sequence history.
  void reset() noexcept;

  bool failed() const noexcept { return error_ != DecodeError::kNone; }
  DecodeError error() const noexcept { return error_; }
  bool has_last_sequence() const noexcept { return has_last_sequence_; }
  uint32_t last_sequence() const noexcept { return last_sequence_; }
  const FrameLimits& limits() const noexcept { return limits_; }

 private:
  enum class State { kHeader, kPayload };

  DecodeError fail(DecodeError error) noexcept;

  FrameLimits limits_;
  State state_ = State::kHeader;
  DecodeError error_ = DecodeError::kNone;
  std::array<uint8_t, kWireHeaderBytes> header_{};
  size_t header_fill_ = 0;
  std::vector<uint8_t> payload_;
  size_t payload_fill_ = 0;
  uint32_t frame_width_ = 0;
  uint32_t frame_height_ = 0;
  uint32_t frame_sequence_ = 0;
  size_t frame_bytes_ = 0;
  bool has_last_sequence_ = false;
  uint32_t last_sequence_ = 0;
};

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

struct HidUsage {
  uint16_t page = 0;
  uint16_t usage = 0;

  constexpr uint32_t packed() const noexcept {
    return (static_cast<uint32_t>(page) << 16) | usage;
  }
  auto operator<=>(const HidUsage&) const = default;
};

std::optional<HidUsage> evdev_key_to_hid(int evdev_code) noexcept;
std::optional<uint32_t> evdev_button_to_mask(int evdev_button_code) noexcept;
bool is_modifier_usage(HidUsage usage) noexcept;

enum class Modifier : uint8_t { kShift, kLock, kControl, kAlt, kSuper };
enum class WaylandAxis : uint32_t { kVertical = 0, kHorizontal = 1 };

struct WheelValues {
  float dy = 0.0f;
  float dx = 0.0f;
};

// Wayland's wl_pointer.axis values are positive down/right.  IDCR's dy is
// positive up and dx positive left (the guest's HID scroll convention), so both
// axes invert.  A logical wheel detent (10.0 in wl_fixed units) is one unit.
WheelValues wheel_from_wayland_axis(WaylandAxis axis, double value) noexcept;

// Collects the scroll events of one wl_pointer.frame before they become IDCR
// records.  wl_pointer sends a continuous axis event plus axis_discrete
// (version 5-7) or axis_value120 (version 8+); axis_value120 is preferred when
// both are present because it carries the exact detent fraction.  Since
// version 9, axis_relative_direction reports whether the host's natural
// scrolling setting flipped the axis away from the device's own direction;
// take() removes that flip so the guest's own natural-scrolling setting is the
// one that applies, matching the direct GPU window path.
class PointerAxisAccumulator {
 public:
  // Continuous wl_fixed value: 10.0 units per wheel detent, positive down/right.
  void add_axis(WaylandAxis axis, double wayland_value) noexcept;
  // axis_value120: 120 units per wheel detent, positive down/right.
  void add_value120(WaylandAxis axis, int32_t value120) noexcept;
  // axis_discrete: whole wheel detents, positive down/right.
  void add_discrete(WaylandAxis axis, int32_t detents) noexcept;
  void set_relative_direction(WaylandAxis axis, bool inverted) noexcept;
  // Returns the accumulated delta in Wayland continuous units (positive
  // down/right, device direction) and clears this axis.  False when there was
  // no nonzero axis event in the frame.
  bool take(WaylandAxis axis, double* wayland_units) noexcept;
  void clear() noexcept;

 private:
  struct AxisState {
    double continuous = 0.0;
    double value120 = 0.0;
    double discrete = 0.0;
    bool has_continuous = false;
    bool has_value120 = false;
    bool has_discrete = false;
    bool inverted = false;
  };
  AxisState axes_[2]{};
};

// Encodes one 20-byte record.  These are exposed so the unit test can compare
// every byte; the InputEncoder uses the same functions.
std::array<uint8_t, kInputRecordBytes> encode_key_record(HidUsage usage, bool down) noexcept;
std::array<uint8_t, kInputRecordBytes> encode_pointer_record(uint32_t buttons, bool absolute,
                                                            float x, float y) noexcept;
std::array<uint8_t, kInputRecordBytes> encode_wheel_record(float dy, float dx) noexcept;

// Maps a client-area point (surface pixels) to panel coordinates in [0, 1],
// removing the letterbox black bars.  False when either side has no size.
bool surface_to_panel_normalized(uint32_t panel_width, uint32_t panel_height,
                                 uint32_t surface_width, uint32_t surface_height,
                                 double surface_x, double surface_y, float* out_x,
                                 float* out_y) noexcept;

// The aspect-preserving content rectangle inside a surface (the rest is black).
struct ContentRect {
  int x = 0;
  int y = 0;
  int width = 0;
  int height = 0;
};

ContentRect letterbox_rect(uint32_t content_width, uint32_t content_height,
                           uint32_t surface_width, uint32_t surface_height) noexcept;

// Renders an RGBA frame into an XRGB8888 surface: nearest-neighbour scaling to
// the aspect-preserving content rectangle, black bars elsewhere.  This is used
// by the Wayland client and by the headless verifier's scaling check.
bool render_rgba_letterbox_xrgb(const uint8_t* src, uint32_t src_width, uint32_t src_height,
                                uint32_t src_stride, uint8_t* dst, size_t dst_size,
                                uint32_t dst_width, uint32_t dst_height,
                                uint32_t dst_stride) noexcept;

// Renders a little-endian XRGB8888 source (such as a shared memfd slot) into an
// XRGB8888 surface with aspect-preserving letterboxing and black bars.
bool render_xrgb_letterbox_xrgb(const uint8_t* src, uint32_t src_width, uint32_t src_height,
                                uint32_t src_stride, uint8_t* dst, size_t dst_size,
                                uint32_t dst_width, uint32_t dst_height,
                                uint32_t dst_stride) noexcept;

// Encodes the 20-byte 'IDHS' client->server shared-memory opt-in record.
std::array<uint8_t, kInputRecordBytes> encode_shm_opt_in(bool enable) noexcept;

// 编码 20 字节 'IDNP' 客户端->服务端画面过滤协商记录（word1=1 过滤 host 直出帧）。
std::array<uint8_t, kInputRecordBytes> encode_no_pictures_opt_in(bool exclude_host_shown) noexcept;

// Client-side input state machine.  It owns the XKB modifier state, de-dupes
// repeated presses/releases, and releases every held key/button when focus is
// lost (the anti-stuck-key requirement).
class InputEncoder {
 public:
  using RecordSink = std::function<void(const uint8_t* record, size_t size)>;

  explicit InputEncoder(RecordSink sink);
  ~InputEncoder();

  InputEncoder(const InputEncoder&) = delete;
  InputEncoder& operator=(const InputEncoder&) = delete;
  InputEncoder(InputEncoder&&) noexcept;
  InputEncoder& operator=(InputEncoder&&) noexcept;

  // XKB setup.  Wayland calls load_keymap_from_fd with the compositor's
  // keymap; the headless unit test and a missing keymap event use the default
  // evdev/pc105/us keymap.
  bool load_default_keymap();
  bool load_keymap_from_string(std::string_view keymap);
  bool load_keymap_from_fd(int fd, size_t size);

  void set_focus(bool focused);
  bool focused() const noexcept;

  void set_panel_size(uint32_t width, uint32_t height);
  void set_surface_size(uint32_t width, uint32_t height);
  uint32_t panel_width() const noexcept;
  uint32_t panel_height() const noexcept;
  uint32_t surface_width() const noexcept;
  uint32_t surface_height() const noexcept;

  void pointer_enter(double surface_x, double surface_y);
  // Pointer focus was lost (wl_pointer.leave, pointer capability removal):
  // release any held pointer buttons so the guest cannot keep them stuck.
  void pointer_leave();
  void pointer_motion(double surface_x, double surface_y);
  void pointer_button_event(int evdev_button_code, bool pressed);
  void pointer_axis_event(WaylandAxis axis, double wayland_value);
  // Emits one IDCR record for all scroll axes collected in a Wayland pointer
  // frame (vertical/horizontal in Wayland continuous units, positive down/right
  // in the device's direction).  A diagonal gesture becomes one record.
  void pointer_axis_frame(double vertical_wayland, double horizontal_wayland);

  void key_event(int evdev_key_code, bool pressed);

  // Wayland's wl_keyboard.modifiers event supplies XKB modifier masks directly
  // (depressed/latched/locked/group).  Key events already update the state;
  // this keeps it correct when a compositor sends a modifier change without a
  // matching key event (for example after focus enters).
  void set_xkb_modifiers(uint32_t depressed, uint32_t latched, uint32_t locked, uint32_t group);

  // Drops held keys/buttons and resets the XKB state without emitting records.
  // Used when the panel socket disconnects: the peer's hostlink releases the
  // source on EOF, so a reconnected connection starts from a neutral state
  // instead of re-asserting a stale button on the next motion.  Focus and the
  // last pointer position are kept.
  void reset_held_state();

  uint32_t buttons() const noexcept;
  size_t pressed_key_count() const noexcept;
  bool key_pressed(HidUsage usage) const noexcept;
  bool modifier_active(Modifier modifier) const noexcept;
  uint32_t xkb_effective_mods() const noexcept;
  std::pair<float, float> pointer_normalized() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace cider::panel
