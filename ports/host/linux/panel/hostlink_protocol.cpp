// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 Linux panel protocol implementation.
//
// The wire format is documented in kernel/hostlink.h.  This file deliberately
// avoids the upstream kernel headers so it can be built on its own in the
// repository-external `/tmp/cider-p2e-build` tree with GCC 15 and Clang 21.

#include "hostlink_protocol.h"

#include <linux/input-event-codes.h>
#include <sys/mman.h>
#include <xkbcommon/xkbcommon.h>
#ifdef __SSE2__
#include <emmintrin.h>
#endif

#include <algorithm>
#include <bit>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <limits>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace cider::panel {
namespace {

uint64_t monotonic_ns() noexcept {
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ull +
         static_cast<uint64_t>(ts.tv_nsec);
}

struct HidKeyEntry {
  int code;
  HidUsage usage;
};

// Linux evdev key codes -> USB HID usage page/usage.  The keyboard page (0x07)
// usages are the standard HID Keyboard/Keypad IDs; media keys use the
// Consumer page (0x0C).  Modifiers are included so XKB tracking and the HID
// records stay in step.
constexpr HidKeyEntry kEvdevHid[] = {
    // Letters (Linux input codes are not alphabetical).
    {KEY_A, {kHidPageKeyboard, 0x04}}, {KEY_B, {kHidPageKeyboard, 0x05}},
    {KEY_C, {kHidPageKeyboard, 0x06}}, {KEY_D, {kHidPageKeyboard, 0x07}},
    {KEY_E, {kHidPageKeyboard, 0x08}}, {KEY_F, {kHidPageKeyboard, 0x09}},
    {KEY_G, {kHidPageKeyboard, 0x0A}}, {KEY_H, {kHidPageKeyboard, 0x0B}},
    {KEY_I, {kHidPageKeyboard, 0x0C}}, {KEY_J, {kHidPageKeyboard, 0x0D}},
    {KEY_K, {kHidPageKeyboard, 0x0E}}, {KEY_L, {kHidPageKeyboard, 0x0F}},
    {KEY_M, {kHidPageKeyboard, 0x10}}, {KEY_N, {kHidPageKeyboard, 0x11}},
    {KEY_O, {kHidPageKeyboard, 0x12}}, {KEY_P, {kHidPageKeyboard, 0x13}},
    {KEY_Q, {kHidPageKeyboard, 0x14}}, {KEY_R, {kHidPageKeyboard, 0x15}},
    {KEY_S, {kHidPageKeyboard, 0x16}}, {KEY_T, {kHidPageKeyboard, 0x17}},
    {KEY_U, {kHidPageKeyboard, 0x18}}, {KEY_V, {kHidPageKeyboard, 0x19}},
    {KEY_W, {kHidPageKeyboard, 0x1A}}, {KEY_X, {kHidPageKeyboard, 0x1B}},
    {KEY_Y, {kHidPageKeyboard, 0x1C}}, {KEY_Z, {kHidPageKeyboard, 0x1D}},
    // Digits and punctuation.
    {KEY_1, {kHidPageKeyboard, 0x1E}}, {KEY_2, {kHidPageKeyboard, 0x1F}},
    {KEY_3, {kHidPageKeyboard, 0x20}}, {KEY_4, {kHidPageKeyboard, 0x21}},
    {KEY_5, {kHidPageKeyboard, 0x22}}, {KEY_6, {kHidPageKeyboard, 0x23}},
    {KEY_7, {kHidPageKeyboard, 0x24}}, {KEY_8, {kHidPageKeyboard, 0x25}},
    {KEY_9, {kHidPageKeyboard, 0x26}}, {KEY_0, {kHidPageKeyboard, 0x27}},
    {KEY_ENTER, {kHidPageKeyboard, 0x28}},
    {KEY_ESC, {kHidPageKeyboard, 0x29}},
    {KEY_BACKSPACE, {kHidPageKeyboard, 0x2A}},
    {KEY_TAB, {kHidPageKeyboard, 0x2B}},
    {KEY_SPACE, {kHidPageKeyboard, 0x2C}},
    {KEY_MINUS, {kHidPageKeyboard, 0x2D}},
    {KEY_EQUAL, {kHidPageKeyboard, 0x2E}},
    {KEY_LEFTBRACE, {kHidPageKeyboard, 0x2F}},
    {KEY_RIGHTBRACE, {kHidPageKeyboard, 0x30}},
    {KEY_BACKSLASH, {kHidPageKeyboard, 0x31}},
    {KEY_SEMICOLON, {kHidPageKeyboard, 0x33}},
    {KEY_APOSTROPHE, {kHidPageKeyboard, 0x34}},
    {KEY_GRAVE, {kHidPageKeyboard, 0x35}},
    {KEY_COMMA, {kHidPageKeyboard, 0x36}},
    {KEY_DOT, {kHidPageKeyboard, 0x37}},
    {KEY_SLASH, {kHidPageKeyboard, 0x38}},
    {KEY_CAPSLOCK, {kHidPageKeyboard, 0x39}},
    // Function keys.
    {KEY_F1, {kHidPageKeyboard, 0x3A}}, {KEY_F2, {kHidPageKeyboard, 0x3B}},
    {KEY_F3, {kHidPageKeyboard, 0x3C}}, {KEY_F4, {kHidPageKeyboard, 0x3D}},
    {KEY_F5, {kHidPageKeyboard, 0x3E}}, {KEY_F6, {kHidPageKeyboard, 0x3F}},
    {KEY_F7, {kHidPageKeyboard, 0x40}}, {KEY_F8, {kHidPageKeyboard, 0x41}},
    {KEY_F9, {kHidPageKeyboard, 0x42}}, {KEY_F10, {kHidPageKeyboard, 0x43}},
    {KEY_F11, {kHidPageKeyboard, 0x44}}, {KEY_F12, {kHidPageKeyboard, 0x45}},
    {KEY_F13, {kHidPageKeyboard, 0x68}}, {KEY_F14, {kHidPageKeyboard, 0x69}},
    {KEY_F15, {kHidPageKeyboard, 0x6A}}, {KEY_F16, {kHidPageKeyboard, 0x6B}},
    {KEY_F17, {kHidPageKeyboard, 0x6C}}, {KEY_F18, {kHidPageKeyboard, 0x6D}},
    {KEY_F19, {kHidPageKeyboard, 0x6E}}, {KEY_F20, {kHidPageKeyboard, 0x6F}},
    {KEY_F21, {kHidPageKeyboard, 0x70}}, {KEY_F22, {kHidPageKeyboard, 0x71}},
    {KEY_F23, {kHidPageKeyboard, 0x72}}, {KEY_F24, {kHidPageKeyboard, 0x73}},
    // Navigation.
    {KEY_SYSRQ, {kHidPageKeyboard, 0x46}},
    {KEY_SCROLLLOCK, {kHidPageKeyboard, 0x47}},
    {KEY_PAUSE, {kHidPageKeyboard, 0x48}},
    {KEY_INSERT, {kHidPageKeyboard, 0x49}},
    {KEY_HOME, {kHidPageKeyboard, 0x4A}},
    {KEY_PAGEUP, {kHidPageKeyboard, 0x4B}},
    {KEY_DELETE, {kHidPageKeyboard, 0x4C}},
    {KEY_END, {kHidPageKeyboard, 0x4D}},
    {KEY_PAGEDOWN, {kHidPageKeyboard, 0x4E}},
    {KEY_RIGHT, {kHidPageKeyboard, 0x4F}},
    {KEY_LEFT, {kHidPageKeyboard, 0x50}},
    {KEY_DOWN, {kHidPageKeyboard, 0x51}},
    {KEY_UP, {kHidPageKeyboard, 0x52}},
    {KEY_NUMLOCK, {kHidPageKeyboard, 0x53}},
    // Keypad.
    {KEY_KPSLASH, {kHidPageKeyboard, 0x54}},
    {KEY_KPASTERISK, {kHidPageKeyboard, 0x55}},
    {KEY_KPMINUS, {kHidPageKeyboard, 0x56}},
    {KEY_KPPLUS, {kHidPageKeyboard, 0x57}},
    {KEY_KPENTER, {kHidPageKeyboard, 0x58}},
    {KEY_KP1, {kHidPageKeyboard, 0x59}}, {KEY_KP2, {kHidPageKeyboard, 0x5A}},
    {KEY_KP3, {kHidPageKeyboard, 0x5B}}, {KEY_KP4, {kHidPageKeyboard, 0x5C}},
    {KEY_KP5, {kHidPageKeyboard, 0x5D}}, {KEY_KP6, {kHidPageKeyboard, 0x5E}},
    {KEY_KP7, {kHidPageKeyboard, 0x5F}}, {KEY_KP8, {kHidPageKeyboard, 0x60}},
    {KEY_KP9, {kHidPageKeyboard, 0x61}}, {KEY_KP0, {kHidPageKeyboard, 0x62}},
    {KEY_KPDOT, {kHidPageKeyboard, 0x63}},
    {KEY_KPEQUAL, {kHidPageKeyboard, 0x67}},
    {KEY_KPCOMMA, {kHidPageKeyboard, 0x85}},
    // ISO/JIS keyboard keys.  pc105 keyboards have KEY_102ND between Left
    // Shift and Z; the international keys map to the HID International/LANG
    // usages so a non-US layout reaches the guest's own layout handling.
    {KEY_102ND, {kHidPageKeyboard, 0x64}},
    {KEY_RO, {kHidPageKeyboard, 0x87}},
    {KEY_KATAKANA, {kHidPageKeyboard, 0x88}},
    {KEY_HIRAGANA, {kHidPageKeyboard, 0x88}},
    {KEY_KATAKANAHIRAGANA, {kHidPageKeyboard, 0x88}},
    {KEY_HENKAN, {kHidPageKeyboard, 0x8A}},
    {KEY_MUHENKAN, {kHidPageKeyboard, 0x8B}},
    {KEY_YEN, {kHidPageKeyboard, 0x89}},
    {KEY_HANGEUL, {kHidPageKeyboard, 0x90}},
    {KEY_HANJA, {kHidPageKeyboard, 0x91}},
    // Modifiers.
    {KEY_LEFTCTRL, {kHidPageKeyboard, 0xE0}},
    {KEY_LEFTSHIFT, {kHidPageKeyboard, 0xE1}},
    {KEY_LEFTALT, {kHidPageKeyboard, 0xE2}},
    {KEY_LEFTMETA, {kHidPageKeyboard, 0xE3}},
    {KEY_RIGHTCTRL, {kHidPageKeyboard, 0xE4}},
    {KEY_RIGHTSHIFT, {kHidPageKeyboard, 0xE5}},
    {KEY_RIGHTALT, {kHidPageKeyboard, 0xE6}},
    {KEY_RIGHTMETA, {kHidPageKeyboard, 0xE7}},
    // Application / power.
    {KEY_COMPOSE, {kHidPageKeyboard, 0x65}},
    {KEY_MENU, {kHidPageKeyboard, 0x65}},
    {KEY_POWER, {kHidPageKeyboard, 0x66}},
    // Media and browser keys (Consumer page).
    {KEY_MUTE, {kHidPageConsumer, 0xE2}},
    {KEY_VOLUMEDOWN, {kHidPageConsumer, 0xEA}},
    {KEY_VOLUMEUP, {kHidPageConsumer, 0xE9}},
    {KEY_PLAYPAUSE, {kHidPageConsumer, 0xCD}},
    {KEY_NEXTSONG, {kHidPageConsumer, 0xB5}},
    {KEY_PREVIOUSSONG, {kHidPageConsumer, 0xB6}},
    {KEY_STOPCD, {kHidPageConsumer, 0xB7}},
    {KEY_BACK, {kHidPageConsumer, 0x224}},
    {KEY_FORWARD, {kHidPageConsumer, 0x225}},
    {KEY_HOMEPAGE, {kHidPageConsumer, 0x223}},
    {KEY_BRIGHTNESSDOWN, {kHidPageConsumer, 0x70}},
    {KEY_BRIGHTNESSUP, {kHidPageConsumer, 0x6F}},
};

const char* modifier_name(Modifier modifier) noexcept {
  switch (modifier) {
    case Modifier::kShift:
      return "Shift";
    case Modifier::kLock:
      return "Lock";
    case Modifier::kControl:
      return "Control";
    case Modifier::kAlt:
      return "Mod1";
    case Modifier::kSuper:
      return "Mod4";
  }
  return "Shift";
}

}  // namespace

const char* decode_error_name(DecodeError error) noexcept {
  switch (error) {
    case DecodeError::kNone:
      return "none";
    case DecodeError::kUnsupportedMagic:
      return "unsupported-magic";
    case DecodeError::kZeroDimension:
      return "zero-dimension";
    case DecodeError::kIntegerOverflow:
      return "integer-overflow";
    case DecodeError::kOverLimit:
      return "over-limit";
    case DecodeError::kAlreadyFailed:
      return "already-failed";
  }
  return "unknown";
}

void release_frame(const FrameDescriptor& frame) noexcept {
  if (frame.release != nullptr) frame.release(frame.release_user, frame.release_token);
}

bool validate_frame_descriptor(const FrameDescriptor& frame, std::string* error) {
  auto fail = [error](const char* text) {
    if (error != nullptr) *error = text;
    return false;
  };
  if (frame.width == 0 || frame.height == 0) return fail("zero frame dimension");
  const uint64_t pixels = static_cast<uint64_t>(frame.width) * frame.height;
  if (pixels > std::numeric_limits<uint64_t>::max() / 4) return fail("frame size overflow");
  if (frame.format == FrameFormat::kRgba8888 || frame.format == FrameFormat::kXrgb8888) {
    const uint64_t minimum_stride = static_cast<uint64_t>(frame.width) * 4;
    if (frame.stride < minimum_stride) return fail("stride smaller than width * 4");
    if (frame.pixels == nullptr) return fail("CPU frame has no pixels");
    const uint64_t needed = static_cast<uint64_t>(frame.stride) * frame.height;
    if (needed > std::numeric_limits<size_t>::max()) return fail("frame byte count overflow");
    if (frame.pixel_bytes < needed) return fail("pixel_bytes smaller than stride * height");
    return true;
  }
  if (frame.format == FrameFormat::kDmaBuf) {
    if (frame.dmabuf == nullptr) return fail("DMA-BUF frame has no extension");
    if (frame.dmabuf->plane_count == 0 || frame.dmabuf->plane_count > 4) {
      return fail("DMA-BUF plane count outside 1..4");
    }
    return true;
  }
  return fail("unknown frame format");
}

bool convert_frame_to_xrgb(const FrameDescriptor& frame, uint8_t* dst, size_t dst_size,
                           uint32_t dst_stride) noexcept {
  if (!validate_frame_descriptor(frame) || dst == nullptr) return false;
  if (!frame.is_cpu()) return false;
  if (dst_stride < static_cast<uint64_t>(frame.width) * 4) return false;
  if (static_cast<uint64_t>(dst_stride) * frame.height > dst_size) return false;

  const size_t row_bytes = static_cast<size_t>(frame.width) * 4;
  for (uint32_t y = 0; y < frame.height; ++y) {
    const uint8_t* src_row = frame.pixels + static_cast<size_t>(y) * frame.stride;
    uint8_t* dst_row = dst + static_cast<size_t>(y) * dst_stride;
    if (frame.format == FrameFormat::kXrgb8888) {
      std::memcpy(dst_row, src_row, row_bytes);
      continue;
    }
    for (uint32_t x = 0; x < frame.width; ++x) {
      const uint8_t* s = src_row + static_cast<size_t>(x) * 4;
      uint8_t* d = dst_row + static_cast<size_t>(x) * 4;
      d[0] = s[2];  // B
      d[1] = s[1];  // G
      d[2] = s[0];  // R
      d[3] = 0xFF;  // X (opaque; compositor ignores it in XRGB8888)
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// FrameDecoder
// ---------------------------------------------------------------------------

FrameDecoder::FrameDecoder(FrameLimits limits) : limits_(limits) {}

DecodeError FrameDecoder::fail(DecodeError error) noexcept {
  error_ = error;
  state_ = State::kHeader;
  header_fill_ = 0;
  payload_.clear();
  payload_fill_ = 0;
  frame_bytes_ = 0;
  return error;
}

void FrameDecoder::reset() noexcept {
  state_ = State::kHeader;
  error_ = DecodeError::kNone;
  header_fill_ = 0;
  payload_.clear();
  payload_fill_ = 0;
  frame_width_ = 0;
  frame_height_ = 0;
  frame_sequence_ = 0;
  frame_bytes_ = 0;
  has_last_sequence_ = false;
  last_sequence_ = 0;
}

DecodeError FrameDecoder::feed(const uint8_t* data, size_t size, Sink& sink) {
  if (error_ != DecodeError::kNone) return DecodeError::kAlreadyFailed;
  if (data == nullptr && size != 0) return fail(DecodeError::kIntegerOverflow);

  size_t offset = 0;
  while (offset < size) {
    if (state_ == State::kHeader) {
      const size_t need = header_.size() - header_fill_;
      const size_t take = std::min(need, size - offset);
      std::memcpy(header_.data() + header_fill_, data + offset, take);
      header_fill_ += take;
      offset += take;
      if (header_fill_ != header_.size()) break;

      const uint32_t magic = load_le32(header_.data());
      const uint32_t first = load_le32(header_.data() + 4);
      const uint32_t second = load_le32(header_.data() + 8);
      const uint32_t third = load_le32(header_.data() + 12);
      header_fill_ = 0;

      if (magic == kMagicFrame) {
        if (first == 0 || second == 0) return fail(DecodeError::kZeroDimension);
        // width and height are uint32: their product fits in uint64, but the
        // multiply by four must be checked explicitly.
        const uint64_t pixels = static_cast<uint64_t>(first) * second;
        if (pixels > std::numeric_limits<uint64_t>::max() / 4) {
          return fail(DecodeError::kIntegerOverflow);
        }
        const uint64_t bytes = pixels * 4;
        if (first > limits_.max_width || second > limits_.max_height) {
          return fail(DecodeError::kOverLimit);
        }
        if (bytes > std::numeric_limits<size_t>::max()) {
          return fail(DecodeError::kIntegerOverflow);
        }
        frame_width_ = first;
        frame_height_ = second;
        frame_sequence_ = third;
        frame_bytes_ = static_cast<size_t>(bytes);
        payload_.resize(frame_bytes_);
        payload_fill_ = 0;
        state_ = State::kPayload;
      } else if (magic == kMagicPower) {
        PowerMessage power;
        power.on = first != 0;
        power.refresh_hz = second;
        power.brightness_slider_plus1 = third;
        sink.on_power(power);
      } else if (magic == kMagicSensorRate) {
        SensorRateMessage rate;
        rate.sensor = first;
        rate.interval_us = second;
        sink.on_sensor_rate(rate);
      } else if (magic == kMagicShmInit) {
        const uint32_t slots = third >> 24;
        const uint32_t stride = third & 0x00FFFFFFu;
        if (first == 0 || second == 0 || slots == 0 || stride < static_cast<uint64_t>(first) * 4) {
          return fail(DecodeError::kZeroDimension);
        }
        if (first > limits_.max_width || second > limits_.max_height || slots > 8) {
          return fail(DecodeError::kOverLimit);
        }
        ShmInitMessage init;
        init.width = first;
        init.height = second;
        init.stride = stride;
        init.slots = slots;
        sink.on_shm_init(init);
      } else if (magic == kMagicShmFrame) {
        ShmFrameMessage sf;
        sf.slot = first & 0xFFu;
        sf.sequence = first >> 8;
        sf.dirty_x = second >> 16;
        sf.dirty_y = second & 0xFFFFu;
        sf.dirty_w = third >> 16;
        sf.dirty_h = third & 0xFFFFu;
        has_last_sequence_ = true;
        last_sequence_ = sf.sequence;
        sink.on_shm_frame(sf);
      } else {
        return fail(DecodeError::kUnsupportedMagic);
      }
    } else {
      const size_t need = frame_bytes_ - payload_fill_;
      const size_t take = std::min(need, size - offset);
      std::memcpy(payload_.data() + payload_fill_, data + offset, take);
      payload_fill_ += take;
      offset += take;
      if (payload_fill_ != frame_bytes_) continue;

      has_last_sequence_ = true;
      last_sequence_ = frame_sequence_;
      FrameDescriptor frame;
      frame.width = frame_width_;
      frame.height = frame_height_;
      frame.stride = frame_width_ * 4;
      frame.format = FrameFormat::kRgba8888;
      frame.sequence = frame_sequence_;
      frame.timestamp_ns = monotonic_ns();
      frame.pixels = payload_.data();
      frame.pixel_bytes = payload_.size();
      sink.on_frame(frame);
      state_ = State::kHeader;
      // Keep payload_'s capacity for the next frame; resize() will reuse it.
    }
  }
  return DecodeError::kNone;
}

// ---------------------------------------------------------------------------
// Input mapping and records
// ---------------------------------------------------------------------------

std::optional<HidUsage> evdev_key_to_hid(int evdev_code) noexcept {
  for (const HidKeyEntry& entry : kEvdevHid) {
    if (entry.code == evdev_code) return entry.usage;
  }
  return std::nullopt;
}

std::optional<uint32_t> evdev_button_to_mask(int evdev_button_code) noexcept {
  switch (evdev_button_code) {
    case BTN_LEFT:
      return 1u;
    case BTN_RIGHT:
      return 2u;
    case BTN_MIDDLE:
      return 4u;
    // hostlink.h's IDPT buttons word already defines 8 = back, 16 = forward
    // and the guest's IOHID pointer path has five button children.  Linux
    // mice report the thumb buttons as BTN_SIDE/BTN_EXTRA (some report the
    // explicit BTN_BACK/BTN_FORWARD aliases).
    case BTN_SIDE:
    case BTN_BACK:
      return 8u;
    case BTN_EXTRA:
    case BTN_FORWARD:
      return 16u;
    default:
      return std::nullopt;
  }
}

bool is_modifier_usage(HidUsage usage) noexcept {
  return usage.page == kHidPageKeyboard && usage.usage >= 0xE0 && usage.usage <= 0xE7;
}

WheelValues wheel_from_wayland_axis(WaylandAxis axis, double value) noexcept {
  WheelValues out;
  const double detents = value / 10.0;
  if (axis == WaylandAxis::kVertical) {
    out.dy = static_cast<float>(-detents);
  } else if (axis == WaylandAxis::kHorizontal) {
    out.dx = static_cast<float>(-detents);
  }
  return out;
}

void PointerAxisAccumulator::add_axis(WaylandAxis axis, double wayland_value) noexcept {
  AxisState& state = axes_[axis == WaylandAxis::kVertical ? 0 : 1];
  state.continuous += wayland_value;
  state.has_continuous = true;
}

void PointerAxisAccumulator::add_value120(WaylandAxis axis, int32_t value120) noexcept {
  AxisState& state = axes_[axis == WaylandAxis::kVertical ? 0 : 1];
  // 120 value120 units are one wheel detent; Wayland's continuous axis scale
  // is 10 units per detent, so divide by 12 to stay in continuous units.
  state.value120 += static_cast<double>(value120) / 12.0;
  state.has_value120 = true;
}

void PointerAxisAccumulator::add_discrete(WaylandAxis axis, int32_t detents) noexcept {
  AxisState& state = axes_[axis == WaylandAxis::kVertical ? 0 : 1];
  state.discrete += static_cast<double>(detents) * 10.0;
  state.has_discrete = true;
}

void PointerAxisAccumulator::set_relative_direction(WaylandAxis axis, bool inverted) noexcept {
  axes_[axis == WaylandAxis::kVertical ? 0 : 1].inverted = inverted;
}

bool PointerAxisAccumulator::take(WaylandAxis axis, double* wayland_units) noexcept {
  AxisState& state = axes_[axis == WaylandAxis::kVertical ? 0 : 1];
  double units = 0.0;
  if (state.has_value120) {
    units = state.value120;
  } else if (state.has_continuous && state.continuous != 0.0) {
    units = state.continuous;
  } else if (state.has_discrete) {
    units = state.discrete;
  }
  if (state.inverted) units = -units;
  const bool nonzero = units != 0.0;
  state = AxisState{};
  if (wayland_units != nullptr) *wayland_units = units;
  return nonzero;
}

void PointerAxisAccumulator::clear() noexcept {
  axes_[0] = AxisState{};
  axes_[1] = AxisState{};
}

std::array<uint8_t, kInputRecordBytes> encode_key_record(HidUsage usage, bool down) noexcept {
  std::array<uint8_t, kInputRecordBytes> record{};
  store_le32(record.data(), kMagicKey);
  store_le32(record.data() + 4, usage.page);
  store_le32(record.data() + 8, usage.usage);
  store_le32(record.data() + 12, down ? 1u : 0u);
  store_le32(record.data() + 16, 0u);
  return record;
}

std::array<uint8_t, kInputRecordBytes> encode_pointer_record(uint32_t buttons, bool absolute,
                                                            float x, float y) noexcept {
  std::array<uint8_t, kInputRecordBytes> record{};
  store_le32(record.data(), kMagicPointer);
  store_le32(record.data() + 4, buttons);
  store_le32(record.data() + 8, absolute ? 1u : 0u);
  store_le_f32(record.data() + 12, x);
  store_le_f32(record.data() + 16, y);
  return record;
}

std::array<uint8_t, kInputRecordBytes> encode_wheel_record(float dy, float dx) noexcept {
  std::array<uint8_t, kInputRecordBytes> record{};
  store_le32(record.data(), kMagicWheel);
  store_le_f32(record.data() + 4, dy);
  store_le_f32(record.data() + 8, dx);
  store_le32(record.data() + 12, 0u);
  store_le32(record.data() + 16, 0u);
  return record;
}

ContentRect letterbox_rect(uint32_t content_width, uint32_t content_height,
                           uint32_t surface_width, uint32_t surface_height) noexcept {
  ContentRect rect;
  if (content_width == 0 || content_height == 0 || surface_width == 0 || surface_height == 0) {
    return rect;
  }
  const uint64_t width_if_full_height =
      (static_cast<uint64_t>(surface_height) * content_width + content_height / 2) / content_height;
  if (width_if_full_height <= surface_width) {
    rect.height = static_cast<int>(surface_height);
    rect.width = std::max(1, static_cast<int>(width_if_full_height));
  } else {
    const uint64_t height_if_full_width =
        (static_cast<uint64_t>(surface_width) * content_height + content_width / 2) / content_width;
    rect.width = static_cast<int>(surface_width);
    rect.height = std::max(1, static_cast<int>(height_if_full_width));
  }
  rect.x = (static_cast<int>(surface_width) - rect.width) / 2;
  rect.y = (static_cast<int>(surface_height) - rect.height) / 2;
  return rect;
}

bool surface_to_panel_normalized(uint32_t panel_width, uint32_t panel_height,
                                 uint32_t surface_width, uint32_t surface_height,
                                 double surface_x, double surface_y, float* out_x,
                                 float* out_y) noexcept {
  if (out_x == nullptr || out_y == nullptr) return false;
  const ContentRect rect = letterbox_rect(panel_width, panel_height, surface_width, surface_height);
  if (rect.width <= 0 || rect.height <= 0) return false;
  double u = (surface_x - rect.x) / static_cast<double>(rect.width);
  double v = (surface_y - rect.y) / static_cast<double>(rect.height);
  u = std::clamp(u, 0.0, 1.0);
  v = std::clamp(v, 0.0, 1.0);
  *out_x = static_cast<float>(u);
  *out_y = static_cast<float>(v);
  return true;
}

bool render_rgba_letterbox_xrgb(const uint8_t* src, uint32_t src_width, uint32_t src_height,
                                uint32_t src_stride, uint8_t* dst, size_t dst_size,
                                uint32_t dst_width, uint32_t dst_height,
                                uint32_t dst_stride) noexcept {
  if (src == nullptr || dst == nullptr) return false;
  if (src_width == 0 || src_height == 0 || dst_width == 0 || dst_height == 0) return false;
  if (src_stride < static_cast<uint64_t>(src_width) * 4) return false;
  if (dst_stride < static_cast<uint64_t>(dst_width) * 4) return false;
  if (static_cast<uint64_t>(dst_stride) * dst_height > dst_size) return false;

  const ContentRect rect = letterbox_rect(src_width, src_height, dst_width, dst_height);

  // 仅填充上下/左右黑边区域，避免 1:1 铺满时无意义地全屏写两遍。
  auto fill_black_span = [](uint8_t* p, uint32_t pixels) noexcept {
    constexpr uint32_t kBlackXrgb = 0xFF000000u;
    uint32_t i = 0;
#ifdef __SSE2__
    const __m128i vblack = _mm_set1_epi32(static_cast<int>(kBlackXrgb));
    for (; i + 4 <= pixels; i += 4, p += 16) {
      _mm_storeu_si128(reinterpret_cast<__m128i*>(p), vblack);
    }
#endif
    for (; i < pixels; ++i, p += 4) {
      std::memcpy(p, &kBlackXrgb, 4);
    }
  };
  const uint32_t rx0 = static_cast<uint32_t>(std::max(0, rect.x));
  const uint32_t ry0 = static_cast<uint32_t>(std::max(0, rect.y));
  const uint32_t rx1 = std::min(dst_width, rx0 + static_cast<uint32_t>(std::max(0, rect.width)));
  const uint32_t ry1 = std::min(dst_height, ry0 + static_cast<uint32_t>(std::max(0, rect.height)));
  for (uint32_t y = 0; y < ry0; ++y) {
    fill_black_span(dst + static_cast<size_t>(y) * dst_stride, dst_width);
  }
  for (uint32_t y = ry1; y < dst_height; ++y) {
    fill_black_span(dst + static_cast<size_t>(y) * dst_stride, dst_width);
  }
  if (rx0 > 0 || rx1 < dst_width) {
    for (uint32_t y = ry0; y < ry1; ++y) {
      uint8_t* row = dst + static_cast<size_t>(y) * dst_stride;
      if (rx0 > 0) fill_black_span(row, rx0);
      if (rx1 < dst_width) fill_black_span(row + static_cast<size_t>(rx1) * 4, dst_width - rx1);
    }
  }

  // 1:1 像素对齐快路径：使用 SSE2 16 像素/次将 RGBA 转为小端 XRGB8888 (B,G,R,0xFF)，
  // 彻底消除每帧百万次 64 位整数除法。
  if (static_cast<uint32_t>(rect.width) == src_width &&
      static_cast<uint32_t>(rect.height) == src_height) {
#ifdef __SSE2__
    const __m128i kMaskR = _mm_set1_epi32(0x000000FF);
    const __m128i kMaskG = _mm_set1_epi32(0x0000FF00);
    const __m128i kMaskB = _mm_set1_epi32(0x00FF0000);
    const __m128i kMaskX = _mm_set1_epi32(static_cast<int>(0xFF000000u));
    auto rgba_to_xrgb = [&](__m128i v) noexcept -> __m128i {
      const __m128i b = _mm_srli_epi32(_mm_and_si128(v, kMaskB), 16);
      const __m128i g = _mm_and_si128(v, kMaskG);
      const __m128i r = _mm_slli_epi32(_mm_and_si128(v, kMaskR), 16);
      return _mm_or_si128(_mm_or_si128(b, g), _mm_or_si128(r, kMaskX));
    };
#endif
    for (uint32_t y = 0; y < src_height; ++y) {
      const uint8_t* s = src + static_cast<size_t>(y) * src_stride;
      uint8_t* d = dst + static_cast<size_t>(ry0 + y) * dst_stride + static_cast<size_t>(rx0) * 4;
      uint32_t x = 0;
#ifdef __SSE2__
      for (; x + 16 <= src_width; x += 16, s += 64, d += 64) {
        const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s));
        const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + 16));
        const __m128i v2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + 32));
        const __m128i v3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + 48));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d), rgba_to_xrgb(v0));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d + 16), rgba_to_xrgb(v1));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d + 32), rgba_to_xrgb(v2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d + 48), rgba_to_xrgb(v3));
      }
#endif
      for (; x < src_width; ++x, s += 4, d += 4) {
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
        d[3] = 0xFF;
      }
    }
    return true;
  }

  // 非 1:1 缩放路径：预计算 X 坐标偏移表，将除法次数从 W*H 降至 W+H。
  if (rect.width <= 0 || rect.height <= 0) return true;
  std::vector<uint32_t> x_offsets(static_cast<size_t>(rect.width));
  for (int dx = 0; dx < rect.width; ++dx) {
    const uint64_t sx = (static_cast<uint64_t>(dx) * src_width) /
                        static_cast<uint64_t>(rect.width);
    x_offsets[static_cast<size_t>(dx)] =
        static_cast<uint32_t>(std::min<uint64_t>(sx, src_width - 1)) * 4u;
  }
  for (int dy = 0; dy < rect.height; ++dy) {
    const uint64_t sy = (static_cast<uint64_t>(dy) * src_height) /
                        static_cast<uint64_t>(rect.height);
    const uint8_t* src_row =
        src + static_cast<size_t>(std::min<uint64_t>(sy, src_height - 1)) * src_stride;
    uint8_t* dst_row =
        dst + static_cast<size_t>(rect.y + dy) * dst_stride + static_cast<size_t>(rect.x) * 4;
    for (int dx = 0; dx < rect.width; ++dx) {
      const uint8_t* s = src_row + x_offsets[static_cast<size_t>(dx)];
      uint8_t* d = dst_row + static_cast<size_t>(dx) * 4;
      d[0] = s[2];
      d[1] = s[1];
      d[2] = s[0];
      d[3] = 0xFF;
    }
  }
  return true;
}

bool render_xrgb_letterbox_xrgb(const uint8_t* src, uint32_t src_width, uint32_t src_height,
                                uint32_t src_stride, uint8_t* dst, size_t dst_size,
                                uint32_t dst_width, uint32_t dst_height,
                                uint32_t dst_stride) noexcept {
  if (src == nullptr || dst == nullptr) return false;
  if (src_width == 0 || src_height == 0 || dst_width == 0 || dst_height == 0) return false;
  if (src_stride < static_cast<uint64_t>(src_width) * 4) return false;
  if (dst_stride < static_cast<uint64_t>(dst_width) * 4) return false;
  if (static_cast<uint64_t>(dst_stride) * dst_height > dst_size) return false;

  const ContentRect rect = letterbox_rect(src_width, src_height, dst_width, dst_height);
  auto fill_black_span = [](uint8_t* p, uint32_t pixels) noexcept {
    constexpr uint32_t kBlackXrgb = 0xFF000000u;
    for (uint32_t i = 0; i < pixels; ++i, p += 4) std::memcpy(p, &kBlackXrgb, 4);
  };
  const uint32_t rx0 = static_cast<uint32_t>(std::max(0, rect.x));
  const uint32_t ry0 = static_cast<uint32_t>(std::max(0, rect.y));
  const uint32_t rx1 = std::min(dst_width, rx0 + static_cast<uint32_t>(std::max(0, rect.width)));
  const uint32_t ry1 = std::min(dst_height, ry0 + static_cast<uint32_t>(std::max(0, rect.height)));
  for (uint32_t y = 0; y < ry0; ++y) {
    fill_black_span(dst + static_cast<size_t>(y) * dst_stride, dst_width);
  }
  for (uint32_t y = ry1; y < dst_height; ++y) {
    fill_black_span(dst + static_cast<size_t>(y) * dst_stride, dst_width);
  }
  if (rx0 > 0 || rx1 < dst_width) {
    for (uint32_t y = ry0; y < ry1; ++y) {
      uint8_t* row = dst + static_cast<size_t>(y) * dst_stride;
      if (rx0 > 0) fill_black_span(row, rx0);
      if (rx1 < dst_width) fill_black_span(row + static_cast<size_t>(rx1) * 4, dst_width - rx1);
    }
  }
  if (static_cast<uint32_t>(rect.width) == src_width &&
      static_cast<uint32_t>(rect.height) == src_height) {
    const size_t row_bytes = static_cast<size_t>(src_width) * 4;
    for (uint32_t y = 0; y < src_height; ++y) {
      std::memcpy(dst + static_cast<size_t>(ry0 + y) * dst_stride + static_cast<size_t>(rx0) * 4,
                  src + static_cast<size_t>(y) * src_stride, row_bytes);
    }
    return true;
  }
  if (rect.width <= 0 || rect.height <= 0) return true;
  std::vector<uint32_t> x_offsets(static_cast<size_t>(rect.width));
  for (int dx = 0; dx < rect.width; ++dx) {
    const uint64_t sx = (static_cast<uint64_t>(dx) * src_width) /
                        static_cast<uint64_t>(rect.width);
    x_offsets[static_cast<size_t>(dx)] =
        static_cast<uint32_t>(std::min<uint64_t>(sx, src_width - 1)) * 4u;
  }
  for (int dy = 0; dy < rect.height; ++dy) {
    const uint64_t sy = (static_cast<uint64_t>(dy) * src_height) /
                        static_cast<uint64_t>(rect.height);
    const uint8_t* src_row =
        src + static_cast<size_t>(std::min<uint64_t>(sy, src_height - 1)) * src_stride;
    uint8_t* dst_row =
        dst + static_cast<size_t>(rect.y + dy) * dst_stride + static_cast<size_t>(rect.x) * 4;
    for (int dx = 0; dx < rect.width; ++dx) {
      std::memcpy(dst_row + static_cast<size_t>(dx) * 4,
                  src_row + x_offsets[static_cast<size_t>(dx)], 4);
    }
  }
  return true;
}

std::array<uint8_t, kInputRecordBytes> encode_shm_opt_in(bool enable) noexcept {
  std::array<uint8_t, kInputRecordBytes> record{};
  store_le32(record.data(), kMagicShmOptIn);
  store_le32(record.data() + 4, enable ? 1u : 0u);
  return record;
}

std::array<uint8_t, kInputRecordBytes> encode_no_pictures_opt_in(bool exclude_host_shown) noexcept {
  std::array<uint8_t, kInputRecordBytes> record{};
  store_le32(record.data(), kMagicNoPicturesOptIn);
  store_le32(record.data() + 4, exclude_host_shown ? 1u : 0u);
  return record;
}

// ---------------------------------------------------------------------------
// InputEncoder
// ---------------------------------------------------------------------------

struct InputEncoder::Impl {
  explicit Impl(RecordSink record_sink) : sink(std::move(record_sink)) {
    context = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    load_default_keymap();
  }

  ~Impl() {
    if (state != nullptr) xkb_state_unref(state);
    if (keymap != nullptr) xkb_keymap_unref(keymap);
    if (context != nullptr) xkb_context_unref(context);
  }

  void emit(const std::array<uint8_t, kInputRecordBytes>& record) {
    if (sink) sink(record.data(), record.size());
  }

  void reset_state() {
    if (state != nullptr) {
      xkb_state_unref(state);
      state = nullptr;
    }
    if (keymap != nullptr) state = xkb_state_new(keymap);
  }

  void install_keymap(xkb_keymap* new_keymap) {
    if (state != nullptr) {
      xkb_state_unref(state);
      state = nullptr;
    }
    if (keymap != nullptr) xkb_keymap_unref(keymap);
    keymap = new_keymap;
    if (keymap != nullptr) state = xkb_state_new(keymap);
  }

  bool load_default_keymap() {
    if (context == nullptr) return false;
    xkb_rule_names names{};
    names.rules = "evdev";
    names.model = "pc105";
    names.layout = "us";
    xkb_keymap* new_keymap =
        xkb_keymap_new_from_names(context, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
    if (new_keymap == nullptr) return false;
    install_keymap(new_keymap);
    return true;
  }

  bool load_keymap_from_string(std::string_view text) {
    if (context == nullptr || text.empty()) return false;
    // xkb_keymap_new_from_buffer wants a length; build a std::string to provide
    // the conventional trailing NUL without assuming the mapped keymap has one.
    std::string copy(text);
    xkb_keymap* new_keymap = xkb_keymap_new_from_buffer(
        context, copy.data(), copy.size(), XKB_KEYMAP_FORMAT_TEXT_V1,
        XKB_KEYMAP_COMPILE_NO_FLAGS);
    if (new_keymap == nullptr) return false;
    install_keymap(new_keymap);
    return true;
  }

  // Maps the last surface-local pointer position through the *current* panel
  // and surface geometry.  Button events and focus-loss releases therefore use
  // the right letterbox even if the panel resolution changed or the surface
  // was resized since the last wl_pointer.motion.
  bool normalized_now(float* out_x, float* out_y) const noexcept {
    if (!has_position) return false;
    return surface_to_panel_normalized(panel_width, panel_height, surface_width, surface_height,
                                       surface_x, surface_y, out_x, out_y);
  }

  void refresh_normalized() noexcept {
    float x = last_x;
    float y = last_y;
    if (normalized_now(&x, &y)) {
      last_x = x;
      last_y = y;
    }
  }

  RecordSink sink;
  xkb_context* context = nullptr;
  xkb_keymap* keymap = nullptr;
  xkb_state* state = nullptr;
  bool focused = false;
  uint32_t panel_width = 0;
  uint32_t panel_height = 0;
  uint32_t surface_width = 0;
  uint32_t surface_height = 0;
  uint32_t buttons = 0;
  double surface_x = 0.0;
  double surface_y = 0.0;
  float last_x = 0.5f;
  float last_y = 0.5f;
  bool has_position = false;  // a surface-local pointer position was seen
  std::map<uint32_t, HidUsage> pressed;
  std::vector<uint32_t> order;
};

InputEncoder::InputEncoder(RecordSink sink) : impl_(std::make_unique<Impl>(std::move(sink))) {}
InputEncoder::~InputEncoder() = default;
InputEncoder::InputEncoder(InputEncoder&&) noexcept = default;
InputEncoder& InputEncoder::operator=(InputEncoder&&) noexcept = default;

bool InputEncoder::load_default_keymap() { return impl_->load_default_keymap(); }

bool InputEncoder::load_keymap_from_string(std::string_view keymap) {
  return impl_->load_keymap_from_string(keymap);
}

bool InputEncoder::load_keymap_from_fd(int fd, size_t size) {
  if (fd < 0 || size == 0) return false;
  void* mapping = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (mapping == MAP_FAILED) return false;
  size_t length = size;
  const auto* bytes = static_cast<const char*>(mapping);
  if (length > 0 && bytes[length - 1] == '\0') --length;  // wayland keymaps include a NUL
  const bool ok = impl_->load_keymap_from_string(std::string_view(bytes, length));
  munmap(mapping, size);
  return ok;
}

void InputEncoder::set_focus(bool focused) {
  if (impl_->focused == focused) return;
  if (!focused) {
    // Release in reverse press order, before marking the state unfocused, so
    // the guest cannot keep a key or button down (the sticky-key guard).
    // Snapshot and clear the state before emitting: a sink that hits a full
    // panel queue disconnects and resets the encoder, so no iterator into the
    // containers may still be live across emit().
    std::vector<std::array<uint8_t, kInputRecordBytes>> releases;
    releases.reserve(impl_->order.size() + 1);
    for (auto it = impl_->order.rbegin(); it != impl_->order.rend(); ++it) {
      const auto found = impl_->pressed.find(*it);
      if (found != impl_->pressed.end()) {
        releases.push_back(encode_key_record(found->second, false));
      }
    }
    if (impl_->buttons != 0) {
      float x = impl_->last_x;
      float y = impl_->last_y;
      if (impl_->normalized_now(&x, &y)) {
        impl_->last_x = x;
        impl_->last_y = y;
      }
      releases.push_back(encode_pointer_record(0, true, x, y));
    }
    impl_->pressed.clear();
    impl_->order.clear();
    impl_->buttons = 0;
    impl_->focused = false;
    impl_->reset_state();
    for (const auto& record : releases) impl_->emit(record);
  } else {
    impl_->focused = true;
    impl_->pressed.clear();
    impl_->order.clear();
    impl_->buttons = 0;
    impl_->reset_state();
  }
}

void InputEncoder::reset_held_state() {
  impl_->pressed.clear();
  impl_->order.clear();
  impl_->buttons = 0;
  impl_->reset_state();
}

bool InputEncoder::focused() const noexcept { return impl_->focused; }

void InputEncoder::set_panel_size(uint32_t width, uint32_t height) {
  impl_->panel_width = width;
  impl_->panel_height = height;
  impl_->refresh_normalized();
}

void InputEncoder::set_surface_size(uint32_t width, uint32_t height) {
  impl_->surface_width = width;
  impl_->surface_height = height;
  impl_->refresh_normalized();
}

uint32_t InputEncoder::panel_width() const noexcept { return impl_->panel_width; }
uint32_t InputEncoder::panel_height() const noexcept { return impl_->panel_height; }
uint32_t InputEncoder::surface_width() const noexcept { return impl_->surface_width; }
uint32_t InputEncoder::surface_height() const noexcept { return impl_->surface_height; }

void InputEncoder::pointer_enter(double surface_x, double surface_y) {
  pointer_motion(surface_x, surface_y);
}

void InputEncoder::pointer_leave() {
  // No pointer button release can be delivered after pointer focus leaves this
  // surface (and some compositors leave without an implicit button grab), so
  // release any held button now.  Keep the last position for focus-loss and
  // future events.
  if (impl_->buttons == 0) return;
  float x = impl_->last_x;
  float y = impl_->last_y;
  if (impl_->normalized_now(&x, &y)) {
    impl_->last_x = x;
    impl_->last_y = y;
  }
  impl_->buttons = 0;
  if (impl_->focused) impl_->emit(encode_pointer_record(0, true, x, y));
}

void InputEncoder::pointer_motion(double surface_x, double surface_y) {
  impl_->surface_x = surface_x;
  impl_->surface_y = surface_y;
  impl_->has_position = true;
  float x = 0.0f;
  float y = 0.0f;
  if (!surface_to_panel_normalized(impl_->panel_width, impl_->panel_height,
                                   impl_->surface_width, impl_->surface_height, surface_x,
                                   surface_y, &x, &y)) {
    return;
  }
  impl_->last_x = x;
  impl_->last_y = y;
  if (impl_->focused) impl_->emit(encode_pointer_record(impl_->buttons, true, x, y));
}

void InputEncoder::pointer_button_event(int evdev_button_code, bool pressed) {
  if (!impl_->focused) return;
  const std::optional<uint32_t> mask = evdev_button_to_mask(evdev_button_code);
  if (!mask.has_value()) return;
  const uint32_t next = pressed ? (impl_->buttons | *mask) : (impl_->buttons & ~*mask);
  if (next == impl_->buttons) return;  // de-dupe repeated state
  float x = 0.0f;
  float y = 0.0f;
  if (!impl_->normalized_now(&x, &y)) {
    // Before the first frame establishes the panel size there is no valid
    // coordinate to report; never invent a center click.
    return;
  }
  impl_->buttons = next;
  impl_->last_x = x;
  impl_->last_y = y;
  impl_->emit(encode_pointer_record(impl_->buttons, true, x, y));
}

void InputEncoder::pointer_axis_event(WaylandAxis axis, double wayland_value) {
  if (!impl_->focused) return;
  const WheelValues values = wheel_from_wayland_axis(axis, wayland_value);
  if (values.dy == 0.0f && values.dx == 0.0f) return;
  impl_->emit(encode_wheel_record(values.dy, values.dx));
}

void InputEncoder::pointer_axis_frame(double vertical_wayland, double horizontal_wayland) {
  if (!impl_->focused) return;
  const WheelValues vertical = wheel_from_wayland_axis(WaylandAxis::kVertical, vertical_wayland);
  const WheelValues horizontal =
      wheel_from_wayland_axis(WaylandAxis::kHorizontal, horizontal_wayland);
  if (vertical.dy == 0.0f && horizontal.dx == 0.0f) return;
  impl_->emit(encode_wheel_record(vertical.dy, horizontal.dx));
}

void InputEncoder::set_xkb_modifiers(uint32_t depressed, uint32_t latched, uint32_t locked,
                                     uint32_t group) {
  if (impl_->state == nullptr) return;
  xkb_state_update_mask(impl_->state, depressed, latched, locked, 0, 0, group);
}

void InputEncoder::key_event(int evdev_key_code, bool pressed) {
  if (!impl_->focused) return;
  if (impl_->state != nullptr) {
    const xkb_keycode_t keycode = static_cast<xkb_keycode_t>(evdev_key_code) + 8;
    xkb_state_update_key(impl_->state, keycode, pressed ? XKB_KEY_DOWN : XKB_KEY_UP);
  }
  const std::optional<HidUsage> usage = evdev_key_to_hid(evdev_key_code);
  if (!usage.has_value()) return;
  const uint32_t key = usage->packed();
  if (pressed) {
    if (impl_->pressed.find(key) != impl_->pressed.end()) return;  // repeat / duplicate
    impl_->pressed.emplace(key, *usage);
    impl_->order.push_back(key);
    impl_->emit(encode_key_record(*usage, true));
  } else {
    const auto found = impl_->pressed.find(key);
    if (found == impl_->pressed.end()) return;  // already released (e.g. focus loss)
    const HidUsage released = found->second;
    impl_->pressed.erase(found);
    impl_->order.erase(std::remove(impl_->order.begin(), impl_->order.end(), key),
                       impl_->order.end());
    impl_->emit(encode_key_record(released, false));
  }
}

uint32_t InputEncoder::buttons() const noexcept { return impl_->buttons; }

size_t InputEncoder::pressed_key_count() const noexcept { return impl_->pressed.size(); }

bool InputEncoder::key_pressed(HidUsage usage) const noexcept {
  return impl_->pressed.find(usage.packed()) != impl_->pressed.end();
}

bool InputEncoder::modifier_active(Modifier modifier) const noexcept {
  if (impl_->state == nullptr) return false;
  return xkb_state_mod_name_is_active(impl_->state, modifier_name(modifier),
                                      XKB_STATE_MODS_EFFECTIVE) > 0;
}

uint32_t InputEncoder::xkb_effective_mods() const noexcept {
  if (impl_->state == nullptr) return 0;
  return xkb_state_serialize_mods(impl_->state, XKB_STATE_MODS_EFFECTIVE);
}

std::pair<float, float> InputEncoder::pointer_normalized() const noexcept {
  float x = impl_->last_x;
  float y = impl_->last_y;
  impl_->normalized_now(&x, &y);
  return {x, y};
}

}  // namespace cider::panel
