// SPDX-License-Identifier: GPL-3.0-or-later
//
// Headless verifier for the Cider Framework Phase 2 Linux panel protocol.
// It exercises the same decoder/encoder the Wayland client uses, without a
// compositor or a guest: byte-for-byte frames, segmented reads, malformed
// dimensions, reconnects, XKB modifier tracking, pointer mapping and the
// focus-loss release state machine.

#include "hostlink_protocol.h"
#include "input_write_queue.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <linux/input-event-codes.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

using cider::panel::ContentRect;
using cider::panel::DecodeError;
using cider::panel::DmaBufExtension;
using cider::panel::FrameDecoder;
using cider::panel::FrameDescriptor;
using cider::panel::FrameFormat;
using cider::panel::HidUsage;
using cider::panel::InputEncoder;
using cider::panel::Modifier;
using cider::panel::WaylandAxis;

int g_checks = 0;
int g_failures = 0;

#define CHECK(condition)                                                           \
  do {                                                                             \
    ++g_checks;                                                                    \
    if (!(condition)) {                                                            \
      ++g_failures;                                                                \
      std::fprintf(stdout, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);  \
    }                                                                              \
  } while (false)

#define CHECK_EQ(actual, expected) CHECK((actual) == (expected))

bool nearly_equal(float a, float b) { return std::fabs(a - b) < 1e-5f; }

void append_le32(std::vector<uint8_t>& out, uint32_t value) {
  uint8_t bytes[4];
  cider::panel::store_le32(bytes, value);
  out.insert(out.end(), bytes, bytes + 4);
}

std::vector<uint8_t> make_header(uint32_t magic, uint32_t a, uint32_t b, uint32_t c) {
  std::vector<uint8_t> out;
  out.reserve(16);
  append_le32(out, magic);
  append_le32(out, a);
  append_le32(out, b);
  append_le32(out, c);
  return out;
}

std::vector<uint8_t> make_frame(uint32_t width, uint32_t height, uint32_t sequence,
                                const std::vector<uint8_t>& rgba) {
  std::vector<uint8_t> out = make_header(cider::panel::kMagicFrame, width, height, sequence);
  out.insert(out.end(), rgba.begin(), rgba.end());
  return out;
}

struct CapturedFrame {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t sequence = 0;
  uint32_t stride = 0;
  std::vector<uint8_t> bytes;
};

struct CaptureSink final : FrameDecoder::Sink {
  std::vector<CapturedFrame> frames;
  std::vector<cider::panel::PowerMessage> powers;
  std::vector<cider::panel::SensorRateMessage> rates;

  void on_frame(const FrameDescriptor& frame) override {
    CapturedFrame captured;
    captured.width = frame.width;
    captured.height = frame.height;
    captured.sequence = frame.sequence;
    captured.stride = frame.stride;
    captured.bytes.assign(frame.pixels, frame.pixels + frame.pixel_bytes);
    frames.push_back(std::move(captured));
  }
  void on_power(const cider::panel::PowerMessage& power) override { powers.push_back(power); }
  void on_sensor_rate(const cider::panel::SensorRateMessage& rate) override {
    rates.push_back(rate);
  }
};

void feed_in_chunks(FrameDecoder& decoder, CaptureSink& sink, const std::vector<uint8_t>& wire,
                    const std::vector<size_t>& chunks) {
  size_t offset = 0;
  for (size_t chunk : chunks) {
    if (offset >= wire.size()) break;
    const size_t take = std::min(chunk, wire.size() - offset);
    CHECK(decoder.feed(wire.data() + offset, take, sink) == DecodeError::kNone);
    offset += take;
  }
  if (offset < wire.size()) {
    CHECK(decoder.feed(wire.data() + offset, wire.size() - offset, sink) == DecodeError::kNone);
  }
}

// ---------------------------------------------------------------------------
// Frame decoder tests
// ---------------------------------------------------------------------------

void test_frame_2x2() {
  const std::vector<uint8_t> rgba = {
      255, 0,   0,   255,  // red
      0,   255, 0,   255,  // green
      0,   0,   255, 255,  // blue
      10,  20,  30,  40,   // arbitrary alpha
  };
  FrameDecoder decoder;
  CaptureSink sink;
  const std::vector<uint8_t> wire = make_frame(2, 2, 7, rgba);
  CHECK(decoder.feed(wire.data(), wire.size(), sink) == DecodeError::kNone);
  CHECK_EQ(sink.frames.size(), static_cast<size_t>(1));
  if (sink.frames.size() == 1) {
    const CapturedFrame& frame = sink.frames[0];
    CHECK_EQ(frame.width, 2u);
    CHECK_EQ(frame.height, 2u);
    CHECK_EQ(frame.sequence, 7u);
    CHECK_EQ(frame.stride, 8u);
    CHECK(frame.bytes == rgba);
  }
  CHECK(decoder.has_last_sequence());
  CHECK_EQ(decoder.last_sequence(), 7u);
  CHECK(!decoder.failed());
}

void test_segmented_reads_and_control_messages() {
  const std::vector<uint8_t> rgba = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
  std::vector<uint8_t> wire = make_header(cider::panel::kMagicPower, 1, 60, 0x1235);
  const std::vector<uint8_t> sensor = make_header(cider::panel::kMagicSensorRate, 2, 16667, 0);
  const std::vector<uint8_t> frame = make_frame(1, 3, 42, rgba);
  wire.insert(wire.end(), sensor.begin(), sensor.end());
  wire.insert(wire.end(), frame.begin(), frame.end());

  FrameDecoder decoder;
  CaptureSink sink;
  // Deliberately split headers, control records and payload at every boundary.
  feed_in_chunks(decoder, sink, wire, {1, 2, 3, 5, 1, 1, 7, 4, 1, 11, 2, 1});
  CHECK_EQ(sink.powers.size(), static_cast<size_t>(1));
  CHECK_EQ(sink.rates.size(), static_cast<size_t>(1));
  CHECK_EQ(sink.frames.size(), static_cast<size_t>(1));
  if (sink.powers.size() == 1) {
    CHECK(sink.powers[0].on);
    CHECK_EQ(sink.powers[0].refresh_hz, 60u);
    CHECK_EQ(sink.powers[0].brightness_slider_plus1, 0x1235u);
  }
  if (sink.rates.size() == 1) {
    CHECK_EQ(sink.rates[0].sensor, 2u);
    CHECK_EQ(sink.rates[0].interval_us, 16667u);
  }
  if (sink.frames.size() == 1) CHECK(sink.frames[0].bytes == rgba);
  CHECK_EQ(decoder.last_sequence(), 42u);
}

void test_payload_cannot_look_like_control() {
  // Payload begins with the bytes of IDPW and IDFB.  A stream reader that
  // scanned for magic in the middle rather than consuming exactly width*h*4
  // bytes would misalign here.
  std::vector<uint8_t> rgba(16);
  const uint8_t fake_power[16] = {0x49, 0x44, 0x50, 0x57, 1, 0, 0, 0,
                                  60,   0,    0,    0,    0, 0, 0, 0};
  const uint8_t fake_frame[16] = {0x49, 0x44, 0x46, 0x42, 0, 0, 0, 0,
                                  0,    0,    0,    0,    0, 0, 0, 0};
  std::memcpy(rgba.data(), fake_power, 16);
  std::memcpy(rgba.data() + 8, fake_frame, 8);  // also overlap a fake frame header

  FrameDecoder decoder;
  CaptureSink sink;
  const std::vector<uint8_t> wire = make_frame(2, 2, 1, rgba);
  CHECK(decoder.feed(wire.data(), wire.size(), sink) == DecodeError::kNone);
  CHECK_EQ(sink.powers.size(), static_cast<size_t>(0));
  CHECK_EQ(sink.frames.size(), static_cast<size_t>(1));
  if (sink.frames.size() == 1) CHECK(sink.frames[0].bytes == rgba);
}

void test_malformed_dimensions() {
  struct Case {
    const char* name;
    uint32_t width;
    uint32_t height;
    DecodeError expected;
  };
  const Case cases[] = {
      {"zero width", 0, 2, DecodeError::kZeroDimension},
      {"zero height", 2, 0, DecodeError::kZeroDimension},
      {"width over 4096", 4097, 2160, DecodeError::kOverLimit},
      {"height over 2160", 4096, 2161, DecodeError::kOverLimit},
      {"multiplication overflow", 0xFFFFFFFFu, 0xFFFFFFFFu, DecodeError::kIntegerOverflow},
  };
  for (const Case& item : cases) {
    FrameDecoder decoder;
    CaptureSink sink;
    const std::vector<uint8_t> header =
        make_header(cider::panel::kMagicFrame, item.width, item.height, 1);
    std::fprintf(stdout, "  case: %s -> %s\n", item.name,
                 cider::panel::decode_error_name(item.expected));
    CHECK(decoder.feed(header.data(), header.size(), sink) == item.expected);
    CHECK(decoder.failed());
    CHECK_EQ(sink.frames.size(), static_cast<size_t>(0));
    // A failed decoder stays failed until reset.
    CHECK(decoder.feed(header.data(), header.size(), sink) == DecodeError::kAlreadyFailed);
    decoder.reset();
    const std::vector<uint8_t> good = make_frame(1, 1, 0, {9, 8, 7, 6});
    CHECK(decoder.feed(good.data(), good.size(), sink) == DecodeError::kNone);
    CHECK_EQ(sink.frames.size(), static_cast<size_t>(1));
  }
}

void test_unsupported_magic() {
  FrameDecoder decoder;
  CaptureSink sink;
  const std::vector<uint8_t> cursor = make_header(cider::panel::kMagicCursorImage, 8, 8, 1);
  CHECK(decoder.feed(cursor.data(), cursor.size(), sink) == DecodeError::kUnsupportedMagic);
  CHECK(decoder.failed());
  CHECK_EQ(sink.frames.size(), static_cast<size_t>(0));
}

void test_reconnect_drops_partial_frame_and_resets_sequence() {
  FrameDecoder decoder;
  CaptureSink sink;
  const std::vector<uint8_t> first = make_frame(1, 1, 9, {1, 2, 3, 4});
  CHECK(decoder.feed(first.data(), first.size(), sink) == DecodeError::kNone);
  CHECK_EQ(decoder.last_sequence(), 9u);

  // A second connection starts with a partial 2x2 frame, then disconnects.
  const std::vector<uint8_t> partial_header = make_header(cider::panel::kMagicFrame, 2, 2, 0);
  CHECK(decoder.feed(partial_header.data(), 8, sink) == DecodeError::kNone);
  decoder.reset();
  CHECK(!decoder.has_last_sequence());
  CHECK_EQ(sink.frames.size(), static_cast<size_t>(1));

  // Reconnect: a new server may start its sequence at zero.
  const std::vector<uint8_t> second = make_frame(1, 1, 0, {5, 6, 7, 8});
  CHECK(decoder.feed(second.data(), second.size(), sink) == DecodeError::kNone);
  CHECK_EQ(sink.frames.size(), static_cast<size_t>(2));
  CHECK(decoder.has_last_sequence());
  CHECK_EQ(decoder.last_sequence(), 0u);
}

void test_row_padding_and_conversion() {
  constexpr uint32_t kWidth = 3;
  constexpr uint32_t kHeight = 2;
  constexpr uint32_t kStride = 16;  // 12 real bytes + 4 padding bytes per row
  std::vector<uint8_t> source(kStride * kHeight, 0xAA);
  // Row 0 pixels: (R,G,B,A) = (1,2,3,4), (5,6,7,8), (9,10,11,12);
  // Row 1: (13,14,15,16), (17,18,19,20), (21,22,23,24).
  for (uint32_t i = 0; i < 24; ++i) {
    source[(i / 12) * kStride + (i % 12)] = static_cast<uint8_t>(i + 1);
  }

  FrameDescriptor frame;
  frame.width = kWidth;
  frame.height = kHeight;
  frame.stride = kStride;
  frame.format = FrameFormat::kRgba8888;
  frame.pixels = source.data();
  frame.pixel_bytes = source.size();
  std::string error;
  CHECK(cider::panel::validate_frame_descriptor(frame, &error));

  std::vector<uint8_t> dest(kStride * kHeight, 0x55);
  CHECK(cider::panel::convert_frame_to_xrgb(frame, dest.data(), dest.size(), kStride));
  const std::vector<uint8_t> expected = {
      3, 2, 1, 255, 7, 6, 5, 255, 11, 10, 9, 255, 0x55, 0x55, 0x55, 0x55,
      15, 14, 13, 255, 19, 18, 17, 255, 23, 22, 21, 255, 0x55, 0x55, 0x55, 0x55};
  CHECK(dest == expected);

  FrameDescriptor bad = frame;
  bad.stride = 8;
  CHECK(!cider::panel::validate_frame_descriptor(bad));
  bad = frame;
  bad.pixels = nullptr;
  CHECK(!cider::panel::validate_frame_descriptor(bad));
}

void test_letterbox_render_and_mapping() {
  const ContentRect square = cider::panel::letterbox_rect(2, 2, 4, 4);
  CHECK_EQ(square.x, 0);
  CHECK_EQ(square.y, 0);
  CHECK_EQ(square.width, 4);
  CHECK_EQ(square.height, 4);

  const ContentRect wide = cider::panel::letterbox_rect(2, 2, 8, 2);
  CHECK_EQ(wide.x, 3);
  CHECK_EQ(wide.y, 0);
  CHECK_EQ(wide.width, 2);
  CHECK_EQ(wide.height, 2);

  // 2x2 red/green/blue/white image scaled to 4x4: each source pixel is 2x2.
  const std::vector<uint8_t> source = {255, 0, 0, 255, 0, 255, 0, 255,
                                       0, 0, 255, 255, 255, 255, 255, 255};
  std::vector<uint8_t> dest(4 * 4 * 4, 0);
  CHECK(cider::panel::render_rgba_letterbox_xrgb(source.data(), 2, 2, 8, dest.data(), dest.size(),
                                                  4, 4, 16));
  // Pixel (0,0) red -> B,G,R,X = 0,0,255,255 at byte 0.
  CHECK_EQ(dest[0], 0);
  CHECK_EQ(dest[1], 0);
  CHECK_EQ(dest[2], 255);
  CHECK_EQ(dest[3], 255);
  // Pixel (3,0) green -> 0,255,0,255.
  CHECK_EQ(dest[3 * 4 + 0], 0);
  CHECK_EQ(dest[3 * 4 + 1], 255);
  CHECK_EQ(dest[3 * 4 + 2], 0);
  CHECK_EQ(dest[3 * 4 + 3], 255);

  // Letterboxed 2x2 into 8x2: content sits at x=3..4, black elsewhere.
  std::vector<uint8_t> bars(8 * 2 * 4, 0x7F);
  CHECK(cider::panel::render_rgba_letterbox_xrgb(source.data(), 2, 2, 8, bars.data(), bars.size(),
                                                  8, 2, 32));
  CHECK_EQ(bars[0], 0);      // black bar B
  CHECK_EQ(bars[1], 0);      // black bar G
  CHECK_EQ(bars[2], 0);      // black bar R
  CHECK_EQ(bars[3], 0xFF);   // black bar X
  CHECK_EQ(bars[3 * 4 + 2], 255);  // content starts red

  float u = 0.0f;
  float v = 0.0f;
  CHECK(cider::panel::surface_to_panel_normalized(1280, 720, 800, 800, 400, 400, &u, &v));
  CHECK(nearly_equal(u, 0.5f));
  CHECK(nearly_equal(v, 0.5f));
  CHECK(cider::panel::surface_to_panel_normalized(1280, 720, 800, 800, 400, 100, &u, &v));
  CHECK(nearly_equal(u, 0.5f));
  CHECK(nearly_equal(v, 0.0f));  // clamped out of the top black bar
  CHECK(cider::panel::surface_to_panel_normalized(1280, 720, 1920, 1080, 1920, 1080, &u, &v));
  CHECK(nearly_equal(u, 1.0f));
  CHECK(nearly_equal(v, 1.0f));
}

void test_frame_descriptor_release() {
  struct ReleaseState {
    int calls = 0;
    void* user = nullptr;
    uint64_t token = 0;
  } state;
  const auto release = [](void* user, uint64_t token) {
    auto* s = static_cast<ReleaseState*>(user);
    ++s->calls;
    s->user = user;
    s->token = token;
  };
  FrameDescriptor frame;
  frame.width = 1;
  frame.height = 1;
  frame.stride = 4;
  frame.format = FrameFormat::kRgba8888;
  frame.pixels = reinterpret_cast<const uint8_t*>("abcd");
  frame.pixel_bytes = 4;
  frame.release = release;
  frame.release_user = &state;
  frame.release_token = 0x1234;
  CHECK(frame.is_cpu());
  CHECK(!frame.has_dmabuf());
  cider::panel::release_frame(frame);
  CHECK_EQ(state.calls, 1);
  CHECK_EQ(state.token, 0x1234u);
  CHECK(state.user == &state);

  DmaBufExtension extension;
  CHECK_EQ(extension.plane_count, 0u);
  CHECK_EQ(extension.planes[0].fd, -1);
  FrameDescriptor device;
  device.width = 1;
  device.height = 1;
  device.stride = 4;
  device.format = FrameFormat::kDmaBuf;
  device.dmabuf = &extension;
  CHECK(device.has_dmabuf());
  CHECK(!device.is_cpu());
  CHECK(!cider::panel::validate_frame_descriptor(device));  // no planes
  extension.plane_count = 1;
  CHECK(cider::panel::validate_frame_descriptor(device));
}

// ---------------------------------------------------------------------------
// Input tests
// ---------------------------------------------------------------------------

void test_evdev_hid_mapping() {
  const auto check_key = [](int code, uint16_t page, uint16_t usage) {
    const auto mapped = cider::panel::evdev_key_to_hid(code);
    CHECK(mapped.has_value());
    if (mapped.has_value()) {
      CHECK_EQ(mapped->page, page);
      CHECK_EQ(mapped->usage, usage);
    }
  };
  check_key(KEY_A, 0x07, 0x04);
  check_key(KEY_Z, 0x07, 0x1D);
  check_key(KEY_0, 0x07, 0x27);
  check_key(KEY_ENTER, 0x07, 0x28);
  check_key(KEY_F1, 0x07, 0x3A);
  check_key(KEY_F12, 0x07, 0x45);
  check_key(KEY_LEFTCTRL, 0x07, 0xE0);
  check_key(KEY_RIGHTSHIFT, 0x07, 0xE5);
  check_key(KEY_UP, 0x07, 0x52);
  check_key(KEY_LEFT, 0x07, 0x50);
  check_key(KEY_MUTE, 0x0C, 0xE2);
  check_key(KEY_VOLUMEUP, 0x0C, 0xE9);
  // ISO/JIS hardware keys that used to be dropped silently.
  check_key(KEY_102ND, 0x07, 0x64);
  check_key(KEY_RO, 0x07, 0x87);
  check_key(KEY_KATAKANA, 0x07, 0x88);
  check_key(KEY_HENKAN, 0x07, 0x8A);
  check_key(KEY_MUHENKAN, 0x07, 0x8B);
  check_key(KEY_YEN, 0x07, 0x89);
  check_key(KEY_HANGEUL, 0x07, 0x90);
  check_key(KEY_HANJA, 0x07, 0x91);
  CHECK(!cider::panel::evdev_key_to_hid(KEY_UNKNOWN).has_value());
  CHECK(cider::panel::is_modifier_usage(HidUsage{0x07, 0xE1}));
  CHECK(!cider::panel::is_modifier_usage(HidUsage{0x07, 0x04}));
  CHECK_EQ(cider::panel::evdev_button_to_mask(BTN_LEFT), std::optional<uint32_t>(1u));
  CHECK_EQ(cider::panel::evdev_button_to_mask(BTN_RIGHT), std::optional<uint32_t>(2u));
  CHECK_EQ(cider::panel::evdev_button_to_mask(BTN_MIDDLE), std::optional<uint32_t>(4u));
  // hostlink.h IDPT already defines 8 = back, 16 = forward (the guest exposes
  // five mouse buttons); Linux reports them as BTN_SIDE/BTN_EXTRA or aliases.
  CHECK_EQ(cider::panel::evdev_button_to_mask(BTN_SIDE), std::optional<uint32_t>(8u));
  CHECK_EQ(cider::panel::evdev_button_to_mask(BTN_EXTRA), std::optional<uint32_t>(16u));
  CHECK_EQ(cider::panel::evdev_button_to_mask(BTN_BACK), std::optional<uint32_t>(8u));
  CHECK_EQ(cider::panel::evdev_button_to_mask(BTN_FORWARD), std::optional<uint32_t>(16u));
  CHECK(!cider::panel::evdev_button_to_mask(BTN_TASK).has_value());

  const auto record = cider::panel::encode_key_record({0x07, 0x04}, true);
  CHECK_EQ(cider::panel::load_le32(record.data()), cider::panel::kMagicKey);
  CHECK_EQ(cider::panel::load_le32(record.data() + 4), 0x07u);
  CHECK_EQ(cider::panel::load_le32(record.data() + 8), 0x04u);
  CHECK_EQ(cider::panel::load_le32(record.data() + 12), 1u);
  CHECK_EQ(cider::panel::load_le32(record.data() + 16), 0u);
}

struct RecordCapture {
  std::vector<std::vector<uint8_t>> records;
  InputEncoder::RecordSink sink() {
    return [this](const uint8_t* record, size_t size) {
      records.emplace_back(record, record + size);
    };
  }
  void clear() { records.clear(); }
};

void test_key_encoding_and_dedupe() {
  RecordCapture capture;
  InputEncoder encoder(capture.sink());
  encoder.set_panel_size(1280, 720);
  encoder.set_surface_size(1280, 720);
  encoder.set_focus(true);

  encoder.key_event(KEY_A, true);
  encoder.key_event(KEY_A, true);  // repeat must not emit a second down
  encoder.key_event(KEY_A, false);
  encoder.key_event(KEY_A, false);  // stray release must not emit

  CHECK_EQ(capture.records.size(), static_cast<size_t>(2));
  if (capture.records.size() == 2) {
    const auto& down = capture.records[0];
    const auto& up = capture.records[1];
    CHECK_EQ(cider::panel::load_le32(down.data()), cider::panel::kMagicKey);
    CHECK_EQ(cider::panel::load_le32(down.data() + 12), 1u);
    CHECK_EQ(cider::panel::load_le32(up.data() + 12), 0u);
    CHECK_EQ(cider::panel::load_le32(down.data() + 8), 0x04u);
  }
  CHECK_EQ(encoder.pressed_key_count(), static_cast<size_t>(0));
}

void test_xkb_modifiers_and_focus_release() {
  RecordCapture capture;
  InputEncoder encoder(capture.sink());
  CHECK(encoder.load_default_keymap());
  encoder.set_panel_size(1280, 720);
  encoder.set_surface_size(1280, 720);
  encoder.set_focus(true);

  encoder.pointer_motion(640, 360);
  encoder.key_event(KEY_LEFTCTRL, true);
  encoder.key_event(KEY_LEFTSHIFT, true);
  encoder.key_event(KEY_A, true);
  CHECK(encoder.modifier_active(Modifier::kControl));
  CHECK(encoder.modifier_active(Modifier::kShift));
  CHECK(encoder.xkb_effective_mods() != 0);
  encoder.pointer_button_event(BTN_LEFT, true);
  CHECK_EQ(encoder.buttons(), 1u);
  CHECK_EQ(encoder.pressed_key_count(), static_cast<size_t>(3));

  capture.clear();
  encoder.set_focus(false);
  CHECK(!encoder.focused());
  CHECK_EQ(encoder.pressed_key_count(), static_cast<size_t>(0));
  CHECK_EQ(encoder.buttons(), 0u);
  CHECK(!encoder.modifier_active(Modifier::kControl));
  CHECK(!encoder.modifier_active(Modifier::kShift));
  // Three key releases and one pointer-button release.
  CHECK_EQ(capture.records.size(), static_cast<size_t>(4));
  size_t key_releases = 0;
  size_t pointer_releases = 0;
  for (const auto& record : capture.records) {
    const uint32_t magic = cider::panel::load_le32(record.data());
    if (magic == cider::panel::kMagicKey) {
      ++key_releases;
      CHECK_EQ(cider::panel::load_le32(record.data() + 12), 0u);
    } else if (magic == cider::panel::kMagicPointer) {
      ++pointer_releases;
      CHECK_EQ(cider::panel::load_le32(record.data() + 4), 0u);  // buttons cleared
      CHECK_EQ(cider::panel::load_le32(record.data() + 8), 1u);  // absolute
    }
  }
  CHECK_EQ(key_releases, static_cast<size_t>(3));
  CHECK_EQ(pointer_releases, static_cast<size_t>(1));

  // Unfocused input is dropped entirely.
  capture.clear();
  encoder.key_event(KEY_B, true);
  encoder.pointer_motion(10, 10);
  encoder.pointer_button_event(BTN_RIGHT, true);
  encoder.pointer_axis_event(WaylandAxis::kVertical, 10.0);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(0));

  encoder.set_focus(true);
  encoder.key_event(KEY_B, true);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 12), 1u);
  encoder.set_focus(false);
}

void test_pointer_mapping_and_buttons() {
  RecordCapture capture;
  InputEncoder encoder(capture.sink());
  encoder.set_panel_size(1280, 720);
  encoder.set_surface_size(800, 800);
  encoder.set_focus(true);

  float u = 0.0f;
  float v = 0.0f;
  CHECK(cider::panel::surface_to_panel_normalized(1280, 720, 800, 800, 400, 400, &u, &v));
  CHECK(nearly_equal(u, 0.5f));
  CHECK(nearly_equal(v, 0.5f));

  capture.clear();
  encoder.pointer_motion(400, 400);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  if (capture.records.size() == 1) {
    const auto& record = capture.records[0];
    CHECK_EQ(cider::panel::load_le32(record.data()), cider::panel::kMagicPointer);
    CHECK_EQ(cider::panel::load_le32(record.data() + 4), 0u);
    CHECK_EQ(cider::panel::load_le32(record.data() + 8), 1u);
    CHECK(nearly_equal(cider::panel::load_le_f32(record.data() + 12), 0.5f));
    CHECK(nearly_equal(cider::panel::load_le_f32(record.data() + 16), 0.5f));
  }

  capture.clear();
  encoder.pointer_button_event(BTN_LEFT, true);
  encoder.pointer_button_event(BTN_RIGHT, true);
  encoder.pointer_button_event(BTN_MIDDLE, true);
  encoder.pointer_button_event(BTN_LEFT, false);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(4));
  const uint32_t expected_buttons[] = {1, 3, 7, 6};
  for (size_t i = 0; i < capture.records.size() && i < 4; ++i) {
    CHECK_EQ(cider::panel::load_le32(capture.records[i].data()), cider::panel::kMagicPointer);
    CHECK_EQ(cider::panel::load_le32(capture.records[i].data() + 4), expected_buttons[i]);
    CHECK_EQ(cider::panel::load_le32(capture.records[i].data() + 8), 1u);
  }
  CHECK_EQ(encoder.buttons(), 6u);
}

void test_wheel_directions() {
  const auto vertical = cider::panel::wheel_from_wayland_axis(WaylandAxis::kVertical, 20.0);
  CHECK(nearly_equal(vertical.dy, -2.0f));  // Wayland positive down -> IDCR positive up
  CHECK(nearly_equal(vertical.dx, 0.0f));
  const auto horizontal = cider::panel::wheel_from_wayland_axis(WaylandAxis::kHorizontal, -10.0);
  CHECK(nearly_equal(horizontal.dy, 0.0f));
  CHECK(nearly_equal(horizontal.dx, 1.0f));  // Wayland negative left -> IDCR positive left

  RecordCapture capture;
  InputEncoder encoder(capture.sink());
  encoder.set_panel_size(1280, 720);
  encoder.set_surface_size(1280, 720);
  encoder.set_focus(true);
  capture.clear();
  encoder.pointer_axis_event(WaylandAxis::kVertical, 20.0);
  encoder.pointer_axis_event(WaylandAxis::kHorizontal, -10.0);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(2));
  if (capture.records.size() == 2) {
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data()), cider::panel::kMagicWheel);
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 4), -2.0f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 8), 0.0f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[1].data() + 4), 0.0f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[1].data() + 8), 1.0f));
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 12), 0u);
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 16), 0u);
  }
}

void test_hidpi_pointer_geometry_recompute() {
  RecordCapture capture;
  InputEncoder encoder(capture.sink());
  encoder.set_focus(true);

  // 3K 3:2 panel inside a 1440x900 16:10 window: content is 1350x900 at x=45,
  // so surface (720, 450) is the panel centre.
  encoder.pointer_enter(720.0, 450.0);  // before the first frame sets the panel size
  CHECK_EQ(capture.records.size(), static_cast<size_t>(0));
  encoder.set_panel_size(3000, 2000);
  encoder.set_surface_size(1440, 900);
  auto normalized = encoder.pointer_normalized();
  CHECK(nearly_equal(normalized.first, 0.5f));
  CHECK(nearly_equal(normalized.second, 0.5f));

  // The first button press after the first frame must use the remembered
  // surface position, not a made-up default centre or a dropped event.
  encoder.pointer_button_event(BTN_LEFT, true);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  if (capture.records.size() == 1) {
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data()), cider::panel::kMagicPointer);
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 4), 1u);
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 12), 0.5f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 16), 0.5f));
  }

  // Moving then resizing the window without another motion event must still
  // map the last surface-local point through the new geometry (the Wayland
  // click location is the last enter/motion, in surface-local coordinates).
  capture.clear();
  encoder.pointer_motion(1395.0, 900.0);  // right/bottom edge of the old 1440x900 surface
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  encoder.set_surface_size(2880, 1800);
  capture.clear();
  encoder.pointer_button_event(BTN_RIGHT, true);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  if (capture.records.size() == 1) {
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 4), 3u);
    // panel 3000x2000 inside 2880x1800: content 2700x1800 at x=90.
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 12),
                       (1395.0f - 90.0f) / 2700.0f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 16), 0.5f));
  }

  // A panel resolution change updates the letterbox without a pointer move.
  encoder.set_panel_size(3000, 1500);  // 2:1 panel inside 2880x1800: 2880x1440 at y=180
  capture.clear();
  encoder.pointer_button_event(BTN_RIGHT, false);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  if (capture.records.size() == 1) {
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 4), 1u);
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 12),
                       1395.0f / 2880.0f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 16),
                       (900.0f - 180.0f) / 1440.0f));
  }

  // Before the panel size is known a click is dropped instead of inventing a
  // centre coordinate.
  RecordCapture unknown;
  InputEncoder fresh(unknown.sink());
  fresh.set_focus(true);
  fresh.pointer_enter(10.0, 10.0);
  fresh.pointer_button_event(BTN_LEFT, true);
  CHECK_EQ(unknown.records.size(), static_cast<size_t>(0));
  CHECK_EQ(fresh.buttons(), 0u);
}

void test_pointer_leave_and_disconnect_state() {
  RecordCapture capture;
  InputEncoder encoder(capture.sink());
  encoder.set_panel_size(1280, 720);
  encoder.set_surface_size(1280, 720);
  encoder.set_focus(true);

  encoder.pointer_motion(640.0, 360.0);
  encoder.pointer_button_event(BTN_LEFT, true);
  encoder.pointer_button_event(BTN_MIDDLE, true);
  CHECK_EQ(encoder.buttons(), 5u);
  capture.clear();
  encoder.pointer_leave();  // focus left the surface while buttons were held
  CHECK_EQ(encoder.buttons(), 0u);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  if (capture.records.size() == 1) {
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data()), cider::panel::kMagicPointer);
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 4), 0u);
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 8), 1u);
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 12), 0.5f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 16), 0.5f));
  }
  capture.clear();
  encoder.pointer_button_event(BTN_LEFT, false);  // stray release after leave
  encoder.pointer_leave();
  CHECK_EQ(capture.records.size(), static_cast<size_t>(0));

  // Side buttons use the wire protocol's back/forward bits.
  encoder.pointer_enter(320.0, 180.0);
  capture.clear();
  encoder.pointer_button_event(BTN_SIDE, true);
  encoder.pointer_button_event(BTN_EXTRA, true);
  encoder.pointer_button_event(BTN_LEFT, true);
  encoder.pointer_button_event(BTN_SIDE, false);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(4));
  const uint32_t expected_masks[] = {8u, 24u, 25u, 17u};
  for (size_t i = 0; i < capture.records.size() && i < 4; ++i) {
    CHECK_EQ(cider::panel::load_le32(capture.records[i].data()), cider::panel::kMagicPointer);
    CHECK_EQ(cider::panel::load_le32(capture.records[i].data() + 4), expected_masks[i]);
  }
  CHECK_EQ(encoder.buttons(), 17u);

  // Disconnect: held keys/buttons are cleared without emitting, focus and the
  // pointer position stay, and the next press is not mistaken for a repeat.
  encoder.key_event(KEY_LEFTCTRL, true);
  encoder.key_event(KEY_A, true);
  CHECK_EQ(encoder.buttons(), 17u);
  CHECK_EQ(encoder.pressed_key_count(), static_cast<size_t>(2));
  capture.clear();
  encoder.reset_held_state();
  CHECK_EQ(capture.records.size(), static_cast<size_t>(0));
  CHECK_EQ(encoder.buttons(), 0u);
  CHECK_EQ(encoder.pressed_key_count(), static_cast<size_t>(0));
  CHECK(encoder.focused());
  CHECK(!encoder.modifier_active(Modifier::kControl));
  capture.clear();
  encoder.pointer_motion(650.0, 360.0);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));
  if (capture.records.size() == 1) {
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 4), 0u);
  }
  capture.clear();
  encoder.key_event(KEY_A, true);
  encoder.key_event(KEY_A, false);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(2));
  encoder.set_focus(false);
}

void test_axis_accumulator_and_frame_encoding() {
  cider::panel::PointerAxisAccumulator accumulator;
  double vertical = 0.0;
  double horizontal = 0.0;
  accumulator.add_axis(WaylandAxis::kVertical, 4.0);
  accumulator.add_axis(WaylandAxis::kVertical, 6.0);
  accumulator.add_axis(WaylandAxis::kHorizontal, -10.0);
  CHECK(accumulator.take(WaylandAxis::kVertical, &vertical));
  CHECK(nearly_equal(vertical, 10.0));
  CHECK(accumulator.take(WaylandAxis::kHorizontal, &horizontal));
  CHECK(nearly_equal(horizontal, -10.0));
  CHECK(!accumulator.take(WaylandAxis::kVertical, &vertical));

  // axis_value120 (120 per detent) wins over the continuous axis value in the
  // same frame and accumulates within the frame.
  accumulator.add_axis(WaylandAxis::kVertical, 5.0);
  accumulator.add_value120(WaylandAxis::kVertical, 60);
  CHECK(accumulator.take(WaylandAxis::kVertical, &vertical));
  CHECK(nearly_equal(vertical, 5.0));  // half a detent in 10-unit continuous scale
  accumulator.add_value120(WaylandAxis::kVertical, -30);
  accumulator.add_value120(WaylandAxis::kVertical, -90);
  CHECK(accumulator.take(WaylandAxis::kVertical, &vertical));
  CHECK(nearly_equal(vertical, -10.0));

  // axis_relative_direction inverted: undo the host natural-scrolling flip so
  // the guest receives the device direction.
  accumulator.set_relative_direction(WaylandAxis::kVertical, true);
  accumulator.add_axis(WaylandAxis::kVertical, 10.0);
  CHECK(accumulator.take(WaylandAxis::kVertical, &vertical));
  CHECK(nearly_equal(vertical, -10.0));
  accumulator.add_axis(WaylandAxis::kHorizontal, 10.0);
  CHECK(accumulator.take(WaylandAxis::kHorizontal, &horizontal));
  CHECK(nearly_equal(horizontal, 10.0));  // direction flag was per-frame

  // axis_discrete fallback when the continuous value is zero.
  accumulator.add_axis(WaylandAxis::kVertical, 0.0);
  accumulator.add_discrete(WaylandAxis::kVertical, 2);
  CHECK(accumulator.take(WaylandAxis::kVertical, &vertical));
  CHECK(nearly_equal(vertical, 20.0));

  // A zero stop event clears state and is not emitted.
  accumulator.add_axis(WaylandAxis::kVertical, 0.0);
  CHECK(!accumulator.take(WaylandAxis::kVertical, &vertical));

  RecordCapture capture;
  InputEncoder encoder(capture.sink());
  encoder.set_panel_size(1280, 720);
  encoder.set_surface_size(1280, 720);
  encoder.set_focus(true);
  accumulator.set_relative_direction(WaylandAxis::kVertical, true);
  accumulator.add_axis(WaylandAxis::kVertical, 10.0);  // natural-scroll flipped
  accumulator.add_axis(WaylandAxis::kHorizontal, -20.0);
  CHECK(accumulator.take(WaylandAxis::kVertical, &vertical));
  CHECK(accumulator.take(WaylandAxis::kHorizontal, &horizontal));
  encoder.pointer_axis_frame(vertical, horizontal);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(1));  // one diagonal record
  if (capture.records.size() == 1) {
    CHECK_EQ(cider::panel::load_le32(capture.records[0].data()), cider::panel::kMagicWheel);
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 4), 1.0f));
    CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[0].data() + 8), 2.0f));
  }
  capture.clear();
  encoder.pointer_axis_frame(0.0, 0.0);
  CHECK_EQ(capture.records.size(), static_cast<size_t>(0));
}

void test_input_write_queue_pointer_coalescing() {
  using cider::panel::InputWriteQueue;
  constexpr size_t kRecordSize = cider::panel::kInputRecordBytes;
  int fds[2];
  const int rc = socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds);
  CHECK_EQ(rc, 0);
  if (rc != 0) return;

  InputWriteQueue queue;
  // A 5000 Hz hover stream during a peer stall used to overflow the 1024
  // record queue and disconnect the panel.  Absolute motion records with the
  // same button state coalesce to the newest position once the run is
  // established.
  bool all_pushed = true;
  for (uint32_t i = 0; i < 5000; ++i) {
    const auto record = cider::panel::encode_pointer_record(
        0, true, static_cast<float>(i) / 10000.0f, 0.5f);
    if (!queue.push(record.data(), record.size())) all_pushed = false;
  }
  CHECK(all_pushed);
  std::vector<uint8_t> received;
  while (!queue.empty()) {
    CHECK(queue.flush(fds[0]) != InputWriteQueue::Result::kError);
    uint8_t bytes[4096];
    for (;;) {
      const ssize_t n = recv(fds[1], bytes, sizeof(bytes), 0);
      if (n <= 0) break;
      received.insert(received.end(), bytes, bytes + n);
    }
  }
  CHECK_EQ(received.size(), 2 * kRecordSize);
  if (received.size() == 2 * kRecordSize) {
    CHECK(nearly_equal(cider::panel::load_le_f32(received.data() + 12), 0.0f));
    CHECK(nearly_equal(cider::panel::load_le_f32(received.data() + 12 + kRecordSize),
                      4999.0f / 10000.0f));
  }

  // Button transitions stay explicit, key/wheel records are bars, and every
  // run collapses to its last position.
  auto motion = [](uint32_t buttons, float x) {
    return cider::panel::encode_pointer_record(buttons, true, x, 0.5f);
  };
  const auto m0 = motion(0, 0.1f);
  const auto press = motion(1, 0.2f);
  const auto drag1 = motion(1, 0.3f);
  const auto drag2 = motion(1, 0.4f);
  const auto drag3 = motion(1, 0.9f);
  const auto release = motion(0, 0.5f);
  const auto hover1 = motion(0, 0.6f);
  const auto hover2 = motion(0, 0.7f);
  const auto key = cider::panel::encode_key_record({0x07, 0x04}, true);
  const auto hover3 = motion(0, 0.8f);
  const auto hover4 = motion(0, 0.9f);
  for (const auto* record : {&m0, &press, &drag1, &drag2, &drag3, &release, &hover1, &hover2,
                             &key, &hover3, &hover4}) {
    CHECK(queue.push(record->data(), record->size()));
  }
  std::vector<uint8_t> bar_records;
  CHECK(queue.flush(fds[0]) != InputWriteQueue::Result::kError);
  uint8_t bytes[4096];
  for (;;) {
    const ssize_t n = recv(fds[1], bytes, sizeof(bytes), 0);
    if (n <= 0) break;
    bar_records.insert(bar_records.end(), bytes, bytes + n);
  }
  const std::vector<uint8_t> expected = [&] {
    std::vector<uint8_t> out;
    for (const auto* rec : {&m0, &press, &drag3, &release, &hover2, &key, &hover4}) {
      out.insert(out.end(), rec->begin(), rec->end());
    }
    return out;
  }();
  CHECK(bar_records == expected);
  close(fds[1]);
  close(fds[0]);
}

void test_input_write_queue_backpressure() {
  using cider::panel::InputWriteQueue;
  constexpr size_t kRecordSize = cider::panel::kInputRecordBytes;
  int fds[2];
  const int rc = socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds);
  CHECK_EQ(rc, 0);
  if (rc != 0) return;
  const int small = 1024;
  CHECK_EQ(setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);

  InputWriteQueue queue;
  std::array<uint8_t, kRecordSize> record{};
  std::vector<uint8_t> expected;
  for (size_t i = 0; i < InputWriteQueue::kCapacity / kRecordSize; ++i) {
    record[0] = static_cast<uint8_t>(i);
    record[1] = static_cast<uint8_t>(i >> 8);
    CHECK(queue.push(record.data(), record.size()));
    expected.insert(expected.end(), record.begin(), record.end());
  }
  CHECK(!queue.push(record.data(), record.size()));
  CHECK_EQ(queue.flush(fds[0]), InputWriteQueue::Result::kBlocked);

  std::vector<uint8_t> received;
  // Only some bytes went through: a new record must fit, while all queued
  // bytes stay in order even when the pending buffer is compacted.
  CHECK(queue.push(record.data(), record.size()));
  expected.insert(expected.end(), record.begin(), record.end());
  for (int cycle = 0; cycle < 64; ++cycle) {
    uint8_t bytes[4096];
    while (const ssize_t n = recv(fds[1], bytes, sizeof(bytes), 0)) {
      if (n < 0) break;
      received.insert(received.end(), bytes, bytes + n);
    }
    if (queue.empty()) break;
    CHECK(queue.flush(fds[0]) != InputWriteQueue::Result::kError);
  }
  CHECK(queue.empty());
  CHECK_EQ(received, expected);
  close(fds[1]);
  CHECK(queue.push(record.data(), record.size()));
  CHECK_EQ(queue.flush(fds[0]), InputWriteQueue::Result::kError);
  queue.clear();
  CHECK(queue.empty());
  close(fds[0]);
}

void test_shm_zero_copy_protocol() {
  const auto opt_on = cider::panel::encode_shm_opt_in(true);
  CHECK_EQ(cider::panel::load_le32(opt_on.data()), cider::panel::kMagicShmOptIn);
  CHECK_EQ(cider::panel::load_le32(opt_on.data() + 4), 1u);
  const auto opt_off = cider::panel::encode_shm_opt_in(false);
  CHECK_EQ(cider::panel::load_le32(opt_off.data() + 4), 0u);

  struct ShmSink final : FrameDecoder::Sink {
    void on_frame(const FrameDescriptor&) override {}
    void on_shm_init(const cider::panel::ShmInitMessage& init) override { inits.push_back(init); }
    void on_shm_frame(const cider::panel::ShmFrameMessage& f) override { frames.push_back(f); }
    std::vector<cider::panel::ShmInitMessage> inits;
    std::vector<cider::panel::ShmFrameMessage> frames;
  } sink;

  std::vector<uint8_t> wire(32, 0);
  cider::panel::store_le32(wire.data() + 0, cider::panel::kMagicShmInit);
  cider::panel::store_le32(wire.data() + 4, 1440u);
  cider::panel::store_le32(wire.data() + 8, 900u);
  cider::panel::store_le32(wire.data() + 12, (3u << 24) | (1440u * 4u));
  cider::panel::store_le32(wire.data() + 16, cider::panel::kMagicShmFrame);
  cider::panel::store_le32(wire.data() + 20, 2u | (42u << 8));
  cider::panel::store_le32(wire.data() + 24, (100u << 16) | 200u);
  cider::panel::store_le32(wire.data() + 28, (300u << 16) | 400u);

  FrameDecoder decoder;
  for (size_t i = 0; i < wire.size(); i += 5) {
    const size_t n = std::min<size_t>(5, wire.size() - i);
    CHECK(decoder.feed(wire.data() + i, n, sink) == DecodeError::kNone);
  }
  CHECK_EQ(sink.inits.size(), 1u);
  if (sink.inits.size() == 1u) {
    CHECK_EQ(sink.inits[0].width, 1440u);
    CHECK_EQ(sink.inits[0].height, 900u);
    CHECK_EQ(sink.inits[0].stride, 5760u);
    CHECK_EQ(sink.inits[0].slots, 3u);
  }
  CHECK_EQ(sink.frames.size(), 1u);
  if (sink.frames.size() == 1u) {
    CHECK_EQ(sink.frames[0].slot, 2u);
    CHECK_EQ(sink.frames[0].sequence, 42u);
    CHECK_EQ(sink.frames[0].dirty_x, 100u);
    CHECK_EQ(sink.frames[0].dirty_y, 200u);
    CHECK_EQ(sink.frames[0].dirty_w, 300u);
    CHECK_EQ(sink.frames[0].dirty_h, 400u);
  }

  const std::vector<uint8_t> src_xrgb = {
      0x11, 0x22, 0x33, 0xFF, 0x44, 0x55, 0x66, 0xFF,
      0x77, 0x88, 0x99, 0xFF, 0xAA, 0xBB, 0xCC, 0xFF,
  };
  std::vector<uint8_t> dst_1to1(16, 0);
  CHECK(cider::panel::render_xrgb_letterbox_xrgb(src_xrgb.data(), 2, 2, 8, dst_1to1.data(),
                                                 dst_1to1.size(), 2, 2, 8));
  CHECK(dst_1to1 == src_xrgb);
}

void test_no_pictures_opt_in_encoding() {
  const auto exclude = cider::panel::encode_no_pictures_opt_in(true);
  CHECK_EQ(exclude.size(), cider::panel::kInputRecordBytes);
  CHECK_EQ(cider::panel::load_le32(exclude.data()), cider::panel::kMagicNoPicturesOptIn);
  CHECK_EQ(cider::panel::load_le32(exclude.data()), 0x504e4449u);
  CHECK_EQ(cider::panel::load_le32(exclude.data() + 4), 1u);
  CHECK_EQ(cider::panel::load_le32(exclude.data() + 8), 0u);
  CHECK_EQ(cider::panel::load_le32(exclude.data() + 12), 0u);
  CHECK_EQ(cider::panel::load_le32(exclude.data() + 16), 0u);

  const auto include_all = cider::panel::encode_no_pictures_opt_in(false);
  CHECK_EQ(include_all.size(), cider::panel::kInputRecordBytes);
  CHECK_EQ(cider::panel::load_le32(include_all.data()), cider::panel::kMagicNoPicturesOptIn);
  CHECK_EQ(cider::panel::load_le32(include_all.data() + 4), 0u);
  CHECK_EQ(cider::panel::load_le32(include_all.data() + 8), 0u);
}

struct TestCase {
  const char* name;
  void (*run)();
};

}  // namespace

int main() {
  const TestCase tests[] = {
      {"frame_2x2_color_block", test_frame_2x2},
      {"segmented_reads_and_control_messages", test_segmented_reads_and_control_messages},
      {"payload_cannot_look_like_control", test_payload_cannot_look_like_control},
      {"malformed_dimensions", test_malformed_dimensions},
      {"unsupported_magic", test_unsupported_magic},
      {"reconnect_drops_partial_and_resets_sequence",
       test_reconnect_drops_partial_frame_and_resets_sequence},
      {"row_padding_conversion", test_row_padding_and_conversion},
      {"letterbox_render_and_mapping", test_letterbox_render_and_mapping},
      {"frame_descriptor_release_and_dmabuf_slot", test_frame_descriptor_release},
      {"evdev_hid_mapping", test_evdev_hid_mapping},
      {"key_encoding_and_dedupe", test_key_encoding_and_dedupe},
      {"xkb_modifiers_and_focus_release", test_xkb_modifiers_and_focus_release},
      {"pointer_mapping_and_buttons", test_pointer_mapping_and_buttons},
      {"hidpi_pointer_geometry_recompute", test_hidpi_pointer_geometry_recompute},
      {"pointer_leave_and_disconnect_state", test_pointer_leave_and_disconnect_state},
      {"wheel_directions", test_wheel_directions},
      {"axis_accumulator_and_frame_encoding", test_axis_accumulator_and_frame_encoding},
      {"input_write_queue_pointer_coalescing", test_input_write_queue_pointer_coalescing},
      {"input_write_queue_backpressure", test_input_write_queue_backpressure},
      {"shm_zero_copy_protocol", test_shm_zero_copy_protocol},
      {"no_pictures_opt_in_encoding", test_no_pictures_opt_in_encoding},
  };

  int failed_tests = 0;
  for (const TestCase& test : tests) {
    const int failures_before = g_failures;
    std::fprintf(stdout, "[ RUN      ] %s\n", test.name);
    test.run();
    if (g_failures == failures_before) {
      std::fprintf(stdout, "[       OK ] %s\n", test.name);
    } else {
      ++failed_tests;
      std::fprintf(stdout, "[  FAILED  ] %s\n", test.name);
    }
  }

  std::fprintf(stdout, "\n%d checks, %d failure(s), %zu test case(s), %d failed test(s)\n",
               g_checks, g_failures, sizeof(tests) / sizeof(tests[0]), failed_tests);
  return g_failures == 0 ? 0 : 1;
}
