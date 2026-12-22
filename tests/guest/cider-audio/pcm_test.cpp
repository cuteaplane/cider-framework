// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: the `pcm` verifier.
//
// A guest-free, hardware-free unit test of the Linux audio pipeline's pure
// pieces:
//   * the 'IDAU' streaming decoder (header parse, arbitrary segmentation,
//     residual bytes, rejection of illegal parameters);
//   * the preallocated SPSC ring (whole-frame drops on overrun, silence on
//     underrun, frame alignment under a slow reader);
//   * a 5 second left 440 Hz / right 660 Hz stereo signal, recovered end to end
//     and checked with a Goertzel/DFT frequency estimate, channel order and no
//     clipping.
//
// Exits 0 when every check passes, 1 otherwise.  It needs no sound card, no
// PipeWire/ALSA development package, no guest and no macOS SDK.

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "idau_decoder.h"
#include "spsc_ring_buffer.h"

using cider::audio::IdauDecoder;
using cider::audio::IdauError;
using cider::audio::IdauFormat;
using cider::audio::SpscRingBuffer;
using cider::audio::StereoFrame;

namespace {

int g_checks = 0;
int g_failures = 0;

void check_impl(bool ok, const char* what, int line) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::printf("FAIL: %s (pcm_test.cpp:%d)\n", what, line);
  }
}

#define CHECK(cond) check_impl((cond), #cond, __LINE__)
#define CHECK_MSG(cond, msg) check_impl((cond), (msg), __LINE__)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

constexpr std::uint32_t kRate = 48000;

std::array<std::uint8_t, cider::audio::kIdauHeaderBytes> make_header(
    std::uint32_t magic, std::uint32_t rate, std::uint32_t channels, std::uint32_t bits) {
  std::array<std::uint8_t, cider::audio::kIdauHeaderBytes> h{};
  auto put = [&](std::size_t off, std::uint32_t v) {
    h[off + 0] = static_cast<std::uint8_t>(v);
    h[off + 1] = static_cast<std::uint8_t>(v >> 8);
    h[off + 2] = static_cast<std::uint8_t>(v >> 16);
    h[off + 3] = static_cast<std::uint8_t>(v >> 24);
  };
  put(0, magic);
  put(4, rate);
  put(8, channels);
  put(12, bits);
  return h;
}

std::vector<std::uint8_t> frames_to_bytes(const std::vector<StereoFrame>& frames) {
  std::vector<std::uint8_t> out(frames.size() * 4);
  for (std::size_t i = 0; i < frames.size(); ++i) {
    const std::uint16_t l = static_cast<std::uint16_t>(frames[i].left);
    const std::uint16_t r = static_cast<std::uint16_t>(frames[i].right);
    out[i * 4 + 0] = static_cast<std::uint8_t>(l);
    out[i * 4 + 1] = static_cast<std::uint8_t>(l >> 8);
    out[i * 4 + 2] = static_cast<std::uint8_t>(r);
    out[i * 4 + 3] = static_cast<std::uint8_t>(r >> 8);
  }
  return out;
}

// A stereo tone: left f_left, right f_right, amplitude `amp` (peak sample).
std::vector<StereoFrame> make_tone(double seconds, std::uint32_t rate, double f_left,
                                   double f_right, double amp) {
  const std::size_t n = static_cast<std::size_t>(seconds * rate);
  std::vector<StereoFrame> frames(n);
  const double two_pi = 2.0 * M_PI;
  for (std::size_t i = 0; i < n; ++i) {
    const double t = static_cast<double>(i) / rate;
    frames[i].left = static_cast<std::int16_t>(std::lround(amp * std::sin(two_pi * f_left * t)));
    frames[i].right = static_cast<std::int16_t>(std::lround(amp * std::sin(two_pi * f_right * t)));
  }
  return frames;
}

struct CollectingSink : IdauDecoder::Sink {
  std::vector<StereoFrame> frames;
  IdauFormat format{};
  bool got_format = false;
  int format_count = 0;

  void on_format(const IdauFormat& f) override {
    format = f;
    got_format = true;
    ++format_count;
  }
  void on_frames(const StereoFrame* data, std::size_t count) override {
    frames.insert(frames.end(), data, data + count);
  }
};

// Goertzel power of one real signal at an arbitrary frequency (a one-bin DFT).
double goertzel_power(const std::vector<std::int16_t>& x, double rate, double freq) {
  const double w = 2.0 * M_PI * freq / rate;
  const double coeff = 2.0 * std::cos(w);
  double s_prev = 0.0, s_prev2 = 0.0;
  for (double v : x) {
    const double s = v + coeff * s_prev - s_prev2;
    s_prev2 = s_prev;
    s_prev = s;
  }
  return s_prev * s_prev + s_prev2 * s_prev2 - coeff * s_prev * s_prev2;
}

// Finely scans [lo, hi] and returns the frequency with peak Goertzel power.
double estimate_frequency(const std::vector<std::int16_t>& x, double rate, double lo, double hi,
                          double step) {
  double best_freq = lo;
  double best_power = -1.0;
  for (double f = lo; f <= hi + 1e-9; f += step) {
    const double p = goertzel_power(x, rate, f);
    if (p > best_power) {
      best_power = p;
      best_freq = f;
    }
  }
  return best_freq;
}

// Extracts one channel of a frame window as int16 samples.
std::vector<std::int16_t> channel_window(const std::vector<StereoFrame>& frames, bool left,
                                         std::size_t begin, std::size_t end) {
  std::vector<std::int16_t> out;
  out.reserve(end - begin);
  for (std::size_t i = begin; i < end && i < frames.size(); ++i)
    out.push_back(left ? frames[i].left : frames[i].right);
  return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

void test_header_parse() {
  CollectingSink sink;
  IdauDecoder decoder;
  const auto h = make_header(cider::audio::kIdauMagic, 48000, 2, 16);
  std::vector<StereoFrame> frames = {{100, -100}, {200, -200}, {300, -300}};
  std::vector<std::uint8_t> stream(h.begin(), h.end());
  const auto pcm = frames_to_bytes(frames);
  stream.insert(stream.end(), pcm.begin(), pcm.end());
  const IdauError e = decoder.feed(stream.data(), stream.size(), sink);

  CHECK(e == IdauError::kNone);
  CHECK(sink.got_format);
  CHECK(sink.format_count == 1);
  CHECK(sink.format.sample_rate == 48000);
  CHECK(sink.format.channels == 2);
  CHECK(sink.format.bits_per_sample == 16);
  CHECK(decoder.header_done());
  CHECK(sink.frames.size() == frames.size());
  bool same = sink.frames.size() == frames.size();
  for (std::size_t i = 0; same && i < frames.size(); ++i)
    same = sink.frames[i].left == frames[i].left && sink.frames[i].right == frames[i].right;
  CHECK(same);
}

void test_residual_byte_by_byte() {
  // 10 frames fed one byte at a time: every 4-byte frame straddles reads, so
  // this exercises the residual buffer at 1/2/3-byte boundaries.
  std::vector<StereoFrame> frames;
  for (int i = 0; i < 10; ++i)
    frames.push_back(StereoFrame{static_cast<std::int16_t>(i * 100 - 500),
                                 static_cast<std::int16_t>(-i * 100 + 500)});
  const auto h = make_header(cider::audio::kIdauMagic, 44100, 2, 16);
  std::vector<std::uint8_t> stream(h.begin(), h.end());
  const auto pcm = frames_to_bytes(frames);
  stream.insert(stream.end(), pcm.begin(), pcm.end());

  CollectingSink sink;
  IdauDecoder decoder;
  IdauError err = IdauError::kNone;
  for (std::uint8_t byte : stream) {
    err = decoder.feed(&byte, 1, sink);
    if (err != IdauError::kNone) break;
  }
  CHECK(err == IdauError::kNone);
  CHECK(sink.got_format);
  CHECK(sink.format.sample_rate == 44100);
  CHECK(sink.frames.size() == frames.size());
  bool same = sink.frames.size() == frames.size();
  for (std::size_t i = 0; same && i < frames.size(); ++i)
    same = sink.frames[i].left == frames[i].left && sink.frames[i].right == frames[i].right;
  CHECK(same);

  // Also feed with pseudo-random chunk sizes 1..7 and compare again.
  CollectingSink sink2;
  IdauDecoder decoder2;
  std::size_t pos = 0;
  std::uint32_t rng = 12345;
  while (pos < stream.size()) {
    rng = rng * 1103515245u + 12345u;
    std::size_t chunk = (rng >> 16) % 7 + 1;
    if (pos + chunk > stream.size()) chunk = stream.size() - pos;
    err = decoder2.feed(stream.data() + pos, chunk, sink2);
    if (err != IdauError::kNone) break;
    pos += chunk;
  }
  CHECK(err == IdauError::kNone);
  CHECK(sink2.frames.size() == frames.size());
  bool same2 = sink2.frames.size() == frames.size();
  for (std::size_t i = 0; same2 && i < frames.size(); ++i)
    same2 = sink2.frames[i].left == frames[i].left && sink2.frames[i].right == frames[i].right;
  CHECK(same2);
}

void test_five_second_tone() {
  // 5 s, left 440 Hz, right 660 Hz, fed through the decoder in 7-byte chunks.
  const std::vector<StereoFrame> tone = make_tone(5.0, kRate, 440.0, 660.0, 12000.0);
  const auto h = make_header(cider::audio::kIdauMagic, kRate, 2, 16);
  std::vector<std::uint8_t> stream(h.begin(), h.end());
  const auto pcm = frames_to_bytes(tone);
  stream.insert(stream.end(), pcm.begin(), pcm.end());

  CollectingSink sink;
  IdauDecoder decoder;
  IdauError err = IdauError::kNone;
  for (std::size_t pos = 0; pos < stream.size();) {
    std::size_t chunk = 7;
    if (pos + chunk > stream.size()) chunk = stream.size() - pos;
    err = decoder.feed(stream.data() + pos, chunk, sink);
    if (err != IdauError::kNone) break;
    pos += chunk;
  }
  CHECK(err == IdauError::kNone);
  CHECK(sink.got_format);
  CHECK(sink.format.sample_rate == kRate);
  CHECK(sink.frames.size() == tone.size());

  // Lossless round trip proves channel order and no dropped frames.
  bool identical = sink.frames.size() == tone.size();
  for (std::size_t i = 0; identical && i < tone.size(); ++i)
    identical = sink.frames[i].left == tone[i].left && sink.frames[i].right == tone[i].right;
  CHECK_MSG(identical, "decoded frames must be byte-identical to the generated tone");

  // Analyse the middle 3 seconds to avoid any edge.
  const std::size_t begin = 1 * kRate;
  const std::size_t end = 4 * kRate;
  const auto left = channel_window(sink.frames, true, begin, end);
  const auto right = channel_window(sink.frames, false, begin, end);

  const double f_left = estimate_frequency(left, kRate, 400.0, 480.0, 0.1);
  const double f_right = estimate_frequency(right, kRate, 620.0, 700.0, 0.1);
  std::printf("  measured left  = %.2f Hz (expect 440), right = %.2f Hz (expect 660)\n", f_left,
              f_right);
  CHECK_MSG(std::fabs(f_left - 440.0) <= 2.0, "left channel main frequency within 2 Hz of 440");
  CHECK_MSG(std::fabs(f_right - 660.0) <= 2.0, "right channel main frequency within 2 Hz of 660");

  // Channel order: a large gap between the two measured tones proves they are
  // not swapped (440 != 660 by 220 Hz).
  CHECK_MSG(std::fabs((f_right - f_left) - 220.0) <= 4.0,
            "left 440 / right 660 channel order preserved");

  // No clipping: every sample stays inside the S16 range with headroom.
  int peak = 0;
  bool clipped = false;
  for (const auto& f : sink.frames) {
    const int l = f.left < 0 ? -f.left : f.left;
    const int r = f.right < 0 ? -f.right : f.right;
    if (l > peak) peak = l;
    if (r > peak) peak = r;
    if (f.left == 32767 || f.left == -32768 || f.right == 32767 || f.right == -32768)
      clipped = true;
  }
  std::printf("  peak sample = %d (of 32767)\n", peak);
  CHECK_MSG(peak > 8000, "signal is present (peak well above silence)");
  CHECK_MSG(peak < 32767 && !clipped, "no clipped samples; full-scale never reached");
}

void test_ring_overrun_underrun() {
  // Capacity is rounded up to a power of two; 8 requested -> 8.
  SpscRingBuffer ring(8);
  CHECK(ring.capacity() == 8);
  CHECK(ring.available() == 0);

  std::vector<StereoFrame> src;
  for (int i = 0; i < 20; ++i)
    src.push_back(StereoFrame{static_cast<std::int16_t>(i), static_cast<std::int16_t>(-i)});

  // One push larger than the ring: exactly `capacity` accepted, the rest
  // dropped whole and counted.
  const std::size_t wrote = ring.push(src.data(), 20);
  CHECK(wrote == 8);
  CHECK(ring.available() == 8);
  CHECK(ring.overrun_frames() == 12);

  // Read back: the first 8 frames, intact and in order.
  std::vector<StereoFrame> out(8);
  const std::size_t got = ring.pop(out.data(), 8);
  CHECK(got == 8);
  bool order = true;
  for (std::size_t i = 0; i < 8; ++i)
    order = order && out[i].left == static_cast<int>(i) && out[i].right == -static_cast<int>(i);
  CHECK(order);
  CHECK(ring.available() == 0);

  // Partial-boundary push: a second push that only partially fits drops whole
  // remaining frames, never splitting a frame.
  SpscRingBuffer ring2(8);
  ring2.reset_counters();
  std::vector<StereoFrame> a = {{1, 1}, {2, 2}, {3, 3}, {4, 4}, {5, 5}};
  CHECK(ring2.push(a.data(), a.size()) == 5);
  std::vector<StereoFrame> b = {{6, 6}, {7, 7}, {8, 8}, {9, 9}, {10, 10}, {11, 11}};
  const std::size_t wrote_b = ring2.push(b.data(), b.size());  // only 3 fit
  CHECK(wrote_b == 3);
  CHECK(ring2.overrun_frames() == 3);
  CHECK(ring2.available() == 8);
  std::vector<StereoFrame> out2(8);
  CHECK(ring2.pop(out2.data(), 8) == 8);
  // first five are 1..5, next three are 6,7,8
  CHECK(out2[0].left == 1 && out2[4].left == 5);
  CHECK(out2[5].left == 6 && out2[6].left == 7 && out2[7].left == 8);

  // Underrun: request more than is buffered -> real frames, then silence, and
  // an underrun count for the gap.
  SpscRingBuffer ring3(8);
  std::vector<StereoFrame> c = {{10, -10}, {20, -20}, {30, -30}};
  CHECK(ring3.push(c.data(), c.size()) == 3);
  std::vector<StereoFrame> out3(8, StereoFrame{99, 99});
  const std::size_t real = ring3.pop_with_silence(out3.data(), 8);
  CHECK(real == 3);
  CHECK(ring3.underrun_frames() == 5);
  bool tail_silent = true;
  for (std::size_t i = 3; i < 8; ++i)
    tail_silent = tail_silent && out3[i].left == 0 && out3[i].right == 0;
  CHECK(tail_silent);
  // The real frames are preserved.
  CHECK(out3[0].left == 10 && out3[2].left == 30);
}

void test_slow_reader_frame_alignment() {
  // Producer races ahead of a slow consumer; the ring drops whole frames.  The
  // consumer must never see a torn or reordered frame, and every source frame
  // is either consumed or counted as dropped.
  constexpr int kTotal = 200;
  SpscRingBuffer ring(16);
  std::vector<int> consumed;

  for (int i = 0; i < kTotal; ++i) {
    StereoFrame f{static_cast<int16_t>(i), static_cast<int16_t>(i)};
    ring.push(&f, 1);
    // Consumer lags: only occasionally takes a couple of frames.
    if ((i % 5) == 0) {
      StereoFrame batch[2];
      const std::size_t n = ring.pop(batch, 2);
      for (std::size_t k = 0; k < n; ++k) {
        consumed.push_back(batch[k].left);
        // left and right stay equal: no frame was torn.
        CHECK(batch[k].left == batch[k].right);
      }
    }
  }
  // Drain the remainder.
  StereoFrame rest[32];
  for (;;) {
    const std::size_t n = ring.pop(rest, 32);
    if (n == 0) break;
    for (std::size_t k = 0; k < n; ++k) {
      consumed.push_back(rest[k].left);
      CHECK(rest[k].left == rest[k].right);
    }
  }

  // Accounting: consumed (real) + dropped overruns + still-buffered == pushed.
  CHECK(ring.available() == 0);
  CHECK(static_cast<std::size_t>(consumed.size()) + ring.overrun_frames() ==
        static_cast<std::size_t>(kTotal));
  // Consumed values strictly increase: order preserved, no duplication.
  bool increasing = true;
  for (std::size_t i = 1; i < consumed.size(); ++i)
    increasing = increasing && consumed[i] > consumed[i - 1];
  CHECK(increasing);
  CHECK_MSG(ring.overrun_frames() > 0, "a slow reader must have dropped some frames");
  CHECK_MSG(!consumed.empty(), "the slow reader still received real frames");
}

void test_disconnect_reconnect() {
  // First connection: header + 3.5 frames (leaves 2 residual bytes), then the
  // link drops.  A new connection starts with its own header; the residual must
  // not leak into it.
  const auto h1 = make_header(cider::audio::kIdauMagic, 48000, 2, 16);
  std::vector<StereoFrame> frames1 = {{1, 2}, {3, 4}, {5, 6}, {7, 8}};
  auto pcm1 = frames_to_bytes(frames1);
  pcm1.resize(pcm1.size() - 2);  // tear the last frame: 2 residual bytes
  std::vector<std::uint8_t> stream1(h1.begin(), h1.end());
  stream1.insert(stream1.end(), pcm1.begin(), pcm1.end());

  CollectingSink sink;
  IdauDecoder decoder;
  CHECK(decoder.feed(stream1.data(), stream1.size(), sink) == IdauError::kNone);
  CHECK(sink.frames.size() == 3);  // only 3 complete frames

  // Reconnect.
  decoder.reset();
  CHECK(!decoder.failed());
  CHECK(!decoder.header_done());

  const auto h2 = make_header(cider::audio::kIdauMagic, 44100, 2, 16);
  std::vector<StereoFrame> frames2 = {{100, 200}, {300, 400}};
  const auto pcm2 = frames_to_bytes(frames2);
  std::vector<std::uint8_t> stream2(h2.begin(), h2.end());
  stream2.insert(stream2.end(), pcm2.begin(), pcm2.end());

  CollectingSink sink2;
  CHECK(decoder.feed(stream2.data(), stream2.size(), sink2) == IdauError::kNone);
  CHECK(sink2.got_format);
  CHECK(sink2.format.sample_rate == 44100);
  CHECK(sink2.frames.size() == 2);
  CHECK(sink2.frames[0].left == 100 && sink2.frames[0].right == 200);
  CHECK(sink2.frames[1].left == 300 && sink2.frames[1].right == 400);
}

void test_reject_illegal() {
  struct Bad {
    std::uint32_t magic, rate, channels, bits;
    IdauError expected;
    const char* what;
  } bads[] = {
      {0x12345678u, 48000, 2, 16, IdauError::kUnsupportedMagic, "bad magic"},
      {cider::audio::kIdauMagic, 0, 2, 16, IdauError::kZeroSampleRate, "zero rate"},
      {cider::audio::kIdauMagic, 99999999, 2, 16, IdauError::kSampleRateTooHigh, "rate too high"},
      {cider::audio::kIdauMagic, 48000, 1, 16, IdauError::kUnsupportedChannels, "mono"},
      {cider::audio::kIdauMagic, 48000, 6, 16, IdauError::kUnsupportedChannels, "6ch"},
      {cider::audio::kIdauMagic, 48000, 2, 8, IdauError::kUnsupportedBits, "8-bit"},
      {cider::audio::kIdauMagic, 48000, 2, 24, IdauError::kUnsupportedBits, "24-bit"},
  };
  for (const auto& bad : bads) {
    CollectingSink sink;
    IdauDecoder decoder;
    const auto h = make_header(bad.magic, bad.rate, bad.channels, bad.bits);
    // Append a few PCM bytes so the invalid header is unambiguous.
    std::vector<std::uint8_t> stream(h.begin(), h.end());
    for (int i = 0; i < 8; ++i) stream.push_back(0);
    const IdauError e = decoder.feed(stream.data(), stream.size(), sink);
    CHECK_MSG(e == bad.expected, bad.what);
    CHECK(decoder.failed());
    CHECK(!decoder.header_done());
    CHECK_MSG(sink.frames.empty(), "no frames are emitted for an illegal header");
    // Latched: a second feed stays failed until reset().
    const std::uint8_t junk[4] = {0, 0, 0, 0};
    CHECK(decoder.feed(junk, sizeof junk, sink) == IdauError::kAlreadyFailed);
    decoder.reset();
    CHECK(!decoder.failed());
  }
}

void test_float32_decode() {
  // The wire format allows 32 = IEEE float (iPhone).  The decoder normalizes
  // to S16 stereo, clipping out-of-range values and treating NaN as silence.
  const auto h = make_header(cider::audio::kIdauMagic, 48000, 2, 32);
  const float samples[] = {
      0.0f,  0.5f,   // frame 0
      -0.5f, 1.0f,   // frame 1
      -1.0f, 2.0f,   // frame 2: right clips to full scale
      -2.0f, NAN,    // frame 3: left clips, NaN becomes silence
  };
  std::vector<std::uint8_t> stream(h.begin(), h.end());
  for (float v : samples) {
    std::uint32_t bits = 0;
    std::memcpy(&bits, &v, sizeof bits);
    for (int i = 0; i < 4; ++i)
      stream.push_back(static_cast<std::uint8_t>(bits >> (8 * i)));
  }

  // One byte per feed exercises the 8-byte frame residual path.
  CollectingSink sink;
  IdauDecoder decoder;
  for (std::uint8_t b : stream) {
    CHECK(decoder.feed(&b, 1, sink) == IdauError::kNone);
  }
  CHECK(sink.got_format);
  CHECK(sink.format.sample_rate == 48000);
  CHECK(sink.format.channels == 2);
  CHECK(sink.format.bits_per_sample == 32);
  CHECK(sink.frames.size() == 4);
  CHECK(sink.frames[0].left == 0 && sink.frames[0].right == 16384);
  CHECK(sink.frames[1].left == -16384 && sink.frames[1].right == 32767);
  CHECK(sink.frames[2].left == -32768 && sink.frames[2].right == 32767);
  CHECK(sink.frames[3].left == -32768 && sink.frames[3].right == 0);
}

void test_empty_and_partial_header() {
  // A partial header (fewer than 16 bytes) must not error or emit frames.
  CollectingSink sink;
  IdauDecoder decoder;
  const auto h = make_header(cider::audio::kIdauMagic, 48000, 2, 16);
  CHECK(decoder.feed(h.data(), 10, sink) == IdauError::kNone);
  CHECK(!decoder.header_done());
  CHECK(sink.frames.empty());
  CHECK(decoder.feed(h.data() + 10, 6, sink) == IdauError::kNone);
  CHECK(decoder.header_done());
  CHECK(sink.got_format);

  // Zero-length feed is a no-op.
  CHECK(decoder.feed(static_cast<const std::uint8_t*>(nullptr), 0, sink) == IdauError::kNone);
}

}  // namespace

int main() {
  std::printf("pcm_test: IDAU decoder + SPSC ring + 5s 440/660 Hz tone\n");
  const char* run_id = std::getenv("CIDER_P2_RUN_ID");
  if (run_id && *run_id) std::printf("RUN_ID: %s\n", run_id);

  test_header_parse();
  test_empty_and_partial_header();
  test_residual_byte_by_byte();
  test_five_second_tone();
  test_ring_overrun_underrun();
  test_slow_reader_frame_alignment();
  test_disconnect_reconnect();
  test_reject_illegal();
  test_float32_decode();

  std::printf("PCM TEST: %d checks, %d failed\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
