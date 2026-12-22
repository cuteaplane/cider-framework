// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: 'IDAU' audio stream decoder implementation.

#include "idau_decoder.h"

#include <cmath>
#include <cstring>
#include <limits>

namespace cider::audio {
namespace {

static_assert(sizeof(float) == 4 && std::numeric_limits<float>::is_iec559,
              "the 32-bit IDAU format is IEEE 754 binary32");

float load_float_le(const std::uint8_t* p) noexcept {
  const std::uint32_t bits = load_le32(p);
  float value;
  std::memcpy(&value, &bits, sizeof value);
  return value;
}

// The ring and every backend consume S16 stereo frames.  32-bit IEEE float is
// converted with rounding and hard clipping at full scale; NaN becomes silence
// instead of an undefined conversion.
std::int16_t float_to_s16(float v) noexcept {
  if (!(v > 0.0f)) {  // zero, negative or NaN
    if (!(v < 0.0f)) return 0;
    if (v <= -1.0f) return -32768;
    long r = std::lrintf(v * 32767.0f);
    if (r < -32768) r = -32768;
    return static_cast<std::int16_t>(r);
  }
  if (v >= 1.0f) return 32767;
  long r = std::lrintf(v * 32767.0f);
  if (r > 32767) r = 32767;
  return static_cast<std::int16_t>(r);
}

StereoFrame decode_s16_frame(const std::uint8_t* p) noexcept {
  StereoFrame frame;
  frame.left = static_cast<std::int16_t>(load_le16(p));
  frame.right = static_cast<std::int16_t>(load_le16(p + 2));
  return frame;
}

StereoFrame decode_f32_frame(const std::uint8_t* p) noexcept {
  StereoFrame frame;
  frame.left = float_to_s16(load_float_le(p));
  frame.right = float_to_s16(load_float_le(p + 4));
  return frame;
}

}  // namespace

const char* idau_error_name(IdauError error) noexcept {
  switch (error) {
    case IdauError::kNone:
      return "none";
    case IdauError::kUnsupportedMagic:
      return "first word is not 'IDAU'";
    case IdauError::kZeroSampleRate:
      return "sample rate is zero";
    case IdauError::kSampleRateTooHigh:
      return "sample rate is implausibly high";
    case IdauError::kUnsupportedChannels:
      return "channels is not 2 (only stereo is supported)";
    case IdauError::kUnsupportedBits:
      return "bits per sample is not 16 (S16) or 32 (IEEE float)";
    case IdauError::kAlreadyFailed:
      return "decoder already failed; reset() is required";
  }
  return "unknown";
}

void IdauDecoder::reset() noexcept {
  state_ = State::kHeader;
  error_ = IdauError::kNone;
  header_fill_ = 0;
  header_.fill(0);
  format_ = IdauFormat{};
  frame_bytes_ = 0;
  residual_fill_ = 0;
  residual_.fill(0);
}

IdauError IdauDecoder::fail(IdauError error) noexcept {
  error_ = error;
  return error;
}

IdauError IdauDecoder::feed(const std::uint8_t* data, std::size_t size, Sink& sink) {
  if (error_ != IdauError::kNone) return IdauError::kAlreadyFailed;

  std::size_t offset = 0;
  if (state_ == State::kHeader) {
    while (offset < size && header_fill_ < kIdauHeaderBytes) {
      header_[header_fill_++] = data[offset++];
    }
    if (header_fill_ < kIdauHeaderBytes) return IdauError::kNone;  // need more

    const std::uint32_t magic = load_le32(header_.data());
    const std::uint32_t rate = load_le32(header_.data() + 4);
    const std::uint32_t channels = load_le32(header_.data() + 8);
    const std::uint32_t bits = load_le32(header_.data() + 12);
    if (magic != kIdauMagic) return fail(IdauError::kUnsupportedMagic);
    if (rate == 0) return fail(IdauError::kZeroSampleRate);
    if (rate > kIdauMaxSampleRate) return fail(IdauError::kSampleRateTooHigh);
    if (channels != 2) return fail(IdauError::kUnsupportedChannels);
    if (bits != 16 && bits != 32) return fail(IdauError::kUnsupportedBits);

    format_ = IdauFormat{rate, channels, bits};
    frame_bytes_ = channels * (bits / 8);  // 4 for S16, 8 for F32
    state_ = State::kPcm;
    residual_fill_ = 0;
    sink.on_format(format_);
  }

  if (offset < size) process_pcm(data + offset, size - offset, sink);
  return IdauError::kNone;
}

void IdauDecoder::process_pcm(const std::uint8_t* data, std::size_t size, Sink& sink) {
  const std::size_t frame_bytes = frame_bytes_;
  const std::uint32_t bits = format_.bits_per_sample;
  if (frame_bytes == 0) return;  // header not parsed yet
  std::size_t i = 0;

  // 1. Top up the residual frame left over from the previous read.
  if (residual_fill_ > 0) {
    while (i < size && residual_fill_ < frame_bytes) residual_[residual_fill_++] = data[i++];
    if (residual_fill_ < frame_bytes) return;  // still short; keep waiting
    const StereoFrame frame = bits == 32 ? decode_f32_frame(residual_.data())
                                         : decode_s16_frame(residual_.data());
    sink.on_frames(&frame, 1);
    residual_fill_ = 0;
  }

  // 2. Emit every whole frame directly from this read, in bounded stack
  //    chunks (no heap allocation on the streaming path).
  const std::size_t remaining = size - i;
  const std::size_t whole_frames = remaining / frame_bytes;
  if (whole_frames > 0) {
    constexpr std::size_t kChunk = 512;
    StereoFrame scratch[kChunk];
    std::size_t done = 0;
    while (done < whole_frames) {
      std::size_t batch = whole_frames - done;
      if (batch > kChunk) batch = kChunk;
      const std::uint8_t* base = data + i + done * frame_bytes;
      if (bits == 32) {
        for (std::size_t k = 0; k < batch; ++k)
          scratch[k] = decode_f32_frame(base + k * frame_bytes);
      } else {
        for (std::size_t k = 0; k < batch; ++k)
          scratch[k] = decode_s16_frame(base + k * frame_bytes);
      }
      sink.on_frames(scratch, batch);
      done += batch;
    }
    i += whole_frames * frame_bytes;
  }

  // 3. Stash the 0-(frame_bytes-1) trailing bytes for the next read.
  while (i < size) residual_[residual_fill_++] = data[i++];
}

}  // namespace cider::audio
