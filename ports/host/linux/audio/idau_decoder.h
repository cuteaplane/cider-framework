// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: the 'IDAU' audio stream decoder.
//
// kernel/hostlink.h (lines 105-115): the guest's audio driver opens
// /dev/idroid-audio and first writes 16 bytes,
//   u32 'IDAU', u32 sample rate, u32 channels, u32 bits per sample,
// all little-endian, then the interleaved PCM it plays, one write per IO cycle.
// A read on the Linux side may carry any number of bytes: half a sample, one
// sample, several cycles.  This decoder consumes the header once, then turns
// the byte stream into fixed 4-byte stereo S16LE frames, preserving the
// trailing bytes between reads.  The wire carries 16-bit signed integer PCM
// (iPad and Mac) or 32-bit IEEE float PCM (iPhone); 32-bit float is converted
// to S16LE here so every playback backend consumes one canonical frame type.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "spsc_ring_buffer.h"  // StereoFrame

namespace cider::audio {

inline constexpr std::uint32_t kIdauMagic = 0x55414449u;  // 'IDAU' in LE bytes
inline constexpr std::size_t kIdauHeaderBytes = 16;

// The host link carries stereo, either 16-bit signed integer or 32-bit IEEE
// float (kernel/hostlink.h: "16 = signed integer, 32 = IEEE float, both little
// endian").  Sample rate is validated into a sane range.
inline constexpr std::uint32_t kIdauMaxSampleRate = 768000;

struct IdauFormat {
  std::uint32_t sample_rate = 0;
  std::uint32_t channels = 0;
  std::uint32_t bits_per_sample = 0;
};

enum class IdauError : std::uint32_t {
  kNone = 0,
  kUnsupportedMagic,     // first word is not 'IDAU'
  kZeroSampleRate,       // sample rate 0
  kSampleRateTooHigh,    // sample rate above kIdauMaxSampleRate
  kUnsupportedChannels,  // channels != 2
  kUnsupportedBits,      // bits per sample is not 16 or 32
  kAlreadyFailed,        // feed() after an error without reset()
};

const char* idau_error_name(IdauError error) noexcept;

inline std::uint16_t load_le16(const std::uint8_t* p) noexcept {
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) |
                                    (static_cast<std::uint16_t>(p[1]) << 8));
}

inline std::uint32_t load_le32(const std::uint8_t* p) noexcept {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

// Push-style streaming decoder.  The Sink receives the parsed format once and
// then the reconstructed stereo frames as they become complete.  A malformed
// stream returns the first error from feed() and latches it: the caller should
// stop that connection and reset() before a fresh one.
class IdauDecoder {
 public:
  struct Sink {
    virtual ~Sink() = default;
    virtual void on_format(const IdauFormat& format) { (void)format; }
    virtual void on_frames(const StereoFrame* frames, std::size_t count) = 0;
  };

  IdauDecoder() = default;
  IdauDecoder(const IdauDecoder&) = delete;
  IdauDecoder& operator=(const IdauDecoder&) = delete;

  // Feeds `size` bytes.  Returns kNone normally, or the first protocol error.
  // After an error, further calls return kAlreadyFailed until reset().
  IdauError feed(const std::uint8_t* data, std::size_t size, Sink& sink);
  IdauError feed(std::span<const std::uint8_t> data, Sink& sink) {
    return feed(data.data(), data.size(), sink);
  }

  // Drop any partial header/frames (a disconnect) so a fresh connection may
  // begin again with its own 16-byte header.
  void reset() noexcept;

  bool failed() const noexcept { return error_ != IdauError::kNone; }
  IdauError error() const noexcept { return error_; }
  bool header_done() const noexcept { return state_ == State::kPcm; }
  const IdauFormat& format() const noexcept { return format_; }

 private:
  enum class State { kHeader, kPcm };

  IdauError fail(IdauError error) noexcept;
  void process_pcm(const std::uint8_t* data, std::size_t size, Sink& sink);

  State state_ = State::kHeader;
  IdauError error_ = IdauError::kNone;
  std::array<std::uint8_t, kIdauHeaderBytes> header_{};
  std::size_t header_fill_ = 0;
  IdauFormat format_{};
  std::uint32_t frame_bytes_ = 0;  // 4 (S16) or 8 (F32), computed from bits
  std::array<std::uint8_t, 8> residual_{};
  std::size_t residual_fill_ = 0;
};

}  // namespace cider::audio
