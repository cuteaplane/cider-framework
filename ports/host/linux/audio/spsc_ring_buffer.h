// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: preallocated lock-free single-producer /
// single-consumer ring of stereo frames.
//
// One frame is one interleaved 16-bit stereo sample pair (4 bytes on the wire),
// matching the PCM that follows an 'IDAU' header (kernel/hostlink.h lines
// 65-71).  The ring is sized once in the constructor (rounded up to a power of
// two); push()/pop()/pop_with_silence() perform no blocking I/O, no dynamic
// allocation and no logging, so the consumer side (a real-time audio callback)
// is safe to call at any priority.
//
// Dropping and filling are counted, as required:
//   * overrun  - a producer push that does not fit drops whole frames and is
//                counted in overrun_frames();
//   * underrun - a consumer pop that cannot be satisfied fills silence and is
//                counted in underrun_frames() (pop_with_silence only).

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace cider::audio {

// One interleaved stereo sample: left then right, little-endian S16 on the
// wire.  std::vector<StereoFrame> is byte-identical to packed S16LE stereo.
struct StereoFrame {
  int16_t left = 0;
  int16_t right = 0;
};

static_assert(sizeof(StereoFrame) == 4, "a stereo frame is exactly 4 bytes");

class SpscRingBuffer {
 public:
  explicit SpscRingBuffer(std::size_t min_capacity_frames) {
    std::size_t cap = 1;
    while (cap < min_capacity_frames) cap <<= 1;
    capacity_ = cap;
    mask_ = cap - 1;
    buf_.resize(cap);
  }

  SpscRingBuffer(const SpscRingBuffer&) = delete;
  SpscRingBuffer& operator=(const SpscRingBuffer&) = delete;

  std::size_t capacity() const noexcept { return capacity_; }

  // Frames currently readable.
  std::size_t available() const noexcept {
    const std::size_t w = write_.load(std::memory_order_acquire);
    const std::size_t r = read_.load(std::memory_order_acquire);
    return w - r;
  }

  // Frames a producer can still write.  A snapshot; may be stale if the
  // producer/consumer run concurrently.
  std::size_t free_space() const noexcept { return capacity_ - available(); }

  // Producer side.  Writes at most `count` frames and returns how many were
  // written.  Frames that do not fit are dropped whole (never partially) and
  // added to the overrun counter.
  std::size_t push(const StereoFrame* src, std::size_t count) noexcept {
    const std::size_t w = write_.load(std::memory_order_relaxed);
    const std::size_t r = read_.load(std::memory_order_acquire);
    const std::size_t free_frames = capacity_ - (w - r);
    const std::size_t n = count < free_frames ? count : free_frames;
    for (std::size_t i = 0; i < n; ++i) buf_[(w + i) & mask_] = src[i];
    write_.store(w + n, std::memory_order_release);
    if (n < count) overruns_.fetch_add(count - n, std::memory_order_relaxed);
    return n;
  }

  // Consumer side.  Reads at most `count` frames and returns how many were
  // actually read (the caller decides what to do with the shortfall).
  std::size_t pop(StereoFrame* dst, std::size_t count) noexcept {
    const std::size_t r = read_.load(std::memory_order_relaxed);
    const std::size_t w = write_.load(std::memory_order_acquire);
    const std::size_t used = w - r;
    const std::size_t n = count < used ? count : used;
    for (std::size_t i = 0; i < n; ++i) dst[i] = buf_[(r + i) & mask_];
    read_.store(r + n, std::memory_order_release);
    return n;
  }

  // Consumer side convenience for an audio device that always wants `count`
  // frames: read what is there, fill the rest with silence, count the gap as an
  // underrun.  Returns the number of real frames (the rest are silence).
  std::size_t pop_with_silence(StereoFrame* dst, std::size_t count) noexcept {
    const std::size_t n = pop(dst, count);
    if (n < count) {
      for (std::size_t i = n; i < count; ++i) dst[i] = StereoFrame{};
      underruns_.fetch_add(count - n, std::memory_order_relaxed);
    }
    return n;
  }

  std::uint64_t overrun_frames() const noexcept {
    return overruns_.load(std::memory_order_relaxed);
  }
  std::uint64_t underrun_frames() const noexcept {
    return underruns_.load(std::memory_order_relaxed);
  }
  void reset_counters() noexcept {
    overruns_.store(0, std::memory_order_relaxed);
    underruns_.store(0, std::memory_order_relaxed);
  }

  // Producer-only discard of everything queued (for example after a reconnect,
  // while the pipeline is stopped).  Not safe against a concurrent consumer.
  void clear() noexcept {
    read_.store(write_.load(std::memory_order_acquire), std::memory_order_release);
  }

 private:
  std::vector<StereoFrame> buf_;
  std::size_t capacity_ = 0;
  std::size_t mask_ = 0;
  std::atomic<std::size_t> write_{0};  // producer index (monotonic)
  std::atomic<std::size_t> read_{0};   // consumer index (monotonic)
  std::atomic<std::uint64_t> overruns_{0};
  std::atomic<std::uint64_t> underruns_{0};
};

}  // namespace cider::audio
