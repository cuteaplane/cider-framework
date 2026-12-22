// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: the two hardware-free playback backends.
//
// Both drain the same ring as the real backends, on a dedicated thread that
// paces itself to the stream's sample rate (one 10 ms period at a time), so the
// underrun/overrun accounting and frame handling are exercised exactly as they
// are for a sound card.  They let the pipeline be verified on a host with no
// sound card and no PipeWire/ALSA development package.
//
//   * null - discards the samples (counts what it drained);
//   * file - records exactly what was played (including underrun silence) to a
//            little-endian S16 stereo WAV file, for offline frequency analysis.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "audio_backend.h"

namespace cider::audio {
namespace {

// Paces a consumer thread to the stream rate and hands whole periods to a
// subclass.  The ring consumer path (pop_with_silence) is the same lock-free,
// allocation-free call the PipeWire callback makes.
class PacedBackend : public AudioBackend {
 public:
  ~PacedBackend() override { stop(); }

  bool start(const AudioFormat& format, SpscRingBuffer& ring, std::string* error) override {
    if (running_.load()) {
      if (error) *error = "backend already started";
      return false;
    }
    ring_ = &ring;
    format_ = format;
    if (!on_start(format, error)) return false;
    period_frames_ = format.sample_rate / 100;  // 10 ms
    if (period_frames_ == 0) period_frames_ = 1;
    scratch_.assign(period_frames_, StereoFrame{});
    running_.store(true);
    thread_ = std::thread([this] { loop(); });
    return true;
  }

  void stop() override {
    if (thread_.joinable()) {
      running_.store(false);
      thread_.join();
    }
    if (started_) {
      started_ = false;
      on_stop();
    }
  }

  std::uint64_t frames_consumed() const override {
    return frames_out_.load(std::memory_order_relaxed);
  }

  std::string status() const override {
    std::string s = "frames=" + std::to_string(frames_out_.load(std::memory_order_relaxed)) +
                    " overrun=" + std::to_string(ring_ ? ring_->overrun_frames() : 0) +
                    " underrun=" + std::to_string(ring_ ? ring_->underrun_frames() : 0);
    s += extra_status();
    return s;
  }

 protected:
  virtual bool on_start(const AudioFormat& format, std::string* error) = 0;
  virtual void consume(const StereoFrame* frames, std::size_t count) = 0;
  virtual void on_stop() {}
  virtual std::string extra_status() const { return {}; }

  void mark_started() { started_ = true; }

 private:
  void loop() {
    using clock = std::chrono::steady_clock;
    const auto period = std::chrono::microseconds(
        static_cast<std::int64_t>(1000000) * period_frames_ / format_.sample_rate);
    auto next = clock::now();
    while (running_.load(std::memory_order_relaxed)) {
      ring_->pop_with_silence(scratch_.data(), period_frames_);
      consume(scratch_.data(), period_frames_);
      frames_out_.fetch_add(period_frames_, std::memory_order_relaxed);
      next += period;
      std::this_thread::sleep_until(next);
    }
  }

  std::atomic<bool> running_{false};
  bool started_ = false;
  std::thread thread_;
  SpscRingBuffer* ring_ = nullptr;
  AudioFormat format_{};
  std::size_t period_frames_ = 0;
  std::vector<StereoFrame> scratch_;
  std::atomic<std::uint64_t> frames_out_{0};
};

class NullBackend final : public PacedBackend {
 public:
  const char* name() const override { return "null"; }

 protected:
  bool on_start(const AudioFormat& format, std::string* error) override {
    (void)format;
    (void)error;
    mark_started();
    return true;
  }
  void consume(const StereoFrame* frames, std::size_t count) override {
    (void)frames;
    (void)count;  // discarded on purpose
  }
};

// --- WAV file recording -----------------------------------------------------

void put_le16(std::uint8_t* p, std::uint16_t v) {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8);
}
void put_le32(std::uint8_t* p, std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8);
  p[2] = static_cast<std::uint8_t>(v >> 16);
  p[3] = static_cast<std::uint8_t>(v >> 24);
}

class FileBackend final : public PacedBackend {
 public:
  explicit FileBackend(std::string path) : path_(std::move(path)) {}
  ~FileBackend() override { stop(); }

  const char* name() const override { return "file"; }

 protected:
  bool on_start(const AudioFormat& format, std::string* error) override {
    file_ = std::fopen(path_.c_str(), "wb");
    if (!file_) {
      if (error) *error = "cannot open '" + path_ + "' for recording";
      return false;
    }
    format_ = format;
    data_bytes_ = 0;
    // Reserve the 44-byte canonical PCM WAV header; patch sizes on stop.
    std::uint8_t hdr[44] = {};
    std::fwrite(hdr, 1, sizeof hdr, file_);
    mark_started();
    return true;
  }

  void consume(const StereoFrame* frames, std::size_t count) override {
    if (!file_) return;
    std::uint8_t buf[512 * 4];
    std::size_t done = 0;
    while (done < count) {
      std::size_t batch = count - done;
      if (batch > 512) batch = 512;
      for (std::size_t i = 0; i < batch; ++i) {
        put_le16(buf + i * 4 + 0, static_cast<std::uint16_t>(frames[done + i].left));
        put_le16(buf + i * 4 + 2, static_cast<std::uint16_t>(frames[done + i].right));
      }
      std::fwrite(buf, 1, batch * 4, file_);
      done += batch;
    }
    data_bytes_.fetch_add(static_cast<std::uint64_t>(count) * 4, std::memory_order_relaxed);
  }

  void on_stop() override {
    if (!file_) return;
    const std::uint64_t bytes = data_bytes_.load(std::memory_order_relaxed);
    std::uint8_t hdr[44] = {};
    std::memcpy(hdr + 0, "RIFF", 4);
    put_le32(hdr + 4, static_cast<std::uint32_t>(36 + bytes));
    std::memcpy(hdr + 8, "WAVE", 4);
    std::memcpy(hdr + 12, "fmt ", 4);
    put_le32(hdr + 16, 16);
    put_le16(hdr + 20, 1);  // PCM
    put_le16(hdr + 22, static_cast<std::uint16_t>(format_.channels));
    put_le32(hdr + 24, format_.sample_rate);
    put_le32(hdr + 28, format_.sample_rate * format_.channels * (format_.bits_per_sample / 8));
    put_le16(hdr + 32, static_cast<std::uint16_t>(format_.channels * (format_.bits_per_sample / 8)));
    put_le16(hdr + 34, static_cast<std::uint16_t>(format_.bits_per_sample));
    std::memcpy(hdr + 36, "data", 4);
    put_le32(hdr + 40, static_cast<std::uint32_t>(bytes));
    std::fseek(file_, 0, SEEK_SET);
    std::fwrite(hdr, 1, sizeof hdr, file_);
    std::fclose(file_);
    file_ = nullptr;
  }

  std::string extra_status() const override {
    return " wav_bytes=" + std::to_string(data_bytes_.load(std::memory_order_relaxed));
  }

 private:
  std::string path_;
  std::FILE* file_ = nullptr;
  AudioFormat format_{};
  std::atomic<std::uint64_t> data_bytes_{0};
};

}  // namespace

AudioBackend* create_null_backend() { return new NullBackend(); }
AudioBackend* create_file_backend(const std::string& path) { return new FileBackend(path); }

}  // namespace cider::audio
