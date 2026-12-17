// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: ALSA playback backend.
//
// A dedicated write thread drains the preallocated SPSC ring into the PCM
// device in whole periods; an underrun is filled with silence (counted by the
// ring) and an ALSA xrun triggers snd_pcm_prepare() and continues.  Used when
// PipeWire is not present.  Built only when `alsa` (libasound) was found at
// configure time (CIDER_HAVE_ALSA).

#if defined(CIDER_HAVE_ALSA)

#include <alsa/asoundlib.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

#include "audio_backend.h"

namespace cider::audio {
namespace {

class AlsaBackend final : public AudioBackend {
 public:
  explicit AlsaBackend(std::string device) : device_(std::move(device)) {}
  ~AlsaBackend() override { stop(); }

  const char* name() const override { return "alsa"; }

  bool start(const AudioFormat& format, SpscRingBuffer& ring, std::string* error) override {
    if (thread_.joinable()) {
      if (error) *error = "alsa backend already started";
      return false;
    }
    ring_ = &ring;
    format_ = format;

    int rc = snd_pcm_open(&pcm_, device_.c_str(), SND_PCM_STREAM_PLAYBACK, 0);
    if (rc < 0) {
      if (error) *error = std::string("snd_pcm_open('") + device_ + "') failed: " +
                          snd_strerror(rc);
      pcm_ = nullptr;
      return false;
    }
    rc = snd_pcm_set_params(pcm_, SND_PCM_FORMAT_S16_LE, SND_PCM_ACCESS_RW_INTERLEAVED,
                            format_.channels, format_.sample_rate, 1 /* soft resample */,
                            50000 /* 50 ms latency */);
    if (rc < 0) {
      if (error) *error = std::string("snd_pcm_set_params failed: ") + snd_strerror(rc);
      snd_pcm_close(pcm_);
      pcm_ = nullptr;
      return false;
    }
    period_frames_ = 480;  // 10 ms at 48 kHz; recomputed below
    period_frames_ = format_.sample_rate / 100;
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
    if (pcm_) {
      snd_pcm_drop(pcm_);
      snd_pcm_close(pcm_);
      pcm_ = nullptr;
    }
  }

  std::string status() const override {
    return "frames=" + std::to_string(frames_out_) +
           " overrun=" + std::to_string(ring_ ? ring_->overrun_frames() : 0) +
           " underrun=" + std::to_string(ring_ ? ring_->underrun_frames() : 0) +
           " xruns=" + std::to_string(xruns_);
  }

  std::uint64_t frames_consumed() const override { return frames_out_; }

 private:
  void loop() {
    while (running_.load(std::memory_order_relaxed)) {
      ring_->pop_with_silence(scratch_.data(), period_frames_);
      snd_pcm_sframes_t wrote =
          snd_pcm_writei(pcm_, scratch_.data(), static_cast<snd_pcm_uframes_t>(period_frames_));
      if (wrote < 0) {
        // An xrun (EPIPE) or suspend: recover and keep going.
        if (wrote == -EPIPE || wrote == -ESTRPIPE || wrote == -EINTR) {
          ++xruns_;
          snd_pcm_prepare(pcm_);
          continue;
        }
        break;
      }
      frames_out_ += static_cast<std::uint64_t>(wrote);
    }
  }

  std::string device_;
  snd_pcm_t* pcm_ = nullptr;
  SpscRingBuffer* ring_ = nullptr;
  AudioFormat format_{};
  std::atomic<bool> running_{false};
  std::thread thread_;
  std::size_t period_frames_ = 0;
  std::vector<StereoFrame> scratch_;
  std::uint64_t frames_out_ = 0;
  std::uint64_t xruns_ = 0;
};

}  // namespace

AudioBackend* create_alsa_backend() { return new AlsaBackend("default"); }

}  // namespace cider::audio

#endif  // CIDER_HAVE_ALSA
