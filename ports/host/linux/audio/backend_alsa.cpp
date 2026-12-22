// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: ALSA playback backend.
//
// A dedicated write thread drains the preallocated SPSC ring into the PCM
// device in whole periods; an underrun is filled with silence (counted by the
// ring) and an ALSA xrun is recovered in place without dropping the frames
// already taken from the ring.  Used when PipeWire is not present.  Built only
// when `alsa` (libasound) was found at configure time (CIDER_HAVE_ALSA).
//
// The device is ALSA's "default" unless CIDER_ALSA_DEVICE names another PCM
// (for example "plughw:0,0" or "sysdefault").

#if defined(CIDER_HAVE_ALSA)

#include <alsa/asoundlib.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <thread>
#include <utility>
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
    if (format.channels != 2 || format.bits_per_sample != 16) {
      if (error) *error = "alsa backend supports only 16-bit stereo";
      return false;
    }
    ring_ = &ring;
    format_ = format;
    frames_out_.store(0, std::memory_order_relaxed);
    xruns_.store(0, std::memory_order_relaxed);
    write_failed_.store(false, std::memory_order_relaxed);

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
    period_frames_ = format_.sample_rate / 100;  // 10 ms at the stream rate
    if (period_frames_ == 0) period_frames_ = 1;
    scratch_.assign(period_frames_, StereoFrame{});
    running_.store(true, std::memory_order_relaxed);
    thread_ = std::thread([this] { loop(); });
    return true;
  }

  void stop() override {
    if (thread_.joinable()) {
      running_.store(false, std::memory_order_relaxed);
      thread_.join();
    }
    if (pcm_) {
      // Let the device play out the periods already handed to it; a dead or
      // disconnected device just fails the drain and is closed either way.
      snd_pcm_drain(pcm_);
      snd_pcm_close(pcm_);
      pcm_ = nullptr;
    }
  }

  std::string status() const override {
    std::string s = "frames=" +
                    std::to_string(frames_out_.load(std::memory_order_relaxed)) +
                    " overrun=" + std::to_string(ring_ ? ring_->overrun_frames() : 0) +
                    " underrun=" + std::to_string(ring_ ? ring_->underrun_frames() : 0) +
                    " xruns=" + std::to_string(xruns_.load(std::memory_order_relaxed));
    if (write_failed_.load(std::memory_order_relaxed)) s += " write_failed=1";
    return s;
  }

  std::uint64_t frames_consumed() const override {
    return frames_out_.load(std::memory_order_relaxed);
  }

 private:
  void loop() {
    while (running_.load(std::memory_order_relaxed)) {
      ring_->pop_with_silence(scratch_.data(), period_frames_);
      std::size_t offset = 0;
      while (offset < period_frames_ && running_.load(std::memory_order_relaxed)) {
        const snd_pcm_sframes_t remaining =
            static_cast<snd_pcm_sframes_t>(period_frames_ - offset);
        const snd_pcm_sframes_t wrote = snd_pcm_writei(pcm_, scratch_.data() + offset, remaining);
        if (wrote < 0) {
          if (wrote == -EINTR) continue;
          if (wrote == -EPIPE || wrote == -ESTRPIPE) {
            // Xrun (or suspend): recover and retry the same unplayed tail.
            xruns_.fetch_add(1, std::memory_order_relaxed);
            int rc;
            do {
              rc = snd_pcm_recover(pcm_, static_cast<int>(wrote), 1);
            } while (rc == -EINTR);
            if (rc < 0) {
              write_failed_.store(true, std::memory_order_relaxed);
              return;
            }
            continue;
          }
          write_failed_.store(true, std::memory_order_relaxed);
          return;
        }
        if (wrote == 0) continue;
        offset += static_cast<std::size_t>(wrote);
        frames_out_.fetch_add(static_cast<std::uint64_t>(wrote), std::memory_order_relaxed);
      }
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
  std::atomic<std::uint64_t> frames_out_{0};
  std::atomic<std::uint64_t> xruns_{0};
  std::atomic<bool> write_failed_{false};
};

}  // namespace

AudioBackend* create_alsa_backend() {
  const char* device = std::getenv("CIDER_ALSA_DEVICE");
  return new AlsaBackend(device && *device ? device : "default");
}

}  // namespace cider::audio

#endif  // CIDER_HAVE_ALSA
