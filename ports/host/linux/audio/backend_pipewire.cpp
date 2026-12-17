// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: PipeWire playback backend.
//
// The PipeWire process callback is the real-time consumer: it dequeues one
// buffer, fills it from the preallocated SPSC ring (pop_with_silence fills the
// tail with silence and counts an underrun), and queues it back.  It performs
// no blocking I/O, no dynamic allocation and no logging.  The ring is the only
// hand-off from the reader thread, so PipeWire may freely convert elsewhere.
//
// Built only when libpipewire-0.3 was found at configure time
// (CIDER_HAVE_PIPEWIRE).  If it was requested explicitly on a host without the
// development package, create_backend() reports BLOCKED (exit 77) instead.

#if defined(CIDER_HAVE_PIPEWIRE)

#include <pipewire/pipewire.h>
#include <pipewire/core.h>
#include <pipewire/stream.h>
#include <pipewire/thread-loop.h>
#include <spa/param/audio/format-utils.h>
#include <spa/param/audio/raw.h>
#include <spa/pod/builder.h>

#include <cstdint>
#include <string>

#include "audio_backend.h"

namespace cider::audio {
namespace {

class PipeWireBackend final : public AudioBackend {
 public:
  ~PipeWireBackend() override { stop(); }

  const char* name() const override { return "pipewire"; }

  bool start(const AudioFormat& format, SpscRingBuffer& ring, std::string* error) override {
    if (stream_) {
      if (error) *error = "pipewire backend already started";
      return false;
    }
    ring_ = &ring;
    format_ = format;

    pw_init(nullptr, nullptr);

    loop_ = pw_thread_loop_new("cider-audio", nullptr);
    if (!loop_) {
      if (error) *error = "pw_thread_loop_new failed";
      return false;
    }
    context_ = pw_context_new(pw_thread_loop_get_loop(loop_), nullptr, 0);
    if (!context_) {
      if (error) *error = "pw_context_new failed";
      return false;
    }
    if (pw_thread_loop_start(loop_) < 0) {
      if (error) *error = "pw_thread_loop_start failed";
      return false;
    }
    core_ = pw_context_connect(context_, nullptr, 0);
    if (!core_) {
      if (error) *error = "cannot connect to the PipeWire daemon (not running?)";
      return false;
    }

    stream_ = pw_stream_new(core_, "cider-audio", nullptr);
    if (!stream_) {
      if (error) *error = "pw_stream_new failed";
      return false;
    }
    stream_events_ = {};
    stream_events_.version = PW_VERSION_STREAM_EVENTS;
    stream_events_.process = &PipeWireBackend::on_process;
    stream_events_.state_changed = &PipeWireBackend::on_state_changed;
    pw_stream_add_listener(stream_, &stream_listener_, &stream_events_, this);

    uint8_t pod_buf[1024];
    spa_pod_builder builder = SPA_POD_BUILDER_INIT(pod_buf, sizeof(pod_buf));
    spa_audio_info_raw info = {};
    info.format = SPA_AUDIO_FORMAT_S16;
    info.rate = format_.sample_rate;
    info.channels = format_.channels;
    info.position[0] = SPA_AUDIO_CHANNEL_FL;
    if (format_.channels > 1) info.position[1] = SPA_AUDIO_CHANNEL_FR;
    const spa_pod* params[1];
    params[0] = spa_format_audio_raw_build(&builder, SPA_PARAM_EnumFormat, &info);

    pw_thread_loop_lock(loop_);
    const int rc = pw_stream_connect(
        stream_, PW_DIRECTION_OUTPUT, PW_ID_ANY,
        static_cast<pw_stream_flags>(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS |
                                     PW_STREAM_FLAG_RT_PROCESS),
        params, 1);
    pw_thread_loop_unlock(loop_);
    if (rc < 0) {
      if (error) *error = "pw_stream_connect failed";
      return false;
    }
    return true;
  }

  void stop() override {
    if (loop_) {
      pw_thread_loop_lock(loop_);
      if (stream_) {
        pw_stream_disconnect(stream_);
        pw_stream_destroy(stream_);
        stream_ = nullptr;
      }
      pw_thread_loop_unlock(loop_);
    }
    if (core_) {
      pw_core_disconnect(core_);
      core_ = nullptr;
    }
    if (loop_) {
      pw_thread_loop_stop(loop_);
    }
    if (context_) {
      pw_context_destroy(context_);
      context_ = nullptr;
    }
    if (loop_) {
      pw_thread_loop_destroy(loop_);
      loop_ = nullptr;
    }
    pw_deinit();
  }

  std::string status() const override {
    return "frames=" + std::to_string(frames_out_) +
           " overrun=" + std::to_string(ring_ ? ring_->overrun_frames() : 0) +
           " underrun=" + std::to_string(ring_ ? ring_->underrun_frames() : 0);
  }

  std::uint64_t frames_consumed() const override { return frames_out_; }

 private:
  // Runs on the PipeWire real-time data thread.
  static void on_process(void* userdata) {
    auto* self = static_cast<PipeWireBackend*>(userdata);
    pw_buffer* buffer = pw_stream_dequeue_buffer(self->stream_);
    if (!buffer) return;
    spa_buffer* buf = buffer->buffer;
    if (!buf->datas[0].data) {
      pw_stream_queue_buffer(self->stream_, buffer);
      return;
    }
    const uint32_t bytes_per_frame = 4;  // S16 stereo
    uint32_t max_frames = buf->datas[0].maxsize / bytes_per_frame;
    uint64_t requested = buffer->requested ? buffer->requested : max_frames;
    uint32_t frames = static_cast<uint32_t>(requested < max_frames ? requested : max_frames);
    auto* dst = static_cast<StereoFrame*>(buf->datas[0].data);
    self->ring_->pop_with_silence(dst, frames);
    self->frames_out_ += frames;
    buf->datas[0].chunk->offset = 0;
    buf->datas[0].chunk->stride = static_cast<int32_t>(bytes_per_frame);
    buf->datas[0].chunk->size = frames * bytes_per_frame;
    pw_stream_queue_buffer(self->stream_, buffer);
  }

  static void on_state_changed(void* userdata, pw_stream_state old, pw_stream_state state,
                               const char* error) {
    (void)userdata;
    (void)old;
    (void)state;
    (void)error;
    // Errors surface through the ring's counters and the process callback; we
    // do not log from the RT-adjacent path.
  }

  pw_thread_loop* loop_ = nullptr;
  pw_context* context_ = nullptr;
  pw_core* core_ = nullptr;
  pw_stream* stream_ = nullptr;
  pw_stream_events stream_events_{};
  spa_hook stream_listener_{};
  SpscRingBuffer* ring_ = nullptr;
  AudioFormat format_{};
  std::uint64_t frames_out_ = 0;
};

}  // namespace

AudioBackend* create_pipewire_backend() { return new PipeWireBackend(); }

}  // namespace cider::audio

#endif  // CIDER_HAVE_PIPEWIRE
