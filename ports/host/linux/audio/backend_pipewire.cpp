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
// The stream advertises media.type=Audio, media.category=Playback and
// media.role=Music: PipeWire session managers (WirePlumber / pipewire-media-
// session) need the media category to link an AUTOCONNECT stream to the
// default sink.  Without them the stream connects to the daemon but stays
// unlinked and the guest plays into silence.
//
// Built only when libpipewire-0.3 was found at configure time
// (CIDER_HAVE_PIPEWIRE).  If it was requested explicitly on a host without the
// development package, create_backend() reports BLOCKED (exit 77) instead.

#if defined(CIDER_HAVE_PIPEWIRE)

#include <pipewire/pipewire.h>
#include <pipewire/core.h>
#include <pipewire/properties.h>
#include <pipewire/stream.h>
#include <pipewire/thread-loop.h>
#include <spa/param/audio/format-utils.h>
#include <spa/param/audio/raw.h>
#include <spa/pod/builder.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <string>

#include "audio_backend.h"

namespace cider::audio {
namespace {

class PipeWireBackend final : public AudioBackend {
 public:
  ~PipeWireBackend() override { stop(); }

  const char* name() const override { return "pipewire"; }

  bool start(const AudioFormat& format, SpscRingBuffer& ring, std::string* error) override {
    if (loop_ || stream_ || core_ || context_) {
      if (error) *error = "pipewire backend already started";
      return false;
    }
    if (format.channels != 2 || format.bits_per_sample != 16) {
      if (error) *error = "pipewire backend supports only 16-bit stereo";
      return false;
    }
    ring_ = &ring;
    format_ = format;
    frames_out_.store(0, std::memory_order_relaxed);
    state_error_.store(false, std::memory_order_relaxed);

    pw_init(nullptr, nullptr);
    pw_inited_ = true;

    loop_ = pw_thread_loop_new("cider-audio", nullptr);
    if (!loop_) return fail("pw_thread_loop_new failed", error);

    context_ = pw_context_new(pw_thread_loop_get_loop(loop_), nullptr, 0);
    if (!context_) return fail("pw_context_new failed", error);

    // Connect the core before the thread loop starts so every proxy is created
    // on the loop thread; all later stream calls are made under the loop lock.
    core_ = pw_context_connect(context_, nullptr, 0);
    if (!core_)
      return fail("cannot connect to the PipeWire daemon (not running?)", error);

    if (pw_thread_loop_start(loop_) < 0)
      return fail("pw_thread_loop_start failed", error);
    loop_started_ = true;

    uint8_t pod_buf[1024];
    spa_pod_builder builder = SPA_POD_BUILDER_INIT(pod_buf, sizeof(pod_buf));
    spa_audio_info_raw info = {};
    info.format = SPA_AUDIO_FORMAT_S16;
    info.rate = format_.sample_rate;
    info.channels = 2;
    info.position[0] = SPA_AUDIO_CHANNEL_FL;
    info.position[1] = SPA_AUDIO_CHANNEL_FR;
    const spa_pod* params[1];
    params[0] = spa_format_audio_raw_build(&builder, SPA_PARAM_EnumFormat, &info);
    if (!params[0]) return fail("cannot build the PipeWire audio format", error);

    // Media properties are what PipeWire's session manager uses to link an
    // AUTOCONNECT playback stream to the default sink; without them it stays
    // unlinked and silent.
    pw_properties* props = pw_properties_new(
        PW_KEY_MEDIA_TYPE, "Audio",
        PW_KEY_MEDIA_CATEGORY, "Playback",
        PW_KEY_MEDIA_ROLE, "Music",
        PW_KEY_APP_NAME, "Cider Audio",
        PW_KEY_NODE_NAME, "cider-audio",
        PW_KEY_NODE_DESCRIPTION, "Cider guest speaker",
        static_cast<const char*>(nullptr));
    if (!props) return fail("pw_properties_new failed", error);
    const char* target = std::getenv("CIDER_PIPEWIRE_TARGET");
    if (target && *target) pw_properties_set(props, "target.object", target);

    pw_thread_loop_lock(loop_);
    // pw_stream_new takes ownership of props (also when it fails).
    stream_ = pw_stream_new(core_, "cider-audio", props);
    if (!stream_) {
      pw_thread_loop_unlock(loop_);
      return fail("pw_stream_new failed", error);
    }
    stream_events_ = {};
    stream_events_.version = PW_VERSION_STREAM_EVENTS;
    stream_events_.process = &PipeWireBackend::on_process;
    stream_events_.state_changed = &PipeWireBackend::on_state_changed;
    pw_stream_add_listener(stream_, &stream_listener_, &stream_events_, this);

    const int rc = pw_stream_connect(
        stream_, PW_DIRECTION_OUTPUT, PW_ID_ANY,
        static_cast<pw_stream_flags>(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS |
                                     PW_STREAM_FLAG_RT_PROCESS),
        params, 1);
    pw_thread_loop_unlock(loop_);
    if (rc < 0) return fail("pw_stream_connect failed", error);
    connected_ = true;
    return true;
  }

  void stop() override {
    // Proxy teardown must run from the thread-loop context while the loop is
    // still running; disconnecting the core after pw_thread_loop_stop() emits
    // "impl_ext_end_proxy called from wrong context" and leaks proxies.
    const bool locked = loop_ && loop_started_;
    if (locked) pw_thread_loop_lock(loop_);
    if (stream_) {
      if (connected_) pw_stream_disconnect(stream_);
      pw_stream_destroy(stream_);
      connected_ = false;
      stream_ = nullptr;
    }
    if (core_) {
      pw_core_disconnect(core_);
      core_ = nullptr;
    }
    if (locked) pw_thread_loop_unlock(loop_);
    if (loop_ && loop_started_) {
      pw_thread_loop_stop(loop_);
      loop_started_ = false;
    }
    if (context_) {
      pw_context_destroy(context_);
      context_ = nullptr;
    }
    if (loop_) {
      pw_thread_loop_destroy(loop_);
      loop_ = nullptr;
    }
    if (pw_inited_) {
      pw_deinit();
      pw_inited_ = false;
    }
    ring_ = nullptr;
  }

  std::string status() const override {
    std::string s =
        "frames=" + std::to_string(frames_out_.load(std::memory_order_relaxed)) +
        " overrun=" + std::to_string(ring_ ? ring_->overrun_frames() : 0) +
        " underrun=" + std::to_string(ring_ ? ring_->underrun_frames() : 0);
    if (state_error_.load(std::memory_order_relaxed)) s += " pw_error=1";
    return s;
  }

  std::uint64_t frames_consumed() const override {
    return frames_out_.load(std::memory_order_relaxed);
  }

 private:
  bool fail(const char* message, std::string* error) {
    if (error) *error = message;
    stop();
    return false;
  }

  // Runs on the PipeWire real-time data thread.
  static void on_process(void* userdata) {
    auto* self = static_cast<PipeWireBackend*>(userdata);
    pw_buffer* buffer = pw_stream_dequeue_buffer(self->stream_);
    if (!buffer) return;
    spa_buffer* buf = buffer->buffer;
    if (!buf || buf->n_datas == 0 || !buf->datas[0].data || !buf->datas[0].chunk) {
      pw_stream_queue_buffer(self->stream_, buffer);
      return;
    }
    constexpr uint32_t kBytesPerFrame = sizeof(StereoFrame);  // S16 stereo
    const uint32_t max_frames = buf->datas[0].maxsize / kBytesPerFrame;
    uint64_t requested = buffer->requested ? buffer->requested : max_frames;
    if (requested > max_frames) requested = max_frames;
    const uint32_t frames = static_cast<uint32_t>(requested);
    if (frames > 0 && self->ring_) {
      auto* dst = static_cast<StereoFrame*>(buf->datas[0].data);
      self->ring_->pop_with_silence(dst, frames);
      self->frames_out_.fetch_add(frames, std::memory_order_relaxed);
    }
    buf->datas[0].chunk->offset = 0;
    buf->datas[0].chunk->stride = static_cast<int32_t>(kBytesPerFrame);
    buf->datas[0].chunk->size = frames * kBytesPerFrame;
    pw_stream_queue_buffer(self->stream_, buffer);
  }

  static void on_state_changed(void* userdata, pw_stream_state old, pw_stream_state state,
                               const char* error) {
    (void)old;
    (void)error;
    // Errors surface through the status line and the ring's counters; we do not
    // log from the RT-adjacent path.
    if (state == PW_STREAM_STATE_ERROR) {
      static_cast<PipeWireBackend*>(userdata)->state_error_.store(true,
                                                                  std::memory_order_relaxed);
    }
  }

  pw_thread_loop* loop_ = nullptr;
  pw_context* context_ = nullptr;
  pw_core* core_ = nullptr;
  pw_stream* stream_ = nullptr;
  pw_stream_events stream_events_{};
  spa_hook stream_listener_{};
  SpscRingBuffer* ring_ = nullptr;
  AudioFormat format_{};
  std::atomic<std::uint64_t> frames_out_{0};
  std::atomic<bool> state_error_{false};
  bool pw_inited_ = false;
  bool loop_started_ = false;
  bool connected_ = false;
};

}  // namespace

AudioBackend* create_pipewire_backend() { return new PipeWireBackend(); }

}  // namespace cider::audio

#endif  // CIDER_HAVE_PIPEWIRE
