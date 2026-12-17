// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: the audio socket reader.
//
// kernel/hostlink.h (lines 65-71): the guest's speaker server (audiomxd) serves
// a Unix stream socket (--audio-socket), or on TCP the port after the panel's.
// This reader connects with bounded retries, decodes the 'IDAU' header and PCM
// with IdauDecoder, and pushes whole stereo frames into a preallocated SPSC
// ring that a playback backend drains.  On EOF, a socket error, or a malformed
// stream it drops the connection (reset() the decoder) and reconnects, so the
// player recovers transparently.

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>

#include "idau_decoder.h"
#include "spsc_ring_buffer.h"

namespace cider::audio {

struct AudioLinkConfig {
  bool tcp = false;
  std::string unix_path;   // when tcp == false
  std::string tcp_host = "127.0.0.1";
  int tcp_port = 0;        // when tcp == true
  int connect_retry_ms = 100;
  int max_connect_attempts = 0;  // 0: retry forever (until stop())
};

class AudioLink {
 public:
  AudioLink(AudioLinkConfig config, SpscRingBuffer& ring);
  ~AudioLink();

  AudioLink(const AudioLink&) = delete;
  AudioLink& operator=(const AudioLink&) = delete;

  void start();
  void stop();

  // Blocks up to timeout_ms for the first stream header (so the caller knows the
  // sample rate/channels before starting a backend).  Returns true if known.
  bool wait_for_format(int timeout_ms) const;
  bool has_format() const;
  IdauFormat format() const;

  std::uint64_t frames_pushed() const { return frames_pushed_.load(); }
  std::uint64_t connections() const { return connections_.load(); }
  std::uint64_t decode_errors() const { return decode_errors_.load(); }
  std::string last_error() const;

 private:
  void run();
  int connect_once(std::string* error) const;

  struct SinkImpl final : IdauDecoder::Sink {
    explicit SinkImpl(AudioLink* owner) : owner_(owner) {}
    void on_format(const IdauFormat& format) override;
    void on_frames(const StereoFrame* frames, std::size_t count) override;
    AudioLink* owner_;
  };

  AudioLinkConfig config_;
  SpscRingBuffer& ring_;
  IdauDecoder decoder_;
  SinkImpl sink_{this};

  std::thread thread_;
  std::atomic<bool> running_{false};

  mutable std::mutex format_mutex_;
  mutable std::condition_variable format_cv_;
  bool has_format_ = false;
  IdauFormat format_{};

  std::atomic<std::uint64_t> frames_pushed_{0};
  std::atomic<std::uint64_t> connections_{0};
  std::atomic<std::uint64_t> decode_errors_{0};

  mutable std::mutex error_mutex_;
  std::string last_error_;
  void set_error(const std::string& text);
};

}  // namespace cider::audio
