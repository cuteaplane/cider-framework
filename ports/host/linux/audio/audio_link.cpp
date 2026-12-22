// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: audio socket reader implementation.

#include "audio_link.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <utility>
#include <vector>

namespace cider::audio {

AudioLink::AudioLink(AudioLinkConfig config, SpscRingBuffer& ring)
    : config_(std::move(config)), ring_(ring) {}

AudioLink::~AudioLink() { stop(); }

void AudioLink::set_error(const std::string& text) {
  std::lock_guard<std::mutex> lock(error_mutex_);
  last_error_ = text;
}

std::string AudioLink::last_error() const {
  std::lock_guard<std::mutex> lock(error_mutex_);
  return last_error_;
}

bool AudioLink::has_format() const {
  std::lock_guard<std::mutex> lock(format_mutex_);
  return has_format_;
}

IdauFormat AudioLink::format() const {
  std::lock_guard<std::mutex> lock(format_mutex_);
  return format_;
}

bool AudioLink::wait_for_format(int timeout_ms) const {
  std::unique_lock<std::mutex> lock(format_mutex_);
  return format_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                             [this] { return has_format_; });
}

void AudioLink::SinkImpl::on_format(const IdauFormat& format) {
  {
    std::lock_guard<std::mutex> lock(owner_->format_mutex_);
    owner_->format_ = format;
    owner_->has_format_ = true;
  }
  owner_->format_cv_.notify_all();
}

void AudioLink::SinkImpl::on_frames(const StereoFrame* frames, std::size_t count) {
  const std::size_t pushed = owner_->ring_.push(frames, count);
  owner_->frames_pushed_.fetch_add(pushed, std::memory_order_relaxed);
}

int AudioLink::connect_once(std::string* error) const {
  if (!config_.tcp) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      if (error) *error = std::string("socket: ") + std::strerror(errno);
      return -1;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (config_.unix_path.size() >= sizeof(addr.sun_path)) {
      if (error) *error = "unix socket path too long";
      ::close(fd);
      return -1;
    }
    std::memcpy(addr.sun_path, config_.unix_path.c_str(), config_.unix_path.size() + 1);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
      if (error) *error = "connect(" + config_.unix_path + "): " + std::strerror(errno);
      ::close(fd);
      return -1;
    }
    return fd;
  }

  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    if (error) *error = std::string("socket: ") + std::strerror(errno);
    return -1;
  }
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(config_.tcp_port));
  if (::inet_pton(AF_INET, config_.tcp_host.c_str(), &addr.sin_addr) != 1) {
    if (error) *error = "bad tcp host: " + config_.tcp_host;
    ::close(fd);
    return -1;
  }
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    if (error) *error = "connect(" + config_.tcp_host + ":" +
                        std::to_string(config_.tcp_port) + "): " + std::strerror(errno);
    ::close(fd);
    return -1;
  }
  return fd;
}

void AudioLink::start() {
  if (running_.load()) return;
  running_.store(true);
  thread_ = std::thread([this] { run(); });
}

void AudioLink::stop() {
  if (thread_.joinable()) {
    running_.store(false);
    thread_.join();
  }
}

void AudioLink::run() {
  std::vector<std::uint8_t> buffer(1 << 16);
  int failed_attempts = 0;
  while (running_.load(std::memory_order_relaxed)) {
    std::string error;
    int fd = connect_once(&error);
    if (fd < 0) {
      set_error(error);
      ++failed_attempts;
      if (config_.max_connect_attempts > 0 && failed_attempts >= config_.max_connect_attempts)
        break;
      std::this_thread::sleep_for(std::chrono::milliseconds(config_.connect_retry_ms));
      continue;
    }
    failed_attempts = 0;

    connections_.fetch_add(1, std::memory_order_relaxed);
    decoder_.reset();  // a fresh connection begins with its own header

    bool keep = true;
    while (running_.load(std::memory_order_relaxed) && keep) {
      // Wake periodically so stop() does not block in recv() while the guest
      // is silent (the socket stays open between sounds).
      pollfd pfd{fd, POLLIN, 0};
      const int ready = ::poll(&pfd, 1, 100);
      if (ready < 0) {
        if (errno == EINTR) continue;
        set_error(std::string("poll: ") + std::strerror(errno));
        keep = false;
        break;
      }
      if (ready == 0) continue;  // timeout: re-check running_
      if (pfd.revents & POLLNVAL) {
        set_error("audio socket became invalid");
        keep = false;
        break;
      }
      ssize_t n = ::recv(fd, buffer.data(), buffer.size(), 0);
      if (n == 0) {
        set_error("peer closed the audio link");
        keep = false;
        break;
      }
      if (n < 0) {
        if (errno == EINTR) continue;
        set_error(std::string("recv: ") + std::strerror(errno));
        keep = false;
        break;
      }
      const IdauError e = decoder_.feed(buffer.data(), static_cast<std::size_t>(n), sink_);
      if (e != IdauError::kNone) {
        decode_errors_.fetch_add(1, std::memory_order_relaxed);
        set_error(std::string("idau decode error: ") + idau_error_name(e));
        keep = false;  // stop this connection; reconnect fresh
        break;
      }
    }
    ::close(fd);
    if (running_.load(std::memory_order_relaxed)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(config_.connect_retry_ms));
    }
  }
}

}  // namespace cider::audio
