// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "hostlink_protocol.h"

#include <cerrno>
#include <cstring>
#include <sys/socket.h>

namespace cider::panel {

// The Wayland thread must never wait for the peer to consume input. Preserve
// record order and partial writes until the event loop observes POLLOUT.
class InputWriteQueue {
 public:
  static constexpr size_t kCapacity = 1024 * kInputRecordBytes;
  enum class Result { kDrained, kBlocked, kError };

  bool empty() const noexcept { return begin_ == end_; }
  void clear() noexcept { begin_ = end_ = 0; }

  bool push(const uint8_t* data, size_t size) noexcept {
    if (size != kInputRecordBytes || size > kCapacity - (end_ - begin_)) return false;
    if (size > kCapacity - end_) {
      std::memmove(bytes_.data(), bytes_.data() + begin_, end_ - begin_);
      end_ -= begin_;
      begin_ = 0;
    }
    std::memcpy(bytes_.data() + end_, data, size);
    end_ += size;
    return true;
  }

  Result flush(int fd) noexcept {
    while (!empty()) {
      const ssize_t n =
          send(fd, bytes_.data() + begin_, end_ - begin_, MSG_NOSIGNAL | MSG_DONTWAIT);
      if (n > 0) {
        begin_ += static_cast<size_t>(n);
      } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return Result::kBlocked;
      } else {
        return Result::kError;
      }
    }
    clear();
    return Result::kDrained;
  }

 private:
  std::array<uint8_t, kCapacity> bytes_{};
  size_t begin_ = 0;
  size_t end_ = 0;
};

}  // namespace cider::panel
