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
    if (size != kInputRecordBytes) return false;
    // High-rate mice and touchpads can emit an absolute pointer position per
    // millisecond.  When the peer stops reading, replacing the tail motion
    // record with the newest position keeps the queue bounded and avoids a
    // reconnect/disconnect while preserving button transitions, keys and
    // wheel order.  Only an already-queued, fully unsent motion record
    // (same buttons as the preceding pointer record) is replaced.
    if (coalesce_pointer_tail(data)) return true;
    if (size > kCapacity - (end_ - begin_)) return false;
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
  bool coalesce_pointer_tail(const uint8_t* record) noexcept {
    if (load_le32(record) != kMagicPointer) return false;
    const uint32_t buttons = load_le32(record + 4);
    if ((load_le32(record + 8) & 1u) == 0u) return false;  // absolute only
    if (end_ - begin_ < kInputRecordBytes) return false;
    const size_t tail = end_ - kInputRecordBytes;
    // The tail record must not have been partially written to the socket.
    if (tail < begin_) return false;
    if (load_le32(bytes_.data() + tail) != kMagicPointer) return false;
    if ((load_le32(bytes_.data() + tail + 8) & 1u) == 0u) return false;
    if (load_le32(bytes_.data() + tail + 4) != buttons) return false;
    // A button transition (press/release) is the first pointer record with its
    // button mask.  Only coalesce when an earlier pointer record in the queue
    // already carries the same mask, so the transition and its position stay
    // in the stream.
    bool previous_same_buttons = false;
    const size_t first = end_ % kInputRecordBytes;
    for (size_t pos = tail; pos > first;) {
      pos -= kInputRecordBytes;
      if (load_le32(bytes_.data() + pos) == kMagicPointer) {
        if (load_le32(bytes_.data() + pos + 4) == buttons) previous_same_buttons = true;
        break;
      }
    }
    if (!previous_same_buttons) return false;
    std::memcpy(bytes_.data() + tail + 12, record + 12, 8);
    return true;
  }

  std::array<uint8_t, kCapacity> bytes_{};
  size_t begin_ = 0;
  size_t end_ = 0;
};

}  // namespace cider::panel
