// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <sys/time.h>

namespace cider::upstream::bsd_abi {

// LP64 Darwin timeval: 64-bit seconds, 32-bit microseconds, zero padding.
// Both currently supported guest ABIs are little-endian. A successful host
// gettimeofday always supplies normalized microseconds (0..999999), so the
// conversion preserves the original native two-int64 wire bytes as well as
// the original translated ARM64 struct bytes.
struct WallTimeval {
  int64_t sec;
  int32_t usec;
  int32_t padding;
};
static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(WallTimeval) == 16 && offsetof(WallTimeval, usec) == 8 &&
              offsetof(WallTimeval, padding) == 12);
inline constexpr WallTimeval encode_wall_time(int64_t sec, int64_t usec) noexcept {
  return {sec, static_cast<int32_t>(usec), 0};
}

struct WallClockStatus {
  int host_status;
  int host_errno;
};

// Sample only wall time and encode the Darwin wire object. The actual
// architecture-specific absolute counter, timezone semantics, checked
// guest-memory transfer, and syscall error policy remain with the caller.
// On host failure, leave the supplied value unchanged and preserve errno.
// The reader is a trusted host clock function, not a guest-provided callback.
template<class Read>
WallClockStatus sample_wall_time(WallTimeval& out, Read&& read) {
  timeval host{};
  const int status = read(&host);
  if (status < 0) return {status, errno};
  out = encode_wall_time(host.tv_sec, host.tv_usec);
  return {status, 0};
}
inline WallClockStatus sample_wall_time(WallTimeval& out) {
  return sample_wall_time(out, [](timeval* host) { return ::gettimeofday(host, nullptr); });
}

}  // namespace cider::upstream::bsd_abi
