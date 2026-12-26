// SPDX-License-Identifier: GPL-3.0-or-later
// Exact shared normal gettimeofday wire representation for both guests.
#include "upstream/bsd/wall_clock.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>

namespace b = cider::upstream::bsd_abi;
struct LegacyArm {
  int64_t sec;
  int32_t usec, pad;
};
static_assert(sizeof(LegacyArm) == sizeof(b::WallTimeval));

void wire_equivalence() {
  const std::array<int64_t, 5> seconds{0, -1, 1712345678, INT64_MAX, INT64_MIN};
  for (const auto sec : seconds) for (int64_t usec = 0; usec < 1000000; ++usec) {
    const int64_t old_native[2] = {sec, usec};
    const LegacyArm old_translated{sec, static_cast<int32_t>(usec), 0};
    const auto current = b::encode_wall_time(sec, usec);
    assert(!std::memcmp(&current, old_native, sizeof current));
    assert(!std::memcmp(&current, &old_translated, sizeof current));
  }
}
void sample_policy() {
  b::WallTimeval value{11, 22, 0};
  auto status = b::sample_wall_time(value, [](timeval* out) {
    out->tv_sec = -123;
    out->tv_usec = 987654;
    errno = EINVAL;  // a successful host call does not report stale errno
    return 0;
  });
  assert(status.host_status == 0 && status.host_errno == 0);
  assert(value.sec == -123 && value.usec == 987654 && value.padding == 0);
  const auto prior = value;
  status = b::sample_wall_time(value, [](timeval* out) {
    out->tv_sec = 99;  // provider failed after altering its private buffer
    errno = EIO;
    return -1;
  });
  assert(status.host_status == -1 && status.host_errno == EIO);
  assert(!std::memcmp(&value, &prior, sizeof value));
  status = b::sample_wall_time(value);
  assert(status.host_status == 0 && status.host_errno == 0);
  assert(value.usec >= 0 && value.usec < 1000000 && value.padding == 0);
}
int main() {
  wire_equivalence();
  sample_policy();
  std::puts("PASS BSD wall clock: 5,000,000 samples byte-equivalent to both old ABIs, host status preserved");
}
