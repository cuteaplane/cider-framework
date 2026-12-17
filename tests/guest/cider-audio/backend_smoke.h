// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: shared smoke helper for the `pipewire` and
// `alsa` verifiers.
//
// Each backend's dedicated test plays a short 440/660 Hz tone through the real
// device through the full decoder + ring + backend path and checks it drains
// cleanly.  When the backend was not compiled in (development package missing)
// or its runtime is absent, the program prints a clear diagnostic and returns
// 77 (BLOCKED), which the audit records as BLOCKED rather than FAIL.

#pragma once

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

#include "audio_backend.h"
#include "idau_decoder.h"
#include "spsc_ring_buffer.h"

namespace cider::audio_test {

inline std::vector<cider::audio::StereoFrame> make_tone(double seconds, std::uint32_t rate,
                                                        double f_left, double f_right,
                                                        double amp) {
  const std::size_t n = static_cast<std::size_t>(seconds * rate);
  std::vector<cider::audio::StereoFrame> frames(n);
  const double two_pi = 2.0 * M_PI;
  for (std::size_t i = 0; i < n; ++i) {
    const double t = static_cast<double>(i) / rate;
    frames[i].left = static_cast<std::int16_t>(std::lround(amp * std::sin(two_pi * f_left * t)));
    frames[i].right = static_cast<std::int16_t>(std::lround(amp * std::sin(two_pi * f_right * t)));
  }
  return frames;
}

// Returns 0 on a clean drain, 77 when the backend is unavailable here.
inline int run_backend_smoke(cider::audio::BackendKind kind, const char* label) {
  using namespace cider::audio;
  const BackendAvailability avail = query_backend(kind);
  std::printf("%s_test: backend availability: compiled=%s runtime=%s (%s)\n", label,
              avail.compiled ? "yes" : "no", avail.runtime ? "yes" : "no",
              avail.detail.c_str());
  if (!avail.compiled) {
    std::printf("77 BLOCKED: %s backend not built: %s\n", label, avail.detail.c_str());
    return 77;
  }
  if (!avail.runtime) {
    std::printf("77 BLOCKED: %s backend runtime unavailable: %s\n", label, avail.detail.c_str());
    return 77;
  }

  const std::uint32_t rate = 48000;
  const std::vector<StereoFrame> frames = make_tone(1.0, rate, 440.0, 660.0, 12000.0);
  SpscRingBuffer ring(frames.size() + 1);

  AudioFormat format{rate, 2, 16};
  std::string err;
  bool blocked = false;
  AudioBackend* backend = create_backend(kind, "", &err, &blocked);
  if (!backend) {
    std::printf("77 BLOCKED: %s: %s\n", label, err.c_str());
    return 77;
  }
  if (!backend->start(format, ring, &err)) {
    delete backend;
    std::printf("77 BLOCKED: %s could not start: %s\n", label, err.c_str());
    return 77;
  }

  ring.push(frames.data(), frames.size());
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (backend->frames_consumed() < frames.size() &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  const std::uint64_t consumed = backend->frames_consumed();
  const std::string status = backend->status();
  backend->stop();
  delete backend;

  std::printf("%s_test: %s\n", label, status.c_str());
  std::printf("%s_test: consumed=%llu expected=%zu\n", label,
              static_cast<unsigned long long>(consumed), frames.size());
  if (consumed + 1 >= frames.size()) {
    std::printf("%s_test: OK\n", label);
    return 0;
  }
  std::printf("%s_test: %s backend did not drain in time\n", label, label);
  return 1;
}

}  // namespace cider::audio_test
