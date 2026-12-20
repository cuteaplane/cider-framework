// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cross-process end-to-end test for the Cider Framework Phase 2 Linux panel
// link.  A forked test producer listens on a Unix stream socket (with a short
// startup delay so the panel side exercises its bounded connect retries), serves
// IDFB/IDPW/IDSR over the real socket and parses the panel's IDKY/IDPT/IDCR
// records.  The parent acts as the panel client using the shared decoder,
// XRGB converter and InputEncoder.
//
// Covered:
//   * 1440x900 and 1280x720 BGRX -> RGBA(alpha=255) -> XRGB8888 conversion;
//   * four corner colour blocks and frame sequence numbers;
//   * 2x2 image and row-padded source/destination strides;
//   * split header/payload writes and small receive buffers;
//   * slow-client backpressure keeping only the latest complete pending frame;
//   * IDKY/IDPT/IDCR input triggering a producer redraw at the requested
//     coordinate with a fresh random colour, read back by the panel;
//   * disconnect/reconnect resetting sequence history;
//   * focus loss releasing every held key and pointer button;
//   * clean producer exit (no zombie, socket unlinked, temp dir removable).

#include "hostlink_protocol.h"

#include <fcntl.h>
#include <linux/input-event-codes.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>
#include <utility>
#include <vector>

namespace {

using cider::panel::DecodeError;
using cider::panel::FrameDecoder;
using cider::panel::FrameDescriptor;
using cider::panel::FrameFormat;
using cider::panel::FrameLimits;
using cider::panel::HidUsage;
using cider::panel::InputEncoder;
using cider::panel::PowerMessage;
using cider::panel::SensorRateMessage;
using cider::panel::WaylandAxis;

int g_checks = 0;
int g_failures = 0;

#define CHECK(condition)                                                          \
  do {                                                                            \
    ++g_checks;                                                                   \
    if (!(condition)) {                                                           \
      ++g_failures;                                                               \
      std::fprintf(stdout, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
    }                                                                             \
  } while (false)

#define CHECK_EQ(actual, expected) CHECK((actual) == (expected))

bool nearly_equal(float a, float b) { return std::fabs(a - b) < 1e-5f; }

int64_t mono_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void sleep_ms(int ms) {
  if (ms <= 0) return;
  timespec ts{ms / 1000, static_cast<long>(ms % 1000) * 1'000'000L};
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
  }
}

bool send_all(int fd, const void* data, size_t size) {
  const auto* p = static_cast<const uint8_t*>(data);
  while (size > 0) {
    const ssize_t n = send(fd, p, size, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    p += n;
    size -= static_cast<size_t>(n);
  }
  return true;
}

bool write_all(int fd, const void* data, size_t size) {
  const auto* p = static_cast<const uint8_t*>(data);
  while (size > 0) {
    const ssize_t n = write(fd, p, size);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    p += n;
    size -= static_cast<size_t>(n);
  }
  return true;
}

bool read_full_timeout(int fd, uint8_t* buf, size_t size, int timeout_ms) {
  const int64_t deadline = mono_ms() + timeout_ms;
  size_t got = 0;
  while (got < size) {
    const int64_t remaining = deadline - mono_ms();
    if (remaining <= 0) return false;
    pollfd p{fd, POLLIN, 0};
    const int r = poll(&p, 1, static_cast<int>(remaining));
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    const ssize_t n = read(fd, buf + got, size - got);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

bool recv_exact_timeout(int fd, uint8_t* buf, size_t size, int timeout_ms) {
  const int64_t deadline = mono_ms() + timeout_ms;
  size_t got = 0;
  while (got < size) {
    const int64_t remaining = deadline - mono_ms();
    if (remaining <= 0) return false;
    pollfd p{fd, POLLIN, 0};
    const int r = poll(&p, 1, static_cast<int>(remaining));
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    const ssize_t n = recv(fd, buf + got, size - got, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

int connect_with_retry(const std::string& path, int max_attempts, int delay_ms,
                       int* attempts_out) {
  int attempts = 0;
  if (path.size() >= sizeof(sockaddr_un::sun_path)) {
    if (attempts_out != nullptr) *attempts_out = 0;
    return -1;
  }
  for (int i = 0; i < max_attempts; ++i) {
    ++attempts;
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) break;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0) {
      if (attempts_out != nullptr) *attempts_out = attempts;
      return fd;
    }
    close(fd);
    if (i + 1 < max_attempts) sleep_ms(delay_ms);
  }
  if (attempts_out != nullptr) *attempts_out = attempts;
  return -1;
}

// ---------------------------------------------------------------------------
// Child -> parent report channel (fixed-size records over a pipe)
// ---------------------------------------------------------------------------

enum ReportTag : uint32_t {
  kReportInput = 1,      // a..e: one 20-byte input record as five LE words
  kReportColor = 2,      // a=sequence, b=x, c=y, d=packed RGBA
  kReportPhaseDone = 3,  // a=1 after connection 1 focus-release records
  kReportSlowReady = 4,  // a=in-flight seq, b=latest pending seq
  kReportSlowDone = 5,   // a=in-flight seq, b=latest pending seq
  kReportError = 6,      // a=error code
};

struct Report {
  uint32_t tag = 0;
  uint32_t a = 0;
  uint32_t b = 0;
  uint32_t c = 0;
  uint32_t d = 0;
  uint32_t e = 0;
  uint32_t f = 0;
  uint32_t g = 0;
};
static_assert(sizeof(Report) == 32);

bool write_report(int fd, const Report& report) {
  return write_all(fd, &report, sizeof(report));
}

bool read_report_timeout(int fd, Report* out, int timeout_ms) {
  uint8_t bytes[sizeof(Report)];
  if (!read_full_timeout(fd, bytes, sizeof(bytes), timeout_ms)) return false;
  std::memcpy(out, bytes, sizeof(Report));
  return true;
}

Report input_record_report(const uint8_t* record) {
  Report report;
  report.tag = kReportInput;
  report.a = cider::panel::load_le32(record + 0);
  report.b = cider::panel::load_le32(record + 4);
  report.c = cider::panel::load_le32(record + 8);
  report.d = cider::panel::load_le32(record + 12);
  report.e = cider::panel::load_le32(record + 16);
  return report;
}

bool report_to_input_record(const Report& report, std::vector<uint8_t>* out) {
  if (report.tag != kReportInput) return false;
  out->assign(20, 0);
  cider::panel::store_le32(out->data() + 0, report.a);
  cider::panel::store_le32(out->data() + 4, report.b);
  cider::panel::store_le32(out->data() + 8, report.c);
  cider::panel::store_le32(out->data() + 12, report.d);
  cider::panel::store_le32(out->data() + 16, report.e);
  return true;
}

bool read_report_expect(int fd, uint32_t expected_tag, Report* out, int timeout_ms) {
  const int64_t deadline = mono_ms() + timeout_ms;
  while (true) {
    const int64_t remaining = deadline - mono_ms();
    if (remaining <= 0) return false;
    Report report;
    if (!read_report_timeout(fd, &report, static_cast<int>(remaining))) return false;
    if (report.tag == expected_tag) {
      *out = report;
      return true;
    }
    if (report.tag == kReportError) {
      std::fprintf(stdout, "  producer reported error code %u\n", report.a);
      CHECK(false);
      return false;
    }
    std::fprintf(stdout, "  unexpected report tag %u (wanted %u)\n", report.tag, expected_tag);
    CHECK(false);
    return false;
  }
}

bool collect_reports_until(int fd, uint32_t stop_tag, std::vector<Report>* input_reports,
                           Report* stop_report, int timeout_ms) {
  const int64_t deadline = mono_ms() + timeout_ms;
  while (true) {
    const int64_t remaining = deadline - mono_ms();
    if (remaining <= 0) return false;
    Report report;
    if (!read_report_timeout(fd, &report, static_cast<int>(remaining))) return false;
    if (report.tag == kReportInput) {
      input_reports->push_back(report);
      continue;
    }
    if (report.tag == kReportError) {
      std::fprintf(stdout, "  producer reported error code %u\n", report.a);
      CHECK(false);
      return false;
    }
    if (report.tag == stop_tag) {
      *stop_report = report;
      return true;
    }
    std::fprintf(stdout, "  unexpected report tag %u (waiting for %u)\n", report.tag, stop_tag);
    CHECK(false);
    return false;
  }
}

// ---------------------------------------------------------------------------
// Producer-side image helpers (BGRX = little-endian XRGB8888 bytes B,G,R,X)
// ---------------------------------------------------------------------------

struct Rgb {
  uint8_t r = 0;
  uint8_t g = 0;
  uint8_t b = 0;
};

uint32_t pack_rgba(uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255) {
  return static_cast<uint32_t>(r) | (static_cast<uint32_t>(g) << 8) |
         (static_cast<uint32_t>(b) << 16) | (static_cast<uint32_t>(a) << 24);
}

Rgb unpack_rgb(uint32_t packed) {
  return Rgb{static_cast<uint8_t>(packed & 0xFFu), static_cast<uint8_t>((packed >> 8) & 0xFFu),
             static_cast<uint8_t>((packed >> 16) & 0xFFu)};
}

struct BgrxImage {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t stride = 0;
  std::vector<uint8_t> bytes;

  uint8_t* pixel(uint32_t x, uint32_t y) {
    return bytes.data() + static_cast<size_t>(y) * stride + static_cast<size_t>(x) * 4;
  }
  const uint8_t* pixel(uint32_t x, uint32_t y) const {
    return bytes.data() + static_cast<size_t>(y) * stride + static_cast<size_t>(x) * 4;
  }
};

constexpr uint8_t kBgrxPadByte = 0xA5;
constexpr uint8_t kBgrxSourceX = 0x5A;  // deliberately not 0xFF

void set_bgrx_pixel(BgrxImage& image, uint32_t x, uint32_t y, Rgb rgb) {
  uint8_t* p = image.pixel(x, y);
  p[0] = rgb.b;
  p[1] = rgb.g;
  p[2] = rgb.r;
  p[3] = kBgrxSourceX;
}

BgrxImage make_bgrx(uint32_t width, uint32_t height, uint32_t extra_stride, uint32_t seed) {
  BgrxImage image;
  image.width = width;
  image.height = height;
  image.stride = width * 4 + extra_stride;
  image.bytes.assign(static_cast<size_t>(image.stride) * height, kBgrxPadByte);
  for (uint32_t y = 0; y < height; ++y) {
    for (uint32_t x = 0; x < width; ++x) {
      const uint8_t r =
          static_cast<uint8_t>((x * 3u + y * 5u + seed * 11u) & 0xFFu);
      const uint8_t g =
          static_cast<uint8_t>((x * 7u + y * 13u + seed * 17u + 0x40u) & 0xFFu);
      const uint8_t b =
          static_cast<uint8_t>((x * 11u + y * 17u + seed * 23u + 0x80u) & 0xFFu);
      set_bgrx_pixel(image, x, y, Rgb{r, g, b});
    }
  }
  // Distinct corner blocks used by every frame.
  set_bgrx_pixel(image, 0, 0, Rgb{255, 0, 0});                        // red
  set_bgrx_pixel(image, width - 1, 0, Rgb{0, 255, 0});                // green
  set_bgrx_pixel(image, 0, height - 1, Rgb{0, 0, 255});               // blue
  set_bgrx_pixel(image, width - 1, height - 1, Rgb{255, 255, 0});     // yellow
  return image;
}

constexpr int kPatchRadius = 2;

void paint_patch(BgrxImage& image, uint32_t cx, uint32_t cy, int radius, Rgb rgb) {
  for (int dy = -radius; dy <= radius; ++dy) {
    const int64_t y = static_cast<int64_t>(cy) + dy;
    if (y < 0 || y >= static_cast<int64_t>(image.height)) continue;
    for (int dx = -radius; dx <= radius; ++dx) {
      const int64_t x = static_cast<int64_t>(cx) + dx;
      if (x < 0 || x >= static_cast<int64_t>(image.width)) continue;
      set_bgrx_pixel(image, static_cast<uint32_t>(x), static_cast<uint32_t>(y), rgb);
    }
  }
}

// Mirrors kernel/hostlink.cpp scan(): BGRX -> RGBA with alpha forced to 255,
// dropping any source row padding to produce the packed IDFB payload.
std::vector<uint8_t> bgrx_to_rgba_packed(const BgrxImage& image) {
  std::vector<uint8_t> rgba(static_cast<size_t>(image.width) * image.height * 4);
  uint8_t* d = rgba.data();
  for (uint32_t y = 0; y < image.height; ++y) {
    const uint8_t* s = image.pixel(0, y);
    for (uint32_t x = 0; x < image.width; ++x, s += 4, d += 4) {
      d[0] = s[2];
      d[1] = s[1];
      d[2] = s[0];
      d[3] = 0xFF;
    }
  }
  return rgba;
}

std::vector<uint8_t> make_wire_header(uint32_t magic, uint32_t a, uint32_t b, uint32_t c) {
  std::vector<uint8_t> out(16);
  cider::panel::store_le32(out.data() + 0, magic);
  cider::panel::store_le32(out.data() + 4, a);
  cider::panel::store_le32(out.data() + 8, b);
  cider::panel::store_le32(out.data() + 12, c);
  return out;
}

std::vector<uint8_t> build_frame_wire(const BgrxImage& image, uint32_t sequence) {
  std::vector<uint8_t> wire = make_wire_header(cider::panel::kMagicFrame, image.width,
                                               image.height, sequence);
  const std::vector<uint8_t> rgba = bgrx_to_rgba_packed(image);
  wire.insert(wire.end(), rgba.begin(), rgba.end());
  return wire;
}

bool send_chunks(int fd, const uint8_t* data, size_t size, const std::vector<size_t>& chunks) {
  size_t offset = 0;
  for (const size_t chunk : chunks) {
    if (offset >= size) break;
    const size_t take = std::min(chunk, size - offset);
    if (!send_all(fd, data + offset, take)) return false;
    offset += take;
    sleep_ms(1);
  }
  if (offset < size) return send_all(fd, data + offset, size - offset);
  return true;
}

bool send_frame_image(int fd, const BgrxImage& image, uint32_t sequence, bool split) {
  const uint8_t* header_data = nullptr;
  const std::vector<uint8_t> header =
      make_wire_header(cider::panel::kMagicFrame, image.width, image.height, sequence);
  header_data = header.data();
  if (split) {
    if (!send_chunks(fd, header_data, header.size(), {1, 2, 3, 10})) return false;
  } else {
    if (!send_all(fd, header_data, header.size())) return false;
  }
  const std::vector<uint8_t> rgba = bgrx_to_rgba_packed(image);
  if (split) {
    if (!send_chunks(fd, rgba.data(), rgba.size(), {5, 9, 17, 33, 65})) return false;
  } else {
    if (!send_all(fd, rgba.data(), rgba.size())) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Producer-side input record validation
// ---------------------------------------------------------------------------

bool key_record_is(const uint8_t* r, uint16_t usage, bool down) {
  return cider::panel::load_le32(r) == cider::panel::kMagicKey &&
         cider::panel::load_le32(r + 4) == cider::panel::kHidPageKeyboard &&
         cider::panel::load_le32(r + 8) == usage &&
         cider::panel::load_le32(r + 12) == (down ? 1u : 0u) &&
         cider::panel::load_le32(r + 16) == 0u;
}

bool pointer_record_is(const uint8_t* r, uint32_t buttons, bool absolute, float x, float y) {
  return cider::panel::load_le32(r) == cider::panel::kMagicPointer &&
         cider::panel::load_le32(r + 4) == buttons &&
         cider::panel::load_le32(r + 8) == (absolute ? 1u : 0u) &&
         nearly_equal(cider::panel::load_le_f32(r + 12), x) &&
         nearly_equal(cider::panel::load_le_f32(r + 16), y);
}

bool wheel_record_is(const uint8_t* r, float dy, float dx) {
  return cider::panel::load_le32(r) == cider::panel::kMagicWheel &&
         nearly_equal(cider::panel::load_le_f32(r + 4), dy) &&
         nearly_equal(cider::panel::load_le_f32(r + 8), dx) &&
         cider::panel::load_le32(r + 12) == 0u &&
         cider::panel::load_le32(r + 16) == 0u;
}

uint32_t normalized_to_pixel_x(float u, uint32_t width) {
  if (u <= 0.0f || width == 0) return 0;
  if (u >= 1.0f) return width - 1;
  const uint32_t value = static_cast<uint32_t>(u * static_cast<float>(width));
  return value >= width ? width - 1 : value;
}

uint32_t normalized_to_pixel_y(float v, uint32_t height) {
  if (v <= 0.0f || height == 0) return 0;
  if (v >= 1.0f) return height - 1;
  const uint32_t value = static_cast<uint32_t>(v * static_cast<float>(height));
  return value >= height ? height - 1 : value;
}

Rgb random_new_color(const BgrxImage& image, uint32_t x, uint32_t y) {
  const uint8_t* old = image.pixel(x, y);
  Rgb rgb;
  for (int attempt = 0; attempt < 64; ++attempt) {
    uint8_t bytes[3] = {0, 0, 0};
    const ssize_t n = getrandom(bytes, sizeof(bytes), 0);
    if (n == static_cast<ssize_t>(sizeof(bytes))) {
      rgb = Rgb{bytes[0], bytes[1], bytes[2]};
    } else {
      const uint32_t seed =
          static_cast<uint32_t>(getpid()) ^ static_cast<uint32_t>(mono_ms()) ^
          static_cast<uint32_t>(attempt * 2654435761u);
      rgb = Rgb{static_cast<uint8_t>(seed), static_cast<uint8_t>(seed >> 8),
                static_cast<uint8_t>(seed >> 16)};
    }
    if (rgb.r != old[2] || rgb.g != old[1] || rgb.b != old[0]) return rgb;
  }
  rgb.r = static_cast<uint8_t>(old[2] ^ 0xFF);  // old is B,G,R,X
  rgb.g = old[1];
  rgb.b = old[0];
  return rgb;
}

// ---------------------------------------------------------------------------
// Producer process
// ---------------------------------------------------------------------------

int accept_timeout(int listener, int timeout_ms) {
  const int64_t deadline = mono_ms() + timeout_ms;
  while (true) {
    const int64_t remaining = deadline - mono_ms();
    if (remaining <= 0) return -1;
    pollfd p{listener, POLLIN, 0};
    const int r = poll(&p, 1, static_cast<int>(remaining));
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) return -1;
    const int fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd < 0 && errno == EINTR) continue;
    return fd;
  }
}

bool wait_socket_eof(int fd, int timeout_ms) {
  const int64_t deadline = mono_ms() + timeout_ms;
  while (true) {
    const int64_t remaining = deadline - mono_ms();
    if (remaining <= 0) return false;
    pollfd p{fd, POLLIN, 0};
    const int r = poll(&p, 1, static_cast<int>(remaining));
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    uint8_t byte = 0;
    const ssize_t n = recv(fd, &byte, 1, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n == 0) return true;
    if (n < 0) return false;
  }
}

bool producer_session1(int fd, int report_fd) {
  // Control messages followed by the 1440x900 frame seq 41.
  const BgrxImage img = make_bgrx(1440, 900, 0, 41);
  const std::vector<uint8_t> power =
      make_wire_header(cider::panel::kMagicPower, 1, 60, 0x1001);
  const std::vector<uint8_t> sensor =
      make_wire_header(cider::panel::kMagicSensorRate, 2, 16667, 0);
  if (!send_chunks(fd, power.data(), power.size(), {1, 2, 3, 10})) return false;
  if (!send_chunks(fd, sensor.data(), sensor.size(), {5, 11})) return false;
  if (!send_frame_image(fd, img, 41, true)) return false;

  // Six input records: ctrl down, A down, pointer motion, left button, 2 wheels.
  uint8_t records[6][cider::panel::kInputRecordBytes];
  for (auto& record : records) {
    if (!recv_exact_timeout(fd, record, sizeof(record), 10000)) return false;
  }
  if (!key_record_is(records[0], 0xE0, true)) return false;
  if (!key_record_is(records[1], 0x04, true)) return false;
  if (!pointer_record_is(records[2], 0, true, 0.25f, 0.5f)) return false;
  if (!pointer_record_is(records[3], 1, true, 0.25f, 0.5f)) return false;
  if (!wheel_record_is(records[4], -1.0f, 0.0f)) return false;
  if (!wheel_record_is(records[5], 0.0f, 1.0f)) return false;
  for (const auto& record : records) {
    if (!write_report(report_fd, input_record_report(record))) return false;
  }

  // Redraw at the pointer's pixel with a fresh random colour.
  const float nx = cider::panel::load_le_f32(records[3] + 12);
  const float ny = cider::panel::load_le_f32(records[3] + 16);
  const uint32_t px = normalized_to_pixel_x(nx, img.width);
  const uint32_t py = normalized_to_pixel_y(ny, img.height);
  const Rgb fresh = random_new_color(img, px, py);
  BgrxImage redrawn = img;
  paint_patch(redrawn, px, py, kPatchRadius, fresh);

  Report color;
  color.tag = kReportColor;
  color.a = 42;
  color.b = px;
  color.c = py;
  color.d = pack_rgba(fresh.r, fresh.g, fresh.b, 255);
  if (!write_report(report_fd, color)) return false;
  if (!send_frame_image(fd, redrawn, 42, true)) return false;

  // Focus-loss batch: releases in reverse press order (A, ctrl) and pointer.
  uint8_t releases[3][cider::panel::kInputRecordBytes];
  for (auto& record : releases) {
    if (!recv_exact_timeout(fd, record, sizeof(record), 10000)) return false;
  }
  if (!key_record_is(releases[0], 0x04, false)) return false;
  if (!key_record_is(releases[1], 0xE0, false)) return false;
  if (!pointer_record_is(releases[2], 0, true, 0.25f, 0.5f)) return false;
  for (const auto& record : releases) {
    if (!write_report(report_fd, input_record_report(record))) return false;
  }
  Report done;
  done.tag = kReportPhaseDone;
  done.a = 1;
  if (!write_report(report_fd, done)) return false;

  return wait_socket_eof(fd, 10000);
}

struct SlowFrame {
  uint32_t sequence = 0;
  std::vector<uint8_t> wire;
  size_t offset = 0;
};

int flush_slow_frame(int fd, SlowFrame& frame) {
  while (frame.offset < frame.wire.size()) {
    const ssize_t n =
        send(fd, frame.wire.data() + frame.offset, frame.wire.size() - frame.offset,
             MSG_NOSIGNAL);
    if (n > 0) {
      frame.offset += static_cast<size_t>(n);
    } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return 0;
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      return -1;
    }
  }
  return 1;
}

SlowFrame make_slow_frame(uint32_t width, uint32_t height, uint32_t sequence) {
  SlowFrame frame;
  frame.sequence = sequence;
  frame.wire = build_frame_wire(make_bgrx(width, height, 0, sequence), sequence);
  frame.offset = 0;
  return frame;
}

bool producer_session2(int fd, int report_fd) {
  // Reconnected stream starts at sequence 0 with a 2x2 image.
  const BgrxImage tiny = make_bgrx(2, 2, 0, 0);
  if (!send_frame_image(fd, tiny, 0, true)) return false;

  // 1280x720 with padded BGRX source rows (64 padding bytes per row).
  const BgrxImage big = make_bgrx(1280, 720, 64, 1);
  if (!send_frame_image(fd, big, 1, true)) return false;

  // Slow client: shrink the send buffer, send seq 2 until EAGAIN, then replace
  // pending frames 3 and 4 with latest frame 5 while the panel does not read.
  const int sndbuf = 16384;
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
  const int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) return false;

  SlowFrame inflight = make_slow_frame(1280, 720, 2);
  const int first = flush_slow_frame(fd, inflight);
  if (first != 0) return false;  // 3.7 MB cannot fit in a 16 KiB socket buffer

  SlowFrame pending = make_slow_frame(1280, 720, 3);
  pending = make_slow_frame(1280, 720, 4);
  pending = make_slow_frame(1280, 720, 5);

  Report ready;
  ready.tag = kReportSlowReady;
  ready.a = 2;
  ready.b = 5;
  if (!write_report(report_fd, ready)) return false;

  while (!inflight.wire.empty() || !pending.wire.empty()) {
    if (inflight.wire.empty()) {
      inflight = std::move(pending);
      pending = SlowFrame{};
    }
    const int result = flush_slow_frame(fd, inflight);
    if (result < 0) return false;
    if (result == 1) {
      inflight = SlowFrame{};
      continue;
    }
    pollfd p{fd, POLLOUT, 0};
    const int r = poll(&p, 1, 10000);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
  }

  Report slow_done;
  slow_done.tag = kReportSlowDone;
  slow_done.a = 2;
  slow_done.b = 5;
  return write_report(report_fd, slow_done);
}

int producer_main(const std::string& socket_path, int ready_fd, int report_fd) {
  int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (listener < 0) return 1;
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
  if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    close(listener);
    return 1;
  }
  if (listen(listener, 4) != 0) {
    close(listener);
    unlink(socket_path.c_str());
    return 1;
  }
  const char ready_byte = 'R';
  (void)write_all(ready_fd, &ready_byte, 1);

  int client = accept_timeout(listener, 10000);
  if (client < 0) {
    close(listener);
    unlink(socket_path.c_str());
    return 1;
  }
  const bool session1_ok = producer_session1(client, report_fd);
  close(client);
  if (!session1_ok) {
    Report error;
    error.tag = kReportError;
    error.a = 100;
    (void)write_report(report_fd, error);
    close(listener);
    unlink(socket_path.c_str());
    return 1;
  }

  client = accept_timeout(listener, 10000);
  if (client < 0) {
    Report error;
    error.tag = kReportError;
    error.a = 101;
    (void)write_report(report_fd, error);
    close(listener);
    unlink(socket_path.c_str());
    return 1;
  }
  const bool session2_ok = producer_session2(client, report_fd);
  close(client);
  close(listener);
  unlink(socket_path.c_str());
  if (!session2_ok) {
    Report error;
    error.tag = kReportError;
    error.a = 102;
    (void)write_report(report_fd, error);
    return 1;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Panel-side client and frame verification
// ---------------------------------------------------------------------------

struct CapturedFrame {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t stride = 0;
  uint32_t sequence = 0;
  FrameFormat format = FrameFormat::kRgba8888;
  std::vector<uint8_t> bytes;
};

struct PanelSink final : FrameDecoder::Sink {
  std::vector<CapturedFrame> frames;
  std::vector<PowerMessage> powers;
  std::vector<SensorRateMessage> rates;
  int invalid_frames = 0;

  void on_frame(const FrameDescriptor& frame) override {
    if (!cider::panel::validate_frame_descriptor(frame)) ++invalid_frames;
    CapturedFrame captured;
    captured.width = frame.width;
    captured.height = frame.height;
    captured.stride = frame.stride;
    captured.sequence = frame.sequence;
    captured.format = frame.format;
    if (frame.pixels != nullptr && frame.pixel_bytes > 0) {
      captured.bytes.assign(frame.pixels, frame.pixels + frame.pixel_bytes);
    }
    frames.push_back(std::move(captured));
  }
  void on_power(const PowerMessage& power) override { powers.push_back(power); }
  void on_sensor_rate(const SensorRateMessage& rate) override { rates.push_back(rate); }
};

class PanelClient {
 public:
  explicit PanelClient(int fd) : fd_(fd) {}
  ~PanelClient() { close_fd(); }
  PanelClient(const PanelClient&) = delete;
  PanelClient& operator=(const PanelClient&) = delete;

  int fd() const { return fd_; }
  void attach(int fd) {
    close_fd();
    fd_ = fd;
    eof_ = false;
  }
  void close_fd() {
    if (fd_ >= 0) {
      close(fd_);
      fd_ = -1;
    }
  }

  // Reads until `frame_target` total frames have been captured.  `plan`, when
  // non-empty, caps successive recv() sizes to force partial header/payload
  // delivery into the streaming decoder.
  bool read_until(size_t frame_target, int timeout_ms, std::deque<size_t> plan = {}) {
    const int64_t deadline = mono_ms() + timeout_ms;
    while (sink_.frames.size() < frame_target) {
      if (eof_ || fd_ < 0) return false;
      const int64_t remaining = deadline - mono_ms();
      if (remaining <= 0) return false;
      pollfd p{fd_, POLLIN, 0};
      const int r = poll(&p, 1, static_cast<int>(remaining));
      if (r < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      if (r == 0) return false;
      size_t want = 65536;
      if (!plan.empty()) {
        want = plan.front();
        plan.pop_front();
      }
      std::vector<uint8_t> buf(want);
      const ssize_t n = recv(fd_, buf.data(), want, 0);
      if (n > 0) {
        if (want < 64) ++small_reads_;
        ++recv_calls_;
        const DecodeError error =
            decoder_.feed(buf.data(), static_cast<size_t>(n), sink_);
        if (error != DecodeError::kNone) {
          ++decode_errors_;
          return false;
        }
      } else if (n == 0) {
        eof_ = true;
        return sink_.frames.size() >= frame_target;
      } else if (errno == EINTR) {
        continue;
      } else {
        return false;
      }
    }
    return true;
  }

  bool wait_eof(int timeout_ms) {
    const int64_t deadline = mono_ms() + timeout_ms;
    while (!eof_) {
      if (fd_ < 0) return false;
      const int64_t remaining = deadline - mono_ms();
      if (remaining <= 0) return false;
      pollfd p{fd_, POLLIN, 0};
      const int r = poll(&p, 1, static_cast<int>(remaining));
      if (r < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      if (r == 0) return false;
      std::vector<uint8_t> buf(65536);
      const ssize_t n = recv(fd_, buf.data(), buf.size(), 0);
      if (n > 0) {
        ++recv_calls_;
        const DecodeError error =
            decoder_.feed(buf.data(), static_cast<size_t>(n), sink_);
        if (error != DecodeError::kNone) {
          ++decode_errors_;
          return false;
        }
      } else if (n == 0) {
        eof_ = true;
        return true;
      } else if (errno != EINTR) {
        return false;
      }
    }
    return true;
  }

  size_t recv_calls() const { return recv_calls_; }
  int small_reads() const { return small_reads_; }
  int decode_errors() const { return decode_errors_; }
  bool eof() const { return eof_; }

  FrameDecoder decoder_;
  PanelSink sink_;

 private:
  int fd_ = -1;
  bool eof_ = false;
  size_t recv_calls_ = 0;
  int small_reads_ = 0;
  int decode_errors_ = 0;
};

void check_frame_meta(const CapturedFrame& frame, uint32_t width, uint32_t height,
                      uint32_t sequence) {
  CHECK_EQ(frame.width, width);
  CHECK_EQ(frame.height, height);
  CHECK_EQ(frame.sequence, sequence);
  CHECK_EQ(frame.stride, width * 4);
  CHECK(frame.format == FrameFormat::kRgba8888);
  CHECK_EQ(frame.bytes.size(), static_cast<size_t>(width) * height * 4);
  CHECK_EQ(frame.bytes.size(), static_cast<size_t>(frame.stride) * height);
}

bool alpha_all_opaque(const CapturedFrame& frame) {
  if (frame.width == 0 || frame.height == 0) return false;
  if (frame.bytes.size() < static_cast<size_t>(frame.stride) * frame.height) return false;
  for (uint32_t y = 0; y < frame.height; ++y) {
    const uint8_t* row = frame.bytes.data() + static_cast<size_t>(y) * frame.stride;
    for (uint32_t x = 0; x < frame.width; ++x) {
      if (row[static_cast<size_t>(x) * 4 + 3] != 0xFF) return false;
    }
  }
  return true;
}

bool rgba_matches_bgrx(const CapturedFrame& frame, const BgrxImage& expected) {
  if (frame.width != expected.width || frame.height != expected.height) return false;
  if (frame.bytes.size() < static_cast<size_t>(frame.stride) * frame.height) return false;
  for (uint32_t y = 0; y < frame.height; ++y) {
    const uint8_t* src = expected.pixel(0, y);
    const uint8_t* dst = frame.bytes.data() + static_cast<size_t>(y) * frame.stride;
    for (uint32_t x = 0; x < frame.width; ++x, src += 4, dst += 4) {
      if (dst[0] != src[2] || dst[1] != src[1] || dst[2] != src[0] || dst[3] != 0xFF) {
        return false;
      }
    }
  }
  return true;
}

bool xrgb_matches_bgrx(const CapturedFrame& frame, const BgrxImage& expected,
                       uint32_t dst_extra_stride, bool check_padding) {
  if (frame.width != expected.width || frame.height != expected.height) return false;
  FrameDescriptor descriptor;
  descriptor.width = frame.width;
  descriptor.height = frame.height;
  descriptor.stride = frame.stride;
  descriptor.format = frame.format;
  descriptor.sequence = frame.sequence;
  descriptor.pixels = frame.bytes.data();
  descriptor.pixel_bytes = frame.bytes.size();
  if (!cider::panel::validate_frame_descriptor(descriptor)) return false;

  const uint32_t dst_stride = frame.width * 4 + dst_extra_stride;
  const size_t dst_size = static_cast<size_t>(dst_stride) * frame.height;
  std::vector<uint8_t> dst(dst_size, 0xCC);
  if (!cider::panel::convert_frame_to_xrgb(descriptor, dst.data(), dst.size(), dst_stride)) {
    return false;
  }
  for (uint32_t y = 0; y < frame.height; ++y) {
    const uint8_t* src = expected.pixel(0, y);
    const uint8_t* out = dst.data() + static_cast<size_t>(y) * dst_stride;
    for (uint32_t x = 0; x < frame.width; ++x, src += 4, out += 4) {
      if (out[0] != src[0] || out[1] != src[1] || out[2] != src[2] || out[3] != 0xFF) {
        return false;
      }
    }
    if (check_padding) {
      for (uint32_t x = frame.width * 4; x < dst_stride; ++x) {
        if (dst[static_cast<size_t>(y) * dst_stride + x] != 0xCC) return false;
      }
    }
  }
  return true;
}

bool corner_is(const CapturedFrame& frame, uint32_t x, uint32_t y, uint8_t r, uint8_t g,
               uint8_t b) {
  if (x >= frame.width || y >= frame.height) return false;
  const uint8_t* p =
      frame.bytes.data() + static_cast<size_t>(y) * frame.stride + static_cast<size_t>(x) * 4;
  return p[0] == r && p[1] == g && p[2] == b && p[3] == 0xFF;
}

void check_corners(const CapturedFrame& frame) {
  CHECK(corner_is(frame, 0, 0, 255, 0, 0));                       // red top-left
  CHECK(corner_is(frame, frame.width - 1, 0, 0, 255, 0));         // green top-right
  CHECK(corner_is(frame, 0, frame.height - 1, 0, 0, 255));        // blue bottom-left
  CHECK(corner_is(frame, frame.width - 1, frame.height - 1, 255, 255, 0));  // yellow
}

// ---------------------------------------------------------------------------
// Panel-side input capture
// ---------------------------------------------------------------------------

struct InputCapture {
  std::vector<std::vector<uint8_t>> records;
  InputEncoder::RecordSink sink() {
    return [this](const uint8_t* record, size_t size) {
      records.emplace_back(record, record + size);
    };
  }
  void clear() { records.clear(); }
};

bool send_input_records(int fd, const std::vector<std::vector<uint8_t>>& records) {
  for (const auto& record : records) {
    if (!send_all(fd, record.data(), record.size())) return false;
  }
  return true;
}

bool reports_match_records(const std::vector<Report>& reports,
                           const std::vector<std::vector<uint8_t>>& records) {
  if (reports.size() != records.size()) return false;
  for (size_t i = 0; i < reports.size(); ++i) {
    std::vector<uint8_t> bytes;
    if (!report_to_input_record(reports[i], &bytes)) return false;
    if (bytes != records[i]) return false;
  }
  return true;
}

bool wait_child(pid_t pid, int timeout_ms, int* status_out) {
  const int64_t deadline = mono_ms() + timeout_ms;
  while (true) {
    int status = 0;
    const pid_t result = waitpid(pid, &status, WNOHANG);
    if (result == pid) {
      *status_out = status;
      return true;
    }
    if (result < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (mono_ms() >= deadline) return false;
    sleep_ms(5);
  }
}

struct ChildGuard {
  pid_t pid = -1;
  bool reaped = false;
  ~ChildGuard() {
    if (pid > 0 && !reaped) {
      kill(pid, SIGKILL);
      int status = 0;
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
      }
    }
  }
};

}  // namespace

// 跨进程 Unix socket 零拷贝三缓冲 memfd（'IDHS' -> 'IDSM' + SCM_RIGHTS -> 'IDSF'）端到端测试。
void run_shm_zero_copy_e2e_test() {
  int sv[2] = {-1, -1};
  CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);
  if (sv[0] < 0 || sv[1] < 0) return;

  constexpr uint32_t kW = 64;
  constexpr uint32_t kH = 48;
  constexpr uint32_t kStride = kW * 4;
  constexpr uint32_t kSlots = 3;
  const size_t slot_bytes = static_cast<size_t>(kStride) * kH;
  const size_t total_bytes = slot_bytes * kSlots;

  const pid_t child = fork();
  CHECK(child >= 0);
  if (child == 0) {
    close(sv[0]);
    uint32_t opt_in = 0;
    const ssize_t r = recv(sv[1], &opt_in, sizeof(opt_in), MSG_WAITALL);
    if (r != static_cast<ssize_t>(sizeof(opt_in)) || opt_in != cider::panel::kMagicShmOptIn) {
      close(sv[1]);
      _exit(2);
    }
    const int mfd = memfd_create("cider-panel-e2e", MFD_CLOEXEC);
    if (mfd < 0 || ftruncate(mfd, static_cast<off_t>(total_bytes)) != 0) {
      if (mfd >= 0) close(mfd);
      close(sv[1]);
      _exit(3);
    }
    auto* base = static_cast<uint32_t*>(mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
    if (base == MAP_FAILED) {
      close(mfd);
      close(sv[1]);
      _exit(4);
    }
    const uint32_t colors[kSlots] = {0x00112233u, 0x00445566u, 0x00778899u};
    for (uint32_t s = 0; s < kSlots; ++s) {
      uint32_t* dst = base + static_cast<size_t>(s) * kW * kH;
      std::fill_n(dst, kW * kH, colors[s]);
      dst[0] = 0x00AA0000u | s;
    }
    munmap(base, total_bytes);

    uint32_t init_pkt[4] = {cider::panel::kMagicShmInit, kW, kH, (kSlots << 24) | (kStride & 0x00FFFFFFu)};
    iovec iov{init_pkt, sizeof(init_pkt)};
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cm), &mfd, sizeof(int));
    const ssize_t sent = sendmsg(sv[1], &msg, MSG_NOSIGNAL);
    close(mfd);
    if (sent != static_cast<ssize_t>(sizeof(init_pkt))) {
      close(sv[1]);
      _exit(5);
    }
    for (uint32_t s = 0; s < kSlots; ++s) {
      uint32_t frame_pkt[4] = {
          cider::panel::kMagicShmFrame,
          ((s + 10u) << 8) | (s & 0xFFu),
          ((s * 4u) << 16) | ((s * 2u) & 0xFFFFu),
          (16u << 16) | 12u,
      };
      if (!send_all(sv[1], frame_pkt, sizeof(frame_pkt))) {
        close(sv[1]);
        _exit(6);
      }
    }
    close(sv[1]);
    _exit(0);
  }

  close(sv[1]);
  const uint32_t opt_in = cider::panel::kMagicShmOptIn;
  CHECK(send_all(sv[0], &opt_in, sizeof(opt_in)));

  struct ShmSink final : cider::panel::FrameDecoder::Sink {
    bool got_init = false;
    cider::panel::ShmInitMessage init{};
    std::vector<cider::panel::ShmFrameMessage> frames;
    void on_frame(const FrameDescriptor&) override {}
    void on_shm_init(const cider::panel::ShmInitMessage& m) override {
      got_init = true;
      init = m;
    }
    void on_shm_frame(const cider::panel::ShmFrameMessage& f) override { frames.push_back(f); }
  };

  ShmSink sink;
  FrameDecoder decoder;
  int received_fd = -1;
  uint8_t rbuf[512];
  for (int iter = 0; iter < 16 && sink.frames.size() < kSlots; ++iter) {
    iovec iov{rbuf, sizeof(rbuf)};
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    const ssize_t n = recvmsg(sv[0], &msg, MSG_CMSG_CLOEXEC);
    if (n <= 0) break;
    for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
      if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
          cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
        std::memcpy(&received_fd, CMSG_DATA(cm), sizeof(int));
      }
    }
    CHECK_EQ(decoder.feed(rbuf, static_cast<size_t>(n), sink), DecodeError::kNone);
  }
  close(sv[0]);

  int status = 0;
  CHECK(wait_child(child, 5000, &status));
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(sink.got_init);
  CHECK(received_fd >= 0);
  CHECK_EQ(sink.init.width, kW);
  CHECK_EQ(sink.init.height, kH);
  CHECK_EQ(sink.init.stride, kStride);
  CHECK_EQ(sink.init.slots, kSlots);
  CHECK_EQ(sink.frames.size(), static_cast<size_t>(kSlots));

  if (received_fd >= 0) {
    const auto* mapped =
        static_cast<const uint32_t*>(mmap(nullptr, total_bytes, PROT_READ, MAP_SHARED, received_fd, 0));
    CHECK(mapped != MAP_FAILED);
    if (mapped != MAP_FAILED) {
      const uint32_t expected_colors[kSlots] = {0x00112233u, 0x00445566u, 0x00778899u};
      for (uint32_t s = 0; s < kSlots && s < sink.frames.size(); ++s) {
        CHECK_EQ(sink.frames[s].slot, s);
        CHECK_EQ(sink.frames[s].sequence, s + 10u);
        CHECK_EQ(sink.frames[s].dirty_x, s * 4u);
        CHECK_EQ(sink.frames[s].dirty_y, s * 2u);
        CHECK_EQ(sink.frames[s].dirty_w, 16u);
        CHECK_EQ(sink.frames[s].dirty_h, 12u);
        const uint32_t* slot_ptr = mapped + static_cast<size_t>(s) * kW * kH;
        CHECK_EQ(slot_ptr[0], 0x00AA0000u | s);
        CHECK_EQ(slot_ptr[kW * kH - 1], expected_colors[s]);
      }
      munmap(const_cast<uint32_t*>(mapped), total_bytes);
    }
    close(received_fd);
  }
}

int main() {
  signal(SIGPIPE, SIG_IGN);

  char dir_template[] = "/tmp/cider-panel-e2e-XXXXXX";
  char* directory = mkdtemp(dir_template);
  CHECK(directory != nullptr);
  if (directory == nullptr) return 1;
  const std::string session_dir(directory);
  const std::string socket_path = session_dir + "/panel.sock";

  int start_pipe[2] = {-1, -1};
  int ready_pipe[2] = {-1, -1};
  int report_pipe[2] = {-1, -1};
  CHECK_EQ(pipe2(start_pipe, O_CLOEXEC), 0);
  CHECK_EQ(pipe2(ready_pipe, O_CLOEXEC), 0);
  CHECK_EQ(pipe2(report_pipe, O_CLOEXEC), 0);

  pid_t producer_pid = -1;
  if (start_pipe[0] >= 0 && start_pipe[1] >= 0 && ready_pipe[0] >= 0 &&
      ready_pipe[1] >= 0 && report_pipe[0] >= 0 && report_pipe[1] >= 0) {
    producer_pid = fork();
    CHECK(producer_pid >= 0);
  }
  if (producer_pid == 0) {
    close(start_pipe[1]);
    close(ready_pipe[0]);
    close(report_pipe[0]);
    // Wait for the parent's start signal, then delay bind/listen so the panel
    // side's bounded connect retry is real and deterministic.
    char go = 0;
    if (!read_full_timeout(start_pipe[0], reinterpret_cast<uint8_t*>(&go), 1, 5000) ||
        go != 'G') {
      _exit(2);
    }
    close(start_pipe[0]);
    sleep_ms(50);
    const int code = producer_main(socket_path, ready_pipe[1], report_pipe[1]);
    _exit(code);
  }

  ChildGuard guard;
  guard.pid = producer_pid;
  close(start_pipe[0]);
  close(ready_pipe[1]);
  close(report_pipe[1]);
  start_pipe[0] = -1;
  ready_pipe[1] = -1;
  report_pipe[1] = -1;

  // Bounded retry failure against a missing socket must stop after max attempts.
  {
    int bad_attempts = 0;
    const int bad_fd =
        connect_with_retry(session_dir + "/absent.sock", 3, 2, &bad_attempts);
    CHECK(bad_fd < 0);
    CHECK_EQ(bad_attempts, 3);
    if (bad_fd >= 0) close(bad_fd);
  }

  // Before the producer is started there is no socket yet; release it and let
  // the panel side connect with bounded retries while the producer delays bind.
  if (start_pipe[1] >= 0) {
    const char go = 'G';
    CHECK(write_all(start_pipe[1], &go, 1));
    close(start_pipe[1]);
    start_pipe[1] = -1;
  }
  int connect_attempts = 0;
  int fd = -1;
  if (producer_pid > 0) {
    fd = connect_with_retry(socket_path, 400, 5, &connect_attempts);
    CHECK(fd >= 0);
    CHECK(connect_attempts > 1);
  }
  if (fd >= 0) {
    char ready_byte = 0;
    CHECK(read_full_timeout(ready_pipe[0], reinterpret_cast<uint8_t*>(&ready_byte), 1, 2000));
    CHECK_EQ(ready_byte, 'R');
  }

  PanelClient client(fd);

  // ---- Connection 1: 1440x900, split reads, input redraw, focus release ----
  if (client.fd() >= 0) {
    const BgrxImage expected41 = make_bgrx(1440, 900, 0, 41);
    const int small_before = client.small_reads();
    std::deque<size_t> split_plan{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const bool got_frame41 = client.read_until(1, 10000, split_plan);
    CHECK(got_frame41);
    CHECK(client.small_reads() - small_before >= 16);
    CHECK(client.decode_errors() == 0);
    CHECK_EQ(client.sink_.powers.size(), static_cast<size_t>(1));
    if (client.sink_.powers.size() == 1) {
      CHECK(client.sink_.powers[0].on);
      CHECK_EQ(client.sink_.powers[0].refresh_hz, 60u);
      CHECK_EQ(client.sink_.powers[0].brightness_slider_plus1, 0x1001u);
    }
    CHECK_EQ(client.sink_.rates.size(), static_cast<size_t>(1));
    if (client.sink_.rates.size() == 1) {
      CHECK_EQ(client.sink_.rates[0].sensor, 2u);
      CHECK_EQ(client.sink_.rates[0].interval_us, 16667u);
    }

    if (client.sink_.frames.size() >= 1) {
      const CapturedFrame& f41 = client.sink_.frames[0];
      check_frame_meta(f41, 1440, 900, 41);
      CHECK(alpha_all_opaque(f41));
      CHECK(rgba_matches_bgrx(f41, expected41));
      CHECK(xrgb_matches_bgrx(f41, expected41, 0, false));
      check_corners(f41);
      CHECK(client.decoder_.has_last_sequence());
      CHECK_EQ(client.decoder_.last_sequence(), 41u);
    }

    // Input batch: ctrl, A, pointer motion (letterboxed surface), left button,
    // vertical and horizontal wheel.
    InputCapture capture;
    InputEncoder encoder(capture.sink());
    CHECK(encoder.load_default_keymap());
    encoder.set_panel_size(1440, 900);
    encoder.set_surface_size(1920, 1080);
    encoder.set_focus(true);
    encoder.key_event(KEY_LEFTCTRL, true);
    encoder.key_event(KEY_A, true);
    encoder.pointer_motion(528.0, 540.0);  // 1920x1080 has 96px bars; maps to 0.25,0.5
    encoder.pointer_button_event(BTN_LEFT, true);
    encoder.pointer_axis_event(WaylandAxis::kVertical, 10.0);
    encoder.pointer_axis_event(WaylandAxis::kHorizontal, -10.0);

    CHECK_EQ(capture.records.size(), static_cast<size_t>(6));
    if (capture.records.size() == 6) {
      CHECK_EQ(cider::panel::load_le32(capture.records[0].data()),
               cider::panel::kMagicKey);
      CHECK_EQ(cider::panel::load_le32(capture.records[1].data()),
               cider::panel::kMagicKey);
      CHECK_EQ(cider::panel::load_le32(capture.records[2].data()),
               cider::panel::kMagicPointer);
      CHECK_EQ(cider::panel::load_le32(capture.records[2].data() + 8), 1u);
      CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[2].data() + 12), 0.25f));
      CHECK(nearly_equal(cider::panel::load_le_f32(capture.records[2].data() + 16), 0.5f));
      CHECK_EQ(cider::panel::load_le32(capture.records[3].data()),
               cider::panel::kMagicPointer);
      CHECK_EQ(cider::panel::load_le32(capture.records[3].data() + 4), 1u);
      CHECK_EQ(cider::panel::load_le32(capture.records[3].data() + 8), 1u);
      CHECK_EQ(cider::panel::load_le32(capture.records[4].data()),
               cider::panel::kMagicWheel);
      CHECK_EQ(cider::panel::load_le32(capture.records[5].data()),
               cider::panel::kMagicWheel);
    }
    CHECK(send_input_records(client.fd(), capture.records));

    std::vector<Report> input_reports;
    Report color_report{};
    const bool got_color_report =
        collect_reports_until(report_pipe[0], kReportColor, &input_reports, &color_report, 10000);
    CHECK(got_color_report);
    CHECK_EQ(input_reports.size(), capture.records.size());
    CHECK(reports_match_records(input_reports, capture.records));

    CHECK(client.read_until(2, 10000));
    if (client.sink_.frames.size() >= 2) {
      const CapturedFrame& f42 = client.sink_.frames[1];
      check_frame_meta(f42, 1440, 900, 42);
      CHECK(alpha_all_opaque(f42));
      CHECK_EQ(client.decoder_.last_sequence(), 42u);

      const uint32_t px = color_report.b;
      const uint32_t py = color_report.c;
      CHECK_EQ(color_report.a, 42u);
      CHECK_EQ((color_report.d >> 24) & 0xFFu, 255u);
      CHECK_EQ(px, 360u);
      CHECK_EQ(py, 450u);

      const Rgb fresh = unpack_rgb(color_report.d);
      BgrxImage expected42 = expected41;
      const uint8_t* old_pixel = expected42.pixel(px, py);
      CHECK(old_pixel[0] != fresh.b || old_pixel[1] != fresh.g || old_pixel[2] != fresh.r);
      paint_patch(expected42, px, py, kPatchRadius, fresh);
      CHECK(rgba_matches_bgrx(f42, expected42));
      CHECK(xrgb_matches_bgrx(f42, expected42, 0, false));
      check_corners(f42);
      const uint8_t* readback =
          f42.bytes.data() + static_cast<size_t>(py) * f42.stride + static_cast<size_t>(px) * 4;
      CHECK_EQ(readback[0], fresh.r);
      CHECK_EQ(readback[1], fresh.g);
      CHECK_EQ(readback[2], fresh.b);
      CHECK_EQ(readback[3], 255u);
    }

    // Focus loss releases all held keys in reverse order and clears buttons.
    capture.clear();
    encoder.set_focus(false);
    CHECK(!encoder.focused());
    CHECK_EQ(encoder.pressed_key_count(), static_cast<size_t>(0));
    CHECK_EQ(encoder.buttons(), 0u);
    CHECK_EQ(capture.records.size(), static_cast<size_t>(3));
    if (capture.records.size() == 3) {
      CHECK_EQ(cider::panel::load_le32(capture.records[0].data()), cider::panel::kMagicKey);
      CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 8), 0x04u);  // A
      CHECK_EQ(cider::panel::load_le32(capture.records[0].data() + 12), 0u);
      CHECK_EQ(cider::panel::load_le32(capture.records[1].data()), cider::panel::kMagicKey);
      CHECK_EQ(cider::panel::load_le32(capture.records[1].data() + 8), 0xE0u);  // ctrl
      CHECK_EQ(cider::panel::load_le32(capture.records[1].data() + 12), 0u);
      CHECK_EQ(cider::panel::load_le32(capture.records[2].data()),
               cider::panel::kMagicPointer);
      CHECK_EQ(cider::panel::load_le32(capture.records[2].data() + 4), 0u);
      CHECK_EQ(cider::panel::load_le32(capture.records[2].data() + 8), 1u);
    }
    const size_t release_count = capture.records.size();
    encoder.key_event(KEY_B, true);
    encoder.pointer_motion(10.0, 10.0);
    encoder.pointer_button_event(BTN_RIGHT, true);
    encoder.pointer_axis_event(WaylandAxis::kVertical, 10.0);
    CHECK_EQ(capture.records.size(), release_count);
    CHECK(send_input_records(client.fd(), capture.records));

    input_reports.clear();
    Report phase_done{};
    const bool got_phase_done = collect_reports_until(report_pipe[0], kReportPhaseDone,
                                                      &input_reports, &phase_done, 10000);
    CHECK(got_phase_done);
    CHECK_EQ(phase_done.a, 1u);
    CHECK_EQ(input_reports.size(), capture.records.size());
    CHECK(reports_match_records(input_reports, capture.records));

    // Disconnect and reset the decoder's sequence history.
    client.close_fd();
    client.decoder_.reset();
    CHECK(!client.decoder_.has_last_sequence());
    CHECK_EQ(client.decoder_.last_sequence(), 0u);
  }

  // ---- Connection 2: reconnect seq 0, 2x2, row padding, slow client ----
  if (producer_pid > 0) {
    int reconnect_attempts = 0;
    const int fd2 = connect_with_retry(socket_path, 400, 5, &reconnect_attempts);
    CHECK(fd2 >= 0);
    CHECK(reconnect_attempts >= 1);
    if (fd2 >= 0) {
      client.attach(fd2);
      const size_t base_frames = client.sink_.frames.size();
      CHECK_EQ(base_frames, static_cast<size_t>(2));

      // 2x2 frame starting at sequence 0 after reconnect.
      const int small_before = client.small_reads();
      std::deque<size_t> split_plan{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
      const bool got_tiny = client.read_until(base_frames + 1, 10000, split_plan);
      CHECK(got_tiny);
      CHECK(client.small_reads() - small_before >= 4);
      const BgrxImage expected_tiny = make_bgrx(2, 2, 0, 0);
      if (client.sink_.frames.size() >= base_frames + 1) {
        const CapturedFrame& tiny = client.sink_.frames[base_frames];
        check_frame_meta(tiny, 2, 2, 0);
        CHECK(alpha_all_opaque(tiny));
        CHECK(rgba_matches_bgrx(tiny, expected_tiny));
        CHECK(xrgb_matches_bgrx(tiny, expected_tiny, 0, false));
        check_corners(tiny);
        CHECK(client.decoder_.has_last_sequence());
        CHECK_EQ(client.decoder_.last_sequence(), 0u);
      }

      // 1280x720 row-padded source (64 bytes/row) converted to packed RGBA.
      const BgrxImage expected1280 = make_bgrx(1280, 720, 64, 1);
      const bool got_1280 = client.read_until(base_frames + 2, 10000);
      CHECK(got_1280);
      if (client.sink_.frames.size() >= base_frames + 2) {
        const CapturedFrame& big = client.sink_.frames[base_frames + 1];
        check_frame_meta(big, 1280, 720, 1);
        CHECK(alpha_all_opaque(big));
        CHECK(rgba_matches_bgrx(big, expected1280));
        CHECK(xrgb_matches_bgrx(big, expected1280, 0, false));
        // Padded destination stride must not be overwritten past width*4.
        CHECK(xrgb_matches_bgrx(big, expected1280, 32, true));
        check_corners(big);
        CHECK_EQ(client.decoder_.last_sequence(), 1u);
      }

      // Slow client: producer blocks mid-frame-2 while panel intentionally does
      // not read the socket; frames 3 and 4 are superseded by latest frame 5.
      Report slow_ready{};
      CHECK(read_report_expect(report_pipe[0], kReportSlowReady, &slow_ready, 10000));
      CHECK_EQ(slow_ready.a, 2u);
      CHECK_EQ(slow_ready.b, 5u);

      const size_t before_slow = client.sink_.frames.size();
      CHECK_EQ(before_slow, base_frames + 2);
      const bool got_slow = client.read_until(before_slow + 2, 15000);
      CHECK(got_slow);
      Report slow_done{};
      CHECK(read_report_expect(report_pipe[0], kReportSlowDone, &slow_done, 10000));
      CHECK_EQ(slow_done.a, 2u);
      CHECK_EQ(slow_done.b, 5u);

      // Producer closes after the latest frame; no stale seq 3/4 may appear.
      CHECK(client.wait_eof(10000));
      CHECK(client.eof());
      CHECK_EQ(client.decode_errors(), 0);
      CHECK_EQ(client.sink_.frames.size(), before_slow + 2);
      bool saw_seq3_or_4 = false;
      for (const CapturedFrame& frame : client.sink_.frames) {
        if (frame.sequence == 3 || frame.sequence == 4) saw_seq3_or_4 = true;
      }
      CHECK(!saw_seq3_or_4);

      if (client.sink_.frames.size() >= before_slow + 2) {
        const BgrxImage expected2 = make_bgrx(1280, 720, 0, 2);
        const BgrxImage expected5 = make_bgrx(1280, 720, 0, 5);
        const CapturedFrame& slow2 = client.sink_.frames[before_slow];
        check_frame_meta(slow2, 1280, 720, 2);
        CHECK(alpha_all_opaque(slow2));
        CHECK(rgba_matches_bgrx(slow2, expected2));
        CHECK(xrgb_matches_bgrx(slow2, expected2, 0, false));
        check_corners(slow2);

        const CapturedFrame& slow5 = client.sink_.frames[before_slow + 1];
        check_frame_meta(slow5, 1280, 720, 5);
        CHECK(alpha_all_opaque(slow5));
        CHECK(rgba_matches_bgrx(slow5, expected5));
        CHECK(xrgb_matches_bgrx(slow5, expected5, 0, false));
        check_corners(slow5);
      }
    }
  }

  CHECK_EQ(client.sink_.invalid_frames, 0);

  // ---- Process cleanup: no zombie, no residual socket or temp dir ----
  int status = 0;
  bool reaped = false;
  if (producer_pid > 0) {
    reaped = wait_child(producer_pid, 10000, &status);
    if (reaped) guard.reaped = true;
    CHECK(reaped);
    if (reaped) {
      CHECK(WIFEXITED(status));
      if (WIFEXITED(status)) CHECK_EQ(WEXITSTATUS(status), 0);
    } else {
      kill(producer_pid, SIGKILL);
      while (waitpid(producer_pid, &status, 0) < 0 && errno == EINTR) {
      }
      guard.reaped = true;
    }
  }
  int extra_status = 0;
  errno = 0;
  const pid_t leftover = waitpid(-1, &extra_status, WNOHANG);
  CHECK(leftover == -1 && errno == ECHILD);

  struct stat st{};
  const bool socket_gone = lstat(socket_path.c_str(), &st) != 0 && errno == ENOENT;
  CHECK(socket_gone);
  if (!socket_gone) unlink(socket_path.c_str());
  const int rmdir_result = rmdir(session_dir.c_str());
  CHECK_EQ(rmdir_result, 0);
  if (rmdir_result != 0) {
    unlink(socket_path.c_str());
    rmdir(session_dir.c_str());
  }

  if (ready_pipe[0] >= 0) close(ready_pipe[0]);
  if (report_pipe[0] >= 0) close(report_pipe[0]);

  run_shm_zero_copy_e2e_test();

  std::fprintf(stdout, "\n%d checks, %d failure(s)\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
