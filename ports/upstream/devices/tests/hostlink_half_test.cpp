// SPDX-License-Identifier: GPL-3.0-or-later
//
// End-to-end CPU-only test for the portable binary16 conversion in
// kernel/hostlink.cpp's scan() path. It starts the panel link on a private
// Unix socket, feeds an RGBA16F picture through set_scanout(), and checks the
// RGBA8 frame that hostlink.cpp sends to the client.

#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "hostlink.h"

namespace {

constexpr uint32_t kFrameMagic = 0x42464449u;  // 'IDFB'
constexpr uint32_t kPowerMagic = 0x57504449u;  // 'IDPW'

uint8_t g_pixels[32];
idroid::hostlink::Picture g_picture;

bool lock_picture(idroid::hostlink::Picture* p) {
  *p = g_picture;
  return true;
}
void unlock_picture() {}

void put_half(uint8_t* at, float value) {
  const uint16_t bits = std::bit_cast<uint16_t>(static_cast<_Float16>(value));
  std::memcpy(at, &bits, sizeof bits);
}

bool recv_exact(int fd, void* dst, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  while (len) {
    const ssize_t n = recv(fd, p, len, 0);
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

int checks = 0;
int failures = 0;

void check(bool ok, const char* what) {
  ++checks;
  if (!ok) {
    ++failures;
    std::printf("FAIL: %s\n", what);
  }
}

}  // namespace

int main() {
  // Four RGBA16F pixels (BGRA16F bytes in the scanout buffer; scan() reads
  // channels 0..2 as R,G,B):
  //   (1.0, 0.5, 0.0), (0.25, 2.0, -1.0),
  //   (1.0, 0.0, 0.5), (1.0, 0.0, 0.5)
  const float pixels[4][3] = {
      {1.0f, 0.5f, 0.0f},
      {0.25f, 2.0f, -1.0f},
      {1.0f, 0.0f, 0.5f},
      {1.0f, 0.0f, 0.5f},
  };
  for (int i = 0; i < 4; ++i) {
    for (int c = 0; c < 3; ++c) put_half(g_pixels + i * 8 + c * 2, pixels[i][c]);
    put_half(g_pixels + i * 8 + 6, 0.0f);
  }
  g_picture = {g_pixels, 2, 2, 16, true};

  char path[128];
  std::snprintf(path, sizeof path, "/tmp/k7-panel-%ld.sock", static_cast<long>(getpid()));
  unlink(path);

  idroid::hostlink::g_panel_socket = path;
  idroid::hostlink::g_port = 0;
  idroid::hostlink::g_refresh_hz = 60;
  idroid::hostlink::set_scanout(lock_picture, unlock_picture);
  idroid::hostlink::changed();
  idroid::hostlink::start();

  int fd = -1;
  for (int i = 0; i < 300 && fd < 0; ++i) {
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) break;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const size_t path_len = std::strlen(path);
    const size_t copy_len =
        path_len < sizeof addr.sun_path ? path_len : sizeof addr.sun_path - 1;
    std::memcpy(addr.sun_path, path, copy_len);
    addr.sun_path[copy_len] = '\0';
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
      close(fd);
      fd = -1;
      usleep(10000);
    }
  }
  check(fd >= 0, "panel Unix socket accepts a client");

  uint8_t frame[16] = {};
  bool got_frame = false;
  for (int round = 0; fd >= 0 && round < 8 && !got_frame; ++round) {
    pollfd pfd{fd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0) break;
    uint32_t hdr[4] = {};
    if (!recv_exact(fd, hdr, sizeof hdr)) break;
    if (hdr[0] == kPowerMagic) continue;
    if (hdr[0] != kFrameMagic) {
      std::printf("unexpected panel packet magic %#x\n", hdr[0]);
      break;
    }
    check(hdr[1] == 2 && hdr[2] == 2, "frame dimensions are 2x2");
    if (!recv_exact(fd, frame, sizeof frame)) break;
    got_frame = true;
  }
  if (fd >= 0) close(fd);
  unlink(path);
  check(got_frame, "received an IDFB frame from hostlink");

  const uint8_t expected[16] = {
      255, 128, 0, 255,  // 1.0, 0.5, 0.0
      64,  255, 0, 255,  // 0.25, 2.0 (clamped), -1.0 (clamped)
      255, 0,   128, 255,  // 1.0, 0.0, 0.5
      255, 0,   128, 255,
  };
  check(std::memcmp(frame, expected, sizeof expected) == 0,
        "binary16 RGBA16F pixels convert to expected RGBA8 bytes");

  std::printf("hostlink_half_test: checks=%d failures=%d\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
