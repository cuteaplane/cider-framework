// SPDX-License-Identifier: GPL-3.0-or-later
//
// End-to-end CPU-only test for kernel/hostlink.cpp's scanout paths. It starts
// the panel link on a private Unix socket and exercises:
//   - the inline IDFB path with RGhA16F (portable binary16 conversion), BGRA8
//     with padded rows/alpha, odd widths and special half values;
//   - the IDHS/IDSM/IDSF zero-copy memfd path with exact BGRX byte order,
//     dirty-rectangle tracking across the three slots, and a 3008x1692 (3K)
//     BGRA8 frame with row padding.

#include <atomic>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#include "hostlink.h"

// hostlink.cpp also references these sibling-kernel entry points. The shared
// socket test does not exercise them, so keep inert local definitions here
// instead of pulling in another kernel translation unit.
namespace idroid {
namespace identity {
bool mac() { return false; }
}  // namespace identity
namespace shm {
void* alloc(size_t n) { return std::calloc(1, n); }
void futex_wake_all(std::atomic<uint32_t>*) {}
}  // namespace shm
}  // namespace idroid

namespace {

constexpr uint32_t kFrameMagic = 0x42464449u;    // 'IDFB'
constexpr uint32_t kPowerMagic = 0x57504449u;    // 'IDPW'
constexpr uint32_t kNoPicturesMagic = 0x504e4449u; // 'IDNP'
constexpr uint32_t kTouchMagic = 0x43544449u;      // 'IDTC'
constexpr uint32_t kTimeSampleMagic = 0x53544449u; // 'IDTS'
constexpr uint32_t kShmOptInMagic = 0x53484449u; // 'IDHS'
constexpr uint32_t kShmInitMagic = 0x4d534449u;  // 'IDSM'
constexpr uint32_t kShmFrameMagic = 0x46534449u; // 'IDSF'

std::vector<uint8_t> g_pixels;
idroid::hostlink::Picture g_picture;
std::atomic<bool> g_block_scan{false};
std::atomic<bool> g_scan_entered{false};
std::atomic<uint32_t> g_touch_events{0};
std::atomic<uint32_t> g_disconnect_events{0};

bool lock_picture(idroid::hostlink::Picture* p) {
  if (g_block_scan.load(std::memory_order_acquire)) {
    g_scan_entered.store(true, std::memory_order_release);
    while (g_block_scan.load(std::memory_order_acquire)) usleep(1000);
  }
  *p = g_picture;
  return true;
}
void unlock_picture() {}

void test_input_sink(const idroid::hostlink::Input& in) {
  if (in.kind == idroid::hostlink::Input::kTouch) {
    g_touch_events.fetch_add(1, std::memory_order_release);
  } else if (in.kind == idroid::hostlink::Input::kDisconnected) {
    g_disconnect_events.fetch_add(1, std::memory_order_release);
  }
}

void put_half(uint8_t* at, float value) {
  const uint16_t bits = std::bit_cast<uint16_t>(static_cast<_Float16>(value));
  std::memcpy(at, &bits, sizeof bits);
}

bool recv_exact(int fd, void* dst, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  while (len) {
    const ssize_t n = recv(fd, p, len, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

bool send_all(int fd, const void* src, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(src);
  while (len) {
    const ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

bool poll_readable(int fd, int timeout_ms) {
  pollfd pfd{fd, POLLIN, 0};
  for (;;) {
    const int r = poll(&pfd, 1, timeout_ms);
    if (r < 0 && errno == EINTR) continue;
    return r > 0;
  }
}

// Reads one 16-byte server header, capturing an SCM_RIGHTS fd if attached.
bool recv_header(int fd, uint32_t hdr[4], int* out_fd) {
  *out_fd = -1;
  size_t got = 0;
  while (got < sizeof(uint32_t) * 4) {
    iovec iov{reinterpret_cast<uint8_t*>(hdr) + got, sizeof(uint32_t) * 4 - got};
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    ssize_t n;
    do {
      n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return false;
    for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
      if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
          cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
        int got_fd = -1;
        std::memcpy(&got_fd, CMSG_DATA(cm), sizeof got_fd);
        if (*out_fd >= 0) close(*out_fd);
        *out_fd = got_fd;
      }
    }
    got += static_cast<size_t>(n);
  }
  return true;
}

bool drain_idfb(int fd, const uint32_t hdr[4]) {
  const uint64_t bytes = static_cast<uint64_t>(hdr[1]) * hdr[2] * 4;
  if (bytes > (1ull << 30)) return false;
  uint8_t scratch[4096];
  uint64_t left = bytes;
  while (left) {
    const size_t n = static_cast<size_t>(left < sizeof scratch ? left : sizeof scratch);
    if (!recv_exact(fd, scratch, n)) return false;
    left -= n;
  }
  return true;
}

// Waits for the next inline IDFB picture, skipping control packets and any
// in-flight SHM notification.
bool recv_header_timeout(int fd, uint32_t hdr[4], int timeout_ms) {
  if (!poll_readable(fd, timeout_ms)) return false;
  int extra = -1;
  if (!recv_header(fd, hdr, &extra)) return false;
  if (extra >= 0) close(extra);
  return true;
}

bool recv_idfb(int fd, uint32_t hdr[4], std::vector<uint8_t>& payload) {
  for (int round = 0; round < 16; ++round) {
    if (!poll_readable(fd, 3000)) return false;
    int extra = -1;
    if (!recv_header(fd, hdr, &extra)) return false;
    if (extra >= 0) close(extra);
    if (hdr[0] == kPowerMagic) continue;
    if (hdr[0] == kShmInitMagic || hdr[0] == kShmFrameMagic) continue;
    if (hdr[0] != kFrameMagic) return false;
    const uint64_t bytes = static_cast<uint64_t>(hdr[1]) * hdr[2] * 4;
    if (hdr[1] == 0 || hdr[2] == 0 || bytes > (1ull << 30)) return false;
    payload.resize(static_cast<size_t>(bytes));
    return recv_exact(fd, payload.data(), payload.size());
  }
  return false;
}

struct ShmMap {
  uint8_t* base = nullptr;
  size_t bytes = 0;
  uint32_t width = 0, height = 0, stride = 0, slots = 0;

  ~ShmMap() { reset(); }

  void reset() {
    if (base != nullptr) munmap(base, bytes);
    base = nullptr;
    bytes = 0;
    width = height = stride = slots = 0;
  }

  bool adopt(const uint32_t hdr[4], int mfd) {
    const uint32_t new_slots = hdr[3] >> 24;
    const uint32_t new_stride = hdr[3] & 0x00FFFFFFu;
    if (mfd < 0 || hdr[0] != kShmInitMagic || hdr[1] == 0 || hdr[2] == 0 || new_slots == 0 ||
        new_stride < static_cast<uint64_t>(hdr[1]) * 4) {
      if (mfd >= 0) close(mfd);
      return false;
    }
    const size_t slot_bytes = static_cast<size_t>(new_stride) * hdr[2];
    const size_t total = slot_bytes * new_slots;
    if (total > (1ull << 30)) {
      close(mfd);
      return false;
    }
    void* mem = mmap(nullptr, total, PROT_READ, MAP_SHARED, mfd, 0);
    close(mfd);
    if (mem == MAP_FAILED) return false;
    reset();
    base = static_cast<uint8_t*>(mem);
    bytes = total;
    width = hdr[1];
    height = hdr[2];
    stride = new_stride;
    slots = new_slots;
    return true;
  }

  const uint8_t* slot(uint32_t index) const {
    if (index >= slots) return nullptr;
    return base + static_cast<size_t>(index) * static_cast<size_t>(stride) * height;
  }
};

// Waits for the next IDSF frame, adopting a new memfd whenever IDSM precedes
// it and skipping any inline IDFB still in flight from before IDHS opt-in.
bool next_shm_frame(int fd, ShmMap& map, uint32_t hdr[4]) {
  for (int round = 0; round < 32; ++round) {
    if (!poll_readable(fd, 3000)) return false;
    int extra = -1;
    if (!recv_header(fd, hdr, &extra)) return false;
    if (hdr[0] == kShmInitMagic) {
      if (!map.adopt(hdr, extra)) return false;
      continue;
    }
    if (extra >= 0) close(extra);
    if (hdr[0] == kPowerMagic) continue;
    if (hdr[0] == kFrameMagic) {
      if (!drain_idfb(fd, hdr)) return false;
      continue;
    }
    if (hdr[0] == kShmFrameMagic) return true;
    return false;
  }
  return false;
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

struct DirtyRect {
  uint32_t slot = 0, x = 0, y = 0, w = 0, h = 0;
};

DirtyRect decode_shm_frame(const uint32_t hdr[4]) {
  DirtyRect r;
  r.slot = hdr[1] & 0xFFu;
  r.x = hdr[2] >> 16;
  r.y = hdr[2] & 0xFFFFu;
  r.w = hdr[3] >> 16;
  r.h = hdr[3] & 0xFFFFu;
  return r;
}

void fill_half_quad() {
  static const float pixels[4][3] = {
      {1.0f, 0.5f, 0.0f},
      {0.25f, 2.0f, -1.0f},
      {1.0f, 0.0f, 0.5f},
      {1.0f, 0.0f, 0.5f},
  };
  g_pixels.assign(32, 0);
  for (int i = 0; i < 4; ++i) {
    for (int c = 0; c < 3; ++c) put_half(g_pixels.data() + i * 8 + c * 2, pixels[i][c]);
    put_half(g_pixels.data() + i * 8 + 6, 0.0f);
  }
  g_picture = {g_pixels.data(), 2, 2, 16, true};
}

int connect_panel(const char* path) {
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
  return fd;
}

}  // namespace

int main() {
  fill_half_quad();

  char path[128];
  std::snprintf(path, sizeof path, "/tmp/k7-panel-%ld.sock", static_cast<long>(getpid()));
  unlink(path);

  idroid::hostlink::g_panel_socket = path;
  idroid::hostlink::g_port = 0;
  idroid::hostlink::g_refresh_hz = 60;
  idroid::hostlink::set_scanout(lock_picture, unlock_picture);
  idroid::hostlink::changed();
  idroid::hostlink::start();

  const int fd = connect_panel(path);
  check(fd >= 0, "panel Unix socket accepts a client");
  if (fd < 0) {
    unlink(path);
    std::printf("hostlink_half_test: checks=%d failures=%d\n", checks, failures);
    return 1;
  }

  uint32_t hdr[4] = {};
  std::vector<uint8_t> frame;
  check(recv_idfb(fd, hdr, frame), "received an IDFB frame from hostlink");
  check(hdr[0] == kFrameMagic && hdr[1] == 2 && hdr[2] == 2,
        "frame dimensions are 2x2");

  const uint8_t expected[16] = {
      255, 128, 0,   255,  // 1.0, 0.5, 0.0
      64,  255, 0,   255,  // 0.25, 2.0 (clamped), -1.0 (clamped)
      255, 0,   128, 255,  // 1.0, 0.0, 0.5
      255, 0,   128, 255,
  };
  check(frame.size() == sizeof expected &&
            std::memcmp(frame.data(), expected, sizeof expected) == 0,
        "binary16 RGhA pixels convert to expected RGBA8 bytes");

  // BGRA8 with an odd (non-SSE-multiple) width, padded 80-byte rows, varied
  // alpha in the source (ignored for an opaque IDFB frame) and R/B swapped
  // into RGBA.
  {
    constexpr uint32_t w = 17, h = 3;
    constexpr uint64_t bpr = w * 4 + 12;
    g_pixels.assign(static_cast<size_t>(bpr) * h, 0xEE);
    std::vector<uint8_t> want(static_cast<size_t>(w) * h * 4);
    for (uint32_t y = 0; y < h; ++y) {
      for (uint32_t x = 0; x < w; ++x) {
        const uint8_t b = static_cast<uint8_t>(x * 7 + y * 13);
        const uint8_t g = static_cast<uint8_t>(x * 5 + y * 11);
        const uint8_t r = static_cast<uint8_t>(x * 3 + y * 17);
        const uint8_t a = static_cast<uint8_t>(x + y);
        uint8_t* src = g_pixels.data() + static_cast<size_t>(y) * bpr + x * 4;
        src[0] = b, src[1] = g, src[2] = r, src[3] = a;
        uint8_t* dst = want.data() + (static_cast<size_t>(y) * w + x) * 4;
        dst[0] = r, dst[1] = g, dst[2] = b, dst[3] = 0xff;
      }
    }
    g_picture = {g_pixels.data(), w, h, bpr, false};
    idroid::hostlink::changed();
    check(recv_idfb(fd, hdr, frame), "received odd-width BGRA8 IDFB frame");
    check(hdr[0] == kFrameMagic && hdr[1] == w && hdr[2] == h &&
              frame.size() == want.size() && frame == want,
          "BGRA8 padded-stride frame converts to opaque RGBA bytes");
  }

  // A 16-pixel BGRA8 row hits the SSE2 hash path. Swapping two pixels that were
  // XOR-paired by the old hash (x and x+8) must still produce a new frame; a
  // commutative block hash skipped it as "unchanged".
  {
    constexpr uint32_t w = 16, h = 1;
    g_pixels.assign(w * 4, 0);
    auto fill_row = [&]() {
      for (uint32_t x = 0; x < w; ++x) {
        uint8_t* p = g_pixels.data() + x * 4;
        p[0] = static_cast<uint8_t>(x * 9 + 1);
        p[1] = static_cast<uint8_t>(x * 5 + 2);
        p[2] = static_cast<uint8_t>(x * 3 + 3);
        p[3] = 0xff;
      }
    };
    auto expect_rgba = [&]() {
      std::vector<uint8_t> out(w * 4);
      for (uint32_t x = 0; x < w; ++x) {
        const uint8_t* p = g_pixels.data() + x * 4;
        out[x * 4 + 0] = p[2], out[x * 4 + 1] = p[1];
        out[x * 4 + 2] = p[0], out[x * 4 + 3] = 0xff;
      }
      return out;
    };
    fill_row();
    g_picture = {g_pixels.data(), w, h, w * 4, false};
    idroid::hostlink::changed();
    check(recv_idfb(fd, hdr, frame), "received first 16-pixel row frame");
    const std::vector<uint8_t> before = expect_rgba();
    check(frame == before, "first 16-pixel row converts as expected");
    for (int c = 0; c < 4; ++c) std::swap(g_pixels[c], g_pixels[8 * 4 + c]);
    const std::vector<uint8_t> after = expect_rgba();
    idroid::hostlink::changed();
    check(recv_idfb(fd, hdr, frame), "swapped-pixel frame is delivered, not hash-skipped");
    check(frame == after, "swapped 16-pixel row converts as expected");
  }

  // Boundary 2x1 RGhA frame with padded rows, NaN/inf/clamped values and a
  // non-opaque source alpha that must not leak into the opaque frame.
  {
    constexpr uint32_t w = 2, h = 1;
    constexpr uint64_t bpr = 24;
    g_pixels.assign(static_cast<size_t>(bpr), 0xCC);
    put_half(g_pixels.data() + 0, std::numeric_limits<float>::quiet_NaN());
    put_half(g_pixels.data() + 2, std::numeric_limits<float>::infinity());
    put_half(g_pixels.data() + 4, -1.0f);
    put_half(g_pixels.data() + 6, 0.0f);
    put_half(g_pixels.data() + 8, 0.25f);
    put_half(g_pixels.data() + 10, 0.5f);
    put_half(g_pixels.data() + 12, 1.0f);
    put_half(g_pixels.data() + 14, 0.25f);
    g_picture = {g_pixels.data(), w, h, bpr, true};
    idroid::hostlink::changed();
    const uint8_t want[8] = {0, 255, 0, 255, 64, 128, 255, 255};
    check(recv_idfb(fd, hdr, frame), "received boundary RGhA IDFB frame");
    check(hdr[0] == kFrameMagic && hdr[1] == w && hdr[2] == h &&
              frame.size() == sizeof want && std::memcmp(frame.data(), want, sizeof want) == 0,
          "RGhA special values and padding convert correctly");
  }

  // Switch the same connection to the memfd zero-copy protocol.
  fill_half_quad();
  const uint32_t opt_in[5] = {kShmOptInMagic, 1, 0, 0, 0};
  check(send_all(fd, opt_in, sizeof opt_in), "sent IDHS shared-memory opt-in");
  idroid::hostlink::changed();

  ShmMap shm;
  check(next_shm_frame(fd, shm, hdr), "received IDSM+IDSF for shared memory");
  check(shm.width == 2 && shm.height == 2 && shm.stride == 8 && shm.slots == 3,
        "SHM ring is 2x2x3 with tight stride");
  DirtyRect dirty = decode_shm_frame(hdr);
  check(dirty.slot < shm.slots && dirty.x == 0 && dirty.y == 0 && dirty.w == 2 && dirty.h == 2,
        "initial SHM frame carries a full dirty rectangle");
  const uint8_t shm_expected[16] = {
      0, 128, 255, 255,  // B, G, R, X
      0, 255, 64,  255,
      128, 0, 255,  255,
      128, 0, 255,  255,
  };
  {
    const uint8_t* slot = shm.slot(dirty.slot);
    check(slot != nullptr && std::memcmp(slot, shm_expected, sizeof shm_expected) == 0,
          "RGhA SHM frame uses BGRX byte order");
  }

  // 3008x1692 (3K) BGRA8 scanout with row padding: resize re-initializes the
  // memfd, and subsequent one-pixel edits cycle all three slots with exact
  // dirty rectangles while every slot holds the complete current frame.
  {
    constexpr uint32_t w = 3008, h = 1692;
    constexpr uint64_t bpr = static_cast<uint64_t>(w) * 4 + 256;
    g_pixels.assign(static_cast<size_t>(bpr) * h, 0x5A);
    std::vector<uint8_t> want(static_cast<size_t>(w) * h * 4);
    for (uint32_t y = 0; y < h; ++y) {
      uint8_t* row = g_pixels.data() + static_cast<size_t>(y) * bpr;
      uint8_t* out = want.data() + static_cast<size_t>(y) * w * 4;
      for (uint32_t x = 0; x < w; ++x) {
        const uint8_t b = static_cast<uint8_t>(x * 3 + y * 5);
        const uint8_t g = static_cast<uint8_t>(x + y * 7);
        const uint8_t r = static_cast<uint8_t>(x * 11 + y);
        row[x * 4 + 0] = b;
        row[x * 4 + 1] = g;
        row[x * 4 + 2] = r;
        row[x * 4 + 3] = 0xff;
        out[x * 4 + 0] = b;
        out[x * 4 + 1] = g;
        out[x * 4 + 2] = r;
        out[x * 4 + 3] = 0xff;
      }
    }
    g_picture = {g_pixels.data(), w, h, bpr, false};
    idroid::hostlink::changed();

    check(next_shm_frame(fd, shm, hdr), "received 3K SHM init and frame");
    check(shm.width == w && shm.height == h && shm.stride == w * 4 && shm.slots == 3,
          "3K SHM ring dimensions and stride");
    dirty = decode_shm_frame(hdr);
    check(dirty.slot < shm.slots && dirty.x == 0 && dirty.y == 0 && dirty.w == w && dirty.h == h,
          "3K resize frame carries a full dirty rectangle");
    {
      const uint8_t* slot = shm.slot(dirty.slot);
      check(slot != nullptr && std::memcmp(slot, want.data(), want.size()) == 0,
            "3K padded-stride BGRA8 frame equals packed BGRX slot");
    }

    auto set_pixel = [&](uint32_t x, uint32_t y, uint8_t b, uint8_t g, uint8_t r) {
      uint8_t* src = g_pixels.data() + static_cast<size_t>(y) * bpr + static_cast<size_t>(x) * 4;
      src[0] = b, src[1] = g, src[2] = r, src[3] = 0xff;
      uint8_t* dst = want.data() + (static_cast<size_t>(y) * w + x) * 4;
      dst[0] = b, dst[1] = g, dst[2] = r, dst[3] = 0xff;
    };
    auto step = [&](uint32_t x, uint32_t y, uint8_t b, uint8_t g, uint8_t r, uint32_t want_slot,
                    const char* what) {
      set_pixel(x, y, b, g, r);
      idroid::hostlink::changed();
      check(next_shm_frame(fd, shm, hdr), what);
      const DirtyRect d = decode_shm_frame(hdr);
      check(d.slot == want_slot && d.x == x && d.y == y && d.w == 1 && d.h == 1,
            "3K incremental dirty rectangle matches the edited pixel");
      const uint8_t* slot = shm.slot(d.slot);
      check(slot != nullptr && std::memcmp(slot, want.data(), want.size()) == 0,
            "3K reused slot holds the complete current frame");
    };

    step(w - 1, h - 1, 1, 2, 3, 1, "received 3K SHM slot 1 frame");
    step(0, 0, 4, 5, 6, 2, "received 3K SHM slot 2 frame");
    // Restore the corner; slot 0 was shown first and must pick up both edited
    // rows since then while keeping its other rows current.
    step(w - 1, h - 1, static_cast<uint8_t>((w - 1) * 3 + (h - 1) * 5),
         static_cast<uint8_t>((w - 1) + (h - 1) * 7), static_cast<uint8_t>((w - 1) * 11 + (h - 1)),
         0, "received 3K SHM reused slot 0 frame");
  }

  // Finish the earlier client and wait for its reader to report the disconnect so a
  // later frame mutation cannot race a stale scanout reader.
  idroid::hostlink::set_input_sink(test_input_sink);
  g_disconnect_events.store(0, std::memory_order_release);
  close(fd);
  for (int i = 0; i < 1000 && g_disconnect_events.load(std::memory_order_acquire) == 0; ++i)
    usleep(1000);
  check(g_disconnect_events.load(std::memory_order_acquire) != 0,
        "closed panel client reported disconnect");

  // IDNP=1/IDFB handshake: old clients (no IDNP) still get the first picture even
  // when the current front is host-shown; an IDNP=1 client skips that first picture,
  // including when its opt-in arrives while scan() is already in progress, and its
  // control replies are not blocked behind a new full frame.
  auto set_solid_picture = [&](uint8_t tag) {
    g_pixels.assign(16, 0);
    for (int i = 0; i < 4; ++i) {
      g_pixels[static_cast<size_t>(i) * 4 + 0] = tag;
      g_pixels[static_cast<size_t>(i) * 4 + 1] = static_cast<uint8_t>(tag + 1);
      g_pixels[static_cast<size_t>(i) * 4 + 2] = static_cast<uint8_t>(tag + 2);
      g_pixels[static_cast<size_t>(i) * 4 + 3] = 0xff;
    }
    g_picture = {g_pixels.data(), 2, 2, 8, false};
  };
  set_solid_picture(1);
  idroid::hostlink::changed(true);
  const int old_fd = connect_panel(path);
  check(old_fd >= 0, "legacy panel client connects");
  if (old_fd >= 0) {
    check(recv_idfb(old_fd, hdr, frame), "legacy client still receives the host-shown first frame");
    check(hdr[0] == kFrameMagic && hdr[1] == 2 && hdr[2] == 2,
          "legacy client first frame has picture dimensions");
  }

  g_scan_entered.store(false, std::memory_order_release);
  g_block_scan.store(true, std::memory_order_release);
  const int np_fd = connect_panel(path);
  check(np_fd >= 0, "IDNP panel client connects");
  if (np_fd >= 0) {
    check(recv_header_timeout(np_fd, hdr, 1000) && hdr[0] == kPowerMagic,
          "IDNP client receives IDPW first");
    for (int i = 0; i < 1000 && !g_scan_entered.load(std::memory_order_acquire); ++i)
      usleep(1000);
    check(g_scan_entered.load(std::memory_order_acquire),
          "IDNP client initial scan reached the framebuffer");
    g_touch_events.store(0, std::memory_order_release);
    const uint32_t opt[15] = {
        kNoPicturesMagic, 1, 0, 0, 0,
        kTouchMagic, 0, 0, 0, 0,
        kTimeSampleMagic, 0, 0, 0, 0,
    };
    check(send_all(np_fd, opt, sizeof opt), "IDNP=1 + touch + IDTS sent");
    for (int i = 0; i < 1000 && g_touch_events.load(std::memory_order_acquire) == 0; ++i)
      usleep(1000);
    check(g_touch_events.load(std::memory_order_acquire) != 0,
          "IDNP=1 received before scan completed");
    g_block_scan.store(false, std::memory_order_release);
    const bool control_first = recv_header_timeout(np_fd, hdr, 1000) &&
                               hdr[0] == kTimeSampleMagic;
    check(control_first, "IDTS control reply arrives before any IDFB after IDNP=1");
    check(!poll_readable(np_fd, 80), "IDNP=1 suppresses the in-progress host-shown IDFB");

    // A later host-shown change is suppressed too; a panel-carried change is delivered.
    set_solid_picture(2);
    idroid::hostlink::changed(true);
    if (old_fd >= 0)
      check(recv_idfb(old_fd, hdr, frame), "legacy client receives host-shown change");
    check(!poll_readable(np_fd, 80), "IDNP=1 stays silent on later host-shown frames");

    set_solid_picture(3);
    idroid::hostlink::changed(false);
    check(recv_idfb(np_fd, hdr, frame) && hdr[0] == kFrameMagic && hdr[1] == 2 && hdr[2] == 2,
          "IDNP=1 client still receives panel-carried IDFB frames");
    if (old_fd >= 0)
      check(recv_idfb(old_fd, hdr, frame), "legacy client receives panel-carried change");

    set_solid_picture(4);
    idroid::hostlink::changed(true);
    if (old_fd >= 0)
      check(recv_idfb(old_fd, hdr, frame), "legacy client receives next host-shown change");
    check(!poll_readable(np_fd, 80), "IDNP=1 still filters host-shown frame after a panel frame");

    // IDNP 0 opts back into every picture.
    const uint32_t opt_in[10] = {
        kNoPicturesMagic, 0, 0, 0, 0,
        kTimeSampleMagic, 0, 0, 0, 0,
    };
    check(send_all(np_fd, opt_in, sizeof opt_in), "IDNP=0 re-enable sent");
    check(recv_header_timeout(np_fd, hdr, 1000) && hdr[0] == kTimeSampleMagic,
          "IDNP=0 processed before next picture");
    set_solid_picture(5);
    idroid::hostlink::changed(true);
    check(recv_idfb(np_fd, hdr, frame) && hdr[0] == kFrameMagic && hdr[1] == 2 && hdr[2] == 2,
          "IDNP=0 client receives host-shown IDFB again");
    if (old_fd >= 0)
      check(recv_idfb(old_fd, hdr, frame), "legacy client receives final host-shown change");
    close(np_fd);
  }
  if (old_fd >= 0) close(old_fd);

  unlink(path);
  std::printf("hostlink_half_test: checks=%d failures=%d\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
