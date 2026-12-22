// SPDX-License-Identifier: GPL-3.0-or-later
//
// Byte-by-byte unit tests for the Intel display prototype in intel_display.cpp.
//
// The tables below are the minimum set of external methods the observed Intel
// WindowServer calls: IOFramebuffer selectors 0, 1, 2, 5, 6, 7, 8 and
// io_connect_map_memory_into_task(2863); AppleGPUWrangler 0xa0000001,
// 0xa0000002 and 0xa0000004.  The expected bytes/fields are asserted directly.

#include "intel_display.h"
#include "scanout_detector.h"

#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

using namespace cider::devices::display;

namespace {

int checks = 0;
int failures = 0;

void check(bool ok, const char* what) {
  ++checks;
  if (!ok) {
    ++failures;
    std::printf("FAIL: %s\n", what);
  }
}

bool all_zero(const std::vector<uint8_t>& v, std::size_t from, std::size_t to) {
  if (to > v.size()) to = v.size();
  for (std::size_t i = from; i < to; ++i)
    if (v[i] != 0) return false;
  return true;
}

uint32_t get_u32(const std::vector<uint8_t>& v, std::size_t at) {
  uint32_t x = 0;
  if (at + 4 <= v.size()) std::memcpy(&x, v.data() + at, 4);
  return x;
}
uint64_t get_u64(const std::vector<uint8_t>& v, std::size_t at) {
  uint64_t x = 0;
  if (at + 8 <= v.size()) std::memcpy(&x, v.data() + at, 8);
  return x;
}

struct FbGuard {
  FbState fb;
  ~FbGuard() { fb_release(fb); }
};

void test_vram_and_cursor_sizes() {
  bool ok = false;
  check(fb_vram_bytes(32, 32, &ok) == 4096 && ok, "32x32 BGRX VRAM is one 4 KiB page");
  check(fb_vram_bytes(33, 32, &ok) == 8192 && ok, "33x32 BGRX VRAM rounds up to 8 KiB");
  check(fb_vram_bytes(1440, 900, &ok) == kIntelVramBytes && ok,
        "1440x900 BGRX VRAM rounds to the documented size");
  check(fb_vram_bytes(0, 32, &ok) == 0 && !ok, "zero width is refused");
  check(fb_vram_bytes(8193, 1, &ok) == 0 && !ok, "8193 wide is refused");
  check(fb_vram_bytes(0xffffffffu, 0xffffffffu, &ok) == 0 && !ok, "VRAM multiplication overflow is refused");

  check(fb_cursor_bytes(16, 16, &ok) == 36864 && ok, "16x16 cursor allocation is 36864 bytes");
  check(fb_cursor_bytes(256, 256, &ok) == 8654848 && ok, "256x256 cursor allocation is 8654848 bytes");
  check(fb_cursor_bytes(0xffffffffu, 0xffffffffu, &ok) == 0 && !ok,
        "cursor multiplication overflow is refused");
}

void test_shared_cursor() {
  FbGuard g;
  check(fb_ensure(g.fb, 32, 32) == kIOReturnSuccess, "VRAM for the cursor test allocates");
  std::vector<uint64_t> short_scalars = {1, 16};
  FbReply r;
  check(fb_method(g.fb, 0, short_scalars, {}, 0, 0, r) == kIOReturnBadArgument,
        "create cursor with two scalars is a bad argument");
  check(fb_method(g.fb, 0, {1, 0, 16}, {}, 0, 0, r) == kIOReturnBadArgument,
        "create cursor with zero width is a bad argument");
  check(fb_method(g.fb, 0, {1, 257, 16}, {}, 0, 0, r) == kIOReturnBadArgument,
        "create cursor wider than 256 is a bad argument");

  check(fb_method(g.fb, 9, {}, std::vector<uint8_t>(16), 0, 0, r) == kIOReturnSuccess &&
            !g.fb.cursor_addr, "FB 9 before cursor creation leaves shared memory absent");
  check(fb_method(g.fb, 0, {7, 16, 16}, {}, 0, 0, r) == kIOReturnSuccess,
        "create 16x16 shared cursor succeeds");
  check(g.fb.cursor_bytes == 36864, "cursor allocation is 36864 bytes");
  auto* m = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g.fb.cursor_addr));
  check(m != nullptr, "cursor memory is mapped");
  if (!m) return;
  check(all_zero(std::vector<uint8_t>(m, m + 48), 0, 48), "cursor header before bounds is zero");
  int16_t bounds[4];
  std::memcpy(bounds, m + kFbCursorScreenBoundsOffset, sizeof bounds);
  check(bounds[0] == 0 && bounds[1] == 32 && bounds[2] == 0 && bounds[3] == 32,
        "cursor bounds are {0, width, 0, height}");
  uint32_t version = 0, size = 0;
  std::memcpy(&version, m + kFbCursorVersionOffset, 4);
  std::memcpy(&size, m + kFbCursorStructSizeOffset, 4);
  check(version == 7, "cursor version is the requested one");
  check(size == 36864, "cursor struct size is the rounded allocation");
  bool rest_zero = true;
  for (std::size_t i = 64; i < g.fb.cursor_bytes; ++i)
    if (m[i] != 0) { rest_zero = false; break; }
  check(rest_zero, "cursor frame data is zero initially");

  const int16_t rectangles[] = {-10, 22, 4, 36, 0, 64, 0, 64};
  std::vector<uint8_t> input(sizeof rectangles);
  std::memcpy(input.data(), rectangles, sizeof rectangles);
  check(fb_method(g.fb, 9, {}, input, 0, 0, r) == kIOReturnSuccess &&
            r.bytes.empty() && r.scalars.empty(), "FB 9 accepts two bounds without outputs");
  check(std::memcmp(m + 48, rectangles, 8) == 0, "FB 9 updates physical bounds");
  check(std::memcmp(&g.fb.virtual_bounds, rectangles + 4, 8) == 0, "FB 9 retains virtual bounds");
  const int16_t moved[] = {-10, -10, 4, 4};
  check(std::memcmp(m + 12, moved, 8) == 0, "FB 9 translates the saved cursor rectangle");
  check(fb_method(g.fb, 9, {}, std::vector<uint8_t>(7), 0, 0, r) == kIOReturnBadArgument &&
            fb_method(g.fb, 9, {1}, input, 0, 0, r) == kIOReturnBadArgument &&
            fb_method(g.fb, 9, {}, input, 1, 0, r) == kIOReturnBadArgument &&
            fb_method(g.fb, 9, {}, input, 0, 1, r) == kIOReturnBadArgument &&
            std::memcmp(m + 48, rectangles, 8) == 0, "FB 9 refuses bad argument shapes without changes");
  check(fb_method(g.fb, 9, {}, std::vector<uint8_t>(8), 0, 0, r) == kIOReturnSuccess &&
            std::memcmp(&g.fb.virtual_bounds, m + 48, 8) == 0 &&
            all_zero(std::vector<uint8_t>(m, m + 56), 12, 56),
        "FB 9 accepts one empty rectangle and reverses translation");

  // A repeated smaller request keeps the mapping, updates only the declared size.
  const uint64_t addr_before = g.fb.cursor_addr, bytes_before = g.fb.cursor_bytes;
  check(fb_method(g.fb, 0, {9, 8, 8}, {}, 0, 0, r) == kIOReturnSuccess,
        "repeated smaller cursor request succeeds");
  check(g.fb.cursor_addr == addr_before && g.fb.cursor_bytes == bytes_before,
        "repeated smaller cursor request does not move or shrink the mapping");
  std::memcpy(&size, m + kFbCursorStructSizeOffset, 4);
  check(size == 12288, "repeated smaller cursor request updates the struct size field");

  // A repeated larger request cannot grow the allocation.
  check(fb_method(g.fb, 0, {9, 32, 32}, {}, 0, 0, r) == kIOReturnNoMemory,
        "repeated larger cursor request fails with NoMemory");
}

std::vector<uint8_t> expected_pixel_information(uint32_t width, uint32_t height) {
  std::vector<uint8_t> e(kFbPixelInformationMinBytes, 0);
  auto put = [&](std::size_t at, uint32_t v) { std::memcpy(e.data() + at, &v, 4); };
  put(0, width * 4);
  put(8, 32);
  put(12, 2);
  put(16, 3);
  put(20, 8);
  put(24, 0x00ff0000);
  put(28, 0x0000ff00);
  put(32, 0x000000ff);
  static constexpr char kFormat[] = "--------RRRRRRRRGGGGGGGGBBBBBBBB";
  std::memcpy(e.data() + 88, kFormat, 32);
  put(156, width);
  put(160, height);
  return e;
}

void test_pixel_information() {
  FbGuard g;
  std::vector<uint8_t> in(8, 0xaa);  // the output buffer arrives pre-filled
  in.resize(172, 0xaa);
  FbReply r;
  check(fb_method(g.fb, 1, {}, {}, 172, 0, r) == kIOReturnBadArgument,
        "FB 1 with zero-sized state is a bad argument");
  check(fb_ensure(g.fb, 1440, 900) == kIOReturnSuccess, "1440x900 VRAM allocates");
  check(fb_method(g.fb, 1, {}, {}, 172, 0, r) == kIOReturnSuccess, "FB 1 with 172 bytes succeeds");
  const std::vector<uint8_t> expected = expected_pixel_information(1440, 900);
  check(r.bytes.size() == 172, "FB 1 returns exactly 172 bytes");
  check(std::memcmp(r.bytes.data(), expected.data(), expected.size()) == 0,
        "FB 1 IOPixelInformation bytes match the table");
  check(fb_method(g.fb, 1, {}, {}, 171, 0, r) == kIOReturnBadArgument,
        "FB 1 with a 171-byte output is refused");
  check(fb_method(g.fb, 1, {}, {}, 172, 0, r) == kIOReturnSuccess &&
            get_u32(r.bytes, 0) == 1440 * 4 && get_u32(r.bytes, 156) == 1440 &&
            get_u32(r.bytes, 160) == 900,
        "FB 1 row bytes and dimensions match the state");
}

void test_mode_methods() {
  FbGuard g;
  FbReply r;
  check(fb_ensure(g.fb, 1440, 900) == kIOReturnSuccess, "1440x900 VRAM allocates for the mode tables");
  check(fb_method(g.fb, 2, {}, {}, 0, 2, r) == kIOReturnSuccess && r.scalars.size() == 2 &&
            r.scalars[0] == 1 && r.scalars[1] == 0,
        "FB 2 returns mode 1 and depth 0");
  check(fb_method(g.fb, 2, {}, {}, 0, 1, r) == kIOReturnBadArgument,
        "FB 2 with one scalar output slot is refused");

  check(fb_method(g.fb, 5, {2}, {}, 204, 0, r) == kIOReturnBadArgument,
        "FB 5 with the wrong mode is refused");
  check(fb_method(g.fb, 5, {1}, {}, 204, 0, r) == kIOReturnSuccess, "FB 5 for mode 1 succeeds");
  std::vector<uint8_t> mode5(204, 0);
  {
    auto put = [&](std::size_t at, uint32_t v) { std::memcpy(mode5.data() + at, &v, 4); };
    put(0, 1440);
    put(4, 900);
    put(8, 60u << 16);
    put(16, 7);
  }
  check(r.bytes.size() == 204 && std::memcmp(r.bytes.data(), mode5.data(), mode5.size()) == 0,
        "FB 5 IOFBDisplayModeDescription 204 bytes match the table");
  check(fb_method(g.fb, 5, {1}, {}, 203, 0, r) == kIOReturnBadArgument,
        "FB 5 with a 203-byte output is refused");

  check(fb_method(g.fb, 6, {}, {}, 0, 1, r) == kIOReturnSuccess && r.scalars.size() == 1 &&
            r.scalars[0] == 1,
        "FB 6 reports one display mode");
  check(fb_method(g.fb, 6, {}, {}, 0, 0, r) == kIOReturnBadArgument,
        "FB 6 with no scalar output slot is refused");

  check(fb_method(g.fb, 7, {}, {}, 4, 0, r) == kIOReturnSuccess && r.bytes.size() == 4 &&
            get_u32(r.bytes, 0) == 1,
        "FB 7 returns the one mode ID");
  check(fb_method(g.fb, 7, {}, {}, 3, 0, r) == kIOReturnBadArgument,
        "FB 7 with three bytes is refused");

  check(fb_method(g.fb, 8, {}, {}, 0, 1, r) == kIOReturnSuccess && r.scalars.size() == 1 &&
            r.scalars[0] == 0,
        "FB 8 returns aperture offset 0");
  check(fb_method(g.fb, 8, {}, {}, 0, 0, r) == kIOReturnBadArgument,
        "FB 8 without a scalar output slot is refused");

  for (uint32_t selector : {3u, 4u, 17u, 18u, 19u, 20u, 21u, 999u}) {
    check(fb_method(g.fb, selector, {1}, {}, 172, 4, r) == kIOReturnUnsupported,
          "unverified IOFramebuffer selector is refused");
  }
}

void test_map_memory() {
  FbGuard g;
  uint64_t addr = 0, size = 0;
  check(fb_map_memory(g.fb, kFbVramMemory, &addr, &size) == kIOReturnBadArgument,
        "VRAM map with zero-sized state is a bad argument");
  check(fb_ensure(g.fb, 32, 32) == kIOReturnSuccess, "32x32 VRAM allocates");
  check(fb_map_memory(g.fb, kFbCursorMemory, &addr, &size) == kIOReturnNoMemory,
        "cursor map before create is NoMemory");
  check(fb_map_memory(g.fb, kFbVramMemory, &addr, &size) == kIOReturnSuccess &&
            addr == g.fb.vram_addr && size == 4096,
        "VRAM map returns the 4 KiB VRAM");
  const uint64_t vram_addr = addr, vram_size = size;
  check(fb_map_memory(g.fb, 0, &addr, &size) == kIOReturnSuccess && addr == vram_addr &&
            size == vram_size,
        "memory type 0 aliases VRAM");
  check(fb_map_memory(g.fb, 1, &addr, &size) == kIOReturnUnsupported,
        "unknown memory type is unsupported");

  FbReply r;
  check(fb_method(g.fb, 0, {1, 16, 16}, {}, 0, 0, r) == kIOReturnSuccess,
        "create shared cursor for the map test");
  check(fb_map_memory(g.fb, kFbCursorMemory, &addr, &size) == kIOReturnSuccess &&
            addr == g.fb.cursor_addr && size == g.fb.cursor_bytes,
        "cursor map returns the cursor allocation");
}

void test_bgrx_vram() {
  FbGuard g;
  check(fb_ensure(g.fb, kFbSmallTestWidth, kFbSmallTestHeight) == kIOReturnSuccess,
        "32x32 BGRX VRAM allocates");
  check(g.fb.vram_bytes == 4096, "32x32 BGRX VRAM is exactly 4 KiB");
  FbPicture pic;
  FbState empty;
  check(!fb_lock(empty, &pic), "fb_lock without VRAM returns false");
  check(fb_lock(g.fb, &pic) && pic.width == 32 && pic.height == 32 && pic.bytes_per_row == 128 &&
            !pic.rgba16f,
        "fb_lock reports 32x32 BGRX rows of 128 bytes");
  auto* p = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g.fb.vram_addr));
  check(p != nullptr, "VRAM address is mapped");
  if (!p) return;
  std::memset(p, 0, 4096);
  // Four 2x2 corner blocks, B,G,R,X bytes explicitly chosen.  X must be left
  // untouched by the display path (BGRX treats it as opaque padding).
  const uint8_t colors[4][4] = {
      {0x00, 0x00, 0xff, 0xff},  // red    B=00 G=00 R=ff X=ff
      {0x00, 0xff, 0x00, 0x00},  // green
      {0xff, 0x00, 0x00, 0x5a},  // blue
      {0xff, 0xff, 0xff, 0x00},  // white
  };
  for (int b = 0; b < 4; ++b) {
    const uint32_t x0 = (b & 1) ? 30 : 0;
    const uint32_t y0 = (b & 2) ? 30 : 0;
    for (uint32_t y = 0; y < 2; ++y)
      for (uint32_t x = 0; x < 2; ++x)
        std::memcpy(p + (y0 + y) * 128 + (x0 + x) * 4, colors[b], 4);
  }
  bool unchanged = true;
  for (int b = 0; b < 4; ++b) {
    const uint32_t x0 = (b & 1) ? 30 : 0;
    const uint32_t y0 = (b & 2) ? 30 : 0;
    for (uint32_t y = 0; y < 2; ++y)
      for (uint32_t x = 0; x < 2; ++x)
        unchanged = unchanged && std::memcmp(p + (y0 + y) * 128 + (x0 + x) * 4, colors[b], 4) == 0;
  }
  check(unchanged, "BGRX pixel bytes, including X, are preserved verbatim");
}

void test_edid() {
  const std::vector<uint8_t> e = make_intel_edid();
  check(e.size() == 128, "EDID is 128 bytes");
  const uint8_t header[8] = {0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00};
  check(std::memcmp(e.data(), header, 8) == 0, "EDID header is valid");
  check(e[18] == 1 && e[19] == 4, "EDID version is 1.4");
  uint8_t sum = 0;
  for (uint8_t b : e) sum = static_cast<uint8_t>(sum + b);
  check(sum == 0, "EDID checksum is zero");
  check(e[8] == 0x55 && e[9] == 0xcb, "EDID manufacturer is UNK");
  check(e[10] == 0x17 && e[11] == 0x07, "EDID product is 0x0717");
  const uint16_t clock = static_cast<uint16_t>(e[54] | e[55] << 8);
  check(clock == 10650, "EDID detailed timing pixel clock is 106.5 MHz");
  check(e[56] == (1440 & 0xff) && e[57] == (464 & 0xff) && e[58] == ((1440 >> 8) << 4 | (464 >> 8)),
        "EDID horizontal active/blanking is 1440/464");
  check(e[59] == (900 & 0xff) && e[60] == (34 & 0xff) && e[61] == ((900 >> 8) << 4 | (34 >> 8)),
        "EDID vertical active/blanking is 900/34");
  check(e[54 + 17] == 0x1c, "EDID detailed timing uses digital separate sync");
  check(std::memcmp(e.data() + 72, "\x00\x00\x00\xfc\x00", 5) == 0 &&
            std::memcmp(e.data() + 77, "CiderFB\n     ", 13) == 0,
        "EDID carries the display name descriptor");
}

void test_gpu_wrangler() {
  check(gpu_wrangler_output_size(kGpuWranglerSetVersion) == 4, "wrangler set-version output is 4 bytes");
  check(gpu_wrangler_output_size(kGpuWranglerCards) == 0x23bc, "wrangler cards output is 0x23bc bytes");
  check(gpu_wrangler_output_size(kGpuWranglerWaitForPublish) == 0, "wrangler wait has no output");

  FbReply r;
  std::vector<uint8_t> version = {3, 0, 0, 0};
  check(gpu_wrangler_method(GpuWranglerState{}, kGpuWranglerSetVersion, version, 4, 0, r) ==
                kIOReturnSuccess &&
            r.bytes.size() == 4 && std::memcmp(r.bytes.data(), version.data(), 4) == 0,
        "wrangler 0xa0000001 echoes the version");
  check(gpu_wrangler_method(GpuWranglerState{}, kGpuWranglerSetVersion, version, 3, 0, r) ==
            kIOReturnBadArgument,
        "wrangler set-version with a 3-byte output is refused");
  check(gpu_wrangler_method(GpuWranglerState{}, kGpuWranglerSetVersion, {3, 0, 0}, 4, 0, r) ==
            kIOReturnBadArgument,
        "wrangler set-version with a 3-byte input is refused");

  GpuWranglerState wr;
  wr.published = true;
  wr.card_registry_id = 0x1000000e1ull;
  wr.fb_registry_id = 0x1000000e3ull;
  wr.card_record_id = 0x100;
  wr.fb_count = 1;
  check(gpu_wrangler_method(wr, kGpuWranglerCards, {}, 0x23bc, 0, r) == kIOReturnSuccess,
        "wrangler card table succeeds with an exactly-sized buffer");
  std::vector<uint8_t> expected(0x23bc, 0);
  auto put = [&](std::size_t at, uint64_t v, std::size_t n) { std::memcpy(expected.data() + at, &v, n); };
  put(0, 1, 4);
  put(kGpuWranglerFirstRecordOffset + 0, 0x100, 2);
  put(kGpuWranglerFirstRecordOffset + 4, 0x10, 4);
  put(kGpuWranglerFirstRecordOffset + 16, wr.card_registry_id, 8);
  put(kGpuWranglerFirstRecordOffset + 24, 1, 8);
  put(kGpuWranglerFirstRecordOffset + 32, wr.fb_registry_id, 8);
  check(r.bytes.size() == 0x23bc && std::memcmp(r.bytes.data(), expected.data(), expected.size()) == 0,
        "wrangler card table bytes match the 0x23bc-byte layout");
  check(get_u64(r.bytes, kGpuWranglerFirstRecordOffset + 16) == wr.card_registry_id &&
            get_u64(r.bytes, kGpuWranglerFirstRecordOffset + 32) == wr.fb_registry_id,
        "wrangler records carry registry IDs, not port names");
  check(gpu_wrangler_method(wr, kGpuWranglerCards, {}, 0x23bb, 0, r) == kIOReturnBadArgument,
        "wrangler card table one byte short is refused");

  GpuWranglerState empty;
  check(gpu_wrangler_method(empty, kGpuWranglerCards, {}, 0x23bc, 0, r) == kIOReturnSuccess &&
            get_u32(r.bytes, 0) == 0 && all_zero(r.bytes, 4, r.bytes.size()),
        "wrangler empty table reports zero cards and zero bytes");

  std::vector<uint8_t> deadline(8, 0);
  check(gpu_wrangler_method(wr, kGpuWranglerWaitForPublish, deadline, 0, 0, r) == kIOReturnSuccess,
        "wrangler wait succeeds when published");
  GpuWranglerState unpublished;
  unpublished.published = false;
  check(gpu_wrangler_method(unpublished, kGpuWranglerWaitForPublish, deadline, 0, 0, r) ==
            kIOReturnTimeout,
        "wrangler wait times out before publish");
  check(gpu_wrangler_method(wr, kGpuWranglerWaitForPublish, {0, 0, 0}, 0, 0, r) ==
            kIOReturnBadArgument,
        "wrangler wait with a short deadline is refused");
  check(gpu_wrangler_method(wr, 0xa0000003, {}, 0, 0, r) == kIOReturnUnsupported,
        "unknown wrangler selector is refused");
}

void test_scanout_detector() {
  constexpr uint32_t w = kIntelDisplayWidth;
  constexpr uint32_t h = kIntelDisplayHeight;
  constexpr uint64_t stride = static_cast<uint64_t>(w) * 4u;
  std::vector<uint8_t> fb(static_cast<size_t>(stride) * h, 0);
  for (size_t i = 0; i < fb.size(); i += 64) fb[i] = static_cast<uint8_t>((i / 64) & 0xFFu);

  ScanoutDetector det;
  const auto first = det.check(fb.data(), w, h, stride);
  check(first.changed && first.full_scan, "detector baseline reports initial frame change");
  check(det.next_delay_us() == ScanoutDetector::kActiveIntervalUs,
        "detector starts at 60 Hz active cadence");

  // 连续无变化：逐步退避到 30/15/10/5 Hz，且不得误报变化。
  bool saw_30 = false, saw_15 = false, saw_10 = false, saw_5 = false;
  bool any_false_change = false;
  uint32_t full_scans = 0;
  uint32_t sparse_checks = 0;
  for (int i = 0; i < 60; ++i) {
    const auto res = det.check(fb.data(), w, h, stride);
    if (res.changed) any_false_change = true;
    if (res.full_scan) ++full_scans;
    else ++sparse_checks;
    const uint64_t d = det.next_delay_us();
    if (d == ScanoutDetector::kBackoff30HzUs) saw_30 = true;
    if (d == ScanoutDetector::kBackoff15HzUs) saw_15 = true;
    if (d == ScanoutDetector::kBackoff10HzUs) saw_10 = true;
    if (d == ScanoutDetector::kBackoff5HzUs) saw_5 = true;
  }
  check(!any_false_change, "unchanged frame never reports spurious changes");
  check(saw_30 && saw_15 && saw_10 && saw_5,
        "idle frame backs off progressively through 30/15/10/5 Hz");
  check(sparse_checks > 0 && full_scans > 0 && full_scans < 30,
        "idle backoff mixes sparse checks with periodic full-scan fallback");

  // 退避期间大区域更新应通过稀疏采样立即命中，并回落至 60 Hz 活跃态。
  for (size_t y = 300; y < 500; ++y)
    std::memset(fb.data() + y * stride + 400, 0x5A, 512);
  const auto big = det.check(fb.data(), w, h, stride);
  check(big.changed && big.full_scan, "large update detected during 5 Hz backoff");
  check(det.next_delay_us() == ScanoutDetector::kActiveIntervalUs,
        "change resets backoff immediately to 60 Hz active cadence");

  // 先静止退避到 5 Hz。
  for (int i = 0; i < 60; ++i) det.check(fb.data(), w, h, stride);
  check(det.next_delay_us() == ScanoutDetector::kBackoff5HzUs, "detector reaches 5 Hz deep idle");

  // 极小 2x2 像素变化：稀疏点未必命中，但必须在兜底全扫周期内（<=400ms）检出。
  const size_t target_y = 898;
  fb[target_y * stride + 0] ^= 0xA5;
  fb[target_y * stride + 4] ^= 0x5A;
  uint64_t elapsed_us = 0;
  bool tiny_detected = false;
  for (int i = 0; i < 4; ++i) {
    const uint64_t step_us = det.next_delay_us();
    const auto res = det.check(fb.data(), w, h, stride);
    if (res.changed) {
      tiny_detected = true;
      break;
    }
    elapsed_us += step_us;
  }
  check(tiny_detected && elapsed_us <= 450000ULL,
        "small 2x2 pixel change detected by fallback full scan within 400 ms");
  check(det.next_delay_us() == ScanoutDetector::kActiveIntervalUs,
        "small update also resets backoff to active cadence");

  // VRAM 不可用期间也应逐步退避，避免 60 Hz 空唤醒。
  ScanoutDetector idle_unavail;
  for (int i = 0; i < 40; ++i) idle_unavail.note_unavailable();
  check(idle_unavail.next_delay_us() == ScanoutDetector::kBackoff5HzUs,
        "unavailable VRAM also backs off to 5 Hz");
}

uint16_t edid_clock_10k(const std::vector<uint8_t>& e) {
  return static_cast<uint16_t>(e[54] | (e[55] << 8));
}

uint32_t edid_active_width(const std::vector<uint8_t>& e) {
  return static_cast<uint32_t>(e[56] | ((e[58] >> 4) << 8));
}
uint32_t edid_blank_width(const std::vector<uint8_t>& e) {
  return static_cast<uint32_t>(e[57] | ((e[58] & 0xf) << 8));
}
uint32_t edid_active_height(const std::vector<uint8_t>& e) {
  return static_cast<uint32_t>(e[59] | ((e[61] >> 4) << 8));
}
uint32_t edid_blank_height(const std::vector<uint8_t>& e) {
  return static_cast<uint32_t>(e[60] | ((e[61] & 0xf) << 8));
}

void test_panel_modes() {
  struct Mode {
    uint32_t w, h;
    uint64_t vram;
    uint32_t clock;
    uint16_t clock10k;
  };
  constexpr Mode modes[] = {
      {1440, 900, 5185536ull, 106500000u, 10650u},
      {2880, 1800, 20738048ull, 367973760u, 36797u},
      {3072, 1920, 23592960ull, 414560640u, 41456u},
  };
  for (const Mode& m : modes) {
    bool ok = false;
    const uint64_t vram = fb_vram_bytes(m.w, m.h, &ok);
    check(ok && vram == m.vram && (vram % 4096) == 0,
          "panel mode VRAM is 4 KiB-aligned and matches its geometry");
    check(intel_pixel_clock_for_refresh(m.w, m.h, 60) == m.clock,
          "panel mode 60 Hz pixel clock matches the CVT timing");

    FbGuard g;
    check(fb_ensure(g.fb, m.w, m.h) == kIOReturnSuccess && g.fb.vram_bytes == m.vram,
          "panel mode VRAM allocates");
    FbPicture pic;
    check(fb_lock(g.fb, &pic) && pic.width == m.w && pic.height == m.h &&
              pic.bytes_per_row == static_cast<uint64_t>(m.w) * 4 && !pic.rgba16f,
          "panel mode scanout layout has a width*4 BGRX stride");
    FbReply r;
    check(fb_method(g.fb, 1, {}, {}, 172, 0, r) == kIOReturnSuccess &&
              get_u32(r.bytes, 0) == m.w * 4 && get_u32(r.bytes, 156) == m.w &&
              get_u32(r.bytes, 160) == m.h,
          "panel mode pixel information matches the geometry");
    check(fb_method(g.fb, 5, {1}, {}, 204, 0, r) == kIOReturnSuccess &&
              get_u32(r.bytes, 0) == m.w && get_u32(r.bytes, 4) == m.h &&
              get_u32(r.bytes, 8) == (60u << 16) && get_u32(r.bytes, 16) == 7,
          "panel mode mode information reports 60 Hz and dimensions");

    const std::vector<uint8_t> e = make_intel_edid(m.w, m.h);
    check(e.size() == 128, "panel mode EDID defaults to a 128-byte block");
    if (e.size() != 128) continue;
    uint8_t sum = 0;
    for (uint8_t b : e) sum = static_cast<uint8_t>(sum + b);
    check(sum == 0, "panel mode EDID checksum is zero");
    check(edid_clock_10k(e) == m.clock10k,
          "panel mode EDID derives the 60 Hz pixel clock from its dimensions");
    check(edid_active_width(e) == m.w && edid_blank_width(e) == 464 &&
              edid_active_height(e) == m.h && edid_blank_height(e) == 34,
          "panel mode EDID detailed timing carries the active/blanking geometry");
    const uint64_t total_px = static_cast<uint64_t>(m.w + 464u) * (m.h + 34u);
    const double hz = static_cast<double>(edid_clock_10k(e)) * 10000.0 /
                      static_cast<double>(total_px);
    check(hz > 59.8 && hz < 60.2, "panel mode EDID pixel clock yields 60 Hz refresh");
  }

  // A second ensure with a different mode cannot silently reallocate VRAM.
  FbGuard fixed;
  check(fb_ensure(fixed.fb, 1440, 900) == kIOReturnSuccess &&
            fb_ensure(fixed.fb, 2880, 1800) == kIOReturnBadArgument &&
            fixed.fb.width == 1440 && fixed.fb.height == 900,
        "fb_ensure keeps the fixed mode once VRAM is allocated");

  // EDID fields and clock overflow boundaries must be refused, never wrapped.
  check(make_intel_edid(0, 900).empty() && make_intel_edid(1440, 0).empty(),
        "EDID refuses zero dimensions");
  check(make_intel_edid(4096, 2160).empty() && make_intel_edid(3072, 4096).empty(),
        "EDID refuses active dimensions beyond the 12-bit detailed-timing field");
  check(make_intel_edid(2880, 1800, 655350000u).size() == 128 &&
            make_intel_edid(2880, 1800, 655350001u).empty(),
        "EDID accepts the maximum 16-bit 10 kHz clock and refuses above it");
  check(make_intel_edid(2880, 1800, intel_pixel_clock_for_refresh(2880, 1800, 120)).empty(),
        "EDID refuses a 3K 120 Hz clock that would wrap the 16-bit clock field");
  check(intel_pixel_clock_for_refresh(0xffffffffu, 100, 60) ==
                std::numeric_limits<uint32_t>::max() &&
            intel_pixel_clock_for_refresh(0xffffffffu, 0xffffffffu, 0xffffffffu) ==
                std::numeric_limits<uint32_t>::max() &&
            intel_pixel_clock_for_refresh(8192, 8192, 60) == 4272255360u,
        "pixel-clock arithmetic is 64-bit and saturates on uint32 overflow");

  // High scalar bits must not alias mode 1.
  FbGuard high;
  check(fb_ensure(high.fb, 1440, 900) == kIOReturnSuccess, "mode high-bit test allocates");
  FbReply r;
  check(fb_method(high.fb, 5, {0x100000001ull}, {}, 204, 0, r) == kIOReturnBadArgument &&
            fb_method(high.fb, 3, {0x100000001ull, 0}, {}, 0, 0, r) == kIOReturnUnsupported,
        "mode selectors reject upper scalar bits instead of truncating to mode 1");
}

void test_scanout_detector_3k() {
  constexpr uint32_t w = 2880, h = 1800;
  constexpr uint64_t stride = static_cast<uint64_t>(w) * 4u;
  std::vector<uint8_t> fb(static_cast<size_t>(stride) * h, 0);
  for (size_t i = 0; i < fb.size(); i += 4096) fb[i] = static_cast<uint8_t>((i / 4096) & 0xffu);
  ScanoutDetector det;
  check(det.check(fb.data(), w, h, stride).changed, "3K detector baseline reports a change");
  check(!det.check(fb.data(), w, h, stride).changed, "3K unchanged frame is not reported");
  fb.back() ^= 0x80;
  const auto last = det.check(fb.data(), w, h, stride);
  check(last.changed && last.full_scan, "3K last-byte change is detected");
  check(!det.check(fb.data(), w, h, stride).changed, "3K frame settles after the last-byte change");

  // Let the detector reach deep idle, then verify a single-pixel change is
  // still caught by the periodic full-scan fallback within 400 ms.
  for (int i = 0; i < 80; ++i) det.check(fb.data(), w, h, stride);
  check(det.next_delay_us() == ScanoutDetector::kBackoff5HzUs,
        "3K detector reaches the 5 Hz idle cadence");
  fb[(static_cast<size_t>(h / 2) * stride) + (w / 2) * 4] ^= 0x01;
  uint64_t elapsed_us = 0;
  bool detected = false;
  for (int i = 0; i < 4; ++i) {
    elapsed_us += det.next_delay_us();
    const auto res = det.check(fb.data(), w, h, stride);
    if (res.changed) {
      detected = true;
      break;
    }
  }
  check(detected && elapsed_us <= 450000ULL,
        "3K single-pixel change is caught by fallback within 400 ms");
}

void test_dynamic_refresh_rate() {
  FbState fb;
  fb.refresh_hz = 120;
  check(fb_ensure(fb, kIntelDisplayWidth, kIntelDisplayHeight) == kIOReturnSuccess,
        "fb_ensure succeeds with custom refresh_hz");
  FbReply reply;
  check(fb_method(fb, 5, {static_cast<uint64_t>(kFbModeId)}, {}, kFbDisplayModeInformationBytes, 0, reply) ==
            kIOReturnSuccess,
        "mode info succeeds with custom refresh_hz");
  uint32_t hz_fixed = 0;
  std::memcpy(&hz_fixed, reply.bytes.data() + 8, sizeof(hz_fixed));
  check(hz_fixed == (120u << 16), "IODisplayModeInformation reflects FbState::refresh_hz (120 Hz)");

  check(intel_pixel_clock_for_refresh(kIntelDisplayWidth, kIntelDisplayHeight, 60) == kIntelDisplayPixelClockHz,
        "60 Hz pixel clock matches default 106.5 MHz");
  const uint32_t clk120 = intel_pixel_clock_for_refresh(kIntelDisplayWidth, kIntelDisplayHeight, 120);
  check(clk120 == (kIntelDisplayWidth + 464u) * (kIntelDisplayHeight + 34u) * 120u,
        "120 Hz CVT pixel clock scales with refresh rate");
  const std::vector<uint8_t> edid120 = make_intel_edid(kIntelDisplayWidth, kIntelDisplayHeight, clk120);
  uint8_t sum = 0;
  for (uint8_t b : edid120) sum = static_cast<uint8_t>(sum + b);
  check(edid120.size() == 128 && sum == 0, "120 Hz EDID is 128 bytes with valid checksum");
  fb_release(fb);
}

}  // namespace

int main() {
  test_vram_and_cursor_sizes();
  test_shared_cursor();
  test_pixel_information();
  test_mode_methods();
  test_map_memory();
  test_bgrx_vram();
  test_edid();
  test_gpu_wrangler();
  test_scanout_detector();
  test_panel_modes();
  test_scanout_detector_3k();
  test_dynamic_refresh_rate();
  std::printf("intel_fb_test: checks=%d failures=%d\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
