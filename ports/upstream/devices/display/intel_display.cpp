// SPDX-License-Identifier: GPL-3.0-or-later

#include "intel_display.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>

namespace cider::devices::display {
namespace {

constexpr uint64_t round_up_4k(uint64_t v) { return (v + 0xfff) & ~static_cast<uint64_t>(0xfff); }

void put_u16(std::vector<uint8_t>& b, std::size_t at, uint16_t v) {
  if (at + 2 <= b.size()) std::memcpy(b.data() + at, &v, 2);
}
void put_u32(std::vector<uint8_t>& b, std::size_t at, uint32_t v) {
  if (at + 4 <= b.size()) std::memcpy(b.data() + at, &v, 4);
}
void put_u64(std::vector<uint8_t>& b, std::size_t at, uint64_t v) {
  if (at + 8 <= b.size()) std::memcpy(b.data() + at, &v, 8);
}

uint8_t* memory_view(FbState& fb, uint64_t addr, uint64_t bytes) {
  if (!addr || !bytes) return nullptr;
  if (fb.memory.view) return fb.memory.view(fb.memory.ctx, addr, bytes);
  return reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(addr));
}

bool memory_live(const FbState& fb, uint64_t addr, uint64_t bytes) {
  if (!addr || !bytes) return false;
  if (!fb.memory.valid) return true;
  return fb.memory.valid(fb.memory.ctx, addr, bytes);
}

}  // namespace

int32_t fb_default_alloc(void*, uint64_t bytes, uint64_t* addr) {
  if (!addr || bytes == 0 || bytes > static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
    return kIOReturnBadArgument;
  }
  void* p = nullptr;
  if (posix_memalign(&p, 4096, static_cast<std::size_t>(bytes)) != 0 || p == nullptr) {
    return kIOReturnNoMemory;
  }
  std::memset(p, 0, static_cast<std::size_t>(bytes));
  *addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p));
  return kIOReturnSuccess;
}

void fb_default_free(void*, uint64_t addr, uint64_t) {
  std::free(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)));
}

uint64_t fb_cursor_bytes(uint32_t max_width, uint32_t max_height, bool* ok) {
  if (ok) *ok = false;
  const uint64_t w = max_width, h = max_height;
  uint64_t pixels = 0, bytes = 0, total = 0;
  if (__builtin_mul_overflow(w, h, &pixels)) return 0;
  if (__builtin_mul_overflow(pixels, static_cast<uint64_t>(4 * kFbCursorFrameCount), &bytes)) return 0;
  if (__builtin_add_overflow(bytes, kFbCursorHeaderBytes, &total)) return 0;
  if (total > (1ull << 32)) return 0;
  if (ok) *ok = true;
  return round_up_4k(total);
}

uint64_t fb_vram_bytes(uint32_t width, uint32_t height, bool* ok) {
  if (ok) *ok = false;
  if (!width || !height || width > 8192 || height > 8192) return 0;
  uint64_t pixels = 0, bytes = 0;
  if (__builtin_mul_overflow(static_cast<uint64_t>(width), static_cast<uint64_t>(height), &pixels)) return 0;
  if (__builtin_mul_overflow(pixels, static_cast<uint64_t>(kIntelDisplayBytesPerPixel), &bytes)) return 0;
  if (bytes > (1ull << 32)) return 0;
  if (ok) *ok = true;
  return round_up_4k(bytes);
}

int32_t fb_ensure(FbState& fb, uint32_t width, uint32_t height) {
  bool ok = false;
  const uint64_t bytes = fb_vram_bytes(width, height, &ok);
  if (!ok) return kIOReturnBadArgument;
  if (fb.vram_addr) {
    if (fb.width != width || fb.height != height || fb.vram_bytes != bytes)
      return kIOReturnBadArgument;  // the one mode is fixed once allocated
    if (!memory_live(fb, fb.vram_addr, fb.vram_bytes)) return kIOReturnNoMemory;
    if (!fb.vram_view) fb.vram_view = memory_view(fb, fb.vram_addr, fb.vram_bytes);
    return fb.vram_view ? kIOReturnSuccess : kIOReturnNoMemory;
  }
  if (!fb.memory.alloc) return kIOReturnNoMemory;
  uint64_t addr = 0;
  if (fb.memory.alloc(fb.memory.ctx, bytes, &addr) != kIOReturnSuccess || !addr) return kIOReturnNoMemory;
  auto* view = memory_view(fb, addr, bytes);
  if (!view) {
    if (fb.memory.free) fb.memory.free(fb.memory.ctx, addr, bytes);
    return kIOReturnNoMemory;
  }
  fb.width = width;
  fb.height = height;
  fb.vram_addr = addr;
  fb.vram_bytes = bytes;
  fb.vram_view = view;
  return kIOReturnSuccess;
}

void fb_release(FbState& fb) {
  if (fb.vram_addr && fb.memory.free) fb.memory.free(fb.memory.ctx, fb.vram_addr, fb.vram_bytes);
  if (fb.cursor_addr && fb.memory.free) fb.memory.free(fb.memory.ctx, fb.cursor_addr, fb.cursor_bytes);
  fb.vram_addr = fb.vram_bytes = 0;
  fb.cursor_addr = fb.cursor_bytes = 0;
  fb.vram_view = nullptr;
  fb.cursor_view = nullptr;
  fb.cursor_version = 0;
  fb.window_server_active = 0;
  fb.virtual_bounds = {};
  fb.cursor_width = fb.cursor_height = 0;
  fb.width = fb.height = 0;
  fb.vram_maps = fb.cursor_maps = 0;
}

namespace {

int32_t create_shared_cursor(FbState& fb, const std::vector<uint64_t>& scalars) {
  if (scalars.size() < 3) return kIOReturnBadArgument;
  const uint32_t version = static_cast<uint32_t>(scalars[0]);
  const uint32_t max_w = static_cast<uint32_t>(scalars[1]);
  const uint32_t max_h = static_cast<uint32_t>(scalars[2]);
  if (!max_w || !max_h || max_w > kFbCursorMaxSide || max_h > kFbCursorMaxSide) {
    return kIOReturnBadArgument;
  }
  bool ok = false;
  const uint64_t bytes = fb_cursor_bytes(max_w, max_h, &ok);
  if (!ok) return kIOReturnBadArgument;
  if (fb.cursor_addr) {
    // A repeated create may not grow the shared cursor allocation, as the driver's
    // header cannot move: the request fails with NoMemory instead of re-mapping.
    if (fb.cursor_bytes < bytes) return kIOReturnNoMemory;
    if (!memory_live(fb, fb.cursor_addr, fb.cursor_bytes)) return kIOReturnNoMemory;
    if (!fb.cursor_view) fb.cursor_view = memory_view(fb, fb.cursor_addr, fb.cursor_bytes);
  } else {
    if (!fb.memory.alloc) return kIOReturnNoMemory;
    uint64_t addr = 0;
    if (fb.memory.alloc(fb.memory.ctx, bytes, &addr) != kIOReturnSuccess || !addr) return kIOReturnNoMemory;
    auto* view = memory_view(fb, addr, bytes);
    if (!view) {
      if (fb.memory.free) fb.memory.free(fb.memory.ctx, addr, bytes);
      return kIOReturnNoMemory;
    }
    fb.cursor_addr = addr;
    fb.cursor_bytes = bytes;
    fb.cursor_view = view;
    fb.cursor_version = version;
    fb.cursor_width = max_w;
    fb.cursor_height = max_h;
  }
  auto* m = fb.cursor_view;
  if (!m) return kIOReturnNoMemory;
  // The header's fields are what the WindowServer reads: the screen bounds as four
  // int16 (minx, maxx, miny, maxy), the version and the total struct size.
  fb.virtual_bounds = {0, static_cast<int16_t>(fb.width), 0, static_cast<int16_t>(fb.height)};
  std::memcpy(m + kFbCursorScreenBoundsOffset, &fb.virtual_bounds, sizeof(FbBounds));
  const uint32_t version_out = version;
  const uint32_t size_out = static_cast<uint32_t>(bytes);
  std::memcpy(m + kFbCursorVersionOffset, &version_out, 4);
  std::memcpy(m + kFbCursorStructSizeOffset, &size_out, 4);
  return kIOReturnSuccess;
}

}  // namespace

int32_t fb_method(FbState& fb, uint32_t selector, const std::vector<uint64_t>& scalars,
                  const std::vector<uint8_t>& inband, uint32_t inband_cap, uint32_t scalar_cap,
                  FbReply& reply) {
  reply = {};
  const int32_t ensured = fb_ensure(fb, fb.width, fb.height);
  if (ensured != kIOReturnSuccess) {
    reply.ret = ensured;
    return ensured;
  }
  auto need_bytes = [&](uint32_t n) {
    if (inband_cap < n) {
      reply.ret = kIOReturnBadArgument;
      return false;
    }
    reply.bytes.assign(n, 0);
    return true;
  };
  auto need_scalars = [&](uint32_t n) {
    if (scalar_cap < n) {
      reply.ret = kIOReturnBadArgument;
      return false;
    }
    reply.scalars.assign(n, 0);
    return true;
  };
  switch (selector) {
    case 0: {  // io_connect_method_create_shared_cursor(version, maxW, maxH)
      const int32_t r = create_shared_cursor(fb, scalars);
      reply.ret = r;
      return r;
    }
    case 1: {  // get pixel information -> IOPixelInformation (>= 172 bytes)
      if (!need_bytes(kFbPixelInformationMinBytes)) return reply.ret;
      put_u32(reply.bytes, 0, fb.width * 4);           // bytes per row
      put_u32(reply.bytes, 8, 32);                     // bits per pixel
      put_u32(reply.bytes, 12, 2);                     // kIORGBDirectPixels
      put_u32(reply.bytes, 16, 3);                     // components
      put_u32(reply.bytes, 20, 8);                     // bits per component
      put_u32(reply.bytes, 24, 0x00ff0000);            // red mask
      put_u32(reply.bytes, 28, 0x0000ff00);            // green mask
      put_u32(reply.bytes, 32, 0x000000ff);            // blue mask
      static constexpr char kFormat[] = "--------RRRRRRRRGGGGGGGGBBBBBBBB";
      std::memcpy(reply.bytes.data() + 88, kFormat, 32);
      put_u32(reply.bytes, 156, fb.width);
      put_u32(reply.bytes, 160, fb.height);
      return kIOReturnSuccess;
    }
    case 2: {  // current mode and depth
      if (!need_scalars(2)) return reply.ret;
      reply.scalars[0] = static_cast<uint64_t>(kFbModeId);
      reply.scalars[1] = 0;
      return kIOReturnSuccess;
    }
    case 3: {  // setDisplayMode(modeID, depth)
      if (scalars.size() < 2) {
        reply.ret = kIOReturnUnsupported;
        return reply.ret;
      }
      if (scalars[0] == static_cast<uint64_t>(kFbModeId) && scalars[1] == 0) {
        return kIOReturnSuccess;
      }
      reply.ret = kIOReturnUnsupported;
      return reply.ret;
    }
    case 5: {  // a mode's IODisplayModeInformation
      if (scalars.empty() || scalars[0] != static_cast<uint64_t>(kFbModeId)) {
        reply.ret = kIOReturnBadArgument;
        return reply.ret;
      }
      if (!need_bytes(kFbDisplayModeInformationBytes)) return reply.ret;
      put_u32(reply.bytes, 0, fb.width);
      put_u32(reply.bytes, 4, fb.height);
      const uint32_t refresh_hz = fb.refresh_hz ? fb.refresh_hz : kIntelDisplayRefreshHz;
      put_u32(reply.bytes, 8, refresh_hz << 16);
      put_u32(reply.bytes, 12, 0);  // maxDepth: 0 (not asked by the observed caller)
      put_u32(reply.bytes, 16, 0x7);  // flags: valid | safe | default
      put_u32(reply.bytes, 20, 0);
      return kIOReturnSuccess;
    }
    case 6: {  // number of modes
      if (!need_scalars(1)) return reply.ret;
      reply.scalars[0] = 1;
      return kIOReturnSuccess;
    }
    case 7: {  // the modes' IDs
      if (!need_bytes(4)) return reply.ret;
      put_u32(reply.bytes, 0, static_cast<uint32_t>(kFbModeId));
      return kIOReturnSuccess;
    }
    case 8: {  // an aperture's start in the card's memory
      if (!need_scalars(1)) return reply.ret;
      reply.scalars[0] = 0;
      return kIOReturnSuccess;
    }
    case 9: {
      // 按 IOGraphicsFamily 的 extSetBounds 语义，第二个矩形可选，空矩形有效。
      if (!scalars.empty() || inband.size() < sizeof(FbBounds) || inband_cap || scalar_cap) {
        reply.ret = kIOReturnBadArgument;
        return reply.ret;
      }
      if (!fb.cursor_addr) return kIOReturnSuccess;
      if (!memory_live(fb, fb.cursor_addr, fb.cursor_bytes)) {
        reply.ret = kIOReturnNoMemory;
        return reply.ret;
      }
      if (!fb.cursor_view) fb.cursor_view = memory_view(fb, fb.cursor_addr, fb.cursor_bytes);
      auto* header = fb.cursor_view;
      if (!header) {
        reply.ret = kIOReturnNoMemory;
        return reply.ret;
      }
      FbBounds previous, next, saved;
      std::memcpy(&previous, header + kFbCursorScreenBoundsOffset, sizeof previous);
      std::memcpy(&saved, header + kFbCursorSaveRectOffset, sizeof saved);
      std::memcpy(&next, inband.data(), sizeof next);
      const int dx = next.min_x - previous.min_x;
      const int dy = next.min_y - previous.min_y;
      saved.min_x = static_cast<int16_t>(saved.min_x + dx);
      saved.max_x = static_cast<int16_t>(saved.max_x + dx);
      saved.min_y = static_cast<int16_t>(saved.min_y + dy);
      saved.max_y = static_cast<int16_t>(saved.max_y + dy);
      std::memcpy(header + kFbCursorSaveRectOffset, &saved, sizeof saved);
      std::memcpy(header + kFbCursorScreenBoundsOffset, &next, sizeof next);
      fb.virtual_bounds = next;
      if (inband.size() >= 2 * sizeof next)
        std::memcpy(&fb.virtual_bounds, inband.data() + sizeof next, sizeof next);
      return kIOReturnSuccess;
    }
    case 17:  // validate detailed timing: not modelled
      reply.ret = kIOReturnUnsupported;
      return reply.ret;
    case 18: {  // getAttribute(attribute) -> value
      if (scalars.empty()) {
        reply.ret = kIOReturnUnsupported;
        return reply.ret;
      }
      const uint32_t attr = static_cast<uint32_t>(scalars[0]);
      if (attr == kFbWindowServerActiveAttribute) {
        if (!need_scalars(1)) return reply.ret;
        reply.scalars[0] = fb.window_server_active;
        return kIOReturnSuccess;
      }
      if (attr == kFbHardwareCursorAttribute) {
        if (!need_scalars(1)) return reply.ret;
        reply.scalars[0] = 1;
        return kIOReturnSuccess;
      }
      reply.ret = kIOReturnUnsupported;
      return reply.ret;
    }
    case 19: {  // setAttribute(attribute, value)
      if (scalars.size() < 2) {
        reply.ret = kIOReturnUnsupported;
        return reply.ret;
      }
      const uint32_t attr = static_cast<uint32_t>(scalars[0]);
      if (attr == kFbWindowServerActiveAttribute) {
        fb.window_server_active = static_cast<uint32_t>(scalars[1]);
        return kIOReturnSuccess;
      }
      reply.ret = kIOReturnUnsupported;
      return reply.ret;
    }
    default:
      // Every selector not verified above is refused, never a blanket success.
      reply.ret = kIOReturnUnsupported;
      return reply.ret;
  }
}

int32_t fb_map_memory(FbState& fb, uint32_t memory_type, uint64_t* addr, uint64_t* size) {
  if (!addr || !size) return kIOReturnBadArgument;
  const int32_t ensured = fb_ensure(fb, fb.width, fb.height);
  if (ensured != kIOReturnSuccess) return ensured;
  if (memory_type == kFbCursorMemory) {
    if (!fb.cursor_addr) return kIOReturnNoMemory;
    if (!memory_live(fb, fb.cursor_addr, fb.cursor_bytes)) return kIOReturnNoMemory;
    if (!fb.cursor_view) fb.cursor_view = memory_view(fb, fb.cursor_addr, fb.cursor_bytes);
    if (!fb.cursor_view) return kIOReturnNoMemory;
    ++fb.cursor_maps;
    *addr = fb.cursor_addr;
    *size = fb.cursor_bytes;
    return kIOReturnSuccess;
  }
  if (memory_type == kFbVramMemory || memory_type == 0) {
    if (!fb.vram_view) fb.vram_view = memory_view(fb, fb.vram_addr, fb.vram_bytes);
    if (!fb.vram_view) return kIOReturnNoMemory;
    ++fb.vram_maps;
    *addr = fb.vram_addr;
    *size = fb.vram_bytes;
    return kIOReturnSuccess;
  }
  return kIOReturnUnsupported;
}

bool fb_lock(FbState& fb, FbPicture* out) {
  if (!out || !fb.vram_addr || !fb.vram_view) return false;
  out->pixels = fb.vram_view;
  out->width = fb.width;
  out->height = fb.height;
  out->bytes_per_row = static_cast<uint64_t>(fb.width) * kIntelDisplayBytesPerPixel;
  out->rgba16f = false;
  return true;
}

std::vector<uint8_t> make_intel_edid(uint32_t width, uint32_t height, uint32_t pixel_clock_hz) {
  // EDID detailed timing encodes active/blanking in 12 bits and pixel clock in
  // 10 kHz units up to 655.35 MHz.  Refuse modes that would otherwise wrap.
  constexpr uint32_t kMaxActive = 0xfff;
  constexpr uint32_t kMaxPixelClockHz = 65535u * 10000u;
  if (!width || !height || width > kMaxActive || height > kMaxActive) return {};
  const uint32_t clock_hz =
      pixel_clock_hz ? pixel_clock_hz
                     : intel_pixel_clock_for_refresh(width, height, kIntelDisplayRefreshHz);
  if (clock_hz < 10000u || clock_hz > kMaxPixelClockHz) return {};
  std::vector<uint8_t> e(128, 0);
  const uint8_t header[8] = {0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00};
  std::memcpy(e.data(), header, sizeof header);
  // "UNK" (vendor 0x756e6b6e in the registry) and product 0x717.
  e[8] = 0x55;
  e[9] = 0xcb;
  const uint16_t product = 0x0717;
  std::memcpy(e.data() + 10, &product, 2);
  e[16] = 0;   // week of manufacture
  e[17] = 30;  // 2020, as the reference sample
  e[18] = 1;   // EDID 1.4
  e[19] = 4;
  e[20] = 0xa5;  // digital input, 8 bits per color, DisplayPort
  e[21] = 33;    // cm (horizontal image size)
  e[22] = 21;    // cm (vertical image size)
  e[23] = 120;   // gamma 2.2
  e[24] = 0x02;  // first detailed timing is the preferred mode

  // Display P3 primaries (x, y for red, green, blue, white) in 1/1024 units.
  static constexpr double kPrimaries[8] = {0.680, 0.320, 0.265, 0.690, 0.150, 0.060, 0.3127, 0.3290};
  uint16_t c[8];
  for (int i = 0; i < 8; ++i) c[i] = static_cast<uint16_t>(kPrimaries[i] * 1024.0 + 0.5);
  e[25] = static_cast<uint8_t>((c[0] & 3) << 6 | (c[1] & 3) << 4 | (c[2] & 3) << 2 | (c[3] & 3));
  e[26] = static_cast<uint8_t>((c[4] & 3) << 6 | (c[5] & 3) << 4 | (c[6] & 3) << 2 | (c[7] & 3));
  for (int i = 0; i < 8; ++i) e[27 + i] = static_cast<uint8_t>(c[i] >> 2);
  for (int i = 38; i < 54; i += 2) e[i] = e[i + 1] = 1;  // no standard timings

  // The one detailed timing (CVT): pixel clock, active/blanking, sync offset/width.
  const uint16_t h_active = static_cast<uint16_t>(width);
  const uint16_t v_active = static_cast<uint16_t>(height);
  const uint16_t h_blank = 464, v_blank = 34;
  const uint16_t clk10k = static_cast<uint16_t>(clock_hz / 10000u);
  uint8_t* d = e.data() + 54;
  std::memcpy(d, &clk10k, 2);
  d[2] = static_cast<uint8_t>(h_active & 0xff);
  d[3] = static_cast<uint8_t>(h_blank & 0xff);
  d[4] = static_cast<uint8_t>((h_active >> 8) << 4 | (h_blank >> 8));
  d[5] = static_cast<uint8_t>(v_active & 0xff);
  d[6] = static_cast<uint8_t>(v_blank & 0xff);
  d[7] = static_cast<uint8_t>((v_active >> 8) << 4 | (v_blank >> 8));
  d[8] = 80;                       // horizontal sync offset
  d[9] = 152;                      // horizontal sync width
  d[10] = static_cast<uint8_t>(3 << 4 | 6);  // vertical sync offset/width
  d[11] = 0;
  const uint16_t h_image_mm = 330, v_image_mm = 210;
  d[12] = static_cast<uint8_t>(h_image_mm & 0xff);
  d[13] = static_cast<uint8_t>(v_image_mm & 0xff);
  d[14] = static_cast<uint8_t>((h_image_mm >> 8) << 4 | (v_image_mm >> 8));
  d[17] = 0x1c;  // digital separate sync, vertical sync positive

  // The display's name, then two empty descriptors.
  static constexpr char kName[] = "CiderFB\n     ";
  std::memcpy(e.data() + 72, "\x00\x00\x00\xfc\x00", 5);
  std::memcpy(e.data() + 77, kName, 13);
  const uint8_t empty_descriptor[5] = {0x00, 0x00, 0x00, 0x10, 0x00};
  std::memcpy(e.data() + 90, empty_descriptor, sizeof empty_descriptor);
  std::memcpy(e.data() + 108, empty_descriptor, sizeof empty_descriptor);
  e[126] = 0;  // no extension blocks

  uint8_t sum = 0;
  for (int i = 0; i < 127; ++i) sum = static_cast<uint8_t>(sum + e[i]);
  e[127] = static_cast<uint8_t>(-sum);
  return e;
}

uint32_t gpu_wrangler_output_size(uint32_t selector) {
  switch (selector) {
    case kGpuWranglerSetVersion: return 4;
    case kGpuWranglerCards: return kGpuWranglerCardsBytes;
    default: return 0;
  }
}

int32_t gpu_wrangler_method(const GpuWranglerState& state, uint32_t selector,
                            const std::vector<uint8_t>& inband, uint32_t inband_cap,
                            uint32_t, FbReply& reply) {
  reply = {};
  switch (selector) {
    case kGpuWranglerSetVersion: {
      if (inband.size() < 4 || inband_cap < 4) {
        reply.ret = kIOReturnBadArgument;
        return reply.ret;
      }
      reply.bytes.assign(4, 0);
      std::memcpy(reply.bytes.data(), inband.data(), 4);
      return kIOReturnSuccess;
    }
    case kGpuWranglerCards: {
      if (inband_cap < kGpuWranglerCardsBytes) {
        reply.ret = kIOReturnBadArgument;  // caller's in-line or OOL space is one byte short etc.
        return reply.ret;
      }
      reply.bytes.assign(kGpuWranglerCardsBytes, 0);
      if (state.published && state.card_registry_id && state.fb_registry_id && state.fb_count) {
        put_u32(reply.bytes, 0, 1);  // one card
        const std::size_t at = kGpuWranglerFirstRecordOffset;
        put_u16(reply.bytes, at + 0, static_cast<uint16_t>(state.card_record_id));
        put_u32(reply.bytes, at + 4, state.card_flags);
        // The registry IDs of the services, never port names.
        put_u64(reply.bytes, at + 16, state.card_registry_id);
        put_u64(reply.bytes, at + 24, state.fb_count);
        put_u64(reply.bytes, at + 32, state.fb_registry_id);
        if (state.accel_registry_id)
          put_u64(reply.bytes, at + kGpuWranglerAccelRegistryIdOffset, state.accel_registry_id);
      }
      return kIOReturnSuccess;
    }
    case kGpuWranglerWaitForPublish: {
      if (inband.size() < 8) {
        reply.ret = kIOReturnBadArgument;
        return reply.ret;
      }
      if (!state.published) {
        reply.ret = kIOReturnTimeout;
        return reply.ret;
      }
      return kIOReturnSuccess;
    }
    default:
      reply.ret = kIOReturnUnsupported;
      return reply.ret;
  }
}

}  // namespace cider::devices::display
