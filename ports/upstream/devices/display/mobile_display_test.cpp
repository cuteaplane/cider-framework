// SPDX-License-Identifier: GPL-3.0-or-later
//
// Focused boundary test for the ARM IOMobileFramebufferShim submission module.
// No kernel objects, desktop, GPU or system image is linked or started:
//   * a synthetic GuestMemoryProvider + GuestHostSharedMappingProvider maps a
//     real HostOwnedSharedBuffer into a guest address space (same capability as
//     ArmGuestMemoryProvider);
//   * a host-owned surface source and recording sink verify the SwapEnd state
//     parser, cursor handling, presentation and frame-info queue exchange.
#include "mobile_display.h"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <vector>

using namespace cider;
using namespace cider::api;
using namespace cider::devices::display::mobile;

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool ok, const char* what) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::printf("FAIL: %s\n", what);
  }
}

void put32(std::vector<uint8_t>& b, uint32_t v) {
  auto* p = reinterpret_cast<const uint8_t*>(&v);
  b.insert(b.end(), p, p + 4);
}
void put64(std::vector<uint8_t>& b, uint64_t v) {
  auto* p = reinterpret_cast<const uint8_t*>(&v);
  b.insert(b.end(), p, p + 8);
}
void set32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  if (off + 4 <= b.size()) std::memcpy(b.data() + off, &v, 4);
}
void set64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
  if (off + 8 <= b.size()) std::memcpy(b.data() + off, &v, 8);
}
uint32_t at32(const std::vector<uint8_t>& b, size_t off) {
  uint32_t v = 0;
  if (off + 4 <= b.size()) std::memcpy(&v, b.data() + off, 4);
  return v;
}
uint64_t at64(const std::vector<uint8_t>& b, size_t off) {
  uint64_t v = 0;
  if (off + 8 <= b.size()) std::memcpy(&v, b.data() + off, 8);
  return v;
}

std::vector<uint8_t> method_wire(uint32_t selector, const std::vector<uint64_t>& scalars,
                                 const std::vector<uint8_t>& inband, uint32_t inband_out,
                                 uint32_t scalar_out, uint64_t ool_in = 0,
                                 uint64_t ool_in_size = 0, uint64_t ool_addr = 0,
                                 uint64_t ool_out = 0) {
  std::vector<uint8_t> b;
  put32(b, selector);
  put32(b, static_cast<uint32_t>(scalars.size()));
  for (uint64_t s : scalars) put64(b, s);
  put32(b, static_cast<uint32_t>(inband.size()));
  b.insert(b.end(), inband.begin(), inband.end());
  while (b.size() & 3) b.push_back(0);
  put64(b, ool_in);
  put64(b, ool_in_size);
  put32(b, inband_out);
  put32(b, scalar_out);
  put64(b, ool_addr);
  put64(b, ool_out);
  return b;
}

// Synthetic stopped Guest with a private read/write window and real
// HostOwnedSharedBuffer mappings. No host pointer is exposed through
// GuestMemoryProvider; mapped shared bytes stay reachable only through this
// provider's copy methods.
class TestGuest final : public GuestMemoryProvider, public GuestHostSharedMappingProvider {
 public:
  static constexpr size_t kPage = HostOwnedSharedBuffer::kAlignment;
  static constexpr uint64_t kPrivate = 0x2'0000'0000ull;
  static constexpr size_t kPrivateLen = 2 * kPage;
  static constexpr uint64_t kMapBase = kPrivate + 0x10000;  // aligned to kPage
  using P = MemoryProtection;
  using S = VmStatus;

  std::array<uint8_t, kPrivateLen> priv{};
  bool second_writable = true;
  bool second_mapped = true;

  struct Map {
    uint64_t start = 0;
    uint64_t end = 0;
    uint32_t prot = 0;
    uint64_t lifetime = 0;
    HostSharedView view{};
  };
  Map maps[4];
  uint32_t map_count = 0;
  uint64_t next_lifetime = 1;

  uint64_t page_size() const noexcept override { return kPage; }

  S accessible(uint64_t addr, size_t n, P prot, VmError&) const override {
    if (has_protection(prot, P::execute)) return S::permission_denied;
    if (!n) return S::ok;
    for (uint32_t i = 0; i < map_count; ++i) {
      const auto& m = maps[i];
      if (addr < m.start || addr > m.end || n > m.end - addr) continue;
      if (has_protection(prot, P::write) && !has_protection(static_cast<P>(m.prot), P::write))
        return S::permission_denied;
      if (has_protection(prot, P::read) && !has_protection(static_cast<P>(m.prot), P::read))
        return S::permission_denied;
      return S::ok;
    }
    if (addr < kPrivate || addr - kPrivate > kPrivateLen) return S::unmapped;
    const uint64_t off = addr - kPrivate;
    if (off > kPrivateLen || n > kPrivateLen - off) return S::unmapped;
    if (off + n > kPage && !second_mapped) return S::unmapped;
    if (off + n > kPage && has_protection(prot, P::write) && !second_writable)
      return S::permission_denied;
    return S::ok;
  }

  S copy_in(void* dst, uint64_t addr, size_t n, VmError& e) override {
    if (auto r = accessible(addr, n, P::read, e); r != S::ok) return r;
    if (!n) return S::ok;
    for (uint32_t i = 0; i < map_count; ++i) {
      auto& m = maps[i];
      if (addr >= m.start && addr <= m.end && n <= m.end - addr) {
        std::memcpy(dst, m.view.data() + (addr - m.start), n);
        return S::ok;
      }
    }
    std::memcpy(dst, priv.data() + (addr - kPrivate), n);
    return S::ok;
  }

  S copy_out(uint64_t addr, const void* src, size_t n, VmError& e) override {
    if (auto r = accessible(addr, n, P::write, e); r != S::ok) return r;
    if (!n) return S::ok;
    for (uint32_t i = 0; i < map_count; ++i) {
      auto& m = maps[i];
      if (addr >= m.start && addr <= m.end && n <= m.end - addr) {
        std::memcpy(m.view.data() + (addr - m.start), src, n);
        return S::ok;
      }
    }
    std::memcpy(priv.data() + (addr - kPrivate), src, n);
    return S::ok;
  }

  S allocate_anonymous(uint64_t, size_t, P, bool, GuestAllocation&, VmError&) override {
    return S::host_error;
  }
  S map_file(uint64_t, size_t, P, int, uint64_t, uint64_t, bool, GuestAllocation&,
             VmError&) override {
    return S::host_error;
  }
  S protect(GuestRange, P, VmError&) override { return S::host_error; }
  S deallocate(GuestRange, VmError&) override { return S::host_error; }
  S release(const GuestAllocation&, VmError&) override { return S::host_error; }
  MappingLifetime mapping_lifetime(uint64_t addr, uint64_t len, P) const noexcept override {
    for (uint32_t i = 0; i < map_count; ++i) {
      const auto& m = maps[i];
      if (addr >= m.start && addr <= m.end && len <= m.end - addr)
        return {m.lifetime};
    }
    if (addr >= kPrivate && addr - kPrivate <= kPrivateLen && len <= kPrivateLen - (addr - kPrivate))
      return {1};
    return {};
  }

  S map_host_shared(const HostOwnedSharedBuffer& backing, uint64_t hint, P prot,
                    bool fixed_no_replace, GuestAllocation& allocation, VmError& e) override {
    if (!is_valid_protection(prot) || has_protection(prot, P::execute))
      return S::permission_denied;
    if (fixed_no_replace && (hint & (kPage - 1))) return S::misaligned;
    if (backing.size() != kPage || map_count >= 4) return S::out_of_memory;
    HostSharedView view;
    if (auto s = backing.map_guest_view(prot, view, e); s != S::ok) return s;
    const uint64_t start = fixed_no_replace ? hint : kMapBase + static_cast<uint64_t>(map_count) * kPage;
    auto& m = maps[map_count++];
    m.start = start;
    m.end = start + kPage;
    m.prot = static_cast<uint32_t>(prot);
    m.lifetime = next_lifetime++;
    m.view = std::move(view);
    allocation.range = {start, start + kPage};
    allocation.lifetime = {m.lifetime};
    return S::ok;
  }
};

GuestMemoryProvider* mem(TestGuest& g) { return static_cast<GuestMemoryProvider*>(&g); }
GuestHostSharedMappingProvider* mapper(TestGuest& g) {
  return static_cast<GuestHostSharedMappingProvider*>(&g);
}

struct TestSurface {
  uint32_t id = 0, width = 0, height = 0, bpp = 4;
  std::vector<uint8_t> pixels;
  MobilePicture pic{};
  int holds = 0;
  bool fail = false;
};

class TestSource final : public MobileSurfaceSource {
 public:
  TestSurface surfaces[8];
  size_t count = 0;
  int releases = 0;

  TestSurface* add(uint32_t id, uint32_t w, uint32_t h, uint32_t bpp = 4,
                   uint32_t format = 0x42475241u) {
    TestSurface& s = surfaces[count++];
    s.id = id;
    s.width = w;
    s.height = h;
    s.bpp = bpp;
    s.pixels.assign(static_cast<size_t>(w) * h * bpp, 0);
    for (size_t i = 0; i < s.pixels.size(); ++i)
      s.pixels[i] = static_cast<uint8_t>((i * 7 + id * 13) & 0xff);
    s.pic = {};
    s.pic.pixels = s.pixels.data();
    s.pic.width = w;
    s.pic.height = h;
    s.pic.bytes_per_row = static_cast<uint64_t>(w) * bpp;
    s.pic.pixel_format = format;
    s.pic.bytes_per_element = static_cast<uint16_t>(bpp);
    s.pic.plane_count = 0;
    s.pic.offset = 0;
    s.pic.element_width = 1;
    s.pic.element_height = 1;
    s.pic.pixel_bytes = s.pixels.size();
    s.pic.rgba16f = format == 0x52476841u && bpp == 8;
    return &s;
  }

  TestSurface* find(uint32_t id) {
    for (size_t i = 0; i < count; ++i)
      if (surfaces[i].id == id) return &surfaces[i];
    return nullptr;
  }

  bool hold(uint32_t id, MobilePicture& out) override {
    auto* s = find(id);
    if (!s || s->fail || !s->pic.pixels) return false;
    ++s->holds;
    out = s->pic;
    return true;
  }

  void release(uint32_t id) override {
    auto* s = find(id);
    if (s && s->holds > 0) --s->holds;
    ++releases;
  }
};

class TestSink final : public MobileSink {
 public:
  bool allow_power = true, allow_blank = true, allow_events = true;
  bool allow_present = true, allow_cursor = true;
  int power_calls = 0, blank_calls = 0, event_calls = 0, present_calls = 0;
  int cursor_calls = 0, cursor_visible_calls = 0;
  bool last_power = false;
  uint32_t last_swap = 0, last_surface = 0, last_cursor_surface = 0;
  const uint8_t* last_pixels = nullptr;
  uint32_t last_width = 0, last_height = 0;
  bool last_cursor_visible = false;
  MobileRect last_cursor_rect{};
  float matrix[9] = {};
  uint32_t notify_ports[4] = {};
  int notify_calls = 0;
  uint64_t ticks = 0;
  size_t last_waits = 0, last_signals = 0;

  bool power(bool on) override {
    ++power_calls;
    last_power = on;
    return allow_power;
  }
  bool blank() override {
    ++blank_calls;
    return allow_blank;
  }
  void color_matrix(const float m[9]) override {
    for (int i = 0; i < 9; ++i) matrix[i] = m[i];
  }
  std::string order;
  std::vector<MobileEvent> released;
  void signal_events(const MobileSwap& swap) override {
    order += 'S';
    last_signals = swap.signals.size();
    released.insert(released.end(), swap.signals.begin(), swap.signals.end());
  }
  bool wait_events(const MobileSwap& swap) override {
    order += 'W';
    ++event_calls;
    last_waits = swap.waits.size();
    return allow_events;
  }
  bool present(const MobileSwap& swap, uint32_t surface, const MobilePicture& picture) override {
    order += 'P';
    ++present_calls;
    last_swap = swap.id;
    last_surface = surface;
    last_pixels = picture.pixels;
    last_width = picture.width;
    last_height = picture.height;
    return allow_present;
  }
  bool cursor(const MobileSwap& swap, uint32_t surface, const MobileRect& dst,
              const MobilePicture* picture) override {
    (void)swap;
    order += 'C';
    ++cursor_calls;
    last_cursor_surface = surface;
    last_cursor_rect = dst;
    last_cursor_visible = picture != nullptr;
    if (picture) ++cursor_visible_calls;
    return allow_cursor;
  }
  void notify_port(uint32_t port) override {
    if (notify_calls < 4) notify_ports[notify_calls] = port;
    ++notify_calls;
  }
  uint64_t now_ticks() const override { return ticks; }
};

struct Fixture {
  TestGuest guest;
  TestSource source;
  TestSink sink;
  MobileDisplay display;
  MobileConfig cfg;

  Fixture() {
    cfg.width = 1280;
    cfg.height = 800;
    cfg.ppi = 227;
    cfg.refresh_hz = 60;
    cfg.clock_frequency = 60;  // one tick per refresh for deterministic reports
    cfg.mac = true;
    cfg.panel_on = true;
    display.configure(cfg);
  }
};

bool call_method(Fixture& f, const std::vector<uint8_t>& wire, MobileReply& out) {
  ScopedGuestMemoryProvider scope(f.guest);
  MobileCall call;
  call.id = 2865;
  call.data = wire.data();
  call.data_size = wire.size();
  return f.display.handle(call, mem(f.guest), mapper(f.guest), &f.sink, &f.source, out);
}

bool call_raw(Fixture& f, uint32_t id, const uint8_t* data, size_t size, MobileReply& out,
              uint32_t nports = 0, const uint32_t* ports = nullptr) {
  ScopedGuestMemoryProvider scope(f.guest);
  MobileCall call;
  call.id = id;
  call.data = data;
  call.data_size = size;
  call.nports = nports;
  call.ports = ports;
  return f.display.handle(call, mem(f.guest), mapper(f.guest), &f.sink, &f.source, out);
}

std::vector<uint8_t> swap_state(size_t size, bool shifted, const uint32_t ids[5],
                                uint32_t active_mask, const int32_t cursor_dst[4],
                                uint64_t requested, bool events = false,
                                uint32_t wait_port = 0, uint32_t sig_port = 0) {
  std::vector<uint8_t> b(size, 0);
  const size_t d = shifted ? 0x40 : 0;
  if (!shifted) set64(b, 0, requested);
  for (int i = 0; i < 5; ++i) set32(b, 0x98 + d + 4 * i, ids[i]);
  if (size >= 0x150 + d) set32(b, 0x14c + d, active_mask);
  if (size >= 0x11c + d + 16) {
    for (int i = 0; i < 4; ++i) set32(b, 0x11c + d + 4 * i, static_cast<uint32_t>(cursor_dst[i]));
  }
  if (size >= 0x14c + d) {
    // Rectangles for the desktop layer (0) when the state carries them.
    for (int i = 0; i < 4; ++i) {
      set32(b, 0xac + d + 4 * i, i == 2 ? 32 : 0);
      set32(b, 0x10c + d + 4 * i, i == 2 ? 32 : 0);
    }
  }
  if (events && size >= 0x2d0 + d) {
    set32(b, 0x2a8 + d, wait_port);
    set32(b, 0x2bc + d, sig_port);
    set64(b, 0x50, 11);
    set64(b, 0x78, 22);
  }
  return b;
}

void test_cursor_publication() {
  CursorImage cursor;
  static unsigned sent;
  static std::vector<uint8_t> image;
  auto publish = [](uint32_t w, uint32_t h, const uint8_t* rgba) {
    ++sent;
    image.assign(rgba, rgba + size_t{w} * h * 4);
  };
  uint8_t bytes[] = {0, 1, 2, 3, 4, 0, 0, 5, 6, 7, 8};
  MobilePicture p{};
  p.pixels = bytes;
  p.width = 1;
  p.height = 2;
  p.bytes_per_row = 6;
  p.offset = 1;
  p.pixel_bytes = sizeof bytes;
  p.pixel_format = 0x42475241u;
  check(cursor.update(p, publish) && sent == 1 &&
        image == std::vector<uint8_t>({3, 2, 1, 4, 7, 6, 5, 8}), "padded BGRA cursor with offset");
  bytes[5] = 88;
  check(cursor.update(p, publish) && sent == 1, "ignore cursor padding on motion");
  bytes[7] = 44;
  check(cursor.update(p, publish) && sent == 2 && image[6] == 44, "in-place cursor redraw");
  p.pixel_format = 0x52474241u;
  check(cursor.update(p, publish) && sent == 3 && image[4] == 44, "cursor layout changed");
  const uint8_t packed[] = {1, 2, 3, 4, 44, 6, 7, 8};
  p.pixels = packed;
  p.pixel_bytes = sizeof packed;
  p.offset = 0;
  p.bytes_per_row = 4;
  check(cursor.update(p, publish) && sent == 3, "same visible pixels in a new packed surface");
  p.height = 1;
  p.width = 2;
  p.bytes_per_row = 8;
  check(cursor.update(p, publish) && sent == 4, "same bytes with different cursor dimensions");
  check(cursor.update(p, publish) && sent == 4, "unchanged packed cursor");
  cursor.invalidate();
  check(cursor.update(p, publish) && sent == 5, "publish again after blanking");
  p.height = 3;
  p.bytes_per_row = uint64_t{1} << 63;
  check(!cursor.update(p, publish) && sent == 5, "reject overflowing cursor stride");
}

void test_geometry_and_bounds(Fixture& f) {
  MobileReply r;
  check(call_method(f, method_wire(kSelGetDisplaySize, {}, {}, 0, 2), r) &&
            r.ret == kIOReturnSuccess && r.scalars.size() == 2 && r.scalars[0] == 1280 &&
            r.scalars[1] == 800,
        "GetDisplaySize returns configured panel geometry");
  check(call_method(f, method_wire(kSelGetDotPitch, {}, {}, 0, 1), r) &&
            r.ret == kIOReturnSuccess && r.scalars.size() == 1 && r.scalars[0] == 227,
        "GetDotPitch returns configured PPI");
  check(call_method(f, method_wire(kSelGetDisplayArea, {}, {}, 8, 0), r) &&
            r.ret == kIOReturnSuccess && r.inband.size() == 8,
        "GetDisplayArea returns 8-byte {height, width} inches");
  if (r.inband.size() == 8) {
    float area[2] = {};
    std::memcpy(area, r.inband.data(), 8);
    check(area[0] > 3.5f && area[0] < 3.6f && area[1] > 5.6f && area[1] < 5.7f,
          "GetDisplayArea values are height/PPI and width/PPI");
  }
  check(call_method(f, method_wire(kSelIsMainDisplay, {}, {}, 0, 1), r) &&
            r.ret == kIOReturnSuccess && r.scalars.size() == 1 && r.scalars[0] == 1,
        "IsMainDisplay is true for the sole built-in panel");
  check(call_method(f, method_wire(kSelGetPowerState, {}, {}, 0, 1), r) &&
            r.ret == kIOReturnSuccess && r.scalars.size() == 1 && r.scalars[0] == 1,
        "GetPowerState reports boot-on panel");

  // Short and malformed outputs.
  check(call_method(f, method_wire(kSelGetDisplaySize, {}, {}, 0, 1), r) &&
            r.ret == kIOReturnBadArgument && r.scalars.empty() && r.inband.empty(),
        "GetDisplaySize with one scalar output is refused");
  check(call_method(f, method_wire(kSelGetDisplaySize, {}, {}, 0, 2), r),
        "GetDisplaySize exact size");
  check(call_method(f, method_wire(kSelGetDisplayArea, {}, {}, 7, 0), r) &&
            r.ret == kIOReturnBadArgument && r.inband.empty(),
        "GetDisplayArea with a 7-byte output buffer is refused without output");
  check(call_method(f, method_wire(kSelGetDisplaySize, {7}, {}, 0, 2), r) &&
            r.ret == kIOReturnBadArgument,
        "GetDisplaySize rejects unexpected input scalars");
  check(call_method(f, method_wire(kSelGetDisplaySize, {}, {1, 2, 3, 4}, 0, 2), r) &&
            r.ret == kIOReturnBadArgument,
        "GetDisplaySize rejects unexpected inline inband");
  {
    // A guest-controlled inband length near UINT32_MAX must fail as a bad
    // argument, not wrap its padded length to zero.
    std::vector<uint8_t> bad;
    put32(bad, kSelGetDisplaySize);
    put32(bad, 0);
    put32(bad, 0xfffffffeu);
    put32(bad, 0);
    put64(bad, 0);
    put64(bad, 0);
    put32(bad, 0);
    put32(bad, 2);
    put64(bad, 0);
    put64(bad, 0);
    check(call_method(f, bad, r) && r.ret == kIOReturnBadArgument,
          "2865 rejects a wrapping inband length as BadArgument");
  }
  {
    std::vector<uint8_t> trailing = method_wire(kSelGetDisplaySize, {}, {}, 0, 2);
    trailing.push_back(0);
    check(call_method(f, trailing, r) && r.ret == kIOReturnBadArgument,
          "2865 rejects trailing bytes after the fixed method tail");
  }
  {
    MobileCall c;
    c.id = 2866;
    MobileReply nr;
    check(call_raw(f, 2866, nullptr, 0, nr) && nr.ret == kIOReturnUnsupported &&
              nr.inband.empty() && nr.scalars.empty(),
          "2866 async method is refused without fake success");
    (void)c;
  }
}

void test_unverified_selectors_and_notifications(Fixture& f) {
  const uint32_t unverified[] = {0, 1, 15, 22, 33, 57, 83, 88};
  for (uint32_t sel : unverified) {
    std::vector<uint64_t> scalars;
    if (sel == 15) {
      scalars.push_back(0);
      scalars.push_back(0x10);
    } else {
      scalars.push_back(0);
    }
    MobileReply r;
    check(call_method(f, method_wire(sel, scalars, {}, 0, sel == 83 || sel == 57 ? 1 : 0), r) &&
              r.ret == kIOReturnUnsupported && r.inband.empty() && r.scalars.empty() && r.handled,
          "observed unverified selector is refused without fabricated success");
    check(observed_unverified_selector(sel), "selector audit table includes observed unverified");
  }
}

void test_events_power_matrix_and_frames(Fixture& f) {
  MobileReply r;
  // Frame-info notification type 3 accepted; observed types 7/9/1 refused.
  {
    uint32_t type = kFrameInfoType, port = 0x1234;
    check(call_raw(f, 2867, reinterpret_cast<const uint8_t*>(&type), 4, r, 1, &port) &&
              r.ret == kIOReturnSuccess,
          "2867 type 3 attaches the frame-info notification port");
    type = 7;
    check(call_raw(f, 2867, reinterpret_cast<const uint8_t*>(&type), 4, r, 1, &port) &&
              r.ret == kIOReturnUnsupported,
          "2867 observed type 7 is refused");
    type = 9;
    check(call_raw(f, 2867, reinterpret_cast<const uint8_t*>(&type), 4, r, 1, &port) &&
              r.ret == kIOReturnUnsupported,
          "2867 observed type 9 is refused");
    type = 1;
    check(call_raw(f, 2867, reinterpret_cast<const uint8_t*>(&type), 4, r, 1, &port) &&
              r.ret == kIOReturnUnsupported,
          "2867 observed type 1 is refused");
  }

  // Frame info selector 72 with observed scalar[2] 9/1 refused; type 3 accepted.
  check(call_method(f, method_wire(kSelFrameInfoEnable, {0x1000, 0x2000, 9, 0}, {}, 0, 0), r) &&
            r.ret == kIOReturnUnsupported,
        "frame-info enable type 9 is unverified and refused");
  check(call_method(f, method_wire(kSelFrameInfoEnable, {0x1000, 0x2000, 1, 0}, {}, 0, 0), r) &&
            r.ret == kIOReturnUnsupported,
        "frame-info enable type 1 is unverified and refused");
  check(call_method(f, method_wire(kSelFrameInfoWanted, {kFrameInfoType, 3}, {}, 0, 0), r) &&
            r.ret == kIOReturnSuccess,
        "frame-info wanted type 3 mask is accepted");
  check(call_method(f, method_wire(kSelFrameInfoEnable, {1, 0, kFrameInfoType, 0}, {}, 0, 0), r) &&
            r.ret == kIOReturnSuccess,
        "frame-info enable type 3 is accepted");
  check(call_method(f, method_wire(kSelFrameInfoName, {0}, {}, 64, 2), r) &&
            r.ret == kIOReturnSuccess && r.scalars.size() == 2 && r.scalars[0] == 0 &&
            r.scalars[1] == 0 && r.inband.empty(),
        "frame-info name query returns no host-shown values for index 0");
  check(call_method(f, method_wire(kSelFrameInfoName, {1}, {}, 64, 2), r) &&
            r.ret == kIOReturnBadArgument,
        "frame-info name query rejects a nonzero index without host reports");

  // Power and matrix.
  check(call_method(f, method_wire(kSelRequestPowerChange, {0}, {}, 0, 0), r) &&
            r.ret == kIOReturnSuccess && !f.sink.last_power && f.sink.blank_calls == 1,
        "RequestPowerChange(0) powers down and blanks the sink");
  check(call_method(f, method_wire(kSelGetPowerState, {}, {}, 0, 1), r) &&
            r.ret == kIOReturnSuccess && r.scalars[0] == 0,
        "GetPowerState follows power-down");
  check(call_method(f, method_wire(kSelRequestPowerChange, {1}, {}, 0, 0), r) &&
            r.ret == kIOReturnSuccess && f.sink.last_power,
        "RequestPowerChange(1) powers the panel on");

  std::vector<uint8_t> matrix_bytes;
  const uint64_t one_q32 = 4294967296ull;
  for (int i = 0; i < 9; ++i) put64(matrix_bytes, one_q32);
  check(call_method(f, method_wire(kSelSetMatrix, {9}, matrix_bytes, 0, 0), r) &&
            r.ret == kIOReturnSuccess && f.sink.matrix[0] > 0.99f && f.sink.matrix[0] < 1.01f,
        "SetMatrix(9, 72-byte Q31.32) reaches the host colour matrix");
  check(call_method(f, method_wire(kSelSetMatrix, {9}, std::vector<uint8_t>(71, 0), 0, 0),
                    r) &&
            r.ret == kIOReturnBadArgument,
        "SetMatrix with a short matrix is refused");

  // Protected guest OOL input read across a page boundary.
  {
    const size_t off = TestGuest::kPage - 8;
    for (int i = 0; i < 9; ++i)
      std::memcpy(f.guest.priv.data() + off + 8 * i, &one_q32, 8);
    const uint64_t addr = TestGuest::kPrivate + off;
    check(call_method(f, method_wire(kSelSetMatrix, {9}, {}, 0, 0, addr, 72), r) &&
              r.ret == kIOReturnSuccess && f.sink.matrix[4] > 0.99f,
          "OOM guest input crosses a mapped page boundary through the provider");
    f.guest.second_mapped = false;
    f.sink.matrix[4] = 0;
    check(call_method(f, method_wire(kSelSetMatrix, {9}, {}, 0, 0, addr, 72), r) &&
              r.ret == kIOReturnBadArgument && f.sink.matrix[4] == 0,
          "OOM input with an unmapped second page fails without entering the sink");
    f.guest.second_mapped = true;
  }

  // OOL output writes only through the provider and rejects a read-only page.
  {
    const uint64_t addr = TestGuest::kPrivate + 0x100;
    check(call_method(f, method_wire(kSelGetDisplayArea, {}, {}, 8, 0, 0, 0, addr, 8), r) &&
              r.ret == kIOReturnSuccess && r.use_ool && r.inband.empty() && r.ool_written == 8,
          "GetDisplayArea OOL output is copied through the provider");
    float area[2] = {};
    std::memcpy(area, f.guest.priv.data() + 0x100, 8);
    check(area[0] > 3.5f && area[1] > 5.6f, "OOM output lands as the expected display area");
    const uint64_t cross = TestGuest::kPrivate + TestGuest::kPage - 4;
    auto before = f.guest.priv;
    f.guest.second_writable = false;
    check(call_method(f, method_wire(kSelGetDisplayArea, {}, {}, 8, 0, 0, 0, cross, 8), r) &&
              r.ret == kIOReturnBadArgument && r.inband.empty(),
          "OOM output crossing a read-only page is rejected");
    check(f.guest.priv == before, "rejected OOM output leaves guest memory untouched");
    f.guest.second_writable = true;
  }
}

void test_swaps_and_display(Fixture& f) {
  // Surfaces: 7 desktop 32x32, 9 cursor 4x4, 11 overlay.
  auto* desktop = f.source.add(7, 32, 32);
  auto* cursor = f.source.add(9, 4, 4);
  auto* overlay = f.source.add(11, 32, 32);
  (void)desktop;
  (void)overlay;
  MobileReply r;

  // SwapBegin gives a nonzero increasing id.
  check(call_method(f, method_wire(kSelSwapBegin, {}, {}, 0, 1), r) &&
            r.ret == kIOReturnSuccess && r.scalars.size() == 1 && r.scalars[0] != 0,
        "SwapBegin returns a nonzero swap id");
  const uint64_t first_swap = r.scalars.empty() ? 0 : r.scalars[0];

  // Minimal 0xac state still selects the desktop layer id and presents.
  {
    const uint32_t ids[5] = {21, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 0, 0};
    auto state = swap_state(0xac, false, ids, 0, dst, 0);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    const int presents = f.sink.present_calls;
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess &&
              f.sink.present_calls == presents + 1 && f.sink.last_swap == 21 &&
              f.sink.last_surface == 7 && f.sink.last_pixels == desktop->pixels.data(),
          "short SwapEnd selects layer 0 and presents only host-owned pixels");
  }
  check(desktop->holds == 1 && f.source.releases == 0,
        "the front surface stays pinned until replaced or reset");

  // A second desktop present releases the previous front reference.
  {
    const uint32_t ids[5] = {22, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 32, 32};
    auto state = swap_state(0x2d0, false, ids, 1, dst, 0);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess &&
              f.sink.present_calls == 2 && f.sink.last_swap == 22 &&
              f.sink.last_surface == 7 && f.source.releases == 1 && desktop->holds == 1,
          "next SwapEnd replaces the front and balances surface holds");
  }

  // Cursor + desktop active mask: cursor image and position reach the sink.
  {
    const uint32_t ids[5] = {23, 7, 9, 0, 0};
    const int32_t cur[4] = {5, 6, 4, 4};
    auto state = swap_state(0x2d0, false, ids, 3, cur, 0);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    const int cursors = f.sink.cursor_calls;
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess &&
              f.sink.cursor_calls == cursors + 1 && f.sink.last_cursor_visible &&
              f.sink.last_cursor_surface == 9 && f.sink.last_cursor_rect.x == 5 &&
              f.sink.last_cursor_rect.width == 4 && f.sink.last_swap == 23,
          "active cursor bit updates cursor position and presents desktop");
    check(cursor->holds == 0, "cursor surface is released after the synchronous cursor update");
  }

  // Cursor-only swap does not replace the desktop front.
  {
    const uint32_t ids[5] = {24, 7, 9, 0, 0};
    const int32_t cur[4] = {7, 8, 4, 4};
    auto state = swap_state(0x2d0, false, ids, 2, cur, 0);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    const int presents = f.sink.present_calls;
    const int cursors = f.sink.cursor_calls;
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess &&
              f.sink.cursor_calls == cursors + 1 && f.sink.present_calls == presents,
          "cursor-only SwapEnd leaves the desktop front unchanged");
  }
  // Cursor hidden: surface 0 and picture null.
  {
    const uint32_t ids[5] = {25, 7, 0, 0, 0};
    const int32_t cur[4] = {0, 0, 0, 0};
    auto state = swap_state(0x2d0, false, ids, 2, cur, 0);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    const int cursors = f.sink.cursor_calls;
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess &&
              f.sink.cursor_calls == cursors + 1 && !f.sink.last_cursor_visible,
          "cursor-only SwapEnd with surface 0 hides the cursor");
  }

  // 27.3 shifted layout: ids/mask/rects/cursor at +0x40.
  {
    const uint32_t ids[5] = {26, 7, 9, 0, 0};
    const int32_t cur[4] = {9, 10, 4, 4};
    auto state = swap_state(0x830, true, ids, 3, cur, 0);
    // Stamps[0] is ignored in the shifted layout (no requested presentation).
    set64(state, 0, 999);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess &&
              f.sink.last_swap == 26 && f.sink.last_surface == 7 &&
              f.sink.last_cursor_rect.x == 9,
          "27.3 (+0x40) shifted swap state is parsed without misreading 27.2 offsets");
  }

  // Waits/signals: refused without sink support, accepted when sink handles them.
  {
    const uint32_t ids[5] = {27, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 32, 32};
    auto state = swap_state(0x2d0, false, ids, 1, dst, 0, true, 0x111, 0x222);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    const int presents = f.sink.present_calls;
    f.sink.allow_events = false;
    check(call_method(f, req, r) && r.ret == kIOReturnUnsupported &&
              f.sink.present_calls == presents,
          "evented swap is not presented when the sink cannot process events");
    f.sink.allow_events = true;
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess &&
              f.sink.last_waits == 1 && f.sink.last_signals == 1 &&
              f.sink.present_calls == presents + 1,
          "evented swap reaches the sink and presents after its events");
  }

  // Invalid layouts and missing backing fail explicitly.
  {
    const uint32_t ids[5] = {28, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 32, 32};
    auto state = swap_state(0x2d0, false, ids, 1, dst, 0);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    desktop->pic.bytes_per_row = 4;
    const int presents = f.sink.present_calls;
    check(call_method(f, req, r) && r.ret == kIOReturnUnsupported &&
              f.sink.present_calls == presents,
          "invalid desktop picture layout is refused rather than reported shown");
    desktop->pic.bytes_per_row = 32 * 4;

    desktop->fail = true;
    check(call_method(f, req, r) && r.ret == kIOReturnUnsupported,
          "unresolvable IOSurface id is refused when no source holds it");
    desktop->fail = false;

    f.sink.allow_present = false;
    check(call_method(f, req, r) && r.ret == kIOReturnUnsupported,
          "sink refusing present makes SwapEnd fail explicitly");
    f.sink.allow_present = true;
  }
  {
    const uint32_t ids[5] = {189, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 32, 32};
    const auto req = method_wire(kSelSwapEnd, {},
        swap_state(0x6e0, false, ids, 0x80000007, dst, 0), 0, 0);
    const auto packed = desktop->pic;
    desktop->pic.plane_count = 2;
    check(call_method(f, req, r) && r.ret == kIOReturnUnsupported,
          "planar BGRA is not a supported display texture");
    check(call_method(f, method_wire(kSelSwapWait, {189, 0, 1}, {}, 0, 0), r) &&
              r.ret == kIOReturnTimeout,
          "a refused swap has no successful wait");
    desktop->pic.pixel_format = 0x62336138;
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess && f.sink.last_swap == 189,
          "macOS two-plane b3a8 scanout reaches the display sink");
    check(call_method(f, method_wire(kSelSwapWait, {189, 0, 0}, {}, 0, 0), r) &&
              r.ret == kIOReturnSuccess && r.scalars.empty(),
          "SwapWait acknowledges a completed synchronous swap");
    check(call_method(f, method_wire(kSelSwapWait, {253, 0, 0}, {}, 0, 0), r) &&
              r.ret == kIOReturnNotReady,
          "reusing a history slot does not complete a future swap");
    check(call_method(f, method_wire(kSelSwapWait, {189, 0}, {}, 0, 0), r) &&
              r.ret == kIOReturnBadArgument,
          "SwapWait requires all three input scalars");
    desktop->pic.plane_count = 0;
    check(call_method(f, req, r) && r.ret == kIOReturnUnsupported,
          "b3a8 cannot fall back to a packed pixel view");
    desktop->pic = packed;
  }
  // Malformed SwapEnd and null sink/source.
  {
    std::vector<uint8_t> short_state(0xab, 0);
    check(call_method(f, method_wire(kSelSwapEnd, {}, short_state, 0, 0), r) &&
              r.ret == kIOReturnBadArgument,
          "SwapEnd shorter than 0xac is BadArgument");
    const uint32_t ids[5] = {29, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 32, 32};
    auto state = swap_state(0x2d0, false, ids, 1, dst, 0);
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    MobileSink* no_sink = nullptr;
    MobileSurfaceSource* no_source = nullptr;
    ScopedGuestMemoryProvider scope(f.guest);
    MobileCall call;
    call.id = 2865;
    call.data = req.data();
    call.data_size = req.size();
    MobileReply nr;
    check(f.display.handle(call, mem(f.guest), mapper(f.guest), no_sink, no_source, nr) &&
              nr.ret == kIOReturnUnsupported && nr.inband.empty() && nr.scalars.empty(),
          "SwapEnd without a real sink/surface source fails explicitly (null is safe)");
    MobileReply pr;
    check(f.display.handle(call, mem(f.guest), mapper(f.guest), no_sink, &f.source, pr) &&
              pr.ret == kIOReturnUnsupported,
          "SwapEnd without sink is refused with a source present");
  }

  // OOL input on SwapEnd is read through the provider as inband.
  {
    const uint32_t ids[5] = {30, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 32, 32};
    auto state = swap_state(0x2d0, false, ids, 1, dst, 0);
    const size_t off = TestGuest::kPage - 16;
    std::memcpy(f.guest.priv.data() + off, state.data(), state.size());
    const uint64_t addr = TestGuest::kPrivate + off;
    const int presents = f.sink.present_calls;
    check(call_method(f, method_wire(kSelSwapEnd, {}, {}, 0, 0, addr, state.size()), r) &&
              r.ret == kIOReturnSuccess && f.sink.present_calls == presents + 1 &&
              f.sink.last_swap == 30,
          "SwapEnd OOM inband crosses a page boundary and presents");
  }
  (void)first_swap;
}

void test_frame_info_queue_exchange(Fixture& f) {
  // Configure queue through 2863 type 3 and verify it is a real HostOwnedSharedBuffer
  // mapped into the guest.
  {
    uint32_t type = kFrameInfoType;
    MobileReply r;
    check(call_raw(f, 2863, reinterpret_cast<const uint8_t*>(&type), 4, r) &&
              r.ret == kIOReturnSuccess && r.map_result && r.map_address != 0 &&
              r.map_size == kFrameInfoQueueBytes,
          "2863 type 3 maps the frame-info IODataQueueMemory");
    const uint64_t addr = r.map_address;
    std::array<uint8_t, 16> hdr{};
    VmError e{};
    check(f.guest.copy_in(hdr.data(), addr, 16, e) == VmStatus::ok,
          "mapped frame-info queue is readable through the Guest provider");
    check(at32(std::vector<uint8_t>(hdr.begin(), hdr.end()), 0) == kFrameInfoQueueSize &&
              at32(std::vector<uint8_t>(hdr.begin(), hdr.end()), 4) == 0 &&
              at32(std::vector<uint8_t>(hdr.begin(), hdr.end()), 8) == 0,
          "frame-info queue header is size/head/tail = 0x3fe4/0/0");
    // Repeat map returns the same guest VA.
    MobileReply r2;
    check(call_raw(f, 2863, reinterpret_cast<const uint8_t*>(&type), 4, r2) &&
              r2.map_address == addr && r2.map_size == kFrameInfoQueueBytes,
          "repeated 2863 type 3 returns the same guest queue mapping");
    // Map a non-queue memory type is not guessed.
    uint32_t other = 100;
    MobileReply r3;
    check(call_raw(f, 2863, reinterpret_cast<const uint8_t*>(&other), 4, r3) &&
              r3.ret == kIOReturnUnsupported,
          "2863 unknown memory type is Unsupported");
    // Missing mapper fails explicitly.
    MobileCall mc;
    mc.id = 2863;
    mc.data = reinterpret_cast<const uint8_t*>(&type);
    mc.data_size = 4;
    MobileReply r4;
    // A fresh display is used to avoid the already-mapped short path.
    MobileDisplay fresh(f.cfg);
    check(fresh.handle(mc, mem(f.guest), nullptr, &f.sink, &f.source, r4) &&
              r4.ret == kIOReturnUnsupported,
          "2863 type 3 without a GuestHostSharedMappingProvider is refused");

    uint32_t port = 0x1234;
    check(call_raw(f, 2867, reinterpret_cast<const uint8_t*>(&type), 4, r, 1, &port) &&
              r.ret == kIOReturnSuccess,
          "frame-info notification port 0x1234 attached");
    check(call_method(f, method_wire(kSelFrameInfoWanted, {kFrameInfoType, 3}, {}, 0, 0), r) &&
              r.ret == kIOReturnSuccess,
          "frame-info mask 3 selected");
    check(call_method(f, method_wire(kSelFrameInfoEnable, {1, 0, kFrameInfoType, 0}, {}, 0, 0), r) &&
              r.ret == kIOReturnSuccess,
          "frame-info enabled for type 3");

    // Surface 7 already exists; present a swap with requested timestamp 7.
    const uint32_t ids[5] = {31, 7, 0, 0, 0};
    const int32_t dst[4] = {0, 0, 32, 32};
    f.sink.ticks = 100;
    auto state = swap_state(0x2d0, false, ids, 1, dst, 7);
    const int notifies = f.sink.notify_calls;
    const auto req = method_wire(kSelSwapEnd, {}, state, 0, 0);
    check(call_method(f, req, r) && r.ret == kIOReturnSuccess,
          "SwapEnd succeeds with frame-info queue active");
    check(f.sink.notify_calls == notifies + 1 &&
              f.sink.notify_ports[f.sink.notify_calls - 1] == 0x1234,
          "queue empty->nonempty wakes the attached guest notification port");
    std::vector<uint8_t> entry(48, 0);
    check(f.guest.copy_in(entry.data(), addr + 12, 48, e) == VmStatus::ok,
          "guest reads the queue entry through the provider");
    check(at32(entry, 0) == 32 && at64(entry, 4) == 3 && at64(entry, 12) == 31 &&
              at64(entry, 20) == 100 && at64(entry, 28) == 7,
          "queue entry carries mask/swap/presentation/requested values");
    // 27.3 shifted swap has no requested presentation (delta != 0).
    const uint32_t shifted_ids[5] = {32, 7, 0, 0, 0};
    auto shifted = swap_state(0x830, true, shifted_ids, 1, dst, 0);
    set64(shifted, 0, 999);
    const int notifies2 = f.sink.notify_calls;
    f.sink.ticks = 220;
    check(call_method(f, method_wire(kSelSwapEnd, {}, shifted, 0, 0), r) &&
              r.ret == kIOReturnSuccess,
          "shifted 27.3 swap with frame info active succeeds");
    std::vector<uint8_t> entry2(48, 0);
    check(f.guest.copy_in(entry2.data(), addr + 12 + 0, 48, e) == VmStatus::ok,
          "guest reads queue after second swap");
    // Read from the tail offset stored in the queue header.
    std::array<uint8_t, 16> hdr2{};
    check(f.guest.copy_in(hdr2.data(), addr, 16, e) == VmStatus::ok,
          "queue header readable after second swap");
    const uint32_t tail2 = static_cast<uint32_t>(hdr2[8]) |
                           (static_cast<uint32_t>(hdr2[9]) << 8) |
                           (static_cast<uint32_t>(hdr2[10]) << 16) |
                           (static_cast<uint32_t>(hdr2[11]) << 24);
    check(tail2 > 0 && f.sink.notify_calls == notifies2,
          "nonempty queue does not re-notify on the next entry");
  }
}

void test_swap_event_lifetime() {
  Fixture f;
  f.source.add(7, 32, 32);
  auto* cursor = f.source.add(9, 4, 4);
  MobileReply r;
  auto& sink = f.sink;
  auto end = [&](uint32_t id, uint32_t mask, uint32_t front, uint32_t pointer,
                 uint32_t wait, uint32_t signal, int32_t expected) {
    sink.order.clear();
    const uint32_t ids[5] = {id, front, pointer, 0, 0};
    const int32_t dst[4] = {0, 0, 4, 4};
    auto state = swap_state(0x2d0, false, ids, mask, dst, 0, true, wait, signal);
    return call_method(f, method_wire(kSelSwapEnd, {}, state, 0, 0), r) && r.ret == expected;
  };
  check(end(1, 2, 0, 9, 41, 42, kIOReturnSuccess) && sink.order == "WCS" &&
            cursor->holds == 0 && sink.released.size() == 1 &&
            sink.released[0].port == 42 && sink.released[0].value == 22,
        "cursor-only swap waits before reading pixels and releases once without present");
  sink.allow_events = false;
  check(end(2, 2, 0, 9, 41, 43, kIOReturnUnsupported) && sink.order == "W",
        "failed wait suppresses cursor publication and release");
  check(call_method(f, method_wire(kSelSwapWait, {2, 0x80000000, 0}, {}, 0, 0), r) &&
            r.ret == kIOReturnNotReady, "failed wait leaves swap incomplete");
  sink.allow_events = true;
  sink.allow_cursor = false;
  check(end(8, 2, 0, 9, 41, 48, kIOReturnUnsupported) && sink.order == "WC" &&
            cursor->holds == 0, "failed cursor update drops its release and unpins the image");
  sink.allow_cursor = true;
  sink.allow_present = false;
  check(end(3, 1, 7, 0, 41, 44, kIOReturnUnsupported) && sink.order == "WP",
        "failed present does not release");
  sink.allow_present = true;
  check(end(4, 1, 7, 0, 0, 0, kIOReturnSuccess) && sink.order == "P" &&
            sink.released.size() == 1, "eventless frame cannot inherit failed releases");
  check(end(5, 2, 0, 0, 0, 45, kIOReturnSuccess) && sink.order == "CS",
        "cursor hide releases even without waits");
  check(end(6, 0, 0, 0, 0, 46, kIOReturnSuccess) && sink.order == "S",
        "preserving the current front still releases");
  check(end(7, 3, 7, 9, 41, 47, kIOReturnSuccess) && sink.order == "WCPS" &&
            sink.released.size() == 4, "mixed swap releases only after present");
  f.display.reset(&f.source, &sink);
}

void test_delayed_swap_wait() {
  Fixture f;
  f.source.add(7, 32, 32);
  f.source.add(9, 4, 4);
  MobileReply r;
  auto end = [&](uint32_t id, bool cursor) {
    const uint32_t ids[5] = {id, cursor ? 0u : 7u, cursor ? 9u : 0u, 0, 0};
    const int32_t dst[4] = {0, 0, 4, 4};
    auto state = swap_state(0x2d0, false, ids, cursor ? 2 : 1, dst, 0);
    return call_method(f, method_wire(kSelSwapEnd, {}, state, 0, 0), r) && r.ret == kIOReturnSuccess;
  };
  auto wait = [&](uint32_t id, int32_t expected) {
    return call_method(f, method_wire(kSelSwapWait, {id, 0x80000000, 0}, {}, 0, 0), r) &&
           r.ret == expected;
  };
  for (uint32_t id = 1; id <= 130; ++id) {
    check(call_method(f, method_wire(kSelSwapBegin, {}, {}, 0, 1), r) &&
              r.ret == kIOReturnSuccess && r.scalars[0] == id, "allocate shared swap sequence");
    if (id != 2) check(end(id, id != 1), "submit desktop and intervening cursor updates");
  }
  check(wait(1, kIOReturnSuccess) && wait(129, kIOReturnSuccess),
        "cursor traffic cannot evict an older desktop completion");
  check(wait(0, kIOReturnNotReady) && wait(2, kIOReturnNotReady) && wait(131, kIOReturnNotReady),
        "zero, outstanding and future swaps remain incomplete");
  check(end(2, false) && wait(1, kIOReturnSuccess) && wait(2, kIOReturnSuccess) &&
            wait(130, kIOReturnSuccess), "out-of-order completion joins both successful runs");
  f.display.reset(&f.source, &f.sink);
  check(wait(1, kIOReturnNotReady), "reset forgets old completions");
}

void test_reset(Fixture& f) {
  // reset releases the pinned front surface and clears the queue owner.
  f.source.add(7, 32, 32);
  MobileReply r;
  // A fresh display with its own source/sink.
  Fixture nf;
  auto* s = nf.source.add(7, 32, 32);
  const uint32_t ids[5] = {40, 7, 0, 0, 0};
  const int32_t dst[4] = {0, 0, 32, 32};
  auto state = swap_state(0x2d0, false, ids, 1, dst, 0);
  check(call_method(nf, method_wire(kSelSwapEnd, {}, state, 0, 0), r) &&
            r.ret == kIOReturnSuccess && s->holds == 1,
        "fresh display pins its presented front");
  nf.display.reset(&nf.source, &nf.sink);
  check(s->holds == 0 && nf.source.releases == 1,
        "reset releases the pinned front reference");
  check(call_method(nf, method_wire(kSelGetDisplaySize, {}, {}, 0, 2), r) &&
            r.ret == kIOReturnSuccess,
        "geometry still works after reset");
}

}  // namespace

int main() {
  // Host memfd capability probe: the frame-info exchange needs a real
  // HostOwnedSharedBuffer; report the registered skip code if this host lacks it.
  {
    VmError error{};
    std::unique_ptr<HostOwnedSharedBuffer> probe;
    const auto s = HostOwnedSharedBuffer::create(HostOwnedSharedBuffer::kAlignment, probe, error);
    if (s == VmStatus::host_error &&
        (error.host_errno == ENOTSUP || error.host_errno == ENOSYS || error.host_errno == EINVAL)) {
      std::printf("UNSUPPORTED: host cannot create a verified sealed host-shared buffer\n");
      return 77;
    }
    if (s != VmStatus::ok) {
      std::printf("FAIL: host-shared backing probe status %d\n", static_cast<int>(s));
      return 1;
    }
  }

  Fixture f;
  test_cursor_publication();
  test_geometry_and_bounds(f);
  test_unverified_selectors_and_notifications(f);
  test_events_power_matrix_and_frames(f);
  test_swaps_and_display(f);
  test_frame_info_queue_exchange(f);
  test_swap_event_lifetime();
  test_delayed_swap_wait();
  test_reset(f);

  if (g_failures) {
    std::printf("mobile_display_test: %d/%d checks failed\n", g_failures, g_checks);
    return 1;
  }
  std::printf("PASS mobile_display_test: %d checks passed\n", g_checks);
  return 0;
}
