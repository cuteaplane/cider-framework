// SPDX-License-Identifier: GPL-3.0-or-later
//
// Narrow MIG pre-dispatch adapter for the Intel IOFramebuffer / AppleGPUWrangler
// prototype (M1).  `kernel/mig.cpp`'s 2800..2899 block calls
// `cider_display_mig_serve` before `iokit::serve`; this file decides whether the
// request is a validated Intel display external method and, if so, serves it with
// the portable byte tables in intel_display.cpp.  Everything else returns false so
// `iokit::serve` runs once, unchanged, with the original request/reply/rights.
//
// Verification of identity uses only the *original* iokit::serve sub-calls
// (2817 -> service port, 2800 class, 2801 conforms, 2871 registry id), never a
// recursion into mig::serve.  Every temporary send right is released on every
// return path.

#include "display_kernel_adapter.h"
#include "upstream/memory/device_guest_access.h"

#ifdef CIDER_TRANSLATED_DISPLAY
#include "api/host_shared_buffer.h"
#include "upstream/machine/platform_clock.h"
#include "device_shared_buffer.h"
#include "display_trace.h"
#include "hid/hid_event_service.h"
#include "mobile_display.h"
#include "translated_surface.h"
#include <cerrno>
#include <deque>
#include <span>
#include <string_view>
#include <unistd.h>
#include "identity.h"
#endif
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

#include <pthread.h>
#include <sys/mman.h>

#include "commpage.h"
#include "hostlink.h"
#include "intel_display.h"
#include "iokit.h"
#include "ipc.h"
#include "iosurface.h"
#include "gpu.h"
#include "mig.h"
#include "scanout_detector.h"
#include "vm.h"

#ifdef CIDER_TRANSLATED_DISPLAY
namespace cider::devices::display {
std::uint64_t guest_clock_frequency() noexcept {
  const auto* provider = upstream::platform_clock::current();
  return provider ? provider->guest.frequency_hz : idroid::commpage::kFrequency;
}
}  // namespace cider::devices::display
#endif

namespace dd = cider::devices::display;
namespace dm = cider::upstream::device_memory;
using idroid::mig::Kobj;
using idroid::mig::ReplySpec;
using idroid::mig::Request;

namespace {

std::mutex g_mu;
// Protects VRAM lifetime between hostlink's scanout_lock/unlock (shared_lock)
// and cider_display_mig_shutdown (unique_lock before dd::fb_release). Never
// acquired by cider_display_mig_serve(), so 60 FPS scanout readers can never
// starve IOKit MIG calls.
std::shared_mutex g_scanout_mu;
dd::FbState g_fb;
dd::GpuWranglerState g_wr;
bool g_inited = false;
bool g_scanout_set = false;
#ifdef CIDER_TRANSLATED_DISPLAY
dd::DeviceSharedFramebuffer g_tfb;
dd::mobile::MobileDisplay g_mobile;
const bool g_trace_mobile = std::getenv("UNROSETTA2_TRACE_DISPLAY") != nullptr;
bool g_fb_translated = false;
std::unique_ptr<dd::mobile::TranslatedSurfaceStore> g_surface_store;
#endif

// Pacer that tells the panel link the frame buffer changed. The guest writes
// pixels straight into the managed VRAM with no notification, so a host thread
// samples the frame buffer for changes and notifies hostlink only when pixels
// actually differ. Static/idle periods back off progressively (60 -> 30 -> 15
// -> 10 -> 5 Hz with low-bandwidth sparse sampling plus periodic full-scan
// fallback) so idle desktops avoid 60 Hz full-frame scans and kSurfaceLock RPC.
std::mutex g_watch_mu;
std::condition_variable g_watch_cv;
bool g_watch_run = false;
pthread_t g_watch_thread{};
bool g_watch_started = false;

bool scanout_lock(idroid::hostlink::Picture* p);
void scanout_unlock();

void ensure_hostlink_scanout() {
  if (g_scanout_set) return;
  idroid::hostlink::set_scanout(scanout_lock, scanout_unlock);
  g_scanout_set = true;
  idroid::hostlink::start();
}

#ifdef CIDER_TRANSLATED_DISPLAY
// True only when the GPU host offers its surface RAM and the current translated
// guest can map real HostOwnedSharedBuffer aliases for it. Without both, the
// standalone translated store stays the surface owner.
bool translated_surface_backed() {
  if (!dm::translated()) return false;
  auto* provider = cider::api::current_guest_memory_provider();
  if (!provider || !cider::api::guest_host_shared_mapping_provider(provider)) return false;
  int fd = -1;
  uint64_t size = 0;
  return idroid::gpu::surface_ram(&fd, &size);
}

dd::mobile::MobilePicture g_mobile_picture;
bool g_mobile_active = false;
uint32_t g_mobile_surface = 0;
bool g_mobile_on_host = false;

// Actual hostlink-backed presenter for translated IOMobileFramebufferShim
// swaps. The held MobilePicture is the source's host-owned pixel view; never a
// guest VA. Hostlink reads it under g_scanout_mu, and the source keeps it
// pinned until MobileDisplay replaces/clears the front.
class HostLinkMobileSink final : public dd::mobile::MobileSink {
 public:
  // g_mu serializes the synchronous IOMobileFramebufferShim method through
  // present(). Stamp its arrival after connection lookup, before decoding
  // the state or waiting on GPU events. Only a validated picture reaching
  // the GPU RPC below produces a record. Cursor-only swaps do not qualify.
  void begin_call(const Request& rq) {
    timing_ = {};
    if (rq.id != 2865 || !rq.data || rq.data_size < sizeof(uint32_t)) return;
    uint32_t selector;
    std::memcpy(&selector, rq.data, sizeof selector);
    if (selector == dd::mobile::kSelSwapEnd) {
      timing_.entry_ns = dd::trace::now_ns();
      timing_.entry_cpu_ns = dd::trace::now_ns(CLOCK_THREAD_CPUTIME_ID);
      if (dd::trace::engine_counters) dd::trace::engine_counters(timing_.engine);
    }
  }

  struct PendingSignal {
    uint64_t name = 0;
    uint64_t value = 0;
  };

  bool power(bool on) override {
    if (!on) {
      {
        std::unique_lock<std::shared_mutex> lk(g_scanout_mu);
        g_mobile_picture = {};
        g_mobile_active = false;
        g_mobile_surface = 0;
        signals_.clear();
      }
      hide_host();
    }
    if (!on)
      idroid::hostlink::cursor_pos(0, 0, 0, 0, panel_width(), panel_height(), false);
    idroid::hostlink::power(on);
    return true;
  }

  bool blank() override {
    {
      std::unique_lock<std::shared_mutex> lk(g_scanout_mu);
      g_mobile_picture = {};
      g_mobile_active = false;
      g_mobile_surface = 0;
      signals_.clear();
    }
    hide_host();
    idroid::hostlink::cursor_pos(0, 0, 0, 0, panel_width(), panel_height(), false);
    idroid::hostlink::changed();
    return true;
  }

  void color_matrix(const float m[9]) override { idroid::hostlink::color_matrix(m); }

  bool process_events(const dd::mobile::MobileSwap& swap) override {
    signals_.clear();
    for (const auto& wait : swap.waits) {
      const uint64_t name = event_name(wait.port);
      if (!name) continue;
      const uint64_t start = timing_.entry_ns ? dd::trace::now_ns() : 0;
      if (!idroid::gpu::event_wait(name, wait.value, 1000)) {
        signals_.clear();
        return false;
      }
      if (start) {
        const uint64_t end = dd::trace::now_ns();
        if (end >= start) {
          timing_.wait_ns += end - start;
          ++timing_.waits;
        }
      }
    }
    for (const auto& signal : swap.signals) {
      const uint64_t name = event_name(signal.port);
      if (name) signals_.push_back({name, signal.value});
    }
    return true;
  }

  bool present(const dd::mobile::MobileSwap& swap, uint32_t surface,
               const dd::mobile::MobilePicture& picture) override {
    if (!picture.pixels || !picture.width || !picture.height || !picture.bytes_per_row)
      return false;
    // Real Metal surfaces have a host texture and can be shown from it directly;
    // CPU-only surfaces keep the hostlink pixel path. Never report presented
    // unless one of the two actually accepted the picture.
    bool on_host = false;
    if (idroid::gpu::has_host() && translated_surface_backed()) {
      const uint64_t period_ns = idroid::hostlink::g_refresh_hz > 0
                                     ? 1000000000ull / idroid::hostlink::g_refresh_hz
                                     : 0;
      bool copied = false;
      // Keep since_ns zero. A nonzero value changes GPU placement and
      // frame hints. Join the receiver's ledger offline by swap, surface
      // and containment in this synchronous RPC instead.
      const int peers = timing_.entry_ns && dd::trace::runnable_peers
                            ? dd::trace::runnable_peers() : -1;
      const uint64_t cpu = timing_.entry_ns ? dd::trace::now_ns(CLOCK_THREAD_CPUTIME_ID) : 0;
      const uint64_t call = timing_.entry_ns ? dd::trace::now_ns() : 0;
      on_host = idroid::gpu::present_surface(surface, &copied, 0, period_ns, swap.id, 0);
      if (call) {
        const uint64_t returned = dd::trace::now_ns();
        const uint64_t cpu_end = dd::trace::now_ns(CLOCK_THREAD_CPUTIME_ID);
        const long long cpu_ns = cpu && cpu_end >= cpu ? static_cast<long long>(cpu_end - cpu) : -1;
        // All desktop processes write to the same log. Keep this record in
        // one write, including the optional per-executor cumulative samples.
        const int saved_errno = errno;
        char line[768];
        const auto& t = timing_.engine;
        const int n = std::snprintf(line, sizeof(line),
                     "frame-swap: swap_id=%u surface=%u host=%d waits=%u wait_ns=%llu "
                     "entry_ns=%llu call_ns=%llu return_ns=%llu peers=%d rpc_cpu_ns=%lld "
                     "raw_waits=%zu raw_signals=%zu copied=%d lane_pid=%d lane_tid=%d "
                     "entry_cpu_ns=%llu return_cpu_ns=%llu engine_ns=%lld engine_cpu_ns=%lld "
                     "compile_ns=%lld runs=%lld\n",
                     swap.id, surface, on_host, timing_.waits, static_cast<unsigned long long>(timing_.wait_ns),
                     static_cast<unsigned long long>(timing_.entry_ns), static_cast<unsigned long long>(call),
                     static_cast<unsigned long long>(returned), peers, cpu_ns,
                     swap.waits.size(), swap.signals.size(), copied, getpid(), gettid(),
                     static_cast<unsigned long long>(timing_.entry_cpu_ns),
                     static_cast<unsigned long long>(cpu_end),
                     static_cast<long long>(t[0]), static_cast<long long>(t[1]),
                     static_cast<long long>(t[2]), static_cast<long long>(t[3]));
        if (n > 0 && static_cast<size_t>(n) < sizeof(line)) {
          while (write(STDERR_FILENO, line, static_cast<size_t>(n)) < 0 && errno == EINTR) {}
        }
        errno = saved_errno;
      }
    }
    if (g_trace_mobile)
      std::fprintf(stderr, "mobile present: swap=%u surface=%u %ux%u format=%#x host=%d\n",
                   swap.id, surface, picture.width, picture.height, picture.pixel_format, on_host);
    // Hostlink understands packed BGRX and RGBA16F only. A planar XR10
    // texture must reach the GPU intact, never as packed 8-bit pixels.
    if (picture.plane_count && !on_host) return false;
    {
      std::unique_lock<std::shared_mutex> lk(g_scanout_mu);
      g_mobile_active = !picture.plane_count;
      g_mobile_picture = g_mobile_active ? picture : dd::mobile::MobilePicture{};
      g_mobile_surface = g_mobile_active ? surface : 0;
    }
    if (on_host) {
      g_mobile_on_host = true;
    } else {
      ensure_hostlink_scanout();
      hide_host();
      idroid::hostlink::changed();
    }
    for (const auto& signal : signals_)
      idroid::gpu::event_signal(signal.name, signal.value);
    signals_.clear();
    return true;
  }

  bool cursor(const dd::mobile::MobileSwap& swap, uint32_t surface, const dd::mobile::MobileRect& dst,
              const dd::mobile::MobilePicture* picture) override {
    (void)swap;
    if (!picture || !surface) {
      idroid::hostlink::cursor_pos(0, 0, 0, 0, panel_width(), panel_height(), false);
      return true;
    }
    if (dst.width <= 0 || dst.height <= 0 || picture->plane_count) return false;
    // Keep the CPU view current when the GPU host drew this surface in place.
    if (translated_surface_backed()) idroid::iosurface::cpu_reads(surface);
    const uint64_t row_bytes = static_cast<uint64_t>(picture->width) * 4;
    if (!picture->pixels || !picture->width || !picture->height || picture->width > 1024 ||
        picture->height > 1024 || picture->pixel_format == 0x52476841u ||
        picture->bytes_per_row < row_bytes || picture->offset > picture->pixel_bytes ||
        picture->pixel_bytes - picture->offset < row_bytes * picture->height)
      return false;
    const size_t bytes = static_cast<size_t>(row_bytes) * picture->height;
    cursor_rgba_.resize(bytes);
    const uint8_t* src = picture->pixels + picture->offset;
    const bool bgra = picture->pixel_format != 0x52474241u;
    for (uint32_t y = 0; y < picture->height; ++y) {
      const uint8_t* in = src + static_cast<uint64_t>(y) * picture->bytes_per_row;
      uint8_t* out = cursor_rgba_.data() + static_cast<size_t>(y) * row_bytes;
      if (bgra) {
        for (uint32_t x = 0; x < picture->width; ++x) {
          out[x * 4 + 0] = in[x * 4 + 2];
          out[x * 4 + 1] = in[x * 4 + 1];
          out[x * 4 + 2] = in[x * 4 + 0];
          out[x * 4 + 3] = in[x * 4 + 3];
        }
      } else {
        std::memcpy(out, in, static_cast<size_t>(row_bytes));
      }
    }
    idroid::hostlink::cursor_image(picture->width, picture->height, cursor_rgba_.data());
    idroid::hostlink::cursor_pos(dst.x, dst.y, static_cast<uint32_t>(dst.width),
                                 static_cast<uint32_t>(dst.height), panel_width(), panel_height(), true);
    return true;
  }

  void notify_port(uint32_t port) override {
    if (!port) return;
    uint32_t msg[6] = {20 /*MAKE_SEND*/, 24, port, 0, 0, 0};
    idroid::ipc::kernel_send(port, 20, reinterpret_cast<const uint8_t*>(msg), sizeof msg);
  }

  uint64_t now_ticks() const override {
    namespace clock = cider::upstream::platform_clock;
    const auto* provider = clock::current();
    return provider ? clock::guest_ticks(*provider) : idroid::commpage::absolute_time();
  }

  // Caller holds g_scanout_mu exclusively and g_mu (service/shutdown).
  void clear_locked() {
    hide_host();
    g_mobile_picture = {};
    g_mobile_active = false;
    g_mobile_surface = 0;
    signals_.clear();
  }

 private:
  void hide_host() {
    if (!g_mobile_on_host) return;
    if (idroid::gpu::has_host()) (void)idroid::gpu::present_surface(0);
    g_mobile_on_host = false;
  }
  static uint32_t panel_width() {
    const auto& panel = idroid::identity::get();
    return idroid::iokit::g_panel_width ? idroid::iokit::g_panel_width : panel.panel_width;
  }
  static uint32_t panel_height() {
    const auto& panel = idroid::identity::get();
    return idroid::iokit::g_panel_height ? idroid::iokit::g_panel_height : panel.panel_height;
  }
  static uint64_t event_name(uint32_t port) {
    uint64_t data = 0;
    if (!port || idroid::ipc::kobject_of(port, &data) != Kobj::kIoConnect ||
        !(data & idroid::gpu::kEventPortTag))
      return 0;
    return data & ~idroid::gpu::kEventPortTag;
  }
  std::vector<uint8_t> cursor_rgba_;
  std::vector<PendingSignal> signals_;
  struct {
    uint64_t entry_ns = 0, wait_ns = 0;
    uint64_t entry_cpu_ns = 0;
    std::array<int64_t, 4> engine{-1, -1, -1, -1};
    unsigned waits = 0;
  } timing_;
};

HostLinkMobileSink g_mobile_sink;
#endif

void* scanout_watch(void*) {
  dd::ScanoutDetector detector;
  using Clock = std::chrono::steady_clock;
  Clock::time_point next_vbl = Clock::now();
  Clock::time_point next_scan = Clock::now();
  for (;;) {
    const uint64_t hz = idroid::hostlink::g_refresh_hz > 0
                            ? static_cast<uint64_t>(idroid::hostlink::g_refresh_hz)
                            : static_cast<uint64_t>(dd::kIntelDisplayRefreshHz);
    const uint64_t vbl_delta = idroid::commpage::kFrequency / hz;
    const auto vbl_period = std::chrono::nanoseconds(1000000000ull / hz);
    // Wake on the next VBL or scan deadline. VBL timestamps advance at the target
    // refresh rate even while the VRAM scan backs off to 5 Hz when the desktop is
    // static; scans are then aligned to the VBL grid so a 3K hash never delays a
    // timestamp or drops the active 60 Hz cadence by its own scan time.
    const auto wake = next_scan < next_vbl ? next_scan : next_vbl;
    {
      std::unique_lock<std::mutex> lk(g_watch_mu);
      if (g_watch_cv.wait_until(lk, wake, [] { return !g_watch_run; })) break;
    }
    const auto now = Clock::now();
    if (now >= next_vbl) {
      // 更新 StdFBShmem_t::vblTime (+64) 与 vblDelta (+72)。
      {
        std::shared_lock<std::shared_mutex> lk(g_scanout_mu);
        if (g_fb.cursor_view && g_fb.cursor_bytes >= dd::kFbCursorVblDeltaOffset + 8) {
          auto* header = g_fb.cursor_view;
          const uint64_t now_abs = idroid::commpage::absolute_time();
          std::memcpy(header + dd::kFbCursorVblTimeOffset, &now_abs, sizeof(now_abs));
          std::memcpy(header + dd::kFbCursorVblDeltaOffset, &vbl_delta, sizeof(vbl_delta));
        }
      }
      next_vbl += vbl_period;
      if (next_vbl <= now) next_vbl = now + vbl_period;
    }
    if (now < next_scan) continue;
    // 一旦 DisplayPipe (IOSurface) 接管了 hostlink scanout，软件 VRAM watcher
    // 必须停止触发 hostlink::changed()，避免双源抢刷导致画面撕裂与重影。
    if (!idroid::hostlink::is_scanout(scanout_lock)) {
      detector.note_unavailable();
    } else {
      bool changed = false;
      {
        std::shared_lock<std::shared_mutex> lk(g_scanout_mu);
        dd::FbPicture pic;
        if (dd::fb_lock(g_fb, &pic)) {
          changed = detector.check(pic.pixels, pic.width, pic.height, pic.bytes_per_row).changed;
        } else {
          detector.note_unavailable();
        }
      }
      if (changed) idroid::hostlink::changed();
    }
    // Schedule the next scan on the VBL grid: ceil-like rounding to the nearest
    // refresh period preserves 60/30/15/10/5 Hz at 60 Hz and 120/240 Hz panels.
    const uint64_t period_ns = static_cast<uint64_t>(vbl_period.count());
    const uint64_t delay_ns = detector.next_delay_us() * 1000ull;
    uint64_t ticks = (delay_ns + period_ns / 2) / period_ns;
    if (ticks == 0) ticks = 1;
    next_scan = next_vbl + std::chrono::nanoseconds((ticks - 1) * period_ns);
  }
  return nullptr;
}

void start_scanout_watch() {
  std::lock_guard<std::mutex> lk(g_watch_mu);
  if (g_watch_started) return;
  g_watch_run = true;
  if (pthread_create(&g_watch_thread, nullptr, scanout_watch, nullptr) != 0) {
    g_watch_run = false;
    return;
  }
  pthread_setname_np(g_watch_thread, "scanout-watch");
  g_watch_started = true;
}

void stop_scanout_watch() {
  {
    std::lock_guard<std::mutex> lk(g_watch_mu);
    if (!g_watch_started) return;
    g_watch_run = false;
  }
  g_watch_cv.notify_all();
  pthread_join(g_watch_thread, nullptr);
  std::lock_guard<std::mutex> lk(g_watch_mu);
  g_watch_started = false;
}

// ---------------------------------------------------------------------------
// Managed guest-VM allocator for FbMemory (the production half of the seam).
// ---------------------------------------------------------------------------
int32_t fb_vm_alloc(void*, uint64_t bytes, uint64_t* addr) {
  if (!addr || bytes == 0) return dd::kIOReturnBadArgument;
  uint64_t a = 0;
  if (idroid::vm::map_anon(&a, bytes, 0, 1 /*ANYWHERE*/, PROT_READ | PROT_WRITE) != 0 || !a)
    return dd::kIOReturnNoMemory;
  *addr = a;
  return dd::kIOReturnSuccess;
}

void fb_vm_free(void*, uint64_t addr, uint64_t bytes) {
  if (addr) idroid::vm::deallocate(addr, bytes);
}

#ifdef CIDER_TRANSLATED_DISPLAY
int32_t tfb_alloc(void* ctx, uint64_t bytes, uint64_t* addr) {
  auto* shared = static_cast<dd::DeviceSharedFramebuffer*>(ctx);
  if (!shared) return dd::kIOReturnNoMemory;
  const auto status = shared->alloc(bytes, addr);
  if (status == cider::api::VmStatus::ok) return dd::kIOReturnSuccess;
  if (status == cider::api::VmStatus::invalid_argument)
    return dd::kIOReturnBadArgument;
  return dd::kIOReturnNoMemory;
}

void tfb_free(void* ctx, uint64_t addr, uint64_t bytes) {
  auto* shared = static_cast<dd::DeviceSharedFramebuffer*>(ctx);
  if (shared) (void)shared->release_at_safe_point(addr, bytes);
}

uint8_t* tfb_view(void* ctx, uint64_t addr, uint64_t bytes) {
  auto* shared = static_cast<dd::DeviceSharedFramebuffer*>(ctx);
  return shared ? shared->view(addr, bytes) : nullptr;
}

bool tfb_valid(void* ctx, uint64_t addr, uint64_t bytes) {
  auto* shared = static_cast<dd::DeviceSharedFramebuffer*>(ctx);
  return shared && shared->valid(addr, bytes);
}
#endif

void set_fb_memory_backing_locked(bool shared) {
#ifdef CIDER_TRANSLATED_DISPLAY
  if (shared) {
    g_fb.memory.ctx = &g_tfb;
    g_fb.memory.alloc = tfb_alloc;
    g_fb.memory.free = tfb_free;
    g_fb.memory.view = tfb_view;
    g_fb.memory.valid = tfb_valid;
    return;
  }
#else
  (void)shared;
#endif
  g_fb.memory.ctx = nullptr;
  g_fb.memory.alloc = fb_vm_alloc;
  g_fb.memory.free = fb_vm_free;
  g_fb.memory.view = nullptr;
  g_fb.memory.valid = nullptr;
}

void ensure_init_locked() {
  if (g_inited) return;
  set_fb_memory_backing_locked(false);
  g_wr.published = true;
  g_wr.card_flags = dd::kGpuWranglerFlagsIntegrated;
  g_wr.card_record_id = 0x100;
  g_wr.fb_count = 1;
  g_inited = true;
}

// ---------------------------------------------------------------------------
// Small helpers over the original iokit::serve sub-calls.
// ---------------------------------------------------------------------------
std::vector<uint8_t> cstr_payload(const char* s) {
  std::vector<uint8_t> b;
  uint32_t zero = 0, n = static_cast<uint32_t>(std::strlen(s) + 1);
  b.insert(b.end(), reinterpret_cast<uint8_t*>(&zero), reinterpret_cast<uint8_t*>(&zero) + 4);
  b.insert(b.end(), reinterpret_cast<uint8_t*>(&n), reinterpret_cast<uint8_t*>(&n) + 4);
  b.insert(b.end(), s, s + n);
  while (b.size() & 3) b.push_back(0);
  return b;
}

uint32_t rp_u32(const ReplySpec& o, size_t off = 0) {
  uint32_t v = 0;
  if (o.payload.size() >= off + 4) std::memcpy(&v, o.payload.data() + off, 4);
  return v;
}

uint64_t rp_u64(const ReplySpec& o, size_t off = 0) {
  uint64_t v = 0;
  if (o.payload.size() >= off + 8) std::memcpy(&v, o.payload.data() + off, 8);
  return v;
}

bool raw_query(uint32_t id, uint64_t kdata, Kobj kind, const std::vector<uint8_t>& payload,
               ReplySpec& out) {
  Request rq{};
  rq.id = id;
  rq.kobj_data = kdata;
  rq.data = payload.empty() ? nullptr : payload.data();
  rq.data_size = static_cast<uint32_t>(payload.size());
  return idroid::iokit::serve(kind, rq, out);
}

bool io_class(uint64_t node, std::string* cls) {
  ReplySpec o;
  if (!raw_query(2800, node, Kobj::kIoObject, {}, o)) return false;
  if (o.payload.size() < 8) return false;
  const uint32_t n = rp_u32(o, 4);
  if (n == 0 || o.payload.size() < 8u + n) return false;
  cls->assign(reinterpret_cast<const char*>(o.payload.data() + 8), n - 1);
  return true;
}

bool io_conforms(uint64_t node, const char* c) {
  ReplySpec o;
  if (!raw_query(2801, node, Kobj::kIoObject, cstr_payload(c), o)) return false;
  return rp_u32(o) != 0;
}

bool io_reg_id(uint64_t node, uint64_t* id) {
  ReplySpec o;
  if (!raw_query(2871, node, Kobj::kIoObject, {}, o)) return false;
  if (o.payload.size() < 8) return false;
  *id = rp_u64(o);
  return true;
}

bool io_parent(uint64_t node, uint64_t* parent) {
  ReplySpec it;
  if (!raw_query(2814, node, Kobj::kIoObject, cstr_payload("IOService"), it)) return false;
  if (it.ports.empty() || !it.ports[0]) return false;
  const uint32_t ipport = it.ports[0];
  uint64_t iidx = 0;
  if (idroid::ipc::kobject_of(ipport, &iidx) != Kobj::kIoIterator) {
    idroid::ipc::port_deallocate(ipport);
    return false;
  }
  bool ok = false;
  ReplySpec nx;
  if (raw_query(2802, iidx, Kobj::kIoIterator, {}, nx) && !nx.ports.empty()) {
    const uint32_t oport = nx.ports[0];
    uint64_t pnode = 0;
    if (oport && idroid::ipc::kobject_of(oport, &pnode) == Kobj::kIoObject && pnode != ~0ull) {
      *parent = pnode;
      ok = true;
    }
    if (oport) idroid::ipc::port_deallocate(oport);
  }
  idroid::ipc::port_deallocate(ipport);
  return ok;
}

// Connection classification cache and discovery throttling: avoid repeating
// 2800/2801 registry probes and 256-node scans on every hot-path external method.
enum class ConnKind : uint8_t {
  kUnknown = 0,
  kOther = 1,
  kFb = 2,
  kWr = 3,
  kMobile = 4,
  kHid = 5,
  kSurface = 6,
};

struct ConnCacheEntry {
  uint64_t index = ~0ull;
  uint64_t tag = 0;
  ConnKind kind = ConnKind::kUnknown;
};
constexpr size_t kConnCacheSize = 64;
ConnCacheEntry g_conn_cache[kConnCacheSize];
constexpr uint64_t kDiscoverRetryIntervalMs = 2000;
uint64_t g_last_fb_discover_ms = 0;
uint64_t g_last_accel_discover_ms = 0;

ConnCacheEntry* conn_cache_slot(uint64_t index) {
  return &g_conn_cache[(index ^ (index >> 6)) % kConnCacheSize];
}

uint64_t mono_ms() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

// A live connection's (generation << 32 | node) via the original 2817,
// releasing the service send right on every path.
bool conn_tag(uint64_t index, uint64_t* tag) {
  ReplySpec o;
  Request rq{};
  rq.id = 2817;
  rq.kobj_data = index;
  if (!idroid::iokit::serve(Kobj::kIoConnect, rq, o)) return false;
  if (o.ports.empty() || !o.ports[0]) return false;
  const uint32_t svc = o.ports[0];
  uint64_t nd = 0;
  const Kobj k = idroid::ipc::kobject_of(svc, &nd);
  idroid::ipc::port_deallocate(svc);
  if (k != Kobj::kIoObject || nd == ~0ull) return false;
  *tag = nd;
  return true;
}

// ---------------------------------------------------------------------------
// FbState setup: managed VRAM, hostlink scanout registration, registry ids.
// ---------------------------------------------------------------------------
bool scanout_lock(idroid::hostlink::Picture* p);
void scanout_unlock();

void record_ids(uint64_t fb_node) {
  uint64_t fid = 0;
  if (g_wr.fb_registry_id == 0 && io_reg_id(fb_node, &fid) && fid) g_wr.fb_registry_id = fid;
  if (g_wr.card_registry_id == 0) {
    uint64_t p = 0;
    if (io_parent(fb_node, &p)) {
      uint64_t pid = 0;
      if (io_reg_id(p, &pid) && pid) g_wr.card_registry_id = pid;
    }
  }
  if (g_wr.card_registry_id == 0) g_wr.card_registry_id = g_wr.fb_registry_id;
}

bool ensure_fb_locked(uint64_t fb_node, bool shared) {
  const bool had_vram = g_fb.vram_addr != 0;
#ifdef CIDER_TRANSLATED_DISPLAY
  // Never reinterpret a native host mapping as a translated guest mapping or
  // vice versa. Mode switching requires an explicit shutdown teardown.
  if (shared != g_fb_translated && (g_fb.vram_addr || g_fb.cursor_addr)) return false;
#else
  (void)shared;
#endif
  if (idroid::hostlink::g_refresh_hz > 0) {
    g_fb.refresh_hz = static_cast<uint32_t>(idroid::hostlink::g_refresh_hz);
  }
  const uint32_t fb_w = idroid::iokit::g_panel_width ? idroid::iokit::g_panel_width : dd::kIntelDisplayWidth;
  const uint32_t fb_h = idroid::iokit::g_panel_height ? idroid::iokit::g_panel_height : dd::kIntelDisplayHeight;
  if (!had_vram && dd::fb_ensure(g_fb, fb_w, fb_h) != dd::kIOReturnSuccess)
    return false;
#ifdef CIDER_TRANSLATED_DISPLAY
  if (shared) {
    g_fb_translated = true;
    record_ids(fb_node);
    return true;
  }
#endif
  if (!had_vram && g_fb.vram_addr) {
    idroid::gpu::set_surface_backing(
        g_fb.vram_addr, g_fb.width * dd::kIntelDisplayBytesPerPixel, g_fb.width, g_fb.height);
  }
  record_ids(fb_node);
  return true;
}

// Fallback for a wrangler card query that precedes any framebuffer method: find
// the framebuffer in the registry so the card table carries real Registry IDs.
void discover_fb_locked() {
  if (g_wr.fb_registry_id) return;
  const uint64_t now = mono_ms();
  if (g_last_fb_discover_ms && now - g_last_fb_discover_ms < kDiscoverRetryIntervalMs) return;
  g_last_fb_discover_ms = now;
  for (uint64_t i = 0; i < 256; ++i) {
    std::string cls;
    if (!io_class(i, &cls)) continue;
    if (cls == "IONDRVFramebuffer" || cls == "IOFramebuffer" || io_conforms(i, "IOFramebuffer")) {
      record_ids(i);
      if (g_wr.fb_registry_id) return;
    }
  }
}

// 查找加速器服务（IOAccelerator 子类，例如 RgfxAccelerator）的 registry ID，
// 填入 GPUWrangler 卡记录，供 CoreDisplay 解析并打开 IOAccelSurface 连接。
void discover_accel_locked() {
  if (g_wr.accel_registry_id) return;
  const uint64_t now = mono_ms();
  if (g_last_accel_discover_ms && now - g_last_accel_discover_ms < kDiscoverRetryIntervalMs) return;
  g_last_accel_discover_ms = now;
  for (uint64_t i = 0; i < 256; ++i) {
    std::string cls;
    if (!io_class(i, &cls)) continue;
    if (cls == "RgfxAccelerator" || io_conforms(i, "IOAccelerator")) {
      uint64_t aid = 0;
      if (io_reg_id(i, &aid) && aid) {
        g_wr.accel_registry_id = aid;
        return;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// io_connect_method(2865) / io_connect_async_method(2866) argument reader and
// reply writer, matching kernel/iokit.cpp's io_connect_method layout.
// ---------------------------------------------------------------------------
struct Reader {
  const uint8_t* p;
  const uint8_t* end;
  bool bad = false;
  explicit Reader(const Request& rq) : p(rq.data), end(rq.data + rq.data_size) {}
  bool need(size_t n) {
    if (bad || static_cast<size_t>(end - p) < n) {
      bad = true;
      return false;
    }
    return true;
  }
  uint32_t u32() {
    uint32_t v = 0;
    if (need(4)) {
      std::memcpy(&v, p, 4);
      p += 4;
    }
    return v;
  }
  uint64_t u64() {
    uint64_t v = 0;
    if (need(8)) {
      std::memcpy(&v, p, 8);
      p += 8;
    }
    return v;
  }
  void read_scalars(std::vector<uint64_t>& out) {
    out.clear();
    const uint32_t n = u32();
    if (bad || !need(static_cast<size_t>(n) * 8)) return;
    out.resize(n);
    if (n) std::memcpy(out.data(), p, static_cast<size_t>(n) * 8);
    p += static_cast<size_t>(n) * 8;
  }
  void read_inband(std::vector<uint8_t>& out) {
    out.clear();
    const uint32_t n = u32();
    if (bad) return;
    // n is guest-controlled: compute the padded length in 64 bits so
    // 0xfffffffd..0xffffffff cannot wrap to 0 and bypass `need`.
    const size_t padded = (static_cast<size_t>(n) + 3u) & ~static_cast<size_t>(3u);
    if (!need(padded)) return;
    out.assign(p, p + n);
    p += padded;
  }
};

bool serve_method_locked(bool is_fb, const Request& rq, ReplySpec& out) {
  Reader rd(rq);
  if (rq.id == 2866) {  // async: wake_port, reference[*:8]
    const uint32_t nref = rd.u32();
    for (uint32_t k = 0; k < nref && k < 8; ++k) rd.u64();
  }
  const uint32_t selector = rd.u32();
  thread_local std::vector<uint64_t> scalars;
  thread_local std::vector<uint8_t> inband;
  rd.read_scalars(scalars);
  rd.read_inband(inband);
  const uint64_t ool_in = rd.u64();
  const uint64_t ool_in_size = rd.u64();
  const uint32_t inband_out = rd.u32();
  const uint32_t scalar_out = rd.u32();
  const uint64_t ool_addr = rd.u64();
  const uint64_t ool_out = rd.u64();
  if (rd.bad) {
    out.ret = dd::kIOReturnBadArgument;
    return true;
  }
  if (ool_in_size) {
    if (!ool_in || ool_in_size > (64u << 20) || !dm::accessible(ool_in, ool_in_size, cider::api::MemoryProtection::read)) {
      out.ret = dd::kIOReturnBadArgument;
      return true;
    }
    inband.resize(static_cast<size_t>(ool_in_size));
    if (!dm::copy_in(inband.data(), ool_in, static_cast<size_t>(ool_in_size))) {
      out.ret = dd::kIOReturnBadArgument;
      return true;
    }
  }
  const bool use_ool = (ool_addr != 0 && ool_out != 0);
  const uint64_t eff = use_ool ? ool_out : static_cast<uint64_t>(inband_out);
  if (eff > (64u << 20)) {
    out.ret = dd::kIOReturnBadArgument;
    return true;
  }
  const uint32_t soc = scalar_out > 16 ? 16 : scalar_out;
  // FB 0 and FB 9 mutate the shared cursor header that the scanout watcher also
  // writes vblTime/vblDelta into; serialize them with hostlink's shared reader.
  std::unique_lock<std::shared_mutex> cursor_lock;
  if (is_fb && (selector == 0 || selector == 9)) {
    cursor_lock = std::unique_lock<std::shared_mutex>(g_scanout_mu);
  }
  dd::FbReply reply;
  const int32_t r =
      is_fb ? dd::fb_method(g_fb, selector, scalars, inband, static_cast<uint32_t>(eff), soc, reply)
            : dd::gpu_wrangler_method(g_wr, selector, inband, static_cast<uint32_t>(eff), soc, reply);
  if (r != dd::kIOReturnSuccess) {
    out.ret = r;
    return true;
  }
  const uint32_t outsc = static_cast<uint32_t>(reply.scalars.size());
  if (use_ool && !reply.bytes.empty()) {
    if (reply.bytes.size() > ool_out ||
        !dm::copy_out(ool_addr, reply.bytes.data(), reply.bytes.size())) {
      out.ret = dd::kIOReturnBadArgument;
      return true;
    }
    out.method_output(nullptr, 0, reply.scalars.data(), outsc, reply.bytes.size());
    return true;
  }
  if (reply.bytes.size() > eff) {
    out.ret = dd::kIOReturnNoSpace;
    return true;
  }
  out.method_output(reply.bytes.data(), static_cast<uint32_t>(reply.bytes.size()),
                    reply.scalars.data(), outsc, 0);
  return true;
}

bool serve_2863_locked(uint64_t node, const Request& rq, ReplySpec& out) {
  if (rq.data_size < 4) {
    out.ret = dd::kIOReturnBadArgument;
    return true;
  }
  uint32_t mtype = 0;
  std::memcpy(&mtype, rq.data, 4);
  // Owning task: when the client names one, it must be this task's, not another's.
  if (rq.nports >= 1) {
    uint64_t td = 0;
    if (idroid::ipc::kobject_of(rq.ports[0], &td) != Kobj::kTask ||
        static_cast<int>(td) != idroid::ipc::current_task()) {
      out.ret = dd::kIOReturnBadArgument;
      return true;
    }
  }
  uint64_t a = 0, size = 0;
  const int32_t r = dd::fb_map_memory(g_fb, mtype, &a, &size);
  // The process that actually maps VRAM registers the shared scanout/hostlink
  // path (a process that merely queries IOFramebuffer methods cannot race for
  // panel.sock). Mobile presentation can register the same callbacks earlier.
  if (r == dd::kIOReturnSuccess && (mtype == dd::kFbVramMemory || mtype == 0)) {
    // The link must actually serve (listen on the panel socket/tcp) and be told
    // when the managed VRAM changes; the guest never notifies it. Start the
    // listener once and the paced watcher that calls hostlink::changed().
    ensure_hostlink_scanout();
    start_scanout_watch();
  }
  out.ret = r;
  if (r == dd::kIOReturnSuccess) {
    out.u64(a);
    out.u64(size);
  }
  (void)node;
  return true;
}

#ifdef CIDER_TRANSLATED_DISPLAY
// Defined after the mobile block below; both helpers sit behind g_mu.
dd::mobile::TranslatedSurfaceStore* ensure_surface_store_locked();
dd::mobile::MobileSurfaceSource* display_surface_source();

void sync_mobile_config_locked() {
  const auto& panel = idroid::identity::get();
  dd::mobile::MobileConfig cfg;
  cfg.width = idroid::iokit::g_panel_width ? idroid::iokit::g_panel_width : panel.panel_width;
  cfg.height = idroid::iokit::g_panel_height ? idroid::iokit::g_panel_height : panel.panel_height;
  cfg.ppi = idroid::iokit::g_panel_ppi ? idroid::iokit::g_panel_ppi : panel.panel_ppi;
  cfg.refresh_hz = idroid::hostlink::g_refresh_hz > 0
                       ? static_cast<uint32_t>(idroid::hostlink::g_refresh_hz)
                       : static_cast<uint32_t>(dd::kIntelDisplayRefreshHz);
  cfg.clock_frequency = dd::guest_clock_frequency();
  cfg.mac = idroid::identity::mac();
  cfg.panel_on = g_mobile.config().panel_on;
  g_mobile.configure(cfg);
}

bool serve_mobile_locked(const Request& rq, ReplySpec& out) {
  if (!dm::translated()) return false;
  if (dd::trace::enabled) g_mobile_sink.begin_call(rq);
  sync_mobile_config_locked();
  dd::mobile::MobileCall call;
  call.id = rq.id;
  call.data = rq.data;
  call.data_size = rq.data_size;
  call.nports = rq.nports;
  call.ports = rq.ports;
  auto* provider = cider::api::current_guest_memory_provider();
  auto* mapper = provider ? cider::api::guest_host_shared_mapping_provider(provider) : nullptr;
  dd::mobile::MobileReply reply;
  // Hostlink is the real presenter (scanout/cursor/matrix/power/events). The
  // display surface source resolves the surface ids the state names into
  // pinned host-owned pictures: GPU-backed kernel table surfaces when active,
  // otherwise the standalone translated store.
  (void)ensure_surface_store_locked();
  dd::mobile::MobileSurfaceSource* source = display_surface_source();
  if (!g_mobile.handle(call, provider, mapper, &g_mobile_sink, source, reply)) return false;
  if (g_trace_mobile && call.data && call.data_size >= 4) {
    uint32_t selector;
    std::memcpy(&selector, call.data, sizeof selector);
    std::fprintf(stderr, "mobile call: id=%u selector=%u bytes=%zu ret=%#x\n",
                 call.id, selector, call.data_size, static_cast<unsigned>(reply.ret));
  }
  out.ret = reply.ret;
  if (reply.ret != 0) return true;
  if (rq.id == 2818 || rq.id == 2867) return true;
  if (rq.id == 2863) {
    out.u64(reply.map_address);
    out.u64(reply.map_size);
    return true;
  }
  out.method_output(reply.inband.data(), static_cast<uint32_t>(reply.inband.size()),
                    reply.scalars.data(), static_cast<uint32_t>(reply.scalars.size()),
                    reply.use_ool ? reply.ool_written : 0);
  return true;
}

// ---------------------------------------------------------------------------
// Translated IOSurfaceRootUserClient (iOS 27 WindowServer ABI).
//
// With a GPU host offering surface RAM and a translated Guest provider able
// to map a HostOwnedSharedBuffer device range, kernel/iosurface.cpp owns the
// surface in its global table and answers the full method/trap ABI with real
// guest aliases.  Without that backing capability the standalone
// TranslatedSurfaceStore answers the verified iOS 27 subset through host-owned
// sealed buffers.  Only a verified IOSurfaceRoot connection reaches here;
// every other connection and request falls through to iokit::serve once.
// ---------------------------------------------------------------------------
dd::mobile::TranslatedSurfaceStore* ensure_surface_store_locked() {
  if (!g_surface_store) g_surface_store = std::make_unique<dd::mobile::TranslatedSurfaceStore>();
  return g_surface_store.get();
}

// Resolves the surface ids a MobileSwap names into host-owned pictures. When
// the GPU-backed kernel path is active, holds real kernel surfaces (device-
// backed guest aliases, distinct host view for scanout); otherwise falls back
// to the standalone translated store for no-GPU behavior.
class DisplaySurfaceSource final : public dd::mobile::MobileSurfaceSource {
 public:
  bool hold(uint32_t id, dd::mobile::MobilePicture& out) override {
    bool kernel = false;
    if (translated_surface_backed() && hold_kernel(id, out)) {
      kernel = true;
    } else if (g_surface_store && g_surface_store->hold(id, out)) {
      kernel = false;
    } else {
      return false;
    }
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& h : held_) {
      if (h.id == id && h.kernel == kernel) {
        ++h.count;
        return true;
      }
    }
    held_.push_back({id, kernel, 1});
    return true;
  }

  void release(uint32_t id) override {
    bool kernel = false;
    bool found = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (size_t i = 0; i < held_.size(); ++i) {
        if (held_[i].id != id) continue;
        found = true;
        kernel = held_[i].kernel;
        if (--held_[i].count == 0) held_.erase(held_.begin() + static_cast<long>(i));
        break;
      }
    }
    if (!found) {
      if (g_surface_store) g_surface_store->release(id);
      return;
    }
    if (kernel)
      idroid::iosurface::unhold(id);
    else if (g_surface_store)
      g_surface_store->release(id);
  }

  void reset() {
    std::vector<Held> held;
    {
      std::lock_guard<std::mutex> lk(mu_);
      held.swap(held_);
    }
    for (const auto& h : held) {
      for (uint32_t i = 0; i < h.count; ++i) {
        if (h.kernel)
          idroid::iosurface::unhold(h.id);
        else if (g_surface_store)
          g_surface_store->release(h.id);
      }
    }
  }

 private:
  static bool hold_kernel(uint32_t id, dd::mobile::MobilePicture& out) {
    idroid::iosurface::Props lay{};
    void* base = nullptr;
    if (!idroid::iosurface::hold(id, &lay, &base)) return false;
    if (g_trace_mobile)
      std::fprintf(stderr, "mobile hold: surface=%u %lux%lu stride=%lu format=%#x bpe=%lu planes=%u\n",
                   id, static_cast<unsigned long>(lay.width), static_cast<unsigned long>(lay.height),
                   static_cast<unsigned long>(lay.bytes_per_row), static_cast<unsigned>(lay.pixel_format),
                   static_cast<unsigned long>(lay.bytes_per_element), static_cast<unsigned>(lay.plane_count));
    // The kernel's layout() has validated both plane extents. The view
    // describes the colour plane; present_surface names the entire IOSurface.
    const auto& color = lay.planes[0];
    const auto& alpha = lay.planes[1];
    if (!base || !lay.width || !lay.height || lay.width > UINT32_MAX ||
        lay.height > UINT32_MAX || lay.offset > lay.alloc_size ||
        (lay.plane_count && (lay.plane_count != 2 || color.width != lay.width ||
         color.height != lay.height || color.bytes_per_element != 4 ||
         color.element_width != 1 || color.element_height != 1 ||
         color.offset > lay.alloc_size || alpha.width != lay.width ||
         alpha.height != lay.height || alpha.bytes_per_element != 1 ||
         alpha.element_width != 1 || alpha.element_height != 1))) {
      idroid::iosurface::unhold(id);
      return false;
    }
    dd::mobile::MobilePicture pic{};
    const auto offset = lay.plane_count ? color.offset : lay.offset;
    pic.pixels = static_cast<const uint8_t*>(base) + offset;
    pic.width = static_cast<uint32_t>(lay.width);
    pic.height = static_cast<uint32_t>(lay.height);
    pic.bytes_per_row = lay.plane_count ? color.bytes_per_row : lay.bytes_per_row;
    pic.pixel_format = lay.pixel_format;
    pic.bytes_per_element = lay.plane_count ? color.bytes_per_element : lay.bytes_per_element;
    pic.plane_count = lay.plane_count;
    pic.element_width = lay.element_width;
    pic.element_height = lay.element_height;
    pic.pixel_bytes = lay.alloc_size - offset;
    pic.rgba16f = lay.pixel_format == 0x52476841u && lay.bytes_per_element == 8;
    if (!dd::mobile::valid_picture_layout(pic)) {
      idroid::iosurface::unhold(id);
      return false;
    }
    out = pic;
    return true;
  }

  struct Held {
    uint32_t id;
    bool kernel;
    uint32_t count;
  };
  std::mutex mu_;
  std::vector<Held> held_;
};

DisplaySurfaceSource g_display_source;

dd::mobile::MobileSurfaceSource* display_surface_source() { return &g_display_source; }

// ---------------------------------------------------------------------------
// OSSerializeBinary property reader shared by the translated surface create.
// ---------------------------------------------------------------------------

// One 2865/2866 io_connect_method argument reader, byte-identical to
// kernel/iokit.cpp's layout. Large property replies use the caller's OOL
// buffer, not a Mach descriptor or an address in the host process.
bool read_surface_method(const Request& rq, uint32_t* selector,
                         std::vector<uint64_t>* scalars, std::vector<uint8_t>* inband,
                         int32_t* inband_out, int32_t* scalar_out, uint64_t* output_address) {
  Reader rd(rq);
  if (rq.id == 2866) {  // async: wake_port, reference[*:8]
    const uint32_t nref = rd.u32();
    for (uint32_t k = 0; k < nref && k < 8; ++k) rd.u64();
  }
  *selector = rd.u32();
  rd.read_scalars(*scalars);
  rd.read_inband(*inband);
  const uint64_t ool_in = rd.u64();
  const uint64_t ool_in_size = rd.u64();
  *inband_out = static_cast<int32_t>(rd.u32());
  *scalar_out = static_cast<int32_t>(rd.u32());
  const uint64_t ool_addr = rd.u64();
  const uint64_t ool_out = rd.u64();
  constexpr uint64_t limit = 64u << 20;
  if (rd.bad || *inband_out < 0 || static_cast<uint32_t>(*inband_out) > limit ||
      *scalar_out < 0 || *scalar_out > 16 || ool_out > limit || ool_in_size > limit) return false;
  if (ool_out) {
    if (!ool_addr || *inband_out ||
        !dm::accessible(ool_addr, ool_out, cider::api::MemoryProtection::write)) return false;
    *output_address = ool_addr;
    *inband_out = static_cast<int32_t>(ool_out);
  }
  if (ool_in_size) {
    if (!ool_in || !inband->empty() ||
        !dm::accessible(ool_in, ool_in_size, cider::api::MemoryProtection::read)) return false;
    inband->resize(ool_in_size);
    if (!dm::copy_in(inband->data(), ool_in, inband->size())) return false;
  }
  return true;
}

// A surface's pixels: locked ranges and hold pictures resolve through the
// store's host view, never a guest VA, so there is nothing to read back from
// guest memory here.  Selector 0's properties come as the real upstream
// OSSerializeBinary dictionary: kernel/iokit.cpp surface_props's exact key
// set, in the exact binary format its BinParser reads (0xd3/0xd4 magic,
// 0x80000000 end-collection bit, big-endian-tagged words in host byte order,
// symbol lengths including the NUL, values 4-byte padded).  One plane is
// expressed at the top level (extended pixels), extra ones as
// IOSurfacePlaneInfo entries; numbers are 0x04 with 8-byte payloads.  A
// dictionary this reader cannot fully parse fails the create, exactly like
// the native path returns BadArgument for one.
struct SurfaceValue {
  enum { kPending, kDict, kArray, kNumber, kString, kOther } t = kPending;
  uint64_t num = 0;
  std::string_view text;
  std::vector<const SurfaceValue*> children;  // alternating keys and values for a dictionary

  uint64_t number_of(std::string_view key) const {
    const auto* v = get(key);
    return v && v->t == kNumber ? v->num : 0;
  }
  const SurfaceValue* get(std::string_view key) const {
    if (t == kDict)
      for (size_t i = 0; i < children.size(); i += 2)
        if (children[i]->text == key) return children[i + 1];
    return nullptr;
  }
};

// OSSerializeBinary numbers objects in preorder, including keys and containers,
// but not references. WindowServer encodes a square's height as a reference to
// its width. Keep stable nodes so even a referenced collection is never copied.
class SurfaceParser {
 public:
  explicit SurfaceParser(std::span<const uint8_t> input) : bytes_(input) {}

  const SurfaceValue* parse() {
    if (bytes_.size() < 4 || (bytes_[0] != 0xd3 && bytes_[0] != 0xd4)) return nullptr;
    bytes_ = bytes_.subspan(4);
    bool end = false;
    const auto* root = value(0, end);
    return bytes_.empty() ? root : nullptr;
  }

 private:
  const SurfaceValue* value(unsigned depth, bool& end) {
    if (depth >= 64 || bytes_.size() < 4) return nullptr;
    uint32_t tag;
    std::memcpy(&tag, bytes_.data(), 4);
    bytes_ = bytes_.subspan(4);
    end = (tag & 0x80000000u) != 0;
    const uint32_t type = tag & 0x7f000000u, len = tag & 0xffffffu;
    if (type == 0x0c000000) {
      // The end bit belongs to this occurrence, not to the referenced value.
      if (len >= objects_.size() || objects_[len].t == SurfaceValue::kPending) return nullptr;
      return &objects_[len];
    }
    auto& v = objects_.emplace_back();
    switch (type) {
      case 0x01000000: case 0x02000000: case 0x03000000: {
        const bool dict = type == 0x01000000;
        bool last = len == 0;
        while (!last) {
          if (dict) {
            const auto* key = value(depth + 1, last);
            if (!key || last || key->t != SurfaceValue::kString) return nullptr;
            v.children.push_back(key);
          }
          const auto* child = value(depth + 1, last);
          if (!child) return nullptr;
          v.children.push_back(child);
        }
        v.t = dict ? SurfaceValue::kDict : SurfaceValue::kArray;
        break;
      }
      case 0x04000000:
        if (bytes_.size() < 8) return nullptr;
        v.t = SurfaceValue::kNumber;
        std::memcpy(&v.num, bytes_.data(), 8);
        bytes_ = bytes_.subspan(8);
        break;
      case 0x08000000: case 0x09000000: case 0x0a000000: {
        const size_t padded = (len + 3u) & ~3u;
        if (padded > bytes_.size()) return nullptr;
        if (type == 0x0a000000) {
          v.t = SurfaceValue::kOther;
        } else {
          v.t = SurfaceValue::kString;
          v.text = {reinterpret_cast<const char*>(bytes_.data()), len};
          if (v.text.ends_with('\0')) v.text.remove_suffix(1);
        }
        bytes_ = bytes_.subspan(padded);
        break;
      }
      case 0x0b000000:
        v.t = SurfaceValue::kOther;
        break;
      default: return nullptr;
    }
    return &v;
  }

  std::span<const uint8_t> bytes_;
  std::deque<SurfaceValue> objects_;
};

bool surface_props_from_inband(const std::vector<uint8_t>& inband,
                               dd::mobile::TranslatedSurfaceProps* p) {
  SurfaceParser parser(inband);
  const auto* result = parser.parse();
  if (!result || result->t != SurfaceValue::kDict) return false;
  const auto& root = *result;
  *p = {};
  p->width = root.number_of("IOSurfaceWidth");
  p->height = root.number_of("IOSurfaceHeight");
  p->bytes_per_row = root.number_of("IOSurfaceBytesPerRow");
  p->offset = root.number_of("IOSurfaceOffset");
  p->alloc_size = root.number_of("IOSurfaceAllocSize");
  p->pixel_format = static_cast<uint32_t>(root.number_of("IOSurfacePixelFormat"));
  p->cache_mode = static_cast<uint32_t>(root.number_of("IOSurfaceCacheMode"));
  p->bytes_per_element = static_cast<uint16_t>(root.number_of("IOSurfaceBytesPerElement"));
  p->element_width = static_cast<uint8_t>(root.number_of("IOSurfaceElementWidth"));
  p->element_height = static_cast<uint8_t>(root.number_of("IOSurfaceElementHeight"));
  if (const SurfaceValue* planes = root.get("IOSurfacePlaneInfo");
      planes && planes->t == SurfaceValue::kArray && !planes->children.empty()) {
    for (const auto* plane : planes->children) {
      const auto& pl = *plane;
      if (p->plane_count >= 4 || pl.t != SurfaceValue::kDict) break;
      auto& o = p->planes[p->plane_count++];
      o.width = pl.number_of("IOSurfacePlaneWidth");
      o.height = pl.number_of("IOSurfacePlaneHeight");
      if (const SurfaceValue* bv = pl.get("IOSurfacePlaneBase");
          bv && bv->t == SurfaceValue::kNumber) {
        o.base = bv->num;
        o.has_base = true;
      }
      if (const SurfaceValue* ov = pl.get("IOSurfacePlaneOffset");
          ov && ov->t == SurfaceValue::kNumber) {
        o.offset = ov->num;
        o.has_offset = true;
      }
      o.bytes_per_row = pl.number_of("IOSurfacePlaneBytesPerRow");
      o.size = pl.number_of("IOSurfacePlaneSize");
      o.bytes_per_element = static_cast<uint16_t>(pl.number_of("IOSurfacePlaneBytesPerElement"));
      o.element_width = static_cast<uint8_t>(pl.number_of("IOSurfacePlaneElementWidth"));
      o.element_height = static_cast<uint8_t>(pl.number_of("IOSurfacePlaneElementHeight"));
      o.ext_left = static_cast<uint32_t>(pl.number_of("IOSurfacePlaneExtendedPixelsOnLeft"));
      o.ext_right = static_cast<uint32_t>(pl.number_of("IOSurfacePlaneExtendedPixelsOnRight"));
      o.ext_top = static_cast<uint32_t>(pl.number_of("IOSurfacePlaneExtendedPixelsOnTop"));
      o.ext_bottom = static_cast<uint32_t>(pl.number_of("IOSurfacePlaneExtendedPixelsOnBottom"));
      if (o.ext_left || o.ext_right || o.ext_top || o.ext_bottom) return false;
    }
    return p->plane_count != 0;
  }
  // No plane array: one top-level plane, whose extended pixels (when any) sit
  // in the same dictionary.
  auto& o = p->planes[0];
  o.ext_left = static_cast<uint32_t>(root.number_of("IOSurfacePlaneExtendedPixelsOnLeft"));
  o.ext_right = static_cast<uint32_t>(root.number_of("IOSurfacePlaneExtendedPixelsOnRight"));
  o.ext_top = static_cast<uint32_t>(root.number_of("IOSurfacePlaneExtendedPixelsOnTop"));
  o.ext_bottom = static_cast<uint32_t>(root.number_of("IOSurfacePlaneExtendedPixelsOnBottom"));
  return true;
}

// ---- 2865/2866 selector handlers -------------------------------------------
idroid::iosurface::Props kernel_props_of(const dd::mobile::TranslatedSurfaceProps& src) {
  idroid::iosurface::Props p{};
  p.width = src.width;
  p.height = src.height;
  p.bytes_per_row = src.bytes_per_row;
  p.alloc_size = src.alloc_size;
  p.pixel_format = src.pixel_format;
  p.plane_count = src.plane_count;
  p.cache_mode = src.cache_mode;
  p.bytes_per_element = src.bytes_per_element;
  p.element_width = src.element_width;
  p.element_height = src.element_height;
  p.offset = src.offset;
  for (uint32_t i = 0; i < 4; ++i) {
    const auto& s = src.planes[i];
    auto& d = p.planes[i];
    d.width = s.width;
    d.height = s.height;
    d.offset = s.offset;
    d.bytes_per_row = s.bytes_per_row;
    d.size = s.size;
    d.bytes_per_element = s.bytes_per_element;
    d.element_width = s.element_width;
    d.element_height = s.element_height;
    d.base = s.base;
    d.has_base = s.has_base;
    d.has_offset = s.has_offset;
    d.ext_left = s.ext_left;
    d.ext_right = s.ext_right;
    d.ext_top = s.ext_top;
    d.ext_bottom = s.ext_bottom;
  }
  return p;
}

// GPU-backed translated IOSurfaceRoot: the kernel's global table, surface RAM
// and GPU lifetime protocol own the surface; this adapter only validates the
// request shape and carries its reply (including the port selector).
int32_t serve_backed_surface_selector(uint32_t selector,
                                      const std::vector<uint64_t>& scalars,
                                      const std::vector<uint8_t>& inband, int32_t scalar_out,
                                      std::vector<uint8_t>* struct_out,
                                      std::vector<uint64_t>* out_scalars) {
  namespace dmob = cider::devices::display::mobile;
  idroid::iosurface::Props props{};
  const idroid::iosurface::Props* pp = nullptr;
  if (selector == 0) {
    dd::mobile::TranslatedSurfaceProps parsed;
    if (!surface_props_from_inband(inband, &parsed)) return dmob::kIOReturnBadArgument;
    props = kernel_props_of(parsed);
    pp = &props;
  }
  out_scalars->resize(static_cast<size_t>(scalar_out));
  const std::string ser(inband.begin(), inband.end());
  return idroid::iosurface::method(selector, scalars, ser, pp, *out_scalars, *struct_out);
}

int32_t serve_surface_selector(dd::mobile::TranslatedSurfaceStore& store, uint32_t selector,
                               const std::vector<uint64_t>& scalars,
                               const std::vector<uint8_t>& inband, int32_t scalar_out,
                               std::vector<uint8_t>* struct_out,
                               std::vector<uint64_t>* out_scalars) {
  namespace dmob = cider::devices::display::mobile;
  using dmob::kIOReturnBadArgument;
  using dmob::kIOReturnSuccess;
  using dmob::kIOReturnUnsupported;
  using dd::kIOReturnNotFound;
  if (translated_surface_backed()) {
    return serve_backed_surface_selector(selector, scalars, inband, scalar_out, struct_out,
                                         out_scalars);
  }
  switch (selector) {
    case 0: {  // create(parent id; serialized properties) -> lock result
      dd::mobile::TranslatedSurfaceProps props;
      if (!surface_props_from_inband(inband, &props)) return kIOReturnBadArgument;
      uint32_t id = 0;
      return store.create(props, &id, struct_out);
    }
    case 4:  // lookup(id) -> lock result
      if (scalars.size() != 1 || scalars[0] > 0xffffffffull) return kIOReturnBadArgument;
      return store.lookup(static_cast<uint32_t>(scalars[0]), struct_out);
    case 13:  // limits
      return store.limits(struct_out);
    case 34: {  // lookup from a mach port (name) -> lock result
      if (scalars.size() != 1 || scalars[0] > 0xffffffffull) return kIOReturnBadArgument;
      uint64_t id = 0;
      if (idroid::ipc::kobject_of(static_cast<uint32_t>(scalars[0]), &id) != Kobj::kIoSurface)
        return kIOReturnBadArgument;
      return store.lookup(static_cast<uint32_t>(id), struct_out);
    }
    case 35: {  // create a mach port (id, options) -> name
      if (scalars.size() != 1 || scalars[0] > 0xffffffffull) return kIOReturnBadArgument;
      const uint32_t id = static_cast<uint32_t>(scalars[0]);
      // The port holds one reference until its last send right goes away
      // (kernel/iosurface.cpp's selector 35); on failure the reference rolls
      // back so a failed create never leaks a live surface.
      if (store.retain_for_port(id) != kIOReturnSuccess) return kIOReturnNotFound;
      const uint32_t port = idroid::ipc::kobject_port(Kobj::kIoSurface, id);
      if (!port) {
        (void)store.release_client(id);
        return dd::kIOReturnNoMemory;
      }
      // kobject_port installed the right in the caller's space. Like the
      // backed selector, return its name as scalar 0, not a MIG descriptor.
      out_scalars->push_back(port);
      return kIOReturnSuccess;
    }
    // set_value(9) / get_value(10) / remove_value(11) and the bulk-attachment
    // selectors the Intel path answers from the state page are not part of the
    // iOS 27 WindowServer evidence and stay honestly unsupported here.
    case 9: case 10: case 11: case 27:
      return kIOReturnUnsupported;
    default:
      return kIOReturnUnsupported;
  }
}

bool serve_iosurface_locked(const Request& rq, ReplySpec& out) {
  namespace dmob = cider::devices::display::mobile;
  using dmob::kIOReturnBadArgument;
  using dmob::kIOReturnSuccess;
  // 2865/2866/2818/2867 only; 2862 opens delegated to iokit::serve by the
  // caller (the connection must exist before a method can name it).
  if (rq.id != 2865 && rq.id != 2866 && rq.id != 2818 && rq.id != 2867) return false;
  if (rq.id == 2818 || rq.id == 2867) {
    // io_connect_set_notification_port(_64) returns only a kern_return_t.
    out.ret = rq.nports > 1 ? kIOReturnBadArgument : kIOReturnSuccess;
    return true;
  }
  thread_local std::vector<uint64_t> scalars;
  thread_local std::vector<uint8_t> inband;
  uint32_t selector = 0;
  int32_t inband_out = 0, scalar_out = 0;
  uint64_t output_address = 0;
  if (!read_surface_method(rq, &selector, &scalars, &inband, &inband_out, &scalar_out, &output_address)) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  // Like native IOSurfaceRoot, accept registrations without firing events.
  // The synchronous reply to io_connect_async_method still needs both
  // output counts and the OOL byte count, even when all three are zero.
  if (rq.id == 2866) {
    out.ret = kIOReturnSuccess;
    out.method_output(nullptr, 0, nullptr, 0, 0);
    return true;
  }
  // macOS 27.3 sends 61 for the same transaction-list query as 58; mirror
  // kernel/iokit.cpp's native mapping when the GPU-backed table is in use.
  if (translated_surface_backed() && selector == 61 && idroid::identity::mac()) {
    if (inband_out != 0) {
      out.ret = kIOReturnBadArgument;
      return true;
    }
    selector = 58;
  }
  std::vector<uint8_t> struct_out;
  std::vector<uint64_t> out_scalars;
  out.ret = serve_surface_selector(*ensure_surface_store_locked(), selector, scalars, inband,
                                   scalar_out, &struct_out, &out_scalars);
  if (out.ret != kIOReturnSuccess) return true;
  const uint32_t produced = static_cast<uint32_t>(struct_out.size());
  if (produced > static_cast<uint64_t>(inband_out)) {
    out.ret = dd::kIOReturnNoSpace;
    return true;
  }
  if (output_address && produced && !dm::copy_out(output_address, struct_out.data(), produced)) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  out.method_output(struct_out.data(), output_address ? 0 : produced,
                    out_scalars.data(), static_cast<uint32_t>(out_scalars.size()),
                    output_address ? produced : 0);
  return true;
}

#endif
}  // namespace

namespace idroid::mig {
#ifdef CIDER_TRANSLATED_DISPLAY

// iokit_user_client_trap on a translated IOSurfaceRoot connection.  The
// verification mirrors iokit::user_client_trap's own steps (the connection
// must resolve to a live registry node through 2817, and its class must be
// IOSurfaceRoot through 2800), plus the translated-owner rule: the caller's
// task must be the current one, exactly like the 2863 owning-task check.  The
// traps themselves answer from the store; a lock/unlock seed output is a
// guest pointer that the provider copies into guest memory, never a host
// address handed to the guest.
uint64_t cider_display_iosurface_trap(trap::Ctx& c, uint32_t connect, uint32_t index,
                                      const uint64_t* p) {
  using dd::kIOReturnBadArgument;
  using dd::kIOReturnNotFound;
  using dd::kIOReturnSuccess;
  using dd::kIOReturnUnsupported;
  namespace dmob = cider::devices::display::mobile;
  if (!p || index > 9) return static_cast<uint64_t>(kIOReturnUnsupported);
  std::lock_guard<std::mutex> lk(g_mu);
  ensure_init_locked();

  // Resolve the caller's port name in its own IPC namespace.  The resulting
  // kobject data is a connection table index, not a port name or task id.
  uint64_t connection = 0;
  if (idroid::ipc::kobject_of(connect, &connection) != Kobj::kIoConnect)
    return static_cast<uint32_t>(kIOReturnBadArgument);
  uint64_t node = 0;
  std::string cls;
  if (!conn_tag(connection, &node)) return static_cast<uint32_t>(kIOReturnBadArgument);
  if (!dm::translated() || !io_class(node, &cls) || cls != "IOSurfaceRoot")
    return static_cast<uint32_t>(kIOReturnUnsupported);
  if (translated_surface_backed()) {
    return static_cast<uint64_t>(
        static_cast<uint32_t>(idroid::iosurface::trap(index, p)));
  }
  auto* store = ensure_surface_store_locked();
  const uint32_t id = static_cast<uint32_t>(p[0]);
  int32_t r = kIOReturnUnsupported;
  switch (index) {
    case 0:
      r = store->use_count_add(id);
      break;
    case 1:
      r = store->use_count_sub(id);
      break;
    case 2:
    case 3: {
      // lock / unlock (id, options, seed*): a write unlock changes the seed
      // (kernel/iosurface.cpp's trap 3), and the seed — new or current — is
      // copied out to the caller's guest pointer at p[2] through the current
      // provider, never handed out as a host address.
      const bool read_only = (p[1] & 1) != 0;
      r = index == 2 ? store->lock(id, read_only) : store->unlock(id, read_only);
      if (r == kIOReturnSuccess && p[2]) {
        uint32_t seed = 0;
        if (store->seed(id, &seed) != kIOReturnSuccess) {
          r = kIOReturnNotFound;
          break;
        }
        auto* provider = cider::api::current_guest_memory_provider();
        if (!provider) {
          r = kIOReturnUnsupported;
          break;
        }
        cider::api::VmError error{};
        if (provider->copy_out(p[2], &seed, sizeof seed, error) != cider::api::VmStatus::ok)
          r = kIOReturnBadArgument;
      }
      break;
    }
    case 4: {
      // Client-end checks existence without taking another lookup reference.
      uint32_t seed = 0;
      r = store->seed(id, &seed);
      break;
    }
    case 5:
      r = store->release_client(id);
      break;
    case 8:
      r = kIOReturnSuccess;  // no bridged values exist in the translated store
      break;
    default:
      break;
  }
  (void)c;
  return static_cast<uint64_t>(static_cast<uint32_t>(r));
}
#endif

bool serve_impl(Kobj kind, const Request& rq, ReplySpec& out) {
  if (kind != Kobj::kIoConnect) return false;
  if (rq.id != 2863 && rq.id != 2865 && rq.id != 2866 && rq.id != 2818 &&
      rq.id != 2867)
    return false;
  uint64_t tag = 0;
  if (!conn_tag(rq.kobj_data, &tag)) return false;
  const uint64_t node = tag;
  ConnCacheEntry* entry = conn_cache_slot(rq.kobj_data);
  ConnKind ckind = ConnKind::kUnknown;
#ifdef CIDER_TRANSLATED_DISPLAY
  // A translated IOHIDSystem (IOHIDParamUserClient) keeps the native ABI:
  // iokit::serve's translated guard would refuse its zeroed open/close before
  // reaching accepting("IOHIDSystem"), which is the verified reply. Both
  // kOther early exits below must run this cheap check first; the connection
  // stays kOther, so no cache entry is affected.
  if (dd::hid_event_service::restore_native_hid_system_io(rq, out)) return true;
#endif
  if (entry->index == rq.kobj_data && entry->tag == tag) {
    ckind = entry->kind;
    if (ckind == ConnKind::kOther) return false;
  } else {
    std::string cls;
    if (!io_class(node, &cls)) return false;
    const bool is_fb = (cls == "IONDRVFramebuffer") || io_conforms(node, "IOFramebuffer");
    const bool is_wr = (cls == "AppleGPUWrangler");
    ckind = is_fb ? ConnKind::kFb : (is_wr ? ConnKind::kWr : ConnKind::kOther);
#ifdef CIDER_TRANSLATED_DISPLAY
    if (cls == "IOMobileFramebufferShim")
      ckind = ConnKind::kMobile;
    else if (io_conforms(node, "IOHIDEventService"))
      ckind = ConnKind::kHid;
    else if (cls == "IOSurfaceRoot")
      ckind = dm::translated() ? ConnKind::kSurface : ConnKind::kOther;
#endif
    entry->index = rq.kobj_data;
    entry->tag = tag;
    entry->kind = ckind;
    if (ckind == ConnKind::kOther) return false;
  }
#ifdef CIDER_TRANSLATED_DISPLAY
  if (ckind == ConnKind::kMobile) return serve_mobile_locked(rq, out);
  if (ckind == ConnKind::kHid) return dd::hid_event_service::serve(kind, rq, out);
  if (ckind == ConnKind::kSurface) return serve_iosurface_locked(rq, out);
#endif
  if (rq.id == 2818 || rq.id == 2867) return false;
  const bool is_fb = (ckind == ConnKind::kFb);
#ifdef CIDER_TRANSLATED_DISPLAY
  // Translated IOFramebuffer: only the verified synchronous 2863/2865 path and
  // only with a provider that can map the host-owned backing as a real guest
  // alias. A provider without that capability fails explicitly; there is no
  // host-identity fallback or private snapshot.
  if (dm::translated() && is_fb) {
    if (rq.id != 2863 && rq.id != 2865) {
      out.ret = dd::kIOReturnUnsupported;
      return true;
    }
    auto* provider = cider::api::current_guest_memory_provider();
    auto* mapper = provider
                       ? cider::api::guest_host_shared_mapping_provider(provider)
                       : nullptr;
    if (!provider || !mapper) {
      out.ret = dd::kIOReturnUnsupported;
      return true;
    }
    if (!g_fb_translated && (g_fb.vram_addr || g_fb.cursor_addr)) {
      out.ret = dd::kIOReturnUnsupported;
      return true;
    }
    set_fb_memory_backing_locked(true);
    if (!ensure_fb_locked(node, true)) {
      out.ret = dd::kIOReturnNoMemory;
      return true;
    }
    if (rq.id == 2863) return serve_2863_locked(node, rq, out);
    return serve_method_locked(true, rq, out);
  }
#endif
  // The synchronous Wrangler metadata path has no VRAM backing dependency;
  // other translated connection memories stay uninterpreted here.
  if (dm::translated() && (is_fb || rq.id != 2865)) {
    out.ret = dd::kIOReturnUnsupported;
    return true;
  }
  if (is_fb) {
#ifdef CIDER_TRANSLATED_DISPLAY
    if (g_fb_translated && (g_fb.vram_addr || g_fb.cursor_addr)) {
      out.ret = dd::kIOReturnUnsupported;
      return true;
    }
#endif
    set_fb_memory_backing_locked(false);
    if (!ensure_fb_locked(node, false)) {
      out.ret = dd::kIOReturnNoMemory;
      return true;
    }
  } else if (g_wr.fb_registry_id == 0) {
    discover_fb_locked();
  }
  if (g_wr.accel_registry_id == 0) discover_accel_locked();
  if (rq.id == 2863) {
    if (!is_fb) return false;  // AppleGPUWrangler has no memory map
    return serve_2863_locked(node, rq, out);
  }
  return serve_method_locked(is_fb, rq, out);
}

}  // namespace

// ---------------------------------------------------------------------------
// hostlink scanout: the guest writes BGRX into the managed VRAM; the link reads
// it here (BGRX -> RGBA with alpha 255 happens inside kernel/hostlink.cpp).
// ---------------------------------------------------------------------------
namespace {

bool scanout_lock(idroid::hostlink::Picture* p) {
  // The panel reads the returned pixels after this callback returns. Hold a
  // shared lock on g_scanout_mu through that read so shutdown (unique_lock)
  // cannot release the picture underneath it, without ever blocking IOKit calls.
  std::shared_lock<std::shared_mutex> lk(g_scanout_mu);
#ifdef CIDER_TRANSLATED_DISPLAY
  if (g_mobile_active) {
    if (g_mobile_surface) idroid::iosurface::cpu_reads(g_mobile_surface);
    p->pixels = g_mobile_picture.pixels;
    p->width = g_mobile_picture.width;
    p->height = g_mobile_picture.height;
    p->bytes_per_row = g_mobile_picture.bytes_per_row;
    p->rgba16f = g_mobile_picture.rgba16f;
    (void)lk.release();  // hostlink calls scanout_unlock on this same thread.
    return true;
  }
#endif
  dd::FbPicture pic;
  if (!dd::fb_lock(g_fb, &pic)) return false;
  p->pixels = pic.pixels;
  p->width = pic.width;
  p->height = pic.height;
  p->bytes_per_row = pic.bytes_per_row;
  p->rgba16f = pic.rgba16f;
  (void)lk.release();  // hostlink calls scanout_unlock on this same thread.
  return true;
}

void scanout_unlock() { g_scanout_mu.unlock_shared(); }

}  // namespace

namespace idroid::mig {

bool cider_display_mig_enabled() {
  static const bool on = [] {
    const char* e = std::getenv("CIDER_DISPLAY_MIG");
    return !(e && e[0] == '0' && e[1] == '\0');
  }();
  return on;
}

bool cider_display_mig_serve(Kobj kind, const Request& rq, ReplySpec& out) {
  if (!cider_display_mig_enabled()) return false;
#ifdef CIDER_TRANSLATED_DISPLAY
  // Translated IOHIDEventService 2862 opens install the real hostlink input
  // sink; its connection requests are routed by the cached connection class.
  if (dm::translated() && kind == Kobj::kIoObject && rq.id == 2862 &&
      dd::hid_event_service::serve(kind, rq, out))
    return true;
#endif
  // Fast-path reject non-display IOKit calls BEFORE touching g_mu.
  if (kind != Kobj::kIoConnect) return false;
  if (rq.id != 2863 && rq.id != 2865 && rq.id != 2866 && rq.id != 2818 &&
      rq.id != 2867)
    return false;
  std::lock_guard<std::mutex> lk(g_mu);
  ensure_init_locked();
  return serve_impl(kind, rq, out);
}

void cider_display_mig_shutdown() {
  std::lock_guard<std::mutex> lk(g_mu);
  if (g_scanout_set) {
    stop_scanout_watch();
    idroid::hostlink::set_scanout(nullptr, nullptr);
    g_scanout_set = false;
  }
  // Wait for any in-flight hostlink scanout reader to finish before freeing VRAM.
  std::unique_lock<std::shared_mutex> slk(g_scanout_mu);
#ifdef CIDER_TRANSLATED_DISPLAY
  dd::hid_event_service::shutdown();
  g_mobile_sink.clear_locked();
  g_mobile.reset(display_surface_source(), nullptr);
  g_display_source.reset();
  g_tfb.release_all_at_safe_point();
  // The translated surface store's host-owned backings die with it. Guest
  // mappings stay in the Guest ledger; dropping the store here can never
  // free another Guest's mapping by guess.
  g_surface_store.reset();
#endif
  dd::fb_release(g_fb);
#ifdef CIDER_TRANSLATED_DISPLAY
  g_fb_translated = false;
#endif
  g_wr.fb_registry_id = 0;
  g_wr.card_registry_id = 0;
  g_wr.accel_registry_id = 0;
  g_last_fb_discover_ms = 0;
  g_last_accel_discover_ms = 0;
  for (auto& entry : g_conn_cache) entry = {};
  idroid::gpu::set_surface_backing(0, 0, 0, 0);
}

}  // namespace idroid::mig
