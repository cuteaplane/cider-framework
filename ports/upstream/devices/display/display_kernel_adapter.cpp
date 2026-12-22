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

#include <atomic>
#include <chrono>
#include <condition_variable>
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
#include "gpu.h"
#include "mig.h"
#include "scanout_detector.h"
#include "vm.h"

namespace dd = cider::devices::display;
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
        if (g_fb.cursor_addr && g_fb.cursor_bytes >= dd::kFbCursorVblDeltaOffset + 8) {
          auto* header = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g_fb.cursor_addr));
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

void ensure_init_locked() {
  if (g_inited) return;
  g_fb.memory.ctx = nullptr;
  g_fb.memory.alloc = fb_vm_alloc;
  g_fb.memory.free = fb_vm_free;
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
enum class ConnKind : uint8_t { kUnknown = 0, kOther = 1, kFb = 2, kWr = 3 };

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

bool ensure_fb_locked(uint64_t fb_node) {
  const bool had_vram = g_fb.vram_addr != 0;
  if (idroid::hostlink::g_refresh_hz > 0) {
    g_fb.refresh_hz = static_cast<uint32_t>(idroid::hostlink::g_refresh_hz);
  }
  const uint32_t fb_w = idroid::iokit::g_panel_width ? idroid::iokit::g_panel_width : dd::kIntelDisplayWidth;
  const uint32_t fb_h = idroid::iokit::g_panel_height ? idroid::iokit::g_panel_height : dd::kIntelDisplayHeight;
  if (!had_vram && dd::fb_ensure(g_fb, fb_w, fb_h) != dd::kIOReturnSuccess)
    return false;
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
    if (!ool_in || ool_in_size > (64u << 20) || !idroid::vm::range_in_guest(ool_in, ool_in_size)) {
      out.ret = dd::kIOReturnBadArgument;
      return true;
    }
    inband.resize(static_cast<size_t>(ool_in_size));
    std::memcpy(inband.data(), reinterpret_cast<const void*>(static_cast<uintptr_t>(ool_in)),
                static_cast<size_t>(ool_in_size));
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
        !idroid::vm::range_in_guest(ool_addr, reply.bytes.size())) {
      out.ret = dd::kIOReturnBadArgument;
      return true;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(ool_addr)), reply.bytes.data(),
                reply.bytes.size());
    out.inband(nullptr, 0);
    out.u32(outsc);
    if (outsc) out.append(reply.scalars.data(), static_cast<size_t>(outsc) * 8);
    out.u64(reply.bytes.size());
    return true;
  }
  if (reply.bytes.size() > eff) {
    out.ret = dd::kIOReturnNoSpace;
    return true;
  }
  out.inband(reply.bytes.data(), static_cast<uint32_t>(reply.bytes.size()));
  out.u32(outsc);
  if (outsc) out.append(reply.scalars.data(), static_cast<size_t>(outsc) * 8);
  out.u64(0);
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
  // Only the process that actually maps VRAM owns scanout/hostlink (so a process
  // that merely queries IOFramebuffer methods cannot race for panel.sock).
  if (r == dd::kIOReturnSuccess && (mtype == dd::kFbVramMemory || mtype == 0) && !g_scanout_set) {
    idroid::hostlink::set_scanout(scanout_lock, scanout_unlock);
    g_scanout_set = true;
    // The link must actually serve (listen on the panel socket/tcp) and be told
    // when the managed VRAM changes; the guest never notifies it. Start the
    // listener once and the paced watcher that calls hostlink::changed().
    idroid::hostlink::start();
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

bool serve_impl(Kobj kind, const Request& rq, ReplySpec& out) {
  if (kind != Kobj::kIoConnect) return false;
  if (rq.id != 2863 && rq.id != 2865 && rq.id != 2866) return false;
  uint64_t tag = 0;
  if (!conn_tag(rq.kobj_data, &tag)) return false;
  const uint64_t node = tag;
  ConnCacheEntry* entry = conn_cache_slot(rq.kobj_data);
  ConnKind ckind = ConnKind::kUnknown;
  if (entry->index == rq.kobj_data && entry->tag == tag) {
    ckind = entry->kind;
    if (ckind == ConnKind::kOther) return false;
  } else {
    std::string cls;
    if (!io_class(node, &cls)) return false;
    const bool is_fb = (cls == "IONDRVFramebuffer") || io_conforms(node, "IOFramebuffer");
    const bool is_wr = (cls == "AppleGPUWrangler");
    ckind = is_fb ? ConnKind::kFb : (is_wr ? ConnKind::kWr : ConnKind::kOther);
    entry->index = rq.kobj_data;
    entry->tag = tag;
    entry->kind = ckind;
    if (ckind == ConnKind::kOther) return false;
  }
  const bool is_fb = (ckind == ConnKind::kFb);
  if (is_fb) {
    if (!ensure_fb_locked(node)) {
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

// ---------------------------------------------------------------------------
// hostlink scanout: the guest writes BGRX into the managed VRAM; the link reads
// it here (BGRX -> RGBA with alpha 255 happens inside kernel/hostlink.cpp).
// ---------------------------------------------------------------------------
bool scanout_lock(idroid::hostlink::Picture* p) {
  // The panel reads the returned pixels after this callback returns. Hold a
  // shared lock on g_scanout_mu through that read so shutdown (unique_lock)
  // cannot release the VRAM underneath it, without ever blocking IOKit calls.
  std::shared_lock<std::shared_mutex> lk(g_scanout_mu);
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
  // Fast-path reject non-display IOKit calls BEFORE touching g_mu.
  if (kind != Kobj::kIoConnect) return false;
  if (rq.id != 2863 && rq.id != 2865 && rq.id != 2866) return false;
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
  dd::fb_release(g_fb);
  g_wr.fb_registry_id = 0;
  g_wr.card_registry_id = 0;
  g_wr.accel_registry_id = 0;
  g_last_fb_discover_ms = 0;
  g_last_accel_discover_ms = 0;
  for (auto& entry : g_conn_cache) entry = {};
  idroid::gpu::set_surface_backing(0, 0, 0, 0);
}

}  // namespace idroid::mig
