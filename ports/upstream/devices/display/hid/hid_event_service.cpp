// SPDX-License-Identifier: GPL-3.0-or-later

#include "hid_event_service.h"
#include "hid_event_queue.h"
#include "../display_trace.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "api/platform_clock.h"
#include "commpage.h"
#include "hostlink.h"
#include "identity.h"
#include "iokit.h"
#include "ipc.h"
#include "mig.h"

namespace cider::devices::display::hid_event_service {
namespace {

namespace ch = cider::devices::display::hid;
using idroid::mig::Kobj;
using idroid::mig::ReplySpec;
using idroid::mig::Request;
using namespace cider::api;

constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xE00002C2);
constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xE00002C7);
constexpr int32_t kIOReturnNoMemory = static_cast<int32_t>(0xE00002BD);
constexpr int32_t kIOReturnNoDevice = static_cast<int32_t>(0xE00002C0);
constexpr uint32_t kHidEventServiceClientType = 0x65737563;  // 'esuc'
constexpr uint32_t kMaxInband = 64u << 20;

constexpr uint32_t kUsagePageGenericDesktop = 0x01, kUsageKeyboard = 0x06;
constexpr uint32_t kUsagePageKeyboard = 0x07, kUsagePointer = 0x02;
constexpr uint32_t kUsagePageConsumer = 0x0C, kUsageConsumerControl = 0x01;
constexpr uint32_t kUsagePageDigitizer = 0x0D, kUsageTouchScreen = 0x04;

// Per IOHIDEventService node in this process.  A connection without a mapped
// queue has only the service identity recorded until 2863 maps it.
struct Service {
  int node = -1;
  uint64_t sender = 0;
  uint32_t usage_page = 0, usage = 0;
  uint64_t input_time = 0;  // mach time of the latest event: queue times never go back
  uint32_t pointer_buttons = 0;
  ch::EventQueue queue;
  Service() = default;
  Service(Service&&) noexcept = default;
  Service& operator=(Service&&) noexcept = default;
  Service(const Service&) = delete;
  Service& operator=(const Service&) = delete;
};

std::mutex g_mu;
std::vector<Service> g_services;
std::map<uint32_t, std::set<int>> g_key_sources;
std::map<int, uint32_t> g_pointer_masks;

// IOHIDSystem EvGlobals: the one 64 KiB shared page WindowServer's
// IOHIDCreateSharedMemory (2863) maps.  Host-owned anonymous backing, same
// alias for every requester (matching kernel/iokit.cpp's static page); the
// guest ledger owns each mapping receipt's release.
constexpr uint64_t kEvGlobalsBytes = 64 * 1024;
std::unique_ptr<HostOwnedSharedBuffer> g_hid_system_page;
std::vector<GuestAllocation> g_hid_system_mappings;

HostOwnedSharedBuffer* ensure_hid_system_page_locked() {
  if (g_hid_system_page) return g_hid_system_page.get();
  VmError error{};
  std::unique_ptr<HostOwnedSharedBuffer> staged;
  if (HostOwnedSharedBuffer::create(kEvGlobalsBytes, staged, error) != VmStatus::ok || !staged)
    return nullptr;
  auto bytes = staged->host_bytes();
  if (bytes.size() < kEvGlobalsBytes) return nullptr;
  std::memset(bytes.data(), 0, kEvGlobalsBytes);
  g_hid_system_page = std::move(staged);
  return g_hid_system_page.get();
}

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

bool object_query(uint32_t id, uint64_t node, const std::vector<uint8_t>& payload,
                  ReplySpec& out) {
  Request rq{};
  rq.id = id;
  rq.kobj_data = node;
  rq.data = payload.empty() ? nullptr : payload.data();
  rq.data_size = static_cast<uint32_t>(payload.size());
  return idroid::iokit::serve(Kobj::kIoObject, rq, out);
}

// Uses only the original iokit::serve registry queries (2801 conforms, 2812
// property bytes, 2871 registry id); never recurses through mig::serve.
bool is_hid_service_node(int node) {
  if (node < 0) return false;
  ReplySpec o;
  if (!object_query(2801, static_cast<uint64_t>(node),
                    cstr_payload("IOHIDEventService"), o) ||
      o.ret != 0)
    return false;
  return rp_u32(o) != 0;
}

bool read_property_u32(int node, const char* name, uint32_t* out) {
  if (!out) return false;
  std::vector<uint8_t> p = cstr_payload(name);
  uint32_t cap = 16;
  p.insert(p.end(), reinterpret_cast<uint8_t*>(&cap),
           reinterpret_cast<uint8_t*>(&cap) + 4);
  ReplySpec o;
  if (!object_query(2812, static_cast<uint64_t>(node), p, o) || o.ret != 0) return false;
  if (o.payload.size() < 4) return false;
  const uint32_t n = rp_u32(o);
  if (n < 4 || o.payload.size() < 4u + n) return false;
  const uint8_t* data = o.payload.data() + 4;
  uint32_t v = 0;
  std::memcpy(&v, data, 4);
  *out = v;
  return true;
}

uint64_t query_sender(int node) {
  ReplySpec o;
  static const std::vector<uint8_t> empty;
  if (!object_query(2871, static_cast<uint64_t>(node), empty, o) || o.ret != 0) return 0;
  return rp_u64(o);
}

// A live connection's (generation << 32 | node) via the original 2817, releasing
// the temporary service send right on every path.
bool connection_node(uint64_t connection, int* node) {
  ReplySpec o;
  Request rq{};
  rq.id = 2817;
  rq.kobj_data = connection;
  if (!idroid::iokit::serve(Kobj::kIoConnect, rq, o)) return false;
  if (o.ports.empty() || !o.ports[0]) return false;
  const uint32_t svc = o.ports[0];
  uint64_t nd = 0;
  const Kobj k = idroid::ipc::kobject_of(svc, &nd);
  idroid::ipc::port_deallocate(svc);
  if (k != Kobj::kIoObject || nd == ~0ull) return false;
  const int n = static_cast<int>(nd);
  *node = n;
  return true;
}

// The translated ARM guest reads 24 MHz Mach ticks, not ikernel's internal
// nanoseconds. Keep recent panel sample times in that same domain.
uint64_t mach_time_of(uint64_t& floor, uint64_t host_ns) {
  uint64_t at = idroid::commpage::absolute_time();
  if (host_ns) {
    const uint64_t host_now = trace::now_ns();
    if (host_ns <= host_now && host_now - host_ns < 250000000ull)
      at -= host_now - host_ns;
  }
  const uint64_t ticks = ns_to_ticks(at, kArm64Clock);
  if (ticks > floor) floor = ticks;
  return floor;
}

ch::TouchGeometry touch_geometry() {
  const auto& panel = idroid::identity::get();
  const float w = static_cast<float>(idroid::iokit::g_panel_width ? idroid::iokit::g_panel_width
                                                                 : panel.panel_width);
  const float h = static_cast<float>(idroid::iokit::g_panel_height ? idroid::iokit::g_panel_height
                                                                  : panel.panel_height);
  const float ppi = static_cast<float>(idroid::iokit::g_panel_ppi ? idroid::iokit::g_panel_ppi
                                                                  : panel.panel_ppi);
  ch::TouchGeometry geom;
  geom.rim_x = w > 0.f ? 2.0f / 25.4f * ppi / w : 0.f;
  geom.rim_y = h > 0.f ? 2.0f / 25.4f * ppi / h : 0.f;
  geom.mac = idroid::identity::mac();
  return geom;
}

float abs_float(float v) { return v < 0.f ? -v : v; }

// Notification: an empty message to the port the guest registered (same header
// as kernel/iokit.cpp's data_queue_put).
void send_wake(void*, uint32_t port) {
  if (!port) return;
  uint32_t msg[6] = {20 /*MAKE_SEND*/, 24, port, 0, 0, 0};
  idroid::ipc::kernel_send(port, 20, reinterpret_cast<const uint8_t*>(msg), sizeof msg);
}

Service* find_service_locked(uint32_t page, uint32_t usage) {
  for (auto& s : g_services)
    if (s.usage_page == page && s.usage == usage) return &s;
  return nullptr;
}

Service* ensure_service_locked(int node) {
  for (auto& s : g_services)
    if (s.node == node) return &s;
  Service s;
  s.node = node;
  s.sender = query_sender(node);
  (void)read_property_u32(node, "PrimaryUsagePage", &s.usage_page);
  (void)read_property_u32(node, "PrimaryUsage", &s.usage);
  s.queue.set_notifier(&send_wake, nullptr);
  g_services.push_back(std::move(s));
  return &g_services.back();
}

void panel_key_locked(uint32_t key, bool down) {
  const uint32_t page = key >> 16, usage = key & 0xffff;
  Service* d = (page == kUsagePageKeyboard) ? find_service_locked(kUsagePageGenericDesktop, kUsageKeyboard)
                                            : nullptr;
  if (!d) d = find_service_locked(kUsagePageConsumer, kUsageConsumerControl);
  if (!d) return;
  const uint64_t timestamp = mach_time_of(d->input_time, 0);
  d->queue.enqueue_key(d->sender, page, usage, down, timestamp);
}

// Updates one panel connection's held pointer buttons, returning true when it
// had an entry before.
bool set_pointer_mask_locked(int source, uint32_t mask) {
  auto it = g_pointer_masks.find(source);
  if (it != g_pointer_masks.end()) {
    if (mask) it->second = mask;
    else g_pointer_masks.erase(it);
    return true;
  }
  if (mask) g_pointer_masks[source] = mask;
  return false;
}

uint32_t pointer_mask_locked() {
  uint32_t mask = 0;
  for (auto& p : g_pointer_masks) mask |= p.second;
  return mask & ch::kPointerButtonMask;
}

bool pointer_from_host_locked(Service& p, double x, double y, uint64_t host_ns, bool absolute) {
  const uint32_t buttons = pointer_mask_locked();
  const uint64_t timestamp = mach_time_of(p.input_time, host_ns);
  const bool queued = p.queue.enqueue_pointer(p.sender, p.pointer_buttons, buttons, x, y, absolute, timestamp);
  p.pointer_buttons = buttons;
  return queued;
}

// Hostlink input sink.  Installed after the iokit 2862 open for a translated
// IOHIDEventService; hostlink calls it on its panel reader thread.
void input_sink(const idroid::hostlink::Input& in) {
  if (in.kind == idroid::hostlink::Input::kPointer) {
    const uint64_t enter = trace::enabled ? trace::now_ns() : 0;
    uint64_t locked = 0, done = 0;
    int nonempty = -1;
    bool queued = false;
    {
      std::lock_guard<std::mutex> hold(g_mu);
      if (enter) locked = trace::now_ns();
      if (Service* p = find_service_locked(kUsagePageGenericDesktop, kUsagePointer)) {
        set_pointer_mask_locked(in.source, in.a & ch::kPointerButtonMask);
        if (enter) nonempty = p->queue.nonempty_snapshot();
        queued = pointer_from_host_locked(*p, in.x, in.y, in.time_ns, (in.b & 1) != 0);
      }
      if (enter) done = trace::now_ns();
    }
    // The panel may omit its timestamp. Hostlink also supplies one for
    // deferred motion. Neither is an ID linking this input to a frame.
    if (enter)
      std::fprintf(stderr, "frame-hid: sample_ns=%llu enter_ns=%llu locked_ns=%llu done_ns=%llu "
                           "nonempty=%d queued=%d\n",
                   static_cast<unsigned long long>(in.time_ns), static_cast<unsigned long long>(enter),
                   static_cast<unsigned long long>(locked), static_cast<unsigned long long>(done),
                   nonempty, queued);
    return;
  }
  std::lock_guard<std::mutex> hold(g_mu);
  if (in.kind == idroid::hostlink::Input::kDisconnected) {
    for (auto it = g_key_sources.begin(); it != g_key_sources.end();) {
      it->second.erase(in.source);
      if (it->second.empty()) {
        const uint32_t key = it->first;
        panel_key_locked(key, false);
        it = g_key_sources.erase(it);
      } else {
        ++it;
      }
    }
    if (set_pointer_mask_locked(in.source, 0)) {
      if (Service* p = find_service_locked(kUsagePageGenericDesktop, kUsagePointer))
        pointer_from_host_locked(*p, 0.0, 0.0, 0, false);
    }
    if (Service* d = find_service_locked(kUsagePageDigitizer, kUsageTouchScreen)) {
      const uint64_t timestamp = mach_time_of(d->input_time, 0);
      d->queue.touch_disconnected(d->sender, in.source, timestamp, touch_geometry());
    }
    return;
  }
  if (in.kind == idroid::hostlink::Input::kKey) {
    const uint32_t page = in.a >> 16, usage = in.a & 0xffff;
    if ((page == kUsagePageKeyboard && usage <= 0xff) ||
        (page == kUsagePageConsumer && usage <= 0x3ff)) {
      if (in.b) {
        g_key_sources[in.a].insert(in.source);
      } else if (auto it = g_key_sources.find(in.a); it != g_key_sources.end()) {
        it->second.erase(in.source);
        if (!it->second.empty()) return;
        g_key_sources.erase(it);
      }
    }
    panel_key_locked(in.a, in.b != 0);
    return;
  }
  if (in.kind == idroid::hostlink::Input::kWheel) {
    Service* d = find_service_locked(kUsagePageGenericDesktop, kUsagePointer);
    if (!d) d = find_service_locked(kUsagePageConsumer, kUsageConsumerControl);
    if (d && abs_float(in.x) < 4096.f && abs_float(in.y) < 4096.f) {
      const uint64_t timestamp = mach_time_of(d->input_time, 0);
      (void)d->queue.enqueue_scroll(d->sender, in.x, in.y, timestamp);
    }
    return;
  }
  if (in.kind == idroid::hostlink::Input::kTouch) {
    if (Service* d = find_service_locked(kUsagePageDigitizer, kUsageTouchScreen)) {
      const uint64_t timestamp = mach_time_of(d->input_time, in.time_ns);
      (void)d->queue.touch_event(d->sender, in.source, in.a, in.b, in.x, in.y, timestamp,
                                 touch_geometry());
    }
    return;
  }
  // kKeyboardKey (hotplug external keyboard slot), kTrackpad gesture fallback,
  // gamepad/mouse/sensor/stylus streams are not part of the built-in services
  // WindowServer opens in the translated desktop evidence; they are left
  // undelivered rather than approximated.
}

void register_open(int node, const Request& rq, ReplySpec& out) {
  if (out.ret != 0 || out.ports.empty() || !out.ports[0]) return;
  if (!rq.data || rq.data_size < 4) return;
  uint32_t type = 0;
  std::memcpy(&type, rq.data, 4);
  if (type != kHidEventServiceClientType) return;
  uint64_t opened = ~0ull;
  if (idroid::ipc::kobject_of(out.ports[0], &opened) != Kobj::kIoConnect) return;
  std::lock_guard<std::mutex> hold(g_mu);
  (void)ensure_service_locked(node);
  // iokit 2862 installed input_from_host for the native HID producer.  In
  // translated mode the queue is a guest-shared HostOwnedSharedBuffer, so the
  // sink must write through this module's per-service queues.
  idroid::hostlink::set_input_sink(&input_sink);
}

bool handle_method(int node, const Request& rq, ReplySpec& out) {
  (void)node;
  out.ret = kIOReturnBadArgument;
  // The translated kernel guard refuses asynchronous calls; the evidence's
  // IOHIDEventServiceUserClient is synchronous.
  if (rq.id == 2866) {
    out.ret = kIOReturnUnsupported;
    return true;
  }
  ch::MethodArguments args;
  if (!ch::parse_method_arguments(rq.data, rq.data_size, &args)) return true;
  if (args.ool_in_size) {
    if (!args.ool_in || args.ool_in_size > kMaxInband) return true;
    auto* provider = current_guest_memory_provider();
    if (!provider) return true;
    VmError error{};
    if (provider->accessible(args.ool_in, static_cast<size_t>(args.ool_in_size),
                             MemoryProtection::read, error) != VmStatus::ok)
      return true;
  }
  // OOL outputs are not produced by the selectors served here (open/close have
  // no payload); never dereference guest-supplied output addresses.
  (void)args.ool_addr;
  (void)args.ool_out;
  // IOHIDEventServiceUserClient: 0 open(options), 1 close.  The native HID
  // path accepts both without a payload; the real queue is the 2863 mapping.
  if (args.selector <= 1) {
    // Even an empty io_connect_method reply needs both counts and the OOL
    // length. A bare kern_return_t makes the HID plug-in close before mapping.
    out.ret = 0;
    out.method_output(nullptr, 0, nullptr, 0, 0);
    return true;
  }
  // copyEvent (2) / set element (3) / others: the built-in keyboard, pointer,
  // consumer and digitizer services do not answer them in the native path
  // either.  Motion orientation/ringer copyEvent and hotplug LED elements are
  // outside the WindowServer evidence and stay honestly unsupported here.
  out.ret = kIOReturnUnsupported;
  return true;
}

bool handle_map(int node, const Request& rq, ReplySpec& out) {
  out.ret = kIOReturnBadArgument;
  if (!rq.data || rq.data_size < 4) return true;
  uint32_t mtype = 0;
  std::memcpy(&mtype, rq.data, 4);
  if (mtype != 0) {
    out.ret = kIOReturnUnsupported;
    return true;
  }
  auto* provider = current_guest_memory_provider();
  if (!provider) {
    out.ret = kIOReturnUnsupported;
    return true;
  }
  std::lock_guard<std::mutex> hold(g_mu);
  Service* s = ensure_service_locked(node);
  if (!s) {
    out.ret = kIOReturnNoDevice;
    return true;
  }
  if (!s->queue.create()) {
    out.ret = kIOReturnNoMemory;
    return true;
  }
  VmError error{};
  uint64_t address = 0, size = 0;
  if (!s->queue.mapped_for_guest(*provider, &address, &size, error)) {
    if (!guest_host_shared_mapping_provider(provider))
      out.ret = kIOReturnUnsupported;
    else if (error.status == VmStatus::out_of_memory || error.status == VmStatus::host_error)
      out.ret = kIOReturnNoMemory;
    else if (error.status == VmStatus::permission_denied ||
             error.status == VmStatus::invalid_argument)
      out.ret = kIOReturnBadArgument;
    else
      out.ret = kIOReturnNoMemory;
    return true;
  }
  out.ret = 0;
  out.u64(address);
  out.u64(size);
  return true;
}

bool handle_notify(int node, const Request& rq, ReplySpec& out) {
  out.ret = 0;
  if (rq.nports > 1) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  const uint32_t port = rq.nports ? rq.ports[0] : 0;
  std::lock_guard<std::mutex> hold(g_mu);
  Service* s = ensure_service_locked(node);
  if (!s) {
    out.ret = kIOReturnNoDevice;
    return true;
  }
  s->queue.set_wake_port(port);
  return true;
}

}  // namespace

bool hid_system_connection_node(uint64_t connection, int* node) {
  if (!connection_node(connection, node) || *node < 0) return false;
  ReplySpec o;
  return object_query(2801, static_cast<uint64_t>(*node),
                      cstr_payload("IOHIDSystem"), o) &&
         o.ret == 0 && rp_u32(o) != 0;
}

bool restore_native_hid_system_io(const Request& rq, ReplySpec& out) {
  // Translated IOHIDSystem (IOHIDParamUserClient) keeps the native ABI.  The
  // translated-mode guards in iokit::serve (2863 refuses every connection
  // memory; 2865 refuses every selector but 9) reject everything before
  // accepting("IOHIDSystem") and the EvGlobals branch could answer, so
  // WindowServer dies: 2865 open(0)/close(1) with kIOReturnUnsupported and 2863
  // IOHIDCreateSharedMemory likewise.  Answer exactly what kernel/iokit.cpp
  // answers natively on this very connection: 2863 -> the EvGlobals page, a
  // 64 KiB host-owned anonymous backing shared into the current Guest through
  // the GuestHostSharedMappingProvider capability (never a host pointer), and
  // an accepting user client's zeroed outputs for 2865 (method_output's
  // count/ool semantics).  Nothing else here is an IOHIDSystem request and the
  // caller keeps its existing path.
  if (rq.id != 2863 && rq.id != 2865) return false;
  if (!current_guest_access()) return false;
  int node = -1;
  if (!hid_system_connection_node(rq.kobj_data, &node)) return false;
  if (rq.id == 2863) {
    out.ret = kIOReturnBadArgument;
    if (!rq.data || rq.data_size < 4) return true;
    uint32_t mtype = 0;
    std::memcpy(&mtype, rq.data, 4);
    if (mtype != 0) {
      out.ret = kIOReturnUnsupported;
      return true;
    }
    auto* provider = current_guest_memory_provider();
    if (!provider) {
      out.ret = kIOReturnUnsupported;
      return true;
    }
    std::lock_guard<std::mutex> hold(g_mu);
    HostOwnedSharedBuffer* page = ensure_hid_system_page_locked();
    if (!page) {
      out.ret = kIOReturnNoMemory;
      return true;
    }
    auto* mapper = guest_host_shared_mapping_provider(provider);
    if (!mapper) {
      out.ret = kIOReturnUnsupported;
      return true;
    }
    for (const auto& m : g_hid_system_mappings) {
      if (m.range.size() == kEvGlobalsBytes &&
          provider->mapping_lifetime(m.range.start, m.range.size(),
                                     MemoryProtection::read | MemoryProtection::write) ==
              m.lifetime) {
        out.ret = 0;
        out.u64(m.range.start);
        out.u64(m.range.size());
        return true;
      }
    }
    VmError error{};
    GuestAllocation allocation{};
    if (mapper->map_host_shared(*page, 0, MemoryProtection::read | MemoryProtection::write,
                                false, allocation, error) != VmStatus::ok ||
        !allocation.range.start || allocation.range.size() != kEvGlobalsBytes) {
      out.ret = (error.status == VmStatus::out_of_memory || error.status == VmStatus::host_error)
                    ? kIOReturnNoMemory
                    : kIOReturnBadArgument;
      return true;
    }
    g_hid_system_mappings.push_back(allocation);
    out.ret = 0;
    out.u64(allocation.range.start);
    out.u64(allocation.range.size());
    return true;
  }
  ch::MethodArguments args;
  if (!ch::parse_method_arguments(rq.data, rq.data_size, &args)) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  if (args.selector > 1) return false;
  out.method_output(nullptr, 0, nullptr, 0, 0);
  return true;
}

bool serve(Kobj kind, const Request& rq, ReplySpec& out) {
  // Native execution is handled by kernel/iokit.cpp unchanged.
  if (!current_guest_access()) return false;
  if (kind == Kobj::kIoObject && rq.id == 2862) {
    const int node = static_cast<int>(rq.kobj_data);
    if (node < 0 || !is_hid_service_node(node)) return false;
    if (!idroid::iokit::serve(kind, rq, out)) return false;
    register_open(node, rq, out);
    return true;
  }
  if (kind != Kobj::kIoConnect) return false;
  if (rq.id != 2863 && rq.id != 2865 && rq.id != 2866 && rq.id != 2818 && rq.id != 2867)
    return false;
  int node = -1;
  if (!connection_node(rq.kobj_data, &node) || !is_hid_service_node(node)) return false;
  if (rq.id == 2863) return handle_map(node, rq, out);
  if (rq.id == 2818 || rq.id == 2867) return handle_notify(node, rq, out);
  return handle_method(node, rq, out);
}

void shutdown() {
  std::lock_guard<std::mutex> hold(g_mu);
  for (auto& s : g_services) s.queue.reset();
  g_services.clear();
  g_key_sources.clear();
  g_pointer_masks.clear();
  // EvGlobals mappings stay in the guest ledger; only host ownership drops.
  g_hid_system_mappings.clear();
  g_hid_system_page.reset();
}

}  // namespace cider::devices::display::hid_event_service
