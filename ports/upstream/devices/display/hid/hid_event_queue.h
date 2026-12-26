// SPDX-License-Identifier: GPL-3.0-or-later
//
// Translated-mode IOHIDEventService event queue (portable, no kernel headers).
//
// The queue lives in a host-owned anonymous shared buffer
// (cider::api::HostOwnedSharedBuffer).  The guest receives its own mapping of
// that same backing through the scoped GuestHostSharedMappingProvider; the host
// byte view is never returned to the guest as an address.  The guest advances
// the queue head in its mapping; producers write entries and advance the tail
// through the host view.  A notification fires only when the queue goes from
// empty to non-empty, matching kernel/iokit.cpp's data_queue_put.

#pragma once

#include "api/host_shared_buffer.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <span>
#include <utility>
#include <vector>

namespace cider::devices::display::hid {

using namespace cider::api;

inline constexpr uint32_t kHidQueueBytes = 0x10000;
// IODataQueueMemory: u32 queueSize, u32 head, u32 tail, entries (u32 size, data).
// After the queue an IODataQueueAppendix (u32 version, mach_msg_header_t), 28 bytes.
inline constexpr uint32_t kHidQueueHeaderBytes = 12;
inline constexpr uint32_t kHidAppendixBytes = 28;
inline constexpr uint32_t kHidQueueSize = kHidQueueBytes - kHidQueueHeaderBytes - kHidAppendixBytes;
static_assert(kHidQueueBytes % HostOwnedSharedBuffer::kAlignment == 0);
static_assert(kHidQueueSize == 65496);

inline constexpr uint32_t kHidOptAbsolute = 1;
inline constexpr uint32_t kPointerButtonCount = 5;
inline constexpr uint32_t kPointerButtonMask = (1u << kPointerButtonCount) - 1;

struct HidEventHeader {
  uint64_t timestamp, sender;
  uint32_t options, attribute_length, event_count;
} __attribute__((packed));
static_assert(sizeof(HidEventHeader) == 28);

struct HidKeyboardEventData {
  uint32_t size, type, options;
  uint8_t depth, reserved[3];
  uint16_t usage_page, usage;
  uint32_t down, flags, press_count;
} __attribute__((packed));
static_assert(sizeof(HidKeyboardEventData) == 32);

struct HidPointerEventData {
  uint32_t size, type, options;
  uint8_t depth, reserved[3];
  double x, y, z;
  uint32_t button_mask, pad;
} __attribute__((packed));
static_assert(sizeof(HidPointerEventData) == 48);

// macOS 15 x86_64 pointer layout: signed 16.16 fixed-point axes.
struct HidPointerEventDataFixed {
  uint32_t size, type, options;
  uint8_t depth, reserved[3];
  int32_t x, y, z;
  uint32_t button_mask;
} __attribute__((packed));
static_assert(sizeof(HidPointerEventDataFixed) == 32);

struct HidButtonEventData {
  uint32_t size, type, options;
  uint8_t depth, reserved[3];
  uint32_t mask, pressure;
  uint8_t number, clicks, pad[2];
  uint32_t state;
} __attribute__((packed));
static_assert(sizeof(HidButtonEventData) == 32);

struct HidScrollEventData {
  uint32_t size, type, options;
  uint8_t depth, reserved[3];
  int32_t x, y, z;
} __attribute__((packed));
static_assert(sizeof(HidScrollEventData) == 28);

struct HidDigitizerEventData {
  uint32_t size, type, options;
  uint8_t depth, reserved[3];
  double x, y, z;
  uint32_t transducer_index, transducer_type, identity, event_mask, child_event_mask,
      button_mask;
  double tip_pressure, barrel_pressure, twist;
  uint32_t orientation_type, pad;
  double quality, density, irregularity, major_radius, minor_radius, accuracy;
  uint32_t generation, will_update_mask, did_update_mask, pad2;
} __attribute__((packed));
static_assert(sizeof(HidDigitizerEventData) == 160);

// Geometry needed by digitizer edge detection, supplied by the kernel glue
// (which knows idroid::identity / iokit panel dimensions).
struct TouchGeometry {
  float rim_x = 0.f, rim_y = 0.f;
  bool mac = true;
};

// One event queue per IOHIDEventService node in this process.  Not
// thread-safe by itself; the service module holds a mutex around every call.
inline constexpr uint32_t kMaxScalars = 16;
inline constexpr uint32_t kMaxInbandBytes = 64u << 20;

// io_connect_method / io_connect_async_method argument layout, matching
// kernel/iokit.cpp's Reader and platform/mated method calls.  The caller still
// decides which selectors are supported; this only validates bounds so a
// malformed guest request cannot wrap or walk past the message.
struct MethodArguments {
  uint32_t selector = 0, scalar_count = 0;
  std::vector<uint64_t> scalars;
  uint32_t inband_length = 0;
  uint64_t ool_in = 0, ool_in_size = 0;
  uint32_t inband_out = 0, scalar_out = 0;
  uint64_t ool_addr = 0, ool_out = 0;
  bool bad = false;
};

inline bool parse_method_arguments(const uint8_t* data, uint32_t size, MethodArguments* out) {
  if (!out) return false;
  *out = {};
  out->bad = true;
  if (!data || size < 4) return false;
  size_t off = 0;
  auto need = [&](size_t n) {
    if (off > size || n > size - off) return false;
    return true;
  };
  auto u32 = [&]() {
    uint32_t v = 0;
    std::memcpy(&v, data + off, 4);
    off += 4;
    return v;
  };
  auto u64 = [&]() {
    uint64_t v = 0;
    std::memcpy(&v, data + off, 8);
    off += 8;
    return v;
  };
  if (!need(8)) return false;
  out->selector = u32();
  out->scalar_count = u32();
  if (out->scalar_count > kMaxScalars) return false;
  if (!need(static_cast<size_t>(out->scalar_count) * 8)) return false;
  out->scalars.resize(out->scalar_count);
  if (out->scalar_count) {
    std::memcpy(out->scalars.data(), data + off,
                static_cast<size_t>(out->scalar_count) * 8);
    off += static_cast<size_t>(out->scalar_count) * 8;
  }
  if (!need(4)) return false;
  out->inband_length = u32();
  if (out->inband_length > kMaxInbandBytes) return false;
  const uint64_t padded = (static_cast<uint64_t>(out->inband_length) + 3u) & ~uint64_t{3u};
  if (padded > size - off) return false;
  off += static_cast<size_t>(padded);
  if (!need(40)) return false;
  out->ool_in = u64();
  out->ool_in_size = u64();
  out->inband_out = u32();
  out->scalar_out = u32();
  out->ool_addr = u64();
  out->ool_out = u64();
  if (out->inband_out > kMaxInbandBytes || out->scalar_out > kMaxScalars) return false;
  out->bad = false;
  return true;
}

class EventQueue {
 public:
  using WakeFn = void (*)(void* ctx, uint32_t port);

  EventQueue() = default;
  EventQueue(const EventQueue&) = delete;
  EventQueue& operator=(const EventQueue&) = delete;
  EventQueue(EventQueue&&) noexcept = default;
  EventQueue& operator=(EventQueue&&) noexcept = default;

  // Creates the host-owned backing and initializes the IODataQueueMemory
  // header.  The buffer is not mapped into a guest until mapped() succeeds.
  bool create() {
    if (backing_) return true;
    VmError error{};
    std::unique_ptr<HostOwnedSharedBuffer> staged;
    if (HostOwnedSharedBuffer::create(kHidQueueBytes, staged, error) != VmStatus::ok || !staged)
      return false;
    auto bytes = staged->host_bytes();
    if (bytes.size() < kHidQueueBytes) return false;
    std::memset(bytes.data(), 0, kHidQueueBytes);
    put_u32(bytes.data(), 0, kHidQueueSize);
    backing_ = std::move(staged);
    return true;
  }

  bool open() const noexcept { return bool(backing_); }
  size_t size() const noexcept { return backing_ ? backing_->size() : 0; }

  // Drops host ownership and all mapping records.  Guest aliases remain the
  // guest ledger's to release; this object never claims their release.
  void reset() {
    mappings_.clear();
    backing_.reset();
    wake_port_ = 0;
    wake_fn_ = nullptr;
    wake_ctx_ = nullptr;
    previous_buttons_ = 0;
    for (auto& f : fingers_) f = {};
  }

  void set_notifier(WakeFn fn, void* ctx) {
    wake_fn_ = fn;
    wake_ctx_ = ctx;
  }
  void set_wake_port(uint32_t port) { wake_port_ = port; }
  uint32_t wake_port() const noexcept { return wake_port_; }

  // Returns the guest address of the shared queue for the scoped provider.
  // Reuses a live mapping with the same lifetime; otherwise asks the provider
  // for a fresh host-shared mapping.  Never returns the host byte pointer.
  bool mapped_for_guest(GuestMemoryProvider& provider, uint64_t* address, uint64_t* size,
                        VmError& error) {
    if (!backing_ || !address || !size) return false;
    constexpr auto prot = MemoryProtection::read | MemoryProtection::write;
    const auto length = static_cast<uint64_t>(backing_->size());
    // A mapping receipt is valid only in the guest ledger that created it.
    // Scoped providers are transient per dispatch, so keep one record per
    // live guest ledger and select the one the current provider still owns.
    for (const auto& m : mappings_) {
      if (m.range.size() == length &&
          provider.mapping_lifetime(m.range.start, m.range.size(), prot) == m.lifetime) {
        *address = m.range.start;
        *size = m.range.size();
        return true;
      }
    }
    auto* mapper = guest_host_shared_mapping_provider(&provider);
    if (!mapper) {
      error = {};
      error.status = VmStatus::host_error;
      return false;
    }
    GuestAllocation allocation{};
    if (mapper->map_host_shared(*backing_, 0, prot, false, allocation, error) != VmStatus::ok ||
        !allocation.range.start || allocation.range.size() != length)
      return false;
    mappings_.push_back(allocation);
    *address = allocation.range.start;
    *size = allocation.range.size();
    return true;
  }

  uint32_t notifying_mappings_for_test() const noexcept { return static_cast<uint32_t>(mappings_.size()); }

  // Appends one already-serialized IOHIDEvent entry.  Same circular-buffer
  // rules and empty-to-nonempty notification as kernel/iokit.cpp.
  bool enqueue(const void* data, uint32_t size) {
    if (!backing_ || !data || !size || size > kHidQueueSize - 4) return false;
    if (!wake_port_) return false;
    auto bytes = backing_->host_bytes();
    if (bytes.size() < kHidQueueBytes) return false;
    auto* q = reinterpret_cast<uint32_t*>(bytes.data());
    uint8_t* entries = bytes.data() + kHidQueueHeaderBytes;
    uint32_t head = __atomic_load_n(&q[1], __ATOMIC_ACQUIRE);
    uint32_t tail = __atomic_load_n(&q[2], __ATOMIC_ACQUIRE);
    const uint32_t entry = size + 4;
    uint32_t new_tail = 0;
    if (tail >= head) {
      if (tail + entry <= kHidQueueSize) {
        std::memcpy(entries + tail, &size, 4);
        std::memcpy(entries + tail + 4, data, size);
        new_tail = tail + entry;
      } else if (head > entry) {  // wraps: the size at the old tail tells the reader so
        std::memcpy(entries, &size, 4);
        if (kHidQueueSize - tail >= 4) std::memcpy(entries + tail, &size, 4);
        std::memcpy(entries + 4, data, size);
        new_tail = entry;
      } else {
        return false;  // full
      }
    } else if (head - tail > entry) {
      std::memcpy(entries + tail, &size, 4);
      std::memcpy(entries + tail + 4, data, size);
      new_tail = tail + entry;
    } else {
      return false;
    }
    __atomic_store_n(&q[2], new_tail, __ATOMIC_RELEASE);
    if (tail == __atomic_load_n(&q[1], __ATOMIC_ACQUIRE)) {
      if (wake_fn_) wake_fn_(wake_ctx_, wake_port_);
    }
    return true;
  }

  bool enqueue_key(uint64_t sender, uint32_t usage_page, uint32_t usage, bool down,
                   uint64_t timestamp) {
    struct {
      HidEventHeader h;
      HidKeyboardEventData e;
    } __attribute__((packed)) q{};
    q.h.timestamp = timestamp;
    q.h.sender = sender;
    q.h.options = kHidOptAbsolute;
    q.h.event_count = 1;
    q.e.size = sizeof q.e;
    q.e.type = 3;  // keyboard
    q.e.options = kHidOptAbsolute;
    q.e.usage_page = static_cast<uint16_t>(usage_page);
    q.e.usage = static_cast<uint16_t>(usage);
    q.e.down = down ? 1u : 0u;
    q.e.press_count = 1;
    return enqueue(&q, sizeof q);
  }

  bool enqueue_pointer(uint64_t sender, uint32_t previous, uint32_t buttons, double x,
                       double y, bool absolute, uint64_t timestamp) {
    previous_buttons_ = buttons;
    const uint32_t changed = previous ^ buttons;
#if defined(__x86_64__)
    struct {
      HidEventHeader h;
      HidPointerEventDataFixed e;
      HidButtonEventData children[kPointerButtonCount];
    } __attribute__((packed)) q{};
    q.h.timestamp = timestamp;
    q.h.sender = sender;
    q.h.options = absolute ? kHidOptAbsolute : 0;
    q.h.event_count = 1;
    q.e.size = sizeof q.e;
    q.e.type = 17;  // kIOHIDEventTypePointer
    q.e.options = absolute ? kHidOptAbsolute : 0;
    const double vx = absolute ? (x < 0.0 ? 0.0 : x > 1.0 ? 1.0 : x) : x;
    const double vy = absolute ? (y < 0.0 ? 0.0 : y > 1.0 ? 1.0 : y) : y;
    auto to_fixed = [](double v) -> int32_t {
      const double scaled = v * 65536.0;
      if (scaled >= 2147483647.0) return INT32_MAX;
      if (scaled <= -2147483648.0) return INT32_MIN;
      return static_cast<int32_t>(scaled >= 0.0 ? scaled + 0.5 : scaled - 0.5);
    };
    q.e.x = to_fixed(vx);
    q.e.y = to_fixed(vy);
    q.e.z = 0;
    q.e.button_mask = buttons;
    uint32_t n = 0;
    for (uint32_t bit = 0; bit < kPointerButtonCount && (changed >> bit); ++bit) {
      const uint32_t mask = 1u << bit;
      if (!(changed & mask)) continue;
      HidButtonEventData button{};
      button.size = sizeof button;
      button.type = 2;
      button.options = kHidOptAbsolute;
      button.depth = 1;
      button.mask = buttons;
      button.number = static_cast<uint8_t>(bit + 1);
      button.clicks = 1;
      button.state = (buttons & mask) != 0;
      button.pressure = button.state << 16;
      q.children[n++] = button;
    }
    q.h.event_count += n;
    return enqueue(&q, sizeof q.h + sizeof q.e + n * sizeof(HidButtonEventData));
#else
    struct Child {
      HidEventHeader h;
      HidButtonEventData e;
    } __attribute__((packed));
    struct {
      HidEventHeader h;
      HidPointerEventData e;
      Child children[kPointerButtonCount];
    } __attribute__((packed)) q{};
    q.h.timestamp = timestamp;
    q.h.sender = sender;
    q.h.options = absolute ? kHidOptAbsolute : 0;
    q.h.event_count = 1;
    q.e.size = sizeof q.e;
    q.e.type = 17;  // kIOHIDEventTypePointer
    q.e.options = absolute ? kHidOptAbsolute : 0;
    q.e.x = absolute ? (x < 0.0 ? 0.0 : x > 1.0 ? 1.0 : x) : x;
    q.e.y = absolute ? (y < 0.0 ? 0.0 : y > 1.0 ? 1.0 : y) : y;
    q.e.z = 0.0;
    q.e.button_mask = buttons;
    uint32_t n = 0;
    for (uint32_t bit = 0; bit < kPointerButtonCount && (changed >> bit); ++bit) {
      const uint32_t mask = 1u << bit;
      if (!(changed & mask)) continue;
      HidButtonEventData button{};
      button.size = sizeof button;
      button.type = 2;
      button.options = kHidOptAbsolute;
      button.depth = 1;
      button.mask = buttons;
      button.number = static_cast<uint8_t>(bit + 1);
      button.clicks = 1;
      button.state = (buttons & mask) != 0;
      button.pressure = button.state << 16;
      q.children[n++].e = button;
    }
    q.h.event_count += n;
    for (uint32_t i = 0; i < n; ++i) {
      q.children[i].h = q.h;
      q.children[i].h.options = kHidOptAbsolute;
    }
    return enqueue(&q, sizeof q.h + sizeof q.e + n * sizeof(Child));
#endif
  }

  bool enqueue_scroll(uint64_t sender, float x, float y, uint64_t timestamp) {
    if (!(fabs_float(x) < 32768.f && fabs_float(y) < 32768.f)) return false;
    struct {
      HidEventHeader h;
      HidScrollEventData e;
    } __attribute__((packed)) q{};
    q.h.timestamp = timestamp;
    q.h.sender = sender;
    q.h.event_count = 1;
    q.e.size = sizeof q.e;
    q.e.type = 6;  // scroll
    q.e.x = static_cast<int32_t>(round_float(x * 65536.f));
    q.e.y = static_cast<int32_t>(round_float(y * 65536.f));
    return enqueue(&q, sizeof q);
  }

  // A touch becomes a digitizer hand collection with one finger child per
  // changed/active contact, matching kernel/iokit.cpp's touch_from_host.
  bool touch_event(uint64_t sender, int source, uint32_t finger, uint32_t phase, float x,
                   float y, uint64_t timestamp, const TouchGeometry& geom) {
    if (finger >= 5 || phase > 3) return false;
    auto& f = fingers_[finger];
    if (phase == 0) {
      // A new panel may already be taking input while the old connection is closing.
      if (f.down) touch_from_host(sender, finger, 3, f.x, f.y, timestamp, geom);
      f.source = source;
    } else if (f.source != source) {
      return false;
    }
    return touch_from_host(sender, finger, phase, x, y, timestamp, geom);
  }

  // Cancels contacts owned by a disconnected panel connection.
  void touch_disconnected(uint64_t sender, int source, uint64_t timestamp,
                          const TouchGeometry& geom) {
    for (uint32_t i = 0; i < 5; ++i) {
      auto& f = fingers_[i];
      if (f.down && f.source == source) touch_from_host(sender, i, 3, f.x, f.y, timestamp, geom);
    }
  }

 private:
  struct FingerState {
    bool down = false, from_edge = false;
    int source = -1;
    float x = 0.f, y = 0.f;
  };

  static float fabs_float(float v) { return v < 0.f ? -v : v; }
  static float round_float(float v) {
    return static_cast<float>(static_cast<int32_t>(v >= 0.f ? v + 0.5f : v - 0.5f));
  }
  static void put_u32(uint8_t* base, size_t off, uint32_t v) {
    std::memcpy(base + off, &v, 4);
  }

  bool touch_from_host(uint64_t sender, uint32_t finger, uint32_t phase, float x, float y,
                       uint64_t timestamp, const TouchGeometry& geom) {
    if (finger >= 5 || phase > 3) return false;
    auto& f = fingers_[finger];
    if ((phase == 0) == f.down) return false;  // a second down, or a move/up with no contact
    f.x = x < 0.f ? 0.f : x > 1.f ? 1.f : x;
    f.y = y < 0.f ? 0.f : y > 1.f ? 1.f : y;
    f.down = phase < 2;
    enum : uint32_t {
      kRange = 1,
      kTouch = 2,
      kPosition = 4,
      kCancel = 1u << 7,
      kFromEdgeTip = 1u << 11
    };
    constexpr uint32_t kOptRange = 1u << 16, kOptTouch = 1u << 17,
                       kOptDisplayIntegrated = 1u << 19, kOptCollection = 1u << 1;
    constexpr uint32_t kDigitizer = 11, kHand = 3, kFinger = 2;
    uint32_t change = phase == 1 ? kPosition : (kRange | kTouch);
    if (phase == 0)
      f.from_edge = f.x < geom.rim_x || f.x > 1.f - geom.rim_x ||
                    f.y < geom.rim_y || f.y > 1.f - geom.rim_y;
    if (phase == 3) change |= kCancel;
    if (f.from_edge) change |= kFromEdgeTip;

    struct Element {
      HidEventHeader h;
      HidDigitizerEventData e;
    } __attribute__((packed));
    Element q[6] = {};
    HidEventHeader head{};
    head.timestamp = timestamp;
    head.sender = sender;
    HidDigitizerEventData hand{};
    hand.size = sizeof hand;
    hand.type = kDigitizer;
    hand.transducer_type = kHand;
    hand.event_mask = change & ~kFromEdgeTip;
    unsigned active = 0;
    double sum_x = 0, sum_y = 0;
    uint32_t n = 1;
    for (uint32_t k = 0; k < 5; ++k) {
      auto& g = fingers_[k];
      const bool changed = k == finger;
      if (!g.down && !changed) continue;
      if (g.down) {
        ++active;
        if (geom.mac) {
          sum_x += g.x;
          sum_y += g.y;
        }
      }
      HidDigitizerEventData e{};
      e.size = sizeof e;
      e.type = kDigitizer;
      e.options = kHidOptAbsolute | (g.down ? kOptRange | kOptTouch : 0);
      e.depth = 1;
      e.x = g.x;
      e.y = g.y;
      e.transducer_index = k + 1;
      e.transducer_type = kFinger;
      e.identity = k + 2;
      e.event_mask = changed ? change : 0;
      e.orientation_type = 2;
      e.quality = e.density = e.irregularity = 1.0;
      e.major_radius = e.minor_radius = 5.0;
      hand.child_event_mask |= e.event_mask;
      q[n].h = head;
      q[n].h.options = e.options;
      q[n++].e = e;
    }
    head.options = kHidOptAbsolute | (active ? kOptRange | kOptTouch : 0);
    hand.options = head.options | kOptDisplayIntegrated | (geom.mac ? kOptCollection : 0);
    hand.x = geom.mac && active ? sum_x / active : f.x;
    hand.y = geom.mac && active ? sum_y / active : f.y;
    q[0].h = head;
    q[0].e = hand;
    for (uint32_t k = 0; k < n; ++k) q[k].h.event_count = n;
    return enqueue(q, n * static_cast<uint32_t>(sizeof(Element)));
  }

  std::unique_ptr<HostOwnedSharedBuffer> backing_;
  std::vector<GuestAllocation> mappings_;
  uint32_t wake_port_ = 0;
  WakeFn wake_fn_ = nullptr;
  void* wake_ctx_ = nullptr;
  uint32_t previous_buttons_ = 0;
  FingerState fingers_[5];
};

}  // namespace cider::devices::display::hid
