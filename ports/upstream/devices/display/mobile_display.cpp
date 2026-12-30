// SPDX-License-Identifier: GPL-3.0-or-later

#include "mobile_display.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <utility>

namespace cider::devices::display::mobile {
namespace {

// Verified swap-state offsets (kernel/iokit.cpp's IOMobileFramebufferSwapEnd ABI).
// macOS 27.3 (state >= 0x830 bytes) pushes the id/rect/mask/event block by +0x40.
constexpr size_t kSwapMinState = 0xac;
constexpr size_t kSwapShiftedState = 0x830;
constexpr size_t kSwapDelta27_3 = 0x40;
constexpr size_t kSwapIdsOffset = 0x98;
constexpr size_t kSwapSrcRectsOffset = 0xac;
constexpr size_t kSwapDstRectsOffset = 0x10c;
constexpr size_t kSwapCursorDstOffset = 0x11c;
constexpr size_t kSwapActiveMaskOffset = 0x14c;
constexpr size_t kSwapWaitPortsOffset = 0x2a8;
constexpr size_t kSwapSignalPortsOffset = 0x2bc;
constexpr size_t kSwapWaitValuesOffset = 0x50;
constexpr size_t kSwapSignalValuesOffset = 0x78;
constexpr size_t kSwapEventsMinState = 0x2d0;
constexpr uint32_t kCursorLayerMask = 1u << 1;
constexpr uint32_t kCursorSurfaceLimit = 1024;

void put_u32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, 4); }

class Reader {
 public:
  Reader(const uint8_t* p, size_t n) : p_(p), left_(n) {}
  bool bad() const { return bad_; }
  bool at_end() const { return !bad_ && left_ == 0; }
  bool u32(uint32_t& v) {
    if (!take(4)) return false;
    std::memcpy(&v, p_, 4);
    p_ += 4;
    return true;
  }
  bool u64(uint64_t& v) {
    if (!take(8)) return false;
    std::memcpy(&v, p_, 8);
    p_ += 8;
    return true;
  }
  bool scalars(std::vector<uint64_t>& out) {
    uint32_t count = 0;
    if (!u32(count) || count > kMaxScalars) return fail();
    out.resize(count);
    const uint64_t bytes = static_cast<uint64_t>(count) * 8ull;
    if (!take(static_cast<size_t>(bytes))) return false;
    if (count) std::memcpy(out.data(), p_, static_cast<size_t>(bytes));
    p_ += static_cast<size_t>(bytes);
    return true;
  }
  bool inband(std::vector<uint8_t>& out) {
    uint32_t len = 0;
    if (!u32(len)) return false;
    const uint64_t padded = (static_cast<uint64_t>(len) + 3ull) & ~3ull;
    if (padded > static_cast<uint64_t>(left_)) return fail();
    out.clear();
    if (len) {
      out.assign(p_, p_ + len);
    }
    p_ += static_cast<size_t>(padded);
    left_ -= static_cast<size_t>(padded);
    return true;
  }

 private:
  bool fail() {
    bad_ = true;
    return false;
  }
  bool take(size_t n) {
    if (bad_ || n > left_) return fail();
    left_ -= n;
    return true;
  }

  const uint8_t* p_;
  size_t left_;
  bool bad_ = false;
};

cider::api::GuestAccess* active_guest() {
  return cider::api::current_guest_access();
}

bool copy_in_active(void* dst, uint64_t addr, size_t n) {
  auto* g = active_guest();
  if (!g) return false;
  cider::api::VmError error{};
  return g->accessible(addr, n, cider::api::MemoryProtection::read, error) ==
             cider::api::VmStatus::ok &&
         g->copy_in(dst, addr, n, error) == cider::api::VmStatus::ok;
}

bool copy_out_active(uint64_t addr, const void* src, size_t n) {
  auto* g = active_guest();
  if (!g) return false;
  cider::api::VmError error{};
  if (g->accessible(addr, n, cider::api::MemoryProtection::write, error) !=
      cider::api::VmStatus::ok)
    return false;
  return g->copy_out(addr, src, n, error) == cider::api::VmStatus::ok;
}

template <class T>
bool read_at(const std::vector<uint8_t>& bytes, size_t off, T* out) {
  if (off > bytes.size() || bytes.size() - off < sizeof(T)) return false;
  std::memcpy(out, bytes.data() + off, sizeof(T));
  return true;
}

bool cursor_layout_ok(const MobilePicture& p) {
  if (!p.pixels || !p.width || !p.height || p.width > kCursorSurfaceLimit ||
      p.height > kCursorSurfaceLimit)
    return false;
  const uint64_t row = static_cast<uint64_t>(p.width) * 4ull;
  if (p.bytes_per_row < row || p.offset > p.pixel_bytes) return false;
  const uint64_t avail = p.pixel_bytes - p.offset;
  return row <= avail && p.height - 1 <= (avail - row) / p.bytes_per_row;
}

}  // namespace

bool CursorImage::update(const MobilePicture& p, void (*publish)(uint32_t, uint32_t, const uint8_t*)) {
  if (!cursor_layout_ok(p) || p.plane_count || p.pixel_format == 0x52476841u || !publish)
    return false;

  // As in kernel/iokit.cpp, compare visible bytes in the source layout.
  // The same surface can be redrawn in place and padding is not displayed.
  const bool bgra = p.pixel_format != 0x52474241u;
  const size_t row = size_t{p.width} * 4;
  const auto* src = p.pixels + p.offset;
  const bool packed = p.bytes_per_row == row;
  const size_t chunk = packed ? row * p.height : row;
  const size_t count = packed ? 1 : p.height;
  if (width_ == p.width && height_ == p.height && bgra_ == bgra) {
    size_t i = 0;
    while (i < count && !std::memcmp(pixels_.data() + i * chunk, src + i * p.bytes_per_row, chunk))
      ++i;
    if (i == count) return true;
  }

  pixels_.resize(row * p.height);
  for (size_t i = 0; i < count; ++i)
    std::memcpy(pixels_.data() + i * chunk, src + i * p.bytes_per_row, chunk);
  width_ = p.width;
  height_ = p.height;
  bgra_ = bgra;
  if (bgra) {
    auto rgba = pixels_;
    for (size_t i = 0; i < rgba.size(); i += 4) std::swap(rgba[i], rgba[i + 2]);
    publish(width_, height_, rgba.data());
  } else {
    publish(width_, height_, pixels_.data());
  }
  return true;
}

bool valid_picture_layout(const MobilePicture& p) {
  if (!p.pixels || !p.width || !p.height || p.width > 8192 || p.height > 8192 ||
      p.plane_count != (p.pixel_format == 0x62336138u /* b3a8 */ ? 2u : 0u) ||
      p.offset != 0 || p.element_width != 1 || p.element_height != 1)
    return false;
  const bool rgba16f = p.pixel_format == 0x52476841u && p.bytes_per_element == 8;
  if (!rgba16f && p.bytes_per_element != 4) return false;
  const uint64_t bpp = rgba16f ? 8ull : 4ull;
  const uint64_t row_bytes = static_cast<uint64_t>(p.width) * bpp;
  return p.bytes_per_row >= row_bytes && p.pixel_bytes >= row_bytes &&
         p.height - 1 <= (p.pixel_bytes - row_bytes) / p.bytes_per_row;
}

bool observed_unverified_selector(uint32_t selector) {
  return selector == 0 || selector == 1 || selector == 15 || selector == 22 ||
         selector == 33 || selector == 57 || selector == 83 || selector == 88;
}

MobileDisplay::MobileDisplay(const MobileConfig& config) : config_(config) {}

MobileDisplay::~MobileDisplay() { queue_reset(); }

void MobileDisplay::configure(const MobileConfig& config) { config_ = config; }

void MobileDisplay::drop_front(MobileSurfaceSource* source) {
  if (front_held_ && source && front_surface_) source->release(front_surface_);
  front_held_ = false;
  front_surface_ = 0;
}

void MobileDisplay::queue_reset() {
  queue_.reset();
  queue_guest_addr_ = 0;
  queue_size_ = 0;
  queue_notify_port_ = 0;
  queue_mask_ = 0;
  queue_on_ = false;
  queue_told_ = 0;
}

void MobileDisplay::reset(MobileSurfaceSource* source, MobileSink* sink) {
  (void)sink;
  drop_front(source);
  queue_reset();
  next_swap_id_ = 0;
  completed_.clear();
}

bool MobileDisplay::handle(const MobileCall& call, cider::api::GuestMemoryProvider* provider,
                           cider::api::GuestHostSharedMappingProvider* mapper, MobileSink* sink,
                           MobileSurfaceSource* source, MobileReply& out) {
  out = {};
  if (call.id == 2865) return method(call, sink, source, out);
  if (call.id == 2863) return map_memory(call, provider, mapper, out);
  if (call.id == 2818 || call.id == 2867) return set_notification(call, out);
  if (call.id == 2866) {
    // Async external method: its wake port/reference ABI is not verified here.
    out.ret = kIOReturnUnsupported;
    out.handled = true;
    return true;
  }
  out.handled = false;
  return false;
}

bool MobileDisplay::map_memory(const MobileCall& call, cider::api::GuestMemoryProvider* provider,
                               cider::api::GuestHostSharedMappingProvider* mapper,
                               MobileReply& out) {
  out.handled = true;
  if (!call.data || call.data_size < 4) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  uint32_t type = 0;
  std::memcpy(&type, call.data, 4);
  if (type != kFrameInfoType) {
    out.ret = kIOReturnUnsupported;
    return true;
  }
  if (queue_guest_addr_ && queue_size_) {
    out.ret = kIOReturnSuccess;
    out.map_result = true;
    out.map_address = queue_guest_addr_;
    out.map_size = queue_size_;
    return true;
  }
  if (!provider || !mapper) {
    out.ret = kIOReturnUnsupported;
    return true;
  }
  static_assert(kFrameInfoQueueBytes == cider::api::HostOwnedSharedBuffer::kAlignment);
  cider::api::VmError error{};
  std::unique_ptr<cider::api::HostOwnedSharedBuffer> staged;
  if (cider::api::HostOwnedSharedBuffer::create(kFrameInfoQueueBytes, staged, error) !=
      cider::api::VmStatus::ok) {
    out.ret = kIOReturnNoMemory;
    return true;
  }
  auto* base = staged->host_bytes().data();
  std::memset(base, 0, static_cast<size_t>(kFrameInfoQueueBytes));
  put_u32(base, kFrameInfoQueueSize);
  cider::api::GuestAllocation allocation{};
  using MP = cider::api::MemoryProtection;
  const auto mapped = mapper->map_host_shared(*staged, 0, MP::read | MP::write, false, allocation, error);
  if (mapped != cider::api::VmStatus::ok || !allocation.range.start || !allocation.range.size()) {
    out.ret = kIOReturnNoMemory;
    return true;
  }
  queue_ = std::move(staged);
  queue_guest_addr_ = allocation.range.start;
  queue_size_ = kFrameInfoQueueBytes;
  out.ret = kIOReturnSuccess;
  out.map_result = true;
  out.map_address = queue_guest_addr_;
  out.map_size = queue_size_;
  return true;
}

bool MobileDisplay::set_notification(const MobileCall& call, MobileReply& out) {
  out.handled = true;
  if (!call.data || call.data_size < 4) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  uint32_t type = 0;
  std::memcpy(&type, call.data, 4);
  if (type != kFrameInfoType) {
    // The boot log also sends notification types 7, 9 and 1; none has a
    // verified meaning for this module, so do not acknowledge it as handled.
    out.ret = kIOReturnUnsupported;
    return true;
  }
  if (call.nports > 1 || (call.nports && !call.ports)) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  queue_notify_port_ = call.nports ? call.ports[0] : 0;
  out.ret = kIOReturnSuccess;
  return true;
}

bool MobileDisplay::swap_end(const MobileSwap& swap, MobileSink* sink,
                             MobileSurfaceSource* source, MobileReply& out) {
  if (!sink || !source) {
    out.ret = kIOReturnUnsupported;
    return false;
  }

  // Cursor layer: mac OS layer 1, destination rect at 0x11c + delta.
  if (config_.mac && (swap.active_mask & kCursorLayerMask)) {
    const bool visible = swap.cursor_surface != 0 && swap.cursor_dst.width > 0 &&
                         swap.cursor_dst.height > 0;
    MobilePicture cursor{};
    if (visible) {
      if (!source->hold(swap.cursor_surface, cursor) || !cursor_layout_ok(cursor)) {
        if (cursor.pixels) source->release(swap.cursor_surface);
        out.ret = kIOReturnUnsupported;
        return false;
      }
    }
    const bool cursor_ok =
        sink->cursor(swap, visible ? swap.cursor_surface : 0, swap.cursor_dst,
                     visible ? &cursor : nullptr);
    if (visible) source->release(swap.cursor_surface);
    if (!cursor_ok) {
      out.ret = kIOReturnUnsupported;
      return false;
    }
  }

  // Waits/signals are kernel event ports; delegate their resolution and wait to
  // the sink before changing the displayed front.
  if (!swap.waits.empty() || !swap.signals.empty()) {
    if (!sink->process_events(swap)) {
      out.ret = kIOReturnUnsupported;
      return false;
    }
  }
  if (swap.cursor_only) return true;

  MobilePicture chosen{};
  uint32_t chosen_id = 0;
  bool named = false;
  for (int l = 1; l <= 4 && !chosen_id; ++l) {
    const uint32_t id = swap.layer_ids[l - 1];
    if (!id) continue;
    if (config_.mac && l == 2) continue;  // the cursor layer
    MobilePicture pic{};
    // A named surface that no source can hold must fail the swap: the panel
    // would keep the previous frame while the guest is told it was presented.
    if (!source->hold(id, pic)) {
      named = true;
      break;
    }
    if (l > 1) {
      // An overlay smaller than half the panel is skipped like the kernel does;
      // that is not a resolution failure and leaves the current front alone.
      const bool full = pic.width >= config_.width / 2 && pic.height >= config_.height / 2;
      if (!full) {
        source->release(id);
        continue;
      }
    }
    chosen_id = id;
    chosen = pic;
  }
  if (!chosen_id) {
    if (named) {
      out.ret = kIOReturnUnsupported;
      return false;
    }
    return true;  // no surface named: preserving the current front
  }

  if (!valid_picture_layout(chosen)) {
    source->release(chosen_id);
    out.ret = kIOReturnUnsupported;
    return false;
  }
  if (!sink->present(swap, chosen_id, chosen)) {
    source->release(chosen_id);
    out.ret = kIOReturnUnsupported;
    return false;
  }
  // Keep the new front pinned until the next present/blank/reset.
  const uint32_t old_id = front_surface_;
  const bool had_old = front_held_;
  front_surface_ = chosen_id;
  front_held_ = true;
  if (had_old && old_id) source->release(old_id);
  return true;
}

void MobileDisplay::queue_put(const MobileSwap& swap, uint64_t requested, uint64_t now) {
  MobileSink* sink = nullptr;
  (void)sink;
  if (!queue_on_ || !queue_ || !queue_notify_port_ || !queue_mask_) return;
  auto bytes = queue_->host_bytes();
  if (bytes.size() < 16) return;
  uint8_t* base = bytes.data();
  auto* q = reinterpret_cast<std::atomic<uint32_t>*>(base);
  const uint32_t capacity = kFrameInfoQueueSize;
  uint32_t head = q[1].load(std::memory_order_acquire);
  uint32_t tail = q[2].load(std::memory_order_acquire);
  uint64_t words[2 + kFrameInfoCount] = {0, swap.id};
  uint32_t n = 2;
  uint32_t mask = 0;
  if (queue_mask_ & kFramePresentation) {
    words[0] |= kFramePresentation;
    words[n++] = this->queue_told_;
    mask |= static_cast<uint32_t>(kFramePresentation);
  }
  if ((queue_mask_ & kFrameRequested) && requested) {
    words[0] |= kFrameRequested;
    words[n++] = requested;
    mask |= static_cast<uint32_t>(kFrameRequested);
  }
  (void)mask;
  if (n == 2) return;  // nothing requested
  const uint32_t size = n * 8;
  const uint32_t entry = size + 4;
  uint8_t* entries = base + 12;
  uint32_t new_tail = tail;
  if (tail >= head) {
    if (static_cast<uint64_t>(tail) + entry <= capacity) {
      std::memcpy(entries + tail, &size, 4);
      std::memcpy(entries + tail + 4, words, size);
      new_tail = tail + entry;
    } else if (head > entry) {
      std::memcpy(entries, &size, 4);
      if (capacity - tail >= 4) std::memcpy(entries + tail, &size, 4);
      std::memcpy(entries + 4, words, size);
      new_tail = entry;
    } else {
      return;
    }
  } else if (head - tail > entry) {
    std::memcpy(entries + tail, &size, 4);
    std::memcpy(entries + tail + 4, words, size);
    new_tail = tail + entry;
  } else {
    return;
  }
  q[2].store(new_tail, std::memory_order_release);
  if (tail == head) {
    // The caller's sink owns the guest notification port; queue_put only
    // records the data, not a fabricated kernel port lookup.
    (void)now;
  }
}

bool MobileDisplay::completed(uint32_t id) const {
  const auto it = std::lower_bound(completed_.begin(), completed_.end(), id,
                                   [](const CompletedRun& run, uint32_t n) { return run.last < n; });
  return it != completed_.end() && it->first <= id;
}

void MobileDisplay::complete(uint32_t id) {
  // SwapEnd can arrive out of order. Only coalesce adjacent successes;
  // neither a rejected frame nor an outstanding SwapBegin fills a gap.
  auto it = std::lower_bound(completed_.begin(), completed_.end(), id - 1,
                             [](const CompletedRun& run, uint32_t n) { return run.last < n; });
  if (it == completed_.end() || it->first - 1 > id) {
    completed_.insert(it, {id, id});
  } else if (it->last < id) {
    it->last = id;
    if (it + 1 != completed_.end() && (it + 1)->first - 1 == id) {
      it->last = (it + 1)->last;
      completed_.erase(it + 1);
    }
  } else if (it->first > id) {
    it->first = id;
  }
}

bool MobileDisplay::method(const MobileCall& call, MobileSink* sink,
                           MobileSurfaceSource* source, MobileReply& out) {
  out.handled = true;
  if (!call.data) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  Reader rd(call.data, call.data_size);
  uint32_t selector = 0;
  std::vector<uint64_t> scalars;
  std::vector<uint8_t> inband;
  uint64_t ool_in = 0, ool_in_size = 0;
  uint32_t inband_out = 0, scalar_out = 0;
  uint64_t ool_addr = 0, ool_out = 0;
  if (!rd.u32(selector) || !rd.scalars(scalars) || !rd.inband(inband) ||
      !rd.u64(ool_in) || !rd.u64(ool_in_size) || !rd.u32(inband_out) ||
      !rd.u32(scalar_out) || !rd.u64(ool_addr) || !rd.u64(ool_out) || !rd.at_end()) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  if (ool_in_size) {
    if (!ool_in || ool_in_size > kMaxInband || !active_guest()) {
      out.ret = kIOReturnBadArgument;
      return true;
    }
    const size_t n = static_cast<size_t>(ool_in_size);
    inband.resize(n);
    if (!copy_in_active(inband.data(), ool_in, n)) {
      out.ret = kIOReturnBadArgument;
      return true;
    }
  }
  if (scalar_out > kMaxScalars || static_cast<uint64_t>(inband_out) > kMaxInband) {
    out.ret = kIOReturnBadArgument;
    return true;
  }
  const bool use_ool = ool_addr != 0 && ool_out != 0;
  const uint64_t eff = use_ool ? ool_out : static_cast<uint64_t>(inband_out);
  if (eff > kMaxInband) {
    out.ret = kIOReturnBadArgument;
    return true;
  }

  auto finish = [&](int32_t ret) {
    out.ret = ret;
    if (ret != kIOReturnSuccess) {
      out.inband.clear();
      out.scalars.clear();
      out.use_ool = false;
      out.ool_written = 0;
      return;
    }
    out.scalars.resize(scalar_out);
    for (auto& s : out.scalars) s = 0;
    if (use_ool && !out.inband.empty()) {
      if (static_cast<uint64_t>(out.inband.size()) > ool_out ||
          !copy_out_active(ool_addr, out.inband.data(), out.inband.size())) {
        out.ret = kIOReturnBadArgument;
        out.inband.clear();
        out.scalars.clear();
        out.use_ool = false;
        out.ool_written = 0;
        return;
      }
      out.use_ool = true;
      out.ool_written = out.inband.size();
      out.inband.clear();
    } else {
      if (!use_ool && static_cast<uint64_t>(out.inband.size()) > eff) {
        out.ret = kIOReturnBadArgument;
        out.inband.clear();
        out.scalars.clear();
        return;
      }
      out.use_ool = false;
      out.ool_written = 0;
    }
  };

  switch (selector) {
    case kSelGetDisplaySize: {  // 8
      if (!scalars.empty() || !inband.empty() || scalar_out < 2 || inband_out != 0) {
        finish(kIOReturnBadArgument);
        return true;
      }
      if (!config_.width || !config_.height) {
        finish(kIOReturnUnsupported);
        return true;
      }
      finish(kIOReturnSuccess);
      out.scalars[0] = config_.width;
      out.scalars[1] = config_.height;
      return true;
    }
    case kSelGetDotPitch: {  // 28
      if (!scalars.empty() || !inband.empty() || scalar_out < 1 || inband_out != 0 ||
          !config_.ppi) {
        finish(config_.ppi ? kIOReturnBadArgument : kIOReturnUnsupported);
        return true;
      }
      finish(kIOReturnSuccess);
      out.scalars[0] = config_.ppi;
      return true;
    }
    case kSelGetDisplayArea: {  // 29: {height, width} in inches
      if (!scalars.empty() || !inband.empty() || inband_out < 8 || !config_.ppi) {
        finish(config_.ppi ? kIOReturnBadArgument : kIOReturnUnsupported);
        return true;
      }
      float area[2] = {static_cast<float>(config_.height) / static_cast<float>(config_.ppi),
                       static_cast<float>(config_.width) / static_cast<float>(config_.ppi)};
      out.inband.assign(sizeof area, 0);
      std::memcpy(out.inband.data(), area, sizeof area);
      finish(kIOReturnSuccess);
      return true;
    }
    case kSelIsMainDisplay: {  // 18
      if (!scalars.empty() || !inband.empty() || scalar_out < 1) {
        finish(kIOReturnBadArgument);
        return true;
      }
      finish(kIOReturnSuccess);
      out.scalars[0] = 1;
      return true;
    }
    case kSelGetPowerState: {  // 25
      if (!scalars.empty() || !inband.empty() || scalar_out < 1) {
        finish(kIOReturnBadArgument);
        return true;
      }
      finish(kIOReturnSuccess);
      out.scalars[0] = config_.panel_on ? 1 : 0;
      return true;
    }
    case kSelRequestPowerChange: {  // 12
      if (scalars.empty() || !inband.empty()) {
        finish(kIOReturnBadArgument);
        return true;
      }
      const bool on = scalars[0] != 0;
      if (!sink) {
        finish(kIOReturnUnsupported);
        return true;
      }
      if (!sink->power(on)) {
        finish(kIOReturnUnsupported);
        return true;
      }
      config_.panel_on = on;
      if (!on) {
        drop_front(source);
        if (!sink->blank()) {
          finish(kIOReturnUnsupported);
          return true;
        }
      }
      finish(kIOReturnSuccess);
      return true;
    }
    case kSelSetMatrix: {  // 55: SetMatrix(9, 9x s31.32 linear RGB row-major)
      if (scalars.size() != 1 || scalars[0] != 9 || inband.size() != 72) {
        finish(kIOReturnBadArgument);
        return true;
      }
      if (!sink) {
        finish(kIOReturnUnsupported);
        return true;
      }
      float m[9];
      for (int i = 0; i < 9; ++i) {
        int64_t v = 0;
        std::memcpy(&v, inband.data() + 8 * i, 8);
        m[i] = static_cast<float>(static_cast<double>(v) / 4294967296.0);
      }
      sink->color_matrix(m);
      finish(kIOReturnSuccess);
      return true;
    }
    case kSelSwapBegin: {  // 4
      if (scalar_out < 1) {
        finish(kIOReturnBadArgument);
        return true;
      }
      uint32_t id = ++next_swap_id_;
      if (!id) {
        completed_.clear();
        id = ++next_swap_id_;
      }
      finish(kIOReturnSuccess);
      out.scalars[0] = id;
      return true;
    }
    case kSelSwapWait: {  // swap id, wait flags, timeout (zero for SwapWait)
      if (scalars.size() != 3 || scalars[0] > UINT32_MAX || scalars[1] > UINT32_MAX ||
          !inband.empty() || scalar_out || eff) {
        finish(kIOReturnBadArgument);
        return true;
      }
      // SwapEnd hands the frame to the sink synchronously under the display
      // lock. Never block the guest executor waiting for a future SwapEnd.
      const auto id = static_cast<uint32_t>(scalars[0]);
      const bool done = completed(id);
      if (std::getenv("UNROSETTA2_TRACE_DISPLAY")) {
        static unsigned samples = 0;
        if (samples++ < 10 || (done && id < next_swap_id_ && next_swap_id_ - id >= 64))
          std::fprintf(stderr, "mobile wait: id=%u flags=%#x timeout=%llu done=%d\n", id,
                       static_cast<uint32_t>(scalars[1]), static_cast<unsigned long long>(scalars[2]), done);
      }
      finish(done ? kIOReturnSuccess : scalars[2] ? kIOReturnTimeout : kIOReturnNotReady);
      return true;
    }
    case kSelSwapEnd: {  // 5
      if (inband.size() < kSwapMinState) {
        finish(kIOReturnBadArgument);
        return true;
      }
      const size_t delta = inband.size() >= kSwapShiftedState ? kSwapDelta27_3 : 0;
      if (!sink || !source) {
        finish(kIOReturnUnsupported);
        return true;
      }
      MobileSwap swap;
      uint32_t ids[5] = {};
      uint64_t stamps[7] = {};
      if (!read_at(inband, kSwapIdsOffset + delta, &ids) ||
          !read_at(inband, 0, &stamps)) {
        finish(kIOReturnBadArgument);
        return true;
      }
      swap.id = ids[0];
      swap.requested = delta ? 0 : stamps[0];
      for (int l = 0; l < 4; ++l) swap.layer_ids[l] = ids[l + 1];
      swap.cursor_surface = ids[2];
      if (config_.mac && inband.size() >= kSwapActiveMaskOffset + delta + 4) {
        if (!read_at(inband, kSwapActiveMaskOffset + delta, &swap.active_mask)) {
          finish(kIOReturnBadArgument);
          return true;
        }
      }
      swap.cursor_only = config_.mac && swap.active_mask == kCursorLayerMask;
      if (inband.size() >= kSwapCursorDstOffset + delta + 16) {
        int32_t dst[4] = {};
        if (!read_at(inband, kSwapCursorDstOffset + delta, &dst)) {
          finish(kIOReturnBadArgument);
          return true;
        }
        swap.cursor_dst = {dst[0], dst[1], dst[2], dst[3]};
      }
      if (!swap.cursor_only && inband.size() >= kSwapActiveMaskOffset + delta) {
        for (int l = 0; l < 4; ++l) {
          if (!ids[l + 1] || (config_.mac && l == 1)) continue;
          int32_t src[4] = {}, dst[4] = {};
          if (!read_at(inband, kSwapSrcRectsOffset + delta + 0x10 * l, &src) ||
              !read_at(inband, kSwapDstRectsOffset + delta + 0x10 * l, &dst)) {
            finish(kIOReturnBadArgument);
            return true;
          }
          MobileLayer layer;
          layer.surface = ids[l + 1];
          layer.src = {src[0], src[1], src[2], src[3]};
          layer.dst = {dst[0], dst[1], dst[2], dst[3]};
          swap.layers.push_back(layer);
        }
      }
      if (inband.size() >= kSwapEventsMinState + delta) {
        for (int slot = 0; slot < 5; ++slot) {
          uint32_t wport = 0, sport = 0;
          uint64_t wval = 0, sval = 0;
          if (!read_at(inband, kSwapWaitPortsOffset + delta + 4 * slot, &wport) ||
              !read_at(inband, kSwapSignalPortsOffset + delta + 4 * slot, &sport) ||
              !read_at(inband, kSwapWaitValuesOffset + 8 * slot, &wval) ||
              !read_at(inband, kSwapSignalValuesOffset + 8 * slot, &sval)) {
            finish(kIOReturnBadArgument);
            return true;
          }
          if (wport) swap.waits.push_back({wport, wval});
          if (sport) swap.signals.push_back({sport, sval});
        }
      }
      const bool ok = swap_end(swap, sink, source, out);
      if (ok && swap.id) complete(swap.id);
      static const bool trace = std::getenv("UNROSETTA2_TRACE_DISPLAY") != nullptr;
      if (trace) {
        std::fprintf(stderr, "mobile swap: size=%#zx id=%u mask=%#x layers=%u/%u/%u/%u events=%zu/%zu ok=%d\n",
                     inband.size(), swap.id, swap.active_mask, ids[1], ids[2], ids[3], ids[4],
                     swap.waits.size(), swap.signals.size(), ok);
        static unsigned samples = 0;
        if (samples++ < 4) {
          std::string words;
          for (size_t off = 0; off + 4 <= inband.size() && off < 0x340; off += 4) {
            uint32_t v;
            if (!read_at(inband, off, &v) || !v) continue;
            char word[32];
            std::snprintf(word, sizeof word, " %zx:%x", off, v);
            words += word;
          }
          std::fprintf(stderr, "mobile swap state:%s\n", words.c_str());
        }
      }
      if (!ok) {
        finish(out.ret != kIOReturnSuccess ? out.ret : kIOReturnUnsupported);
        return true;
      }
      // A report is sent only when the opt-in frame-info protocol was enabled
      // and a queue/port/mask was established by the guest.
      if (queue_on_ && queue_ && queue_notify_port_ && queue_mask_ &&
          !swap.cursor_only) {
        const uint64_t hz = config_.refresh_hz ? config_.refresh_hz : 60;
        const uint64_t interval = config_.clock_frequency / hz;
        const uint64_t now = sink->now_ticks();
        if (interval) {
          const uint64_t beat =
              queue_told_ + (now > queue_told_ ? (now - queue_told_) / interval * interval : 0);
          if (beat > queue_told_) queue_told_ = beat;
        }
        const auto old_tail_ptr = queue_->host_bytes().data() + 8;
        uint32_t old_tail = 0;
        std::memcpy(&old_tail, old_tail_ptr, 4);
        uint32_t old_head = 0;
        std::memcpy(&old_head, queue_->host_bytes().data() + 4, 4);
        const bool was_empty = old_tail == old_head;
        queue_put(swap, swap.requested, now);
        // queue_put only writes data; the sink wakes the guest port when the
        // queue moved from empty to non-empty.
        if (was_empty) sink->notify_port(queue_notify_port_);
      }
      finish(kIOReturnSuccess);
      return true;
    }
    case kSelFrameInfoName: {  // 74: index -> (count, queued) + name
      if (scalars.empty() || scalar_out < 2) {
        finish(kIOReturnBadArgument);
        return true;
      }
      if (scalars[0] != 0) {
        // No host-shown presentation times are advertised; a nonzero index is
        // the ABI's BadArgument case.
        finish(kIOReturnBadArgument);
        return true;
      }
      finish(kIOReturnSuccess);
      return true;
    }
    case kSelFrameInfoWanted: {  // 73: (3, mask)
      if (scalars.size() < 2) {
        finish(kIOReturnBadArgument);
        return true;
      }
      if (scalars[0] != kFrameInfoType) {
        finish(kIOReturnUnsupported);
        return true;
      }
      queue_mask_ = static_cast<uint32_t>(scalars[1]) & ((1u << kFrameInfoCount) - 1);
      finish(kIOReturnSuccess);
      return true;
    }
    case kSelFrameInfoEnable: {  // 72: (callback, refcon, type, 0)
      if (scalars.size() < 3) {
        finish(kIOReturnBadArgument);
        return true;
      }
      if (scalars[2] != kFrameInfoType) {
        // macOS 27 sends scalar[2] 9 and 1 here; that protocol is unverified.
        finish(kIOReturnUnsupported);
        return true;
      }
      queue_on_ = scalars[0] != 0;
      if (!queue_on_) queue_told_ = 0;
      finish(kIOReturnSuccess);
      return true;
    }
    default: {
      // All selectors without verified semantics (including 15/22/33/57/83/88
      // and 0/1) are refused: never a fabricated zero-filled success.
      (void)observed_unverified_selector;
      finish(kIOReturnUnsupported);
      return true;
    }
  }
}

}  // namespace cider::devices::display::mobile
