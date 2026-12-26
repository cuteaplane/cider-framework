// SPDX-License-Identifier: GPL-3.0-or-later
//
// Translated IOSurfaceRoot store implementation. See translated_surface.h for
// the contract. Everything here runs at a stopped-guest dispatch boundary on
// the display connection thread; the mutex only serializes concurrent Mobile
// paths (SwapEnd hold/release versus a 2865 create), not host worker threads.

#include "translated_surface.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>

namespace cider::devices::display::mobile {
namespace {

using api::GuestAllocation;
using api::HostOwnedSharedBuffer;
using api::MemoryProtection;
using api::VmError;
using api::VmStatus;

constexpr uint64_t kKiB = 1024;
constexpr uint64_t kPage = 16 * kKiB;  // the translated 4 KiB sparse VM's page
constexpr uint64_t k2GiB = 1ull << 31;

void put_u64(uint8_t* b, size_t off, uint64_t v) { std::memcpy(b + off, &v, 8); }
void put_u32(uint8_t* b, size_t off, uint32_t v) { std::memcpy(b + off, &v, 4); }
void put_u16(uint8_t* b, size_t off, uint16_t v) { std::memcpy(b + off, &v, 2); }

uint64_t align_up(uint64_t v, uint64_t a) {
  return a && v <= std::numeric_limits<uint64_t>::max() - (a - 1) ? (v + a - 1) & ~(a - 1) : 0;
}

// ---- layout (kernel/iosurface.cpp semantics, mirrored) ---------------------

bool biplanar_format(uint32_t format) {
  return format == 0x34323076 || format == 0x34323066 ||  // 420v 420f
         format == 0x78343230 || format == 0x78663230;    // x420 xf20
}

uint16_t plane_format_bpe(uint32_t format, uint32_t plane) {
  if (biplanar_format(format)) {
    const bool ten = (format >> 24) == 'x';
    if (plane == 0) return ten ? 2 : 1;
    if (plane == 1) return ten ? 4 : 2;
  } else if (format == 0x62336138) {  // b3a8
    if (plane == 0) return 4;
    if (plane == 1) return 1;
  }
  return 0;
}

// Whether two planes' full-stride backing ranges overlap.
bool planes_overlap(const TranslatedSurfaceProps& p, const uint64_t (&backed_end)[4]) {
  for (uint32_t i = 0; i < p.plane_count; ++i)
    for (uint32_t j = i + 1; j < p.plane_count; ++j) {
      const auto& a = p.planes[i];
      const auto& b = p.planes[j];
      if (backed_end[i] > a.base && backed_end[j] > b.base && a.base < backed_end[j] &&
          b.base < backed_end[i])
        return true;
    }
  return false;
}

void compress_normalize(TranslatedSurfaceProps& p) {
  auto clear_compressed_single = [&](uint32_t linear_fmt, uint16_t bpe) {
    if (p.plane_count) {
      if (!p.width) p.width = p.planes[0].width;
      if (!p.height) p.height = p.planes[0].height;
    }
    p.pixel_format = linear_fmt;
    p.plane_count = 0;
    p.planes[0] = {};
    p.offset = 0;
    p.bytes_per_row = 0;
    p.alloc_size = 0;
    p.bytes_per_element = bpe;
    p.element_width = 1;
    p.element_height = 1;
  };
  switch (p.pixel_format) {
    case 0x26424741: clear_compressed_single(0x42475241, 4); break;  // &BGA -> BGRA
    case 0x26526841: clear_compressed_single(0x52476841, 8); break;  // &RhA -> RGhA
    case 0x26773372: clear_compressed_single(0x77333072, 4); break;  // &w3r -> w30r
    case 0x26323068: clear_compressed_single(0x32433068, 4); break;  // &20h -> 2C0h
    case 0x26623338: {  // &b38 -> b3a8 (10-bit color plane + 8-bit alpha plane)
      p.pixel_format = 0x62336138;
      p.alloc_size = 0;
      p.bytes_per_row = 0;
      p.bytes_per_element = 0;
      p.element_width = 1;
      p.element_height = 1;
      if (!p.plane_count) {
        p.plane_count = 2;
        p.planes[0] = {p.width, p.height, 0, 0, 0, 4, 1, 1};
        p.planes[1] = {p.width, p.height, 0, 0, 0, 1, 1, 1};
      } else {
        for (uint32_t i = 0; i < p.plane_count && i < 4; ++i) {
          auto& pl = p.planes[i];
          if (!pl.width) pl.width = p.width;
          if (!pl.height) pl.height = p.height;
          pl.base = 0;
          pl.has_base = false;
          pl.has_offset = false;
          pl.ext_left = pl.ext_right = pl.ext_top = pl.ext_bottom = 0;
          pl.offset = 0;
          pl.bytes_per_row = 0;
          pl.size = 0;
          pl.element_width = 1;
          pl.element_height = 1;
        }
        p.planes[0].bytes_per_element = 4;
        if (p.plane_count > 1) p.planes[1].bytes_per_element = 1;
      }
      break;
    }
    default: break;
  }
}

bool layout_rows(uint64_t width, uint64_t height, uint64_t ew, uint64_t eh, uint64_t bytes,
                 uint64_t row_align, bool bytes_known, uint64_t lead, uint64_t& stride,
                 uint64_t& size, uint64_t& extent) {
  const uint64_t columns = width / ew + (width % ew != 0);
  const uint64_t rows = height / eh + (height % eh != 0);
  uint64_t row_bytes;
  if (__builtin_mul_overflow(columns, bytes, &row_bytes)) return false;
  if (!stride) {
    if (row_bytes > std::numeric_limits<uint64_t>::max() - (row_align - 1)) return false;
    stride = align_up(row_bytes, row_align);
  } else if (!bytes_known) {
    // A row's elements of a guessed size say nothing of the creator's stride:
    // hold it to full rows.
    row_bytes = stride;
  } else if (rows && stride < row_bytes) {
    return false;
  }
  if (__builtin_mul_overflow(rows, stride, &extent)) return false;
  if (!size) {
    if (lead > std::numeric_limits<uint64_t>::max() - extent) return false;
    size = lead + extent;
    return true;
  }
  // A caller may size the buffer to the last row's elements without trailing
  // stride padding.
  const uint64_t min_extent = rows ? (rows - 1) * stride + row_bytes : 0;
  return lead <= size && min_extent <= size - lead;
}

bool layout_plane(TranslatedSurfaceProps::Plane& pl, uint32_t pixel_format, uint32_t plane_index,
                  uint64_t row_align, uint64_t at, bool first, uint64_t& plane_end,
                  uint64_t& plane_backed) {
  if (!pl.element_width) pl.element_width = 1;
  if (!pl.element_height) pl.element_height = 1;
  bool bytes_known = pl.bytes_per_element != 0;
  if (!pl.bytes_per_element) {
    if (uint16_t inferred = plane_format_bpe(pixel_format, plane_index)) {
      pl.bytes_per_element = inferred;
      bytes_known = true;
    } else {
      pl.bytes_per_element = 1;
    }
  }

  constexpr uint64_t kIntMax = 0x7fffffff;
  if (pl.ext_left > kIntMax || pl.ext_right > kIntMax || pl.ext_top > kIntMax ||
      pl.ext_bottom > kIntMax)
    return false;
  const uint64_t ext_w = uint64_t{pl.ext_left} + pl.ext_right;
  const uint64_t ext_h = uint64_t{pl.ext_top} + pl.ext_bottom;
  if (ext_w > kIntMax || ext_h > kIntMax) return false;
  if ((ext_w || ext_h) && (!pl.width || !pl.height)) return false;

  uint64_t total_w, total_h;
  if (__builtin_add_overflow(pl.width, ext_w, &total_w)) return false;
  if (__builtin_add_overflow(pl.height, ext_h, &total_h)) return false;

  const uint64_t ew = pl.element_width, eh = pl.element_height, bpe = pl.bytes_per_element;
  const uint64_t total_cols = total_w / ew + (total_w % ew != 0);
  const uint64_t total_rows = total_h / eh + (total_h % eh != 0);
  uint64_t total_row_bytes;
  if (__builtin_mul_overflow(total_cols, bpe, &total_row_bytes)) return false;

  const bool stride_given = pl.bytes_per_row != 0;
  if (!stride_given) {
    if (total_row_bytes > std::numeric_limits<uint64_t>::max() - (row_align - 1)) return false;
    pl.bytes_per_row = align_up(total_row_bytes, row_align);
  } else {
    if (total_rows && (bytes_known || ext_w) && pl.bytes_per_row < total_row_bytes) return false;
    if (!bytes_known) total_row_bytes = pl.bytes_per_row;
  }
  const uint64_t stride = pl.bytes_per_row;

  uint64_t total_extent;
  if (__builtin_mul_overflow(total_rows, stride, &total_extent)) return false;

  uint64_t top_bytes, left_bytes, top_lead;
  if (__builtin_mul_overflow(pl.ext_top / eh, stride, &top_bytes)) return false;
  if (__builtin_mul_overflow(pl.ext_left / ew, bpe, &left_bytes)) return false;
  if (pl.ext_left && left_bytes >= stride) return false;
  if (__builtin_add_overflow(top_bytes, left_bytes, &top_lead)) return false;

  const bool offset_given = pl.has_offset || pl.offset != 0;
  if (pl.has_base) {
    if (!offset_given) {
      if (__builtin_add_overflow(pl.base, top_lead, &pl.offset)) return false;
    } else if (pl.offset < pl.base || pl.offset - pl.base < top_lead) {
      return false;
    }
  } else if (offset_given) {
    if (pl.offset < top_lead) return false;
    pl.base = pl.offset - top_lead;
  } else {
    if (!first && at > std::numeric_limits<uint64_t>::max() - (row_align - 1)) return false;
    pl.base = first ? 0 : align_up(at, row_align);
    if (__builtin_add_overflow(pl.base, top_lead, &pl.offset)) return false;
  }
  const uint64_t lead = pl.offset - pl.base;

  const uint64_t vis_rows = pl.height / eh + (pl.height % eh != 0);
  uint64_t vis_extent;
  if (__builtin_mul_overflow(vis_rows, stride, &vis_extent)) return false;

  if (!pl.size) {
    const uint64_t extra_lead = lead - top_lead;
    if (extra_lead > std::numeric_limits<uint64_t>::max() - total_extent) return false;
    pl.size = total_extent + extra_lead;
  } else {
    const uint64_t min_total_extent =
        total_rows ? (total_rows - 1) * stride + total_row_bytes : 0;
    if (pl.size < min_total_extent) return false;

    const uint64_t vis_right_w = pl.width + pl.ext_right;
    const uint64_t vis_bottom_h = pl.height + pl.ext_bottom;
    const uint64_t vis_right_cols = vis_right_w / ew + (vis_right_w % ew != 0);
    const uint64_t vis_bottom_rows = vis_bottom_h / eh + (vis_bottom_h % eh != 0);
    const uint64_t vis_right_bytes =
        (bytes_known || !stride_given) ? vis_right_cols * bpe : stride - left_bytes;
    const uint64_t min_from_offset =
        vis_bottom_rows ? (vis_bottom_rows - 1) * stride + vis_right_bytes : 0;
    if (lead > pl.size || min_from_offset > pl.size - lead) return false;
  }

  if (pl.base > k2GiB || pl.size > k2GiB - pl.base) return false;
  if (total_extent > k2GiB - pl.base) return false;
  if (pl.offset > k2GiB || vis_extent > k2GiB - pl.offset) return false;

  plane_end = pl.base + pl.size;
  plane_backed = std::max({pl.base + pl.size, pl.base + total_extent, pl.offset + vis_extent});
  return true;
}

// layout() with the strides and plane offsets derived aligned to `row_align`.
bool layout_at(TranslatedSurfaceProps& p, uint64_t row_align) {
  compress_normalize(p);
  if (!p.pixel_format && !p.bytes_per_element && !p.plane_count && !p.alloc_size)
    p.pixel_format = 0x42475241;  // BGRA
  if (!p.element_width) p.element_width = 1;
  if (!p.element_height) p.element_height = 1;
  if (biplanar_format(p.pixel_format) && !p.plane_count) {
    const bool ten = (p.pixel_format >> 24) == 'x';
    p.plane_count = 2;
    p.planes[0] = {p.width, p.height, 0, 0, 0, static_cast<uint16_t>(ten ? 2 : 1), 1, 1};
    p.planes[1] = {(p.width + 1) / 2, (p.height + 1) / 2, 0, 0, 0,
                   static_cast<uint16_t>(ten ? 4 : 2), 1, 1};
  }
  if (p.plane_count > 4) return false;
  uint64_t backed = 0;
  if (p.plane_count) {
    p.offset = 0;  // top-level IOSurfaceOffset applies only to non-planar surfaces
    uint64_t next_at = 0, min_alloc = 0;
    uint64_t backed_end[4]{};
    for (uint32_t i = 0; i < p.plane_count; ++i) {
      uint64_t plane_end, plane_backed;
      if (!layout_plane(p.planes[i], p.pixel_format, i, row_align, next_at, i == 0, plane_end,
                        plane_backed))
        return false;
      backed_end[i] = plane_backed;
      min_alloc = std::max(min_alloc, plane_end);
      next_at = std::max(next_at, plane_backed);
      backed = std::max(backed, plane_backed);
    }
    if (planes_overlap(p, backed_end)) return false;
    if (!p.alloc_size) p.alloc_size = min_alloc;
    if (p.alloc_size < min_alloc) return false;
    if (!p.bytes_per_row) p.bytes_per_row = p.planes[0].bytes_per_row;
    if (!p.bytes_per_element) p.bytes_per_element = p.planes[0].bytes_per_element;
  } else {
    bool bytes_known = true;
    if (!p.bytes_per_element) {
      switch (p.pixel_format) {
        case 0x4c303038: case 0x41303038: p.bytes_per_element = 1; break;   // L008 A008
        case 0x4c303068: case 0x4c303136: case 0x32433038:
          p.bytes_per_element = 2; break;                                    // L00h L016 2C08
        case 0x32433066: case 0x52476841: p.bytes_per_element = 8; break;    // 2C0f RGhA
        case 0x52476641: p.bytes_per_element = 16; break;                    // RGfA
        case 0x42475241: case 0x52474241: case 0x77333072:
          p.bytes_per_element = 4; break;                                    // BGRA RGBA w30r
        default: p.bytes_per_element = 4; bytes_known = false;
      }
    }
    if (!layout_rows(p.width, p.height, p.element_width, p.element_height, p.bytes_per_element,
                     row_align, bytes_known, p.offset, p.bytes_per_row, p.alloc_size, backed))
      return false;
    if (p.offset > k2GiB || backed > k2GiB - p.offset) return false;
    backed += p.offset;
  }
  // A size the creator gave that stops short of the last row's padding is
  // backed to the end of that padding, so no copy of whole rows passes the
  // surface's memory.
  if (p.alloc_size && p.alloc_size < backed) p.alloc_size = backed;
  if (!p.alloc_size) p.alloc_size = kPage;
  if (p.alloc_size > k2GiB) return false;
  p.alloc_size = align_up(p.alloc_size, kPage);
  return true;
}

}  // namespace

bool surface_layout(TranslatedSurfaceProps& p) noexcept {
  const TranslatedSurfaceProps asked = p;
  // The translated GPU host has no surface RAM of its own yet, so only the
  // generic 64-byte row alignment path exists here (upstream's layout()).
  if (layout_at(p, TranslatedSurfaceStore::kRowAlign)) return true;
  // A video surface whose creator's plane geometry does not lay out:
  // IOSurface's own two planes for the format back it instead, and the reply
  // tells the creator the layout it got. The creator's size still has to hold
  // them.
  if (!biplanar_format(asked.pixel_format) || !asked.plane_count) return false;
  for (uint32_t i = 0; i < asked.plane_count && i < 4; ++i) {
    const auto& pl = asked.planes[i];
    if (pl.ext_left || pl.ext_right || pl.ext_top || pl.ext_bottom) return false;
  }
  TranslatedSurfaceProps derived = asked;
  derived.plane_count = 0;
  derived.bytes_per_row = 0;
  derived.bytes_per_element = 0;
  derived.offset = 0;
  for (auto& pl : derived.planes) pl = {};
  if (!layout_at(derived, TranslatedSurfaceStore::kRowAlign)) return false;
  p = derived;
  return true;
}

namespace {

// Serializes the shared state page (kernel/iosurface.cpp's state ABI).
void init_state_page(std::span<uint8_t> bytes, uint32_t id,
                     const TranslatedSurfaceProps& props, uint64_t registry_id,
                     uint32_t seed) {
  std::memset(bytes.data(), 0, bytes.size());
  put_u64(bytes.data(), TranslatedSurfaceStore::kStRegistryId, registry_id);
  put_u32(bytes.data(), TranslatedSurfaceStore::kStSeed, seed);
  put_u32(bytes.data(), TranslatedSurfaceStore::kStUseCount, 0);
  put_u32(bytes.data(), TranslatedSurfaceStore::kStAttachSeed, 0);
  put_u32(bytes.data(), TranslatedSurfaceStore::kStAttachSize, 0);
  bytes[TranslatedSurfaceStore::kStDisplayable] = 1;
  // kStBulkMac / kStBulkIos bulk-attachment counts stay zero (no attachments);
  (void)props;
  (void)id;
}

// Builds the 0x88 + n*0x98 create/lookup reply block. Guest addresses are
// provider range starts; no host pointer ever appears here.
void build_reply(const TranslatedSurface& s, std::vector<uint8_t>& out) {
  const auto& p = s.props;
  const uint32_t n = p.plane_count ? p.plane_count : 1;
  out.assign(0x88 + static_cast<size_t>(n) * 0x98ull, 0);
  uint8_t* b = out.data();
  put_u64(b, 0x00, s.state_guest);
  put_u64(b, 0x08, s.pixels_guest);
  put_u64(b, 0x10, s.pixels_guest + TranslatedSurfaceStore::kState2);
  put_u32(b, 0x18, s.id);
  put_u64(b, 0x20, p.alloc_size);
  put_u64(b, 0x28, p.width);
  put_u64(b, 0x30, p.height);
  put_u64(b, 0x38, p.bytes_per_row);
  put_u64(b, 0x40, p.offset);
  put_u32(b, 0x48, p.pixel_format);
  put_u32(b, 0x58, p.plane_count);
  put_u16(b, 0x60, p.bytes_per_element);
  b[0x62] = p.element_width;
  b[0x63] = p.element_height;
  put_u32(b, 0x64, p.cache_mode);
  put_u64(b, 0x78, 0x100001000ull + s.id);  // trace id
  for (uint32_t i = 0; i < n; ++i) {
    const size_t o = 0x88 + static_cast<size_t>(i) * 0x98ull;
    const auto& pl = p.planes[i];
    // macOS 27 returns top-level edges in record zero even with no planes.
    put_u32(b, o + 0x88, pl.ext_right);
    put_u32(b, o + 0x8c, pl.ext_bottom);
    put_u32(b, o + 0x90, pl.ext_left);
    put_u32(b, o + 0x94, pl.ext_top);
    if (!p.plane_count) break;
    put_u64(b, o + 0x00, pl.width);
    put_u64(b, o + 0x08, pl.height);
    put_u64(b, o + 0x10, pl.base);
    put_u64(b, o + 0x18, pl.offset);
    put_u64(b, o + 0x20, pl.bytes_per_row);
    put_u64(b, o + 0x28, pl.size);
    put_u16(b, o + 0x30, pl.bytes_per_element);
    b[o + 0x32] = pl.element_width;
    b[o + 0x33] = pl.element_height;
  }
}

// Byte length of the whole backing: state page then pixels.
uint64_t backing_bytes(const TranslatedSurfaceProps& p) {
  return TranslatedSurfaceStore::kStatePage + p.alloc_size;
}

}  // namespace

// ---- TranslatedSurfaceStore ------------------------------------------------

TranslatedSurfaceStore::~TranslatedSurfaceStore() { reset(); }

TranslatedSurface* TranslatedSurfaceStore::find(uint32_t id) {
  if (!id || id >= kMaxSurfaces + kMaxSurfaces) return nullptr;
  // Upstream numbers ids from a dense counter; the store keeps the same
  // id == slot layout so a lookup is a direct index (id-1).
  if (id - 1 >= kMaxSurfaces) return nullptr;
  Entry& e = slots_[id - 1];
  return e.used ? &e.surface : nullptr;
}

const TranslatedSurface* TranslatedSurfaceStore::find(uint32_t id) const {
  if (!id || id - 1 >= kMaxSurfaces) return nullptr;
  const Entry& e = slots_[id - 1];
  return e.used ? &e.surface : nullptr;
}

int32_t TranslatedSurfaceStore::create(const TranslatedSurfaceProps& props, uint32_t* out_id,
                                       std::vector<uint8_t>* struct_out) {
  if (!out_id) return kIOReturnBadArgument;
  TranslatedSurfaceProps p = props;
  // No compressed surface is ever created here; the caller retries linear
  // (WebKit's CVPixelBufferCreate fallback), and a blank-tiled surface must
  // not pretend it was compressed.
  if ((p.pixel_format >> 24) == '&') return kIOReturnUnsupported;
  if (!surface_layout(p)) return kIOReturnBadArgument;
  // A displayed surface with no pixels cannot back a picture; upstream never
  // creates one either (its callers always pass real dimensions).
  if (!p.width || !p.height) return kIOReturnBadArgument;
  if (p.alloc_size > kMaxSurfaceBytes) return kIOReturnNoMemory;

  auto* provider = api::current_guest_memory_provider();
  if (!provider) return kIOReturnUnsupported;
  auto* mapper = api::guest_host_shared_mapping_provider(provider);
  if (!mapper) return kIOReturnUnsupported;

  const uint64_t len = backing_bytes(p);
  if (len > HostOwnedSharedBuffer::kMaxBytes) return kIOReturnNoMemory;

  std::lock_guard lock(mu_);

  // One free slot decides placement: a surface's id is its slot index + 1
  // (id 0 is never a surface, like upstream's counter), so a lookup is a
  // direct index and a freed id's slot reuse can never alias a live one.
  size_t slot = kMaxSurfaces;
  for (size_t i = 0; i < kMaxSurfaces; ++i) {
    if (!slots_[i].used) {
      slot = i;
      break;
    }
  }
  if (slot == kMaxSurfaces) return kIOReturnNoMemory;  // table full
  const uint32_t id = static_cast<uint32_t>(slot) + 1;
  next_id_ = id + 1;

  // Stage: backing -> guest mapping -> zeroed state page -> publish. Any
  // failure rolls everything back and leaves the slot untouched.
  VmError error{};
  std::unique_ptr<HostOwnedSharedBuffer> staged;
  if (HostOwnedSharedBuffer::create(static_cast<size_t>(len), staged, error) != VmStatus::ok ||
      !staged)
    return kIOReturnNoMemory;

  GuestAllocation mapped{};
  if (mapper->map_host_shared(*staged, 0, MemoryProtection::read | MemoryProtection::write, false,
                              mapped, error) != VmStatus::ok)
    return kIOReturnNoMemory;  // staged owner destroyed; provider rolls back

  TranslatedSurface s;
  s.id = id;
  s.props = p;
  s.backing = std::move(staged);
  s.mapped = mapped;
  s.state_guest = mapped.range.start;
  s.pixels_guest = mapped.range.start + kStatePage;
  s.seed = 1;
  s.client_refs = 1;

  auto bytes = s.backing->host_bytes();
  if (bytes.size() < kStatePage) return kIOReturnNoMemory;
  init_state_page(bytes, id, p, 0x100001000ull + id, s.seed);

  Entry& e = slots_[slot];
  e.used = true;
  e.surface = std::move(s);
  ++live_;
  *out_id = id;
  if (struct_out) build_reply(e.surface, *struct_out);
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::lookup(uint32_t id, std::vector<uint8_t>* struct_out) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  auto* provider = api::current_guest_memory_provider();
  auto* mapper = api::guest_host_shared_mapping_provider(provider);
  if (!provider || !mapper) return kIOReturnUnsupported;
  // Reuse the receipt if this Guest still owns it; otherwise map a fresh
  // alias of the SAME backing (never a copy). Failure leaves the surface
  // exactly as it was.
  constexpr auto prot = MemoryProtection::read | MemoryProtection::write;
  if (provider->mapping_lifetime(s->mapped.range.start, s->mapped.range.size(), prot) !=
      s->mapped.lifetime) {
    VmError error{};
    GuestAllocation remapped{};
    if (mapper->map_host_shared(*s->backing, 0, prot, false, remapped, error) != VmStatus::ok)
      return kIOReturnNoMemory;
    s->mapped = remapped;
    s->state_guest = remapped.range.start;
    s->pixels_guest = remapped.range.start + kStatePage;
  }
  ++s->client_refs;
  if (struct_out) build_reply(*s, *struct_out);
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::limits(std::vector<uint8_t>* struct_out) {
  if (!struct_out) return kIOReturnBadArgument;
  struct_out->assign(40, 0);
  // The alignment masks of plane offsets and row strides (64 bytes here), and
  // the upstream limit triple.
  const uint32_t mask = static_cast<uint32_t>(kRowAlign) - 1;
  const uint32_t align_masks[2] = {mask, mask};
  std::memcpy(struct_out->data(), align_masks, sizeof align_masks);
  const uint64_t v[3] = {16384ull * 16, 16384, 16384};
  std::memcpy(struct_out->data() + 8, v, sizeof v);
  const uint16_t one = 1;
  std::memcpy(struct_out->data() + 0x22, &one, 2);
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::release_client(uint32_t id) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  if (s->client_refs == 0) return kIOReturnNotFound;
  --s->client_refs;
  if (s->client_refs || s->pins) return kIOReturnSuccess;
  // Last reference gone: retire the record. The HostOwnedSharedBuffer owner
  // dies with it; the guest mapping receipt is the Guest ledger's business.
  Entry& e = slots_[id - 1];
  e.used = false;
  e.surface = {};
  --live_;
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::seed(uint32_t id, uint32_t* out) const {
  std::lock_guard lock(mu_);
  const TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  if (!out) return kIOReturnBadArgument;
  *out = s->seed;
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::lock(uint32_t id, bool read_only) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  (void)read_only;  // no GPU copy-on-lock in the translated store yet
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::unlock(uint32_t id, bool read_only) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  if (read_only) return kIOReturnSuccess;
  ++s->seed;
  // The seed lives in the shared state page so every client's next lookup of
  // it sees the bump (kernel/iosurface.cpp's kStSeed word).
  auto bytes = s->backing->host_bytes();
  if (bytes.size() >= kStatePage)
    put_u32(bytes.data(), TranslatedSurfaceStore::kStSeed, s->seed);
  return kIOReturnSuccess;
}

namespace {
// The state page's use-count word (trap 0/1's counter), kept in the serialized
// state page so every client reading it sees the same value.
constexpr uint64_t kStUseCountWord = TranslatedSurfaceStore::kStUseCount;
}  // namespace

int32_t TranslatedSurfaceStore::use_count_add(uint32_t id) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  auto bytes = s->backing->host_bytes();
  if (bytes.size() < kStatePage) return kIOReturnNotFound;
  uint32_t n = 0;
  std::memcpy(&n, bytes.data() + kStUseCountWord, 4);
  if (n != std::numeric_limits<uint32_t>::max()) {
    ++n;
    std::memcpy(bytes.data() + kStUseCountWord, &n, 4);
  }
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::use_count_sub(uint32_t id) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  auto bytes = s->backing->host_bytes();
  if (bytes.size() < kStatePage) return kIOReturnNotFound;
  uint32_t n = 0;
  std::memcpy(&n, bytes.data() + kStUseCountWord, 4);
  if (n) {
    --n;
    std::memcpy(bytes.data() + kStUseCountWord, &n, 4);
  }
  return kIOReturnSuccess;
}

int32_t TranslatedSurfaceStore::retain_for_port(uint32_t id) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return kIOReturnNotFound;
  ++s->client_refs;  // held until the port's last send right goes
  return kIOReturnSuccess;
}

bool TranslatedSurfaceStore::hold(uint32_t id, MobilePicture& out) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s) return false;
  auto* provider = api::current_guest_memory_provider();
  auto* mapper = api::guest_host_shared_mapping_provider(provider);
  if (!provider || !mapper) return false;
  constexpr auto prot = MemoryProtection::read | MemoryProtection::write;
  if (provider->mapping_lifetime(s->mapped.range.start, s->mapped.range.size(), prot) !=
      s->mapped.lifetime) {
    VmError error{};
    GuestAllocation remapped{};
    if (mapper->map_host_shared(*s->backing, 0, prot, false, remapped, error) != VmStatus::ok)
      return false;
    s->mapped = remapped;
    s->state_guest = remapped.range.start;
    s->pixels_guest = remapped.range.start + kStatePage;
  }
  auto bytes = s->backing->host_bytes();
  const auto& p = s->props;
  if (p.plane_count || bytes.size() < kStatePage + p.alloc_size) return false;
  const bool rgba16f = p.pixel_format == 0x52476841u && p.bytes_per_element == 8;
  if (!rgba16f && p.bytes_per_element != 4) return false;
  if (p.offset > p.alloc_size) return false;

  MobilePicture pic{};
  pic.pixels = bytes.data() + kStatePage + p.offset;
  pic.width = static_cast<uint32_t>(p.width);
  pic.height = static_cast<uint32_t>(p.height);
  pic.bytes_per_row = p.bytes_per_row;
  pic.pixel_format = p.pixel_format;
  pic.bytes_per_element = p.bytes_per_element;
  pic.plane_count = 0;
  pic.offset = 0;
  pic.element_width = 1;
  pic.element_height = 1;
  pic.pixel_bytes = p.alloc_size - p.offset;
  pic.rgba16f = rgba16f;
  if (!valid_picture_layout(pic)) return false;
  ++s->pins;
  out = pic;
  return true;
}

void TranslatedSurfaceStore::release(uint32_t id) {
  std::lock_guard lock(mu_);
  TranslatedSurface* s = find(id);
  if (!s || !s->pins) return;
  --s->pins;
  if (!s->client_refs && !s->pins) {
    Entry& e = slots_[id - 1];
    e.used = false;
    e.surface = {};
    --live_;
  }
}

void TranslatedSurfaceStore::reset() {
  std::lock_guard lock(mu_);
  for (auto& e : slots_) {
    e.used = false;
    e.surface = {};
  }
  next_id_ = 1;
  live_ = 0;
}

size_t TranslatedSurfaceStore::live_surfaces() const {
  std::lock_guard lock(mu_);
  return live_;
}

bool TranslatedSurfaceStore::guest_address(uint32_t id, uint64_t* out) const {
  std::lock_guard lock(mu_);
  const TranslatedSurface* s = find(id);
  if (!s || !out) return false;
  auto* provider = api::current_guest_memory_provider();
  if (!provider) return false;
  constexpr auto prot = MemoryProtection::read | MemoryProtection::write;
  if (provider->mapping_lifetime(s->mapped.range.start, s->mapped.range.size(), prot) !=
      s->mapped.lifetime)
    return false;
  *out = s->mapped.range.start;
  return true;
}

}  // namespace cider::devices::display::mobile
