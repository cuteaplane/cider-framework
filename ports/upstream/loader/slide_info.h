// SPDX-License-Identifier: GPL-3.0-or-later
//
// K5 (loader): dyld_cache_slide_info v2 rebase decoder for the x86_64 shared
// cache, including the multi-chain (page_extras) form.
//
// The on-disk x86_64 shared cache keeps encoded pointers even at slide 0. XNU's
// shared-cache pager (and dyld itself) walk the dyld_cache_slide_info2 tables to
// turn each encoded chain back into a plain (re-based) pointer.  This header is
// the dependency-free core of that walk so it can be unit-tested on a plain
// byte buffer without a live guest address space; loader_cache.cpp feeds it the
// private per-process mapping.
//
// Reference: the ABI/layout (dyld_cache_slide_info2 in dyld_cache_format.h:
// version, page_size, page_starts_offset/count, page_extras_offset/count,
// delta_mask, value_add) and the multi-chain walk match the algorithm used by
// Apfelkern's tools/fwprep/x86_64.go:applySlideV2 (GPL-3.0), reimplemented here
// against Cider's runtime-private mapping (value_add + runtime slide) rather
// than an in-place file rewrite.
//
// A page_starts[] entry is one of:
//   * 0x4000 (DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE) -> no pointers on the page;
//   * (entry & 0x8000) == 0                     -> single chain starting at
//                                                  (entry & 0x3fff) * 4 bytes;
//   * (entry & 0x8000) != 0 (DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA) -> the low 14
//       bits index page_extras[]; each extras entry starts a chain at
//       (extra & 0x3fff) * 4 bytes and the 0x8000 bit marks the last chain.

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace idroid::loader::slide {

constexpr uint32_t kPageAttrNoRebase = 0x4000u;
constexpr uint32_t kPageAttrExtra = 0x8000u;
constexpr uint32_t kPageAttrEnd = 0x8000u;
constexpr uint32_t kPageIndexMask = 0x3FFFu;

// Decoded and validated dyld_cache_slide_info2 header.
struct SlideInfoV2 {
  uint32_t version = 0;
  uint32_t page_size = 0;
  uint32_t starts_offset = 0;
  uint32_t starts_count = 0;
  uint32_t extras_offset = 0;
  uint32_t extras_count = 0;
  uint64_t delta_mask = 0;
  uint64_t value_add = 0;
  unsigned delta_shift = 0;  // ctz(delta_mask); a stored delta is in 4-byte units
};

// Outcomes mirror the errno style used by the loader (22 == EINVAL).
enum class Status : int {
  ok = 0,
  malformed = 22,     // header/table bounds or parameters are invalid
  unterminated = 22,  // a chain left its page before the terminating delta
  extras_oob = 22,    // an extras index fell outside page_extras[]
  overflow = 22,      // pointer arithmetic overflowed 64 bits
};

inline uint16_t read_u16(const uint8_t* p) noexcept {
  uint16_t v;
  std::memcpy(&v, p, sizeof v);
  return v;
}
inline uint64_t read_u64(const uint8_t* p) noexcept {
  uint64_t v;
  std::memcpy(&v, p, sizeof v);
  return v;
}
inline void write_u64(uint8_t* p, uint64_t v) noexcept {
  std::memcpy(p, &v, sizeof v);
}

// Parses and range-checks a slide_info v2 blob.  Returns false when the blob is
// too short, has an unsupported version, a non-power-of-two page size, a zero
// delta mask, a delta mask with fewer than two low bits set, or tables that do
// not fit inside `blob_size`.
inline bool parse_v2(const uint8_t* blob, size_t blob_size, SlideInfoV2& out) noexcept {
  if (blob == nullptr || blob_size < 40) return false;
  std::memcpy(&out.version, blob + 0, 4);
  std::memcpy(&out.page_size, blob + 4, 4);
  std::memcpy(&out.starts_offset, blob + 8, 4);
  std::memcpy(&out.starts_count, blob + 12, 4);
  std::memcpy(&out.extras_offset, blob + 16, 4);
  std::memcpy(&out.extras_count, blob + 20, 4);
  std::memcpy(&out.delta_mask, blob + 24, 8);
  std::memcpy(&out.value_add, blob + 32, 8);

  if (out.version != 2) return false;
  if (out.page_size == 0 || (out.page_size & (out.page_size - 1)) != 0) return false;
  if (out.delta_mask == 0) return false;

  const uint64_t blob_len = blob_size;
  if (out.starts_offset > blob_len ||
      static_cast<uint64_t>(out.starts_count) * 2u > blob_len - out.starts_offset) {
    return false;
  }
  if (out.extras_count != 0) {
    if (out.extras_offset > blob_len ||
        static_cast<uint64_t>(out.extras_count) * 2u > blob_len - out.extras_offset) {
      return false;
    }
  }

  unsigned shift = 0;
  uint64_t mask = out.delta_mask;
  while ((mask & 1u) == 0 && shift < 64) {
    mask >>= 1;
    ++shift;
  }
  if (shift < 2) return false;  // deltas are stored in units of 4 bytes
  out.delta_shift = shift;
  return true;
}

// Walks one rebase chain that starts at `start_off` (bytes) inside a single page
// and rewrites each encoded pointer in place.  Adds the number of visited words
// to *rebased when non-null.
inline Status walk_chain(uint8_t* page, uint32_t page_size, const SlideInfoV2& si,
                         uint64_t start_off, uint64_t slide,
                         uint32_t* rebased) noexcept {
  uint64_t off = start_off;
  // A page holds page_size/4 four-byte slots; a valid chain can visit each at
  // most once (offsets strictly increase), so this bound catches a malformed
  // chain that never reaches its terminating zero delta.
  const uint64_t max_steps = static_cast<uint64_t>(page_size) / 4u + 2u;
  for (uint64_t step = 0; step < max_steps; ++step) {
    if (off > page_size || off + 8u > page_size) {
      return Status::unterminated;  // left the page before a terminating delta
    }
    const uint64_t raw = read_u64(page + off);
    const uint64_t delta = (raw & si.delta_mask) >> si.delta_shift;
    uint64_t value = raw & ~si.delta_mask;
    if (value != 0) {
      uint64_t add = 0;
      if (__builtin_add_overflow(si.value_add, slide, &add)) {
        return Status::overflow;
      }
      if (__builtin_add_overflow(value, add, &value)) {
        return Status::overflow;
      }
    }
    if (value != raw) write_u64(page + off, value);
    if (rebased != nullptr) ++*rebased;
    if (delta == 0) return Status::ok;  // terminator

    uint64_t step_bytes = 0;
    if (__builtin_mul_overflow(delta, static_cast<uint64_t>(4), &step_bytes)) {
      return Status::overflow;
    }
    if (__builtin_add_overflow(off, step_bytes, &off)) {
      return Status::overflow;
    }
  }
  return Status::unterminated;
}

// Applies a slide_info v2 blob to a contiguous run of pages (the mapping's
// private bytes).  `pages_size` must equal starts_count * page_size.
inline Status apply_v2(uint8_t* pages, size_t pages_size, const uint8_t* blob,
                       size_t blob_size, uint64_t slide, uint32_t* rebased) noexcept {
  SlideInfoV2 si;
  if (!parse_v2(blob, blob_size, si)) return Status::malformed;
  if (static_cast<uint64_t>(si.starts_count) * si.page_size != pages_size) {
    return Status::malformed;
  }
  const uint8_t* starts = blob + si.starts_offset;
  const uint8_t* extras = si.extras_count != 0 ? blob + si.extras_offset : nullptr;

  for (uint32_t i = 0; i < si.starts_count; ++i) {
    const uint16_t entry = read_u16(starts + static_cast<size_t>(i) * 2u);
    if (entry == static_cast<uint16_t>(kPageAttrNoRebase)) continue;  // no rebasing
    uint8_t* page = pages + static_cast<uint64_t>(i) * si.page_size;

    if ((entry & kPageAttrExtra) == 0) {
      const Status st = walk_chain(page, si.page_size, si,
                                   static_cast<uint64_t>(entry) * 4u, slide, rebased);
      if (st != Status::ok) return st;
      continue;
    }

    // Multi-chain page: page_extras holds one or more chains for this page.
    uint64_t idx = static_cast<uint64_t>(entry & kPageIndexMask);
    for (;;) {
      if (extras == nullptr || idx >= si.extras_count) return Status::extras_oob;
      const uint16_t x = read_u16(extras + idx * 2u);
      const Status st = walk_chain(page, si.page_size, si,
                                   static_cast<uint64_t>(x & kPageIndexMask) * 4u,
                                   slide, rebased);
      if (st != Status::ok) return st;
      if ((x & kPageAttrEnd) != 0) break;
      ++idx;
    }
  }
  return Status::ok;
}

}  // namespace idroid::loader::slide
