// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic geometry only: no code execution or guest files.
#include "api/image_geometry.h"

#include <array>
#include <cstdio>

using namespace cider::api;

namespace {
unsigned checks = 0;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
  std::fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); return 1; \
} } while (false)

// Reference pre-refactor rules for native dyld and the ARM image adapter.
// No architecture uses the other's entry policy.
ImageStatus reference(const ImageSegment& s, uint64_t pc, bool arm) {
  if (!s.vmsize || pc < s.vm_addr || pc - s.vm_addr >= s.vmsize)
    return ImageStatus::no_entry;
  const uint64_t offset = pc - s.vm_addr;
  const unsigned prot = static_cast<unsigned>(s.initial_protection);
  const bool executable = (prot & 4) && (!arm ||
      (!(pc & 3) && s.vmsize - offset >= 4 &&
        offset <= s.file_size && s.file_size - offset >= 4));
  return executable ? ImageStatus::ok : ImageStatus::non_executable_entry;
}
}  // namespace

int main() {
  // Sweep original decision branches, including last byte of valid mappings
  // and short file tails, all protection masks, and zero-size descriptors.
  for (uint64_t base : {uint64_t{0x10000}, uint64_t{0x100010000},
                        UINT64_MAX - 0x3fff}) {
    for (uint64_t size : {0ull, 4096ull, 16384ull}) {
      if (size > UINT64_MAX - base) continue;
      for (uint64_t bytes : {uint64_t{0}, size / 2, size}) {
        for (unsigned prot = 0; prot < 8; ++prot) {
          ImageSegment s{};
          s.vm_addr=base; s.vmsize=size; s.file_size=bytes;
          s.initial_protection=static_cast<MemoryProtection>(prot);
          const std::array segments{s};
          const uint32_t expected_flags =
              (size > bytes ? kSegmentFlagZeroFill : 0u) |
              ((prot & 1) && !(prot & 2) ? kSegmentFlagReadOnly : 0u) |
              (prot & 4 ? kSegmentFlagExecutable : 0u);
          CHECK(derived_segment_flags(s)==expected_flags);
          for (uint64_t pc : {base-1, base, base+1, base+3, base+4,
                              base+bytes, base+size-(size>0),
                              base+size, UINT64_MAX}) {
            CHECK(classify_image_entry(segments,pc,{1,1,false})==reference(s,pc,false));
            CHECK(classify_image_entry(segments,pc,{4,4,true})==reference(s,pc,true));
          }
        }
      }
    }
  }

  // Native accepts empty extents at the ceiling. ARM's nonempty/lower
  // bound policy stays with its adapter. Both must reject arithmetic wrap.
  for (uint64_t limit : {uint64_t{1}<<39, UINT64_MAX}) {
    for (uint64_t start : {uint64_t{0}, limit-1, limit, UINT64_MAX}) {
      for (uint64_t n : {uint64_t{0}, uint64_t{1}, uint64_t{2}, UINT64_MAX}) {
        GuestRange range{17,19};
        const bool expected = start <= limit && n <= limit - start;
        CHECK(checked_image_range(start,n,limit,range)==expected);
        CHECK(expected ? range.start==start && range.end-start==n :
                         range.start==17 && range.end==19);
      }
    }
  }
  for (uint64_t a : {0ull,4096ull,8192ull}) {
    for (uint64_t b : {0ull,4096ull,8192ull}) {
      for (uint64_t na : {0ull,4096ull,8192ull}) {
        for (uint64_t nb : {0ull,4096ull,8192ull}) {
          GuestRange ra,rb;
          CHECK(checked_image_range(a,na,UINT64_MAX,ra));
          CHECK(checked_image_range(b,nb,UINT64_MAX,rb));
          CHECK(ra.overlaps(rb)==(na && nb && a<b+nb && b<a+na));
        }
      }
    }
  }

  // Multiple disjoint segments, first one empty; entry hits the second.
  ImageSegment first{}, second{};
  first.vm_addr=0x4000;
  second.vm_addr=0x8000; second.vmsize=0x4000; second.file_size=0x100;
  second.initial_protection=MemoryProtection::read|MemoryProtection::execute;
  const std::array mixed{first,second};
  CHECK(classify_image_entry(mixed,0x4000,{1,1,false})==ImageStatus::no_entry);
  CHECK(classify_image_entry(mixed,0x8000,{4,4,true})==ImageStatus::ok);
  CHECK(classify_image_entry(mixed,0x8100,{4,4,true})==ImageStatus::non_executable_entry);
  CHECK(classify_image_entry(mixed,0x8100,{1,1,false})==ImageStatus::ok);
  CHECK(classify_image_entry(mixed,0xc000,{4,4,true})==ImageStatus::no_entry);
  CHECK(classify_image_entry(mixed,0x8000,{0,1,false})==ImageStatus::invalid_argument);
  CHECK(classify_image_entry(mixed,0x8000,{1,0,false})==ImageStatus::invalid_argument);
  std::printf("image_geometry: %u synthetic checks passed\n",checks);
}
