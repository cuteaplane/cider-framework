// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B B1 (cache): x86_64 dyld_shared_cache parser and
// sparse mapping plan generator. Clean-room implementation of the public
// dyld_cache_header / dyld_cache_mapping_info / dyld_cache_mapping_and_slide_info
// / dyld_subcache_entry layouts.

#include "dsc_parser.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace cider::cache {

using cider::api::ArchSlice;
using cider::api::GuestRange;
using cider::api::MemoryProtection;
using cider::api::ReserveBatchRequest;
using cider::api::ReserveRequest;

static_assert(kDscMaxPlanEntries == cider::api::kMaxReserveBatch,
              "B1 plan must fit one A4 atomic ReserveBatchRequest");

namespace {

constexpr uint64_t kPageSize = cider::api::kGuestPageSize;
constexpr uint64_t kPageMask = kPageSize - 1;
constexpr uint32_t kProtectionMask = 7u;

DscStatus set_error(DscError* error, DscStatus status, uint32_t index = 0,
                    uint64_t offset = 0, uint64_t size = 0) {
  if (error != nullptr) {
    error->status = status;
    error->index = index;
    error->offset = offset;
    error->size = size;
  }
  return status;
}

uint32_t read_u32_le(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_u64_le(const uint8_t* p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(p[i]) << (8u * i);
  }
  return value;
}

void copy_uuid(Uuid& out, const uint8_t* src) {
  for (std::size_t i = 0; i < out.size(); ++i) {
    out[i] = src[i];
  }
}

bool is_writable_header_char(uint8_t c) {
  return c == ' ' || c == '\t';
}

DscStatus parse_magic(const uint8_t* raw, ArchSlice& out, DscError* error) {
  // Public caches carry either "dyld_v1  x86_64" or "dyld_v1 x86_64h" in the
  // 16-byte NUL-padded magic field. Allow varying spacing between the version
  // and architecture token (as A8's inventory does) but reject trailing
  // garbage, unknown versions and arm64/arm64e caches explicitly.
  std::size_t length = 16;
  for (std::size_t i = 0; i < 16; ++i) {
    if (raw[i] == 0) {
      length = i;
      break;
    }
  }
  for (std::size_t i = length; i < 16; ++i) {
    if (raw[i] != 0) {
      return set_error(error, DscStatus::invalid_magic, 0, i, raw[i]);
    }
  }

  std::vector<std::string> tokens;
  std::size_t i = 0;
  while (i < length) {
    while (i < length && is_writable_header_char(raw[i])) {
      ++i;
    }
    if (i >= length) {
      break;
    }
    const std::size_t start = i;
    while (i < length && !is_writable_header_char(raw[i])) {
      if (raw[i] < 0x20 || raw[i] > 0x7e) {
        return set_error(error, DscStatus::invalid_magic, 0, i, raw[i]);
      }
      ++i;
    }
    tokens.emplace_back(reinterpret_cast<const char*>(raw + start), i - start);
  }

  if (tokens.empty()) {
    return set_error(error, DscStatus::invalid_magic, 0, 0, 0);
  }
  if (tokens[0] != "dyld_v1") {
    if (tokens[0].rfind("dyld_v", 0) == 0) {
      return set_error(error, DscStatus::unsupported_version, 0, 0, length);
    }
    return set_error(error, DscStatus::invalid_magic, 0, 0, length);
  }
  if (tokens.size() != 2) {
    return set_error(error, DscStatus::invalid_magic, 0, 0, tokens.size());
  }
  if (tokens[1] == "x86_64") {
    out = ArchSlice::x86_64;
    return DscStatus::ok;
  }
  if (tokens[1] == "x86_64h") {
    out = ArchSlice::x86_64h;
    return DscStatus::ok;
  }
  return set_error(error, DscStatus::unsupported_arch, 0, 0, length);
}

DscStatus parse_header_data(const uint8_t* bytes, DscHeader& out,
                            DscError* error) {
  out = {};
  for (std::size_t i = 0; i < out.magic_bytes.size(); ++i) {
    out.magic_bytes[i] = bytes[i];
  }

  DscStatus status = parse_magic(bytes, out.arch_slice, error);
  if (status != DscStatus::ok) {
    return status;
  }

  out.mapping_offset = read_u32_le(bytes + kDscOffsetMappingOffset);
  out.mapping_count = read_u32_le(bytes + kDscOffsetMappingCount);
  out.dyld_base_address = read_u64_le(bytes + kDscOffsetDyldBaseAddress);
  out.code_signature_offset = read_u64_le(bytes + kDscOffsetCodeSigOffset);
  out.code_signature_size = read_u64_le(bytes + kDscOffsetCodeSigSize);
  copy_uuid(out.uuid, bytes + kDscOffsetUuid);
  out.cache_type = read_u64_le(bytes + kDscOffsetCacheType);
  out.dyld_in_cache_mh = read_u64_le(bytes + kDscOffsetDyldInCacheMH);
  out.dyld_in_cache_entry = read_u64_le(bytes + kDscOffsetDyldInCacheEntry);
  out.platform = read_u32_le(bytes + kDscOffsetPlatform);
  out.format_version_word = read_u32_le(bytes + kDscOffsetFormatVersion);
  out.format_version = static_cast<uint8_t>(out.format_version_word & 0xffu);
  out.shared_region_start = read_u64_le(bytes + kDscOffsetSharedRegionStart);
  out.shared_region_size = read_u64_le(bytes + kDscOffsetSharedRegionSize);
  out.max_slide = read_u64_le(bytes + kDscOffsetMaxSlide);
  out.mapping_with_slide_offset =
      read_u32_le(bytes + kDscOffsetMappingWithSlideOffset);
  out.mapping_with_slide_count =
      read_u32_le(bytes + kDscOffsetMappingWithSlideCount);
  out.subcache_array_offset = read_u32_le(bytes + kDscOffsetSubcacheArray);
  out.subcache_array_count = read_u32_le(bytes + kDscOffsetSubcacheCount);
  copy_uuid(out.symbol_file_uuid, bytes + kDscOffsetSymbolFileUuid);
  out.has_symbol_file_uuid = !is_zero_uuid(out.symbol_file_uuid);
  out.images_offset = read_u32_le(bytes + kDscOffsetImagesOffset);
  out.images_count = read_u32_le(bytes + kDscOffsetImagesCount);
  out.cache_sub_type = read_u32_le(bytes + kDscOffsetCacheSubType);
  out.dynamic_data_offset = read_u64_le(bytes + kDscOffsetDynamicDataOffset);
  out.dynamic_data_max_size = read_u64_le(bytes + kDscOffsetDynamicDataMaxSize);

  if (out.mapping_count > kDscMaxMappings ||
      out.mapping_with_slide_count > kDscMaxMappings) {
    const uint64_t count = out.mapping_count > kDscMaxMappings
                               ? out.mapping_count
                               : out.mapping_with_slide_count;
    return set_error(error, DscStatus::too_many_mappings, 0, 0, count);
  }
  if (out.subcache_array_count > kDscMaxSubcaches) {
    return set_error(error, DscStatus::invalid_subcache, 0, 0,
                     out.subcache_array_count);
  }

  if (out.shared_region_start != 0 || out.shared_region_size != 0) {
    if ((out.shared_region_start & kPageMask) != 0 ||
        (out.shared_region_size & kPageMask) != 0) {
      return set_error(error, DscStatus::misaligned, 0,
                       out.shared_region_start, out.shared_region_size);
    }
    if (out.shared_region_size > UINT64_MAX - out.shared_region_start) {
      return set_error(error, DscStatus::address_violation, 0,
                       out.shared_region_start, out.shared_region_size);
    }
    if (out.shared_region_start + out.shared_region_size >
        kDscGuestAddressSpaceEnd) {
      return set_error(error, DscStatus::address_violation, 0,
                       out.shared_region_start, out.shared_region_size);
    }
  }
  return DscStatus::ok;
}

DscStatus validate_file_layout(const DscHeader& header, uint64_t file_size,
                               DscError* error) {
  if (header.code_signature_offset > file_size) {
    return set_error(error, DscStatus::bounds_violation, 0,
                     header.code_signature_offset, header.code_signature_size);
  }
  if (header.code_signature_size > 0 &&
      header.code_signature_size >
          file_size - header.code_signature_offset) {
    return set_error(error, DscStatus::bounds_violation, 0,
                     header.code_signature_offset, header.code_signature_size);
  }
  return DscStatus::ok;
}

struct SpanCheck {
  uint64_t start = 0;
  uint64_t end = 0;
  uint32_t index = 0;
};

DscStatus check_no_overlap(std::vector<SpanCheck>& spans, DscError* error) {
  std::sort(spans.begin(), spans.end(),
            [](const SpanCheck& a, const SpanCheck& b) {
              if (a.start != b.start) {
                return a.start < b.start;
              }
              if (a.end != b.end) {
                return a.end < b.end;
              }
              return a.index < b.index;
            });
  for (std::size_t i = 1; i < spans.size(); ++i) {
    if (spans[i].start < spans[i - 1].end) {
      return set_error(error, DscStatus::segment_overlap, spans[i].index,
                       spans[i].start,
                       spans[i].end >= spans[i].start
                           ? spans[i].end - spans[i].start
                           : 0);
    }
  }
  return DscStatus::ok;
}

DscStatus validate_segment_raw(uint64_t vm_addr, uint64_t vm_size,
                               uint64_t file_offset, uint64_t slide_offset,
                               uint64_t slide_size, uint32_t max_prot,
                               uint32_t init_prot, uint64_t file_size,
                               uint64_t shared_start, uint64_t shared_size,
                               uint32_t index, DscError* error) {
  if (vm_size == 0) {
    return set_error(error, DscStatus::invalid_mapping, index, vm_addr,
                     vm_size);
  }
  if ((vm_addr & kPageMask) != 0 || (vm_size & kPageMask) != 0) {
    return set_error(error, DscStatus::misaligned, index, vm_addr, vm_size);
  }
  if (file_offset > file_size || vm_size > file_size - file_offset) {
    return set_error(error, DscStatus::bounds_violation, index, file_offset,
                     vm_size);
  }
  if (slide_size > 0) {
    if (slide_offset > file_size || slide_size > file_size - slide_offset) {
      return set_error(error, DscStatus::bounds_violation, index, slide_offset,
                       slide_size);
    }
  }
  if (vm_size > UINT64_MAX - vm_addr) {
    return set_error(error, DscStatus::address_violation, index, vm_addr,
                     vm_size);
  }
  const uint64_t vm_end = vm_addr + vm_size;
  if (vm_end > kDscGuestAddressSpaceEnd) {
    return set_error(error, DscStatus::address_violation, index, vm_addr,
                     vm_size);
  }
  if (shared_size != 0) {
    if ((shared_start & kPageMask) != 0 || (shared_size & kPageMask) != 0) {
      return set_error(error, DscStatus::misaligned, index, shared_start,
                       shared_size);
    }
    if (shared_size > UINT64_MAX - shared_start) {
      return set_error(error, DscStatus::address_violation, index, shared_start,
                       shared_size);
    }
    const uint64_t shared_end = shared_start + shared_size;
    if (shared_end > kDscGuestAddressSpaceEnd) {
      return set_error(error, DscStatus::address_violation, index, shared_start,
                       shared_size);
    }
    if (vm_addr < shared_start || vm_end > shared_end) {
      return set_error(error, DscStatus::address_violation, index, vm_addr,
                       vm_size);
    }
  }
  // sharedSize == 0 is valid for subcaches: Apple's cache_builder writes
  // sharedRegionStart = subCacheVMAddress and sharedRegionSize = 0, with the
  // segments constrained by the main cache's shared region instead. Keep the
  // 47-bit bound, page-alignment, overflow, file-bound and protection checks
  // above; do not reject solely because shared_start is nonzero.
  if ((max_prot & ~kProtectionMask) != 0 ||
      (init_prot & ~kProtectionMask) != 0 ||
      (init_prot & ~max_prot) != 0) {
    return set_error(error, DscStatus::invalid_mapping, index, vm_addr,
                     vm_size);
  }
  return DscStatus::ok;
}

using ByteReader =
    std::function<bool(uint64_t offset, uint64_t length,
                       std::vector<uint8_t>& out)>;

DscStatus read_table(const ByteReader& reader, uint64_t offset,
                     uint64_t length, std::vector<uint8_t>& raw,
                     DscError* error) {
  if (length >
      static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
    return set_error(error, DscStatus::bounds_violation, 0, offset, length);
  }
  raw.resize(static_cast<std::size_t>(length));
  if (length != 0 && !reader(offset, length, raw)) {
    return set_error(error, DscStatus::io_error, 0, offset, length);
  }
  return DscStatus::ok;
}

DscStatus parse_mappings_impl(const DscHeader& header, uint64_t file_size,
                              const ByteReader& reader,
                              std::vector<DscMapping>& mappings,
                              std::vector<DscSlideMapping>& slide_mappings,
                              DscError* error) {
  mappings.clear();
  slide_mappings.clear();

  if (header.mapping_count > kDscMaxMappings ||
      header.mapping_with_slide_count > kDscMaxMappings) {
    const uint64_t count = header.mapping_count > kDscMaxMappings
                               ? header.mapping_count
                               : header.mapping_with_slide_count;
    return set_error(error, DscStatus::too_many_mappings, 0, 0, count);
  }

  // 32-byte dyld_cache_mapping_info table.
  if (header.mapping_count > 0) {
    const uint64_t table_offset = header.mapping_offset;
    const uint64_t table_length =
        static_cast<uint64_t>(header.mapping_count) * kDscMappingInfoSize;
    if (table_offset < kDscHeaderSize || table_offset > file_size ||
        table_length > file_size - table_offset) {
      return set_error(error, DscStatus::bounds_violation, 0, table_offset,
                       table_length);
    }
    std::vector<uint8_t> raw;
    DscStatus status = read_table(reader, table_offset, table_length, raw, error);
    if (status != DscStatus::ok) {
      return status;
    }
    mappings.reserve(header.mapping_count);
    std::vector<SpanCheck> spans;
    spans.reserve(header.mapping_count);
    for (uint32_t i = 0; i < header.mapping_count; ++i) {
      const uint8_t* p =
          raw.data() + static_cast<std::size_t>(i) * kDscMappingInfoSize;
      const uint64_t vm_addr = read_u64_le(p);
      const uint64_t vm_size = read_u64_le(p + 8);
      const uint64_t file_offset = read_u64_le(p + 16);
      const uint32_t max_prot = read_u32_le(p + 24);
      const uint32_t init_prot = read_u32_le(p + 28);
      status = validate_segment_raw(
          vm_addr, vm_size, file_offset, 0, 0, max_prot, init_prot, file_size,
          header.shared_region_start, header.shared_region_size, i, error);
      if (status != DscStatus::ok) {
        return status;
      }
      DscMapping entry{};
      entry.vm_addr = vm_addr;
      entry.vm_size = vm_size;
      entry.file_offset = file_offset;
      entry.initial_protection = static_cast<MemoryProtection>(init_prot);
      entry.maximum_protection = static_cast<MemoryProtection>(max_prot);
      mappings.push_back(entry);
      spans.push_back(SpanCheck{vm_addr, vm_addr + vm_size, i});
    }
    status = check_no_overlap(spans, error);
    if (status != DscStatus::ok) {
      return status;
    }
  } else if (header.mapping_offset != 0 && header.mapping_offset > file_size) {
    return set_error(error, DscStatus::bounds_violation, 0,
                     header.mapping_offset, 0);
  }

  // 56-byte dyld_cache_mapping_and_slide_info table.
  if (header.mapping_with_slide_count > 0) {
    const uint64_t table_offset = header.mapping_with_slide_offset;
    const uint64_t table_length =
        static_cast<uint64_t>(header.mapping_with_slide_count) *
        kDscMappingAndSlideInfoSize;
    if (table_offset < kDscHeaderSize || table_offset > file_size ||
        table_length > file_size - table_offset) {
      return set_error(error, DscStatus::bounds_violation, 0, table_offset,
                       table_length);
    }
    std::vector<uint8_t> raw;
    DscStatus status = read_table(reader, table_offset, table_length, raw, error);
    if (status != DscStatus::ok) {
      return status;
    }
    slide_mappings.reserve(header.mapping_with_slide_count);
    std::vector<SpanCheck> spans;
    spans.reserve(header.mapping_with_slide_count);
    for (uint32_t i = 0; i < header.mapping_with_slide_count; ++i) {
      const uint8_t* p =
          raw.data() +
          static_cast<std::size_t>(i) * kDscMappingAndSlideInfoSize;
      const uint64_t vm_addr = read_u64_le(p);
      const uint64_t vm_size = read_u64_le(p + 8);
      const uint64_t file_offset = read_u64_le(p + 16);
      const uint64_t slide_offset = read_u64_le(p + 24);
      const uint64_t slide_size = read_u64_le(p + 32);
      const uint64_t flags = read_u64_le(p + 40);
      const uint32_t max_prot = read_u32_le(p + 48);
      const uint32_t init_prot = read_u32_le(p + 52);
      status = validate_segment_raw(
          vm_addr, vm_size, file_offset, slide_offset, slide_size, max_prot,
          init_prot, file_size, header.shared_region_start,
          header.shared_region_size, i, error);
      if (status != DscStatus::ok) {
        return status;
      }
      DscSlideMapping entry{};
      entry.vm_addr = vm_addr;
      entry.vm_size = vm_size;
      entry.file_offset = file_offset;
      entry.slide_info_offset = slide_offset;
      entry.slide_info_size = slide_size;
      entry.flags = flags;
      entry.initial_protection = static_cast<MemoryProtection>(init_prot);
      entry.maximum_protection = static_cast<MemoryProtection>(max_prot);
      slide_mappings.push_back(entry);
      spans.push_back(SpanCheck{vm_addr, vm_addr + vm_size, i});
    }
    status = check_no_overlap(spans, error);
    if (status != DscStatus::ok) {
      return status;
    }
  } else if (header.mapping_with_slide_offset != 0 &&
             header.mapping_with_slide_offset > file_size) {
    return set_error(error, DscStatus::bounds_violation, 0,
                     header.mapping_with_slide_offset, 0);
  }

  return DscStatus::ok;
}

bool parse_subcache_suffix(const uint8_t* raw, std::size_t max_len,
                           uint32_t index, std::string& out,
                           DscError* error) {
  std::size_t len = 0;
  while (len < max_len && raw[len] != 0) {
    ++len;
  }
  if (len < 2 || len > max_len) {
    set_error(error, DscStatus::invalid_subcache, index, 0, len);
    return false;
  }
  const char* chars = reinterpret_cast<const char*>(raw);
  if (chars[0] != '.') {
    set_error(error, DscStatus::invalid_subcache, index, 0, len);
    return false;
  }
  bool previous_dot = false;
  for (std::size_t i = 0; i < len; ++i) {
    const char c = chars[i];
    if (c == '.') {
      if (previous_dot) {
        set_error(error, DscStatus::invalid_subcache, index, i, len);
        return false;
      }
      previous_dot = true;
      continue;
    }
    previous_dot = false;
    const bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-';
    if (!safe) {
      set_error(error, DscStatus::invalid_subcache, index, i,
                static_cast<uint64_t>(static_cast<unsigned char>(c)));
      return false;
    }
  }
  out.assign(chars, len);
  return true;
}

DscStatus parse_subcache_array_impl(const DscHeader& header,
                                    uint64_t file_size,
                                    const ByteReader& reader,
                                    std::vector<DscSubcacheEntry>& out,
                                    DscError* error) {
  out.clear();
  if (header.subcache_array_count > kDscMaxSubcaches) {
    return set_error(error, DscStatus::invalid_subcache, 0, 0,
                     header.subcache_array_count);
  }
  if (header.subcache_array_count == 0) {
    if (header.subcache_array_offset != 0 &&
        header.subcache_array_offset > file_size) {
      return set_error(error, DscStatus::bounds_violation, 0,
                       header.subcache_array_offset, 0);
    }
    return DscStatus::ok;
  }

  // A8 verified: modern 56-byte entries with fileSuffix are only present when
  // mappingOffset lies past the header's cacheSubType field (456). Legacy
  // headers point mappingOffset at a shorter header and have no fileSuffix.
  if (header.mapping_offset != 0 &&
      header.mapping_offset <= kDscOffsetCacheSubType) {
    return set_error(error, DscStatus::invalid_subcache, 0,
                     header.mapping_offset, header.subcache_array_count);
  }

  const uint64_t table_offset = header.subcache_array_offset;
  const uint64_t table_length =
      static_cast<uint64_t>(header.subcache_array_count) *
      kDscSubcacheEntrySize;
  if (table_offset < kDscHeaderSize || table_offset > file_size ||
      table_length > file_size - table_offset) {
    return set_error(error, DscStatus::bounds_violation, 0, table_offset,
                     table_length);
  }
  std::vector<uint8_t> raw;
  DscStatus status = read_table(reader, table_offset, table_length, raw, error);
  if (status != DscStatus::ok) {
    return status;
  }

  out.reserve(header.subcache_array_count);
  for (uint32_t i = 0; i < header.subcache_array_count; ++i) {
    const uint8_t* p =
        raw.data() + static_cast<std::size_t>(i) * kDscSubcacheEntrySize;
    DscSubcacheEntry entry{};
    copy_uuid(entry.uuid, p);
    entry.vm_offset = read_u64_le(p + 16);
    if (!parse_subcache_suffix(p + 24, 32, i, entry.file_suffix, error)) {
      return DscStatus::invalid_subcache;
    }
    if ((entry.vm_offset & kPageMask) != 0) {
      return set_error(error, DscStatus::misaligned, i, entry.vm_offset, 0);
    }
    for (std::size_t j = 0; j < out.size(); ++j) {
      if (out[j].file_suffix == entry.file_suffix) {
        return set_error(error, DscStatus::invalid_subcache, i, 0,
                         entry.file_suffix.size());
      }
    }
    out.push_back(std::move(entry));
  }
  return DscStatus::ok;
}

bool pread_all(int fd, uint64_t offset, uint8_t* dst, std::size_t length) {
  std::size_t done = 0;
  while (done < length) {
    const off_t position = static_cast<off_t>(offset + done);
    const ssize_t n = ::pread(fd, dst + done, length - done, position);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      return false;
    }
    done += static_cast<std::size_t>(n);
  }
  return true;
}

DscStatus append_file_segments(const DscHeader& header,
                               const std::vector<DscMapping>& mappings,
                               const std::vector<DscSlideMapping>& slide_mappings,
                               uint64_t file_size, uint32_t source_index,
                               const std::string& suffix,
                               const DscHeader& main_header,
                               std::vector<DscMappingPlanEntry>& out,
                               DscError* error) {
  (void)header;
  if (!slide_mappings.empty()) {
    for (std::size_t i = 0; i < slide_mappings.size(); ++i) {
      const DscSlideMapping& m = slide_mappings[i];
      const uint32_t index = static_cast<uint32_t>(out.size());
      DscStatus status = validate_segment_raw(
          m.vm_addr, m.vm_size, m.file_offset, m.slide_info_offset,
          m.slide_info_size, static_cast<uint32_t>(m.maximum_protection),
          static_cast<uint32_t>(m.initial_protection), file_size,
          main_header.shared_region_start, main_header.shared_region_size,
          index, error);
      if (status != DscStatus::ok) {
        return status;
      }
      DscMappingPlanEntry entry{};
      entry.range = GuestRange{m.vm_addr, m.vm_addr + m.vm_size};
      entry.file_offset = m.file_offset;
      entry.file_size = m.vm_size;
      entry.slide_info_offset = m.slide_info_offset;
      entry.slide_info_size = m.slide_info_size;
      entry.mapping_flags = m.flags;
      entry.initial_protection = m.initial_protection;
      entry.maximum_protection = m.maximum_protection;
      entry.source_index = source_index;
      entry.file_suffix = suffix;
      out.push_back(std::move(entry));
    }
    return DscStatus::ok;
  }

  for (std::size_t i = 0; i < mappings.size(); ++i) {
    const DscMapping& m = mappings[i];
    const uint32_t index = static_cast<uint32_t>(out.size());
    DscStatus status = validate_segment_raw(
        m.vm_addr, m.vm_size, m.file_offset, 0, 0,
        static_cast<uint32_t>(m.maximum_protection),
        static_cast<uint32_t>(m.initial_protection), file_size,
        main_header.shared_region_start, main_header.shared_region_size, index,
        error);
    if (status != DscStatus::ok) {
      return status;
    }
    DscMappingPlanEntry entry{};
    entry.range = GuestRange{m.vm_addr, m.vm_addr + m.vm_size};
    entry.file_offset = m.file_offset;
    entry.file_size = m.vm_size;
    entry.initial_protection = m.initial_protection;
    entry.maximum_protection = m.maximum_protection;
    entry.source_index = source_index;
    entry.file_suffix = suffix;
    out.push_back(std::move(entry));
  }
  return DscStatus::ok;
}

DscStatus collect_segments(const DscSharedCache& cache,
                           std::vector<DscMappingPlanEntry>& out,
                           DscError* error) {
  out.clear();
  if (cache.contract_version != kDscContractVersion) {
    return set_error(error, DscStatus::invalid_argument, 0,
                     cache.contract_version, 0);
  }
  const DscHeader& main_header = cache.main.header;
  if (main_header.arch_slice != ArchSlice::x86_64 &&
      main_header.arch_slice != ArchSlice::x86_64h) {
    return set_error(error, DscStatus::unsupported_arch, 0,
                     static_cast<uint64_t>(main_header.arch_slice), 0);
  }
  if (main_header.shared_region_start != 0 ||
      main_header.shared_region_size != 0) {
    if (main_header.shared_region_size == 0) {
      return set_error(error, DscStatus::address_violation, 0,
                       main_header.shared_region_start,
                       main_header.shared_region_size);
    }
    if ((main_header.shared_region_start & kPageMask) != 0 ||
        (main_header.shared_region_size & kPageMask) != 0) {
      return set_error(error, DscStatus::misaligned, 0,
                       main_header.shared_region_start,
                       main_header.shared_region_size);
    }
    if (main_header.shared_region_size > UINT64_MAX - main_header.shared_region_start ||
        main_header.shared_region_start + main_header.shared_region_size >
            kDscGuestAddressSpaceEnd) {
      return set_error(error, DscStatus::address_violation, 0,
                       main_header.shared_region_start,
                       main_header.shared_region_size);
    }
  }

  DscStatus status =
      append_file_segments(main_header, cache.main.mappings,
                           cache.main.slide_mappings, cache.main.file_size, 0,
                           std::string(), main_header, out, error);
  if (status != DscStatus::ok) {
    return status;
  }

  for (std::size_t i = 0; i < cache.subcaches.size(); ++i) {
    const DscSubcache& sub = cache.subcaches[i];
    const uint32_t sub_index = static_cast<uint32_t>(i);
    if (!sub.loaded) {
      return set_error(error, DscStatus::invalid_subcache, sub_index, 0, 0);
    }
    if (sub.header.arch_slice != main_header.arch_slice) {
      return set_error(error, DscStatus::invalid_subcache, sub_index,
                       static_cast<uint64_t>(sub.header.arch_slice), 0);
    }
    if (sub.header.uuid != sub.entry.uuid) {
      return set_error(error, DscStatus::uuid_mismatch, sub_index, 0, 0);
    }
    status = append_file_segments(sub.header, sub.mappings, sub.slide_mappings,
                                  sub.file_size, sub_index + 1,
                                  sub.entry.file_suffix, main_header, out,
                                  error);
    if (status != DscStatus::ok) {
      return status;
    }
  }

  std::sort(out.begin(), out.end(),
            [](const DscMappingPlanEntry& a, const DscMappingPlanEntry& b) {
              if (a.range.start != b.range.start) {
                return a.range.start < b.range.start;
              }
              if (a.range.end != b.range.end) {
                return a.range.end < b.range.end;
              }
              if (a.source_index != b.source_index) {
                return a.source_index < b.source_index;
              }
              return a.file_offset < b.file_offset;
            });
  for (std::size_t i = 1; i < out.size(); ++i) {
    if (out[i].range.start < out[i - 1].range.end) {
      return set_error(error, DscStatus::segment_overlap,
                       static_cast<uint32_t>(i), out[i].range.start,
                       out[i].range.size());
    }
  }
  return DscStatus::ok;
}

}  // namespace

bool is_zero_uuid(const Uuid& uuid) noexcept {
  for (uint8_t byte : uuid) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

std::string format_uuid(const Uuid& uuid) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(36);
  for (std::size_t i = 0; i < uuid.size(); ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) {
      out.push_back('-');
    }
    out.push_back(kHex[(uuid[i] >> 4) & 0x0fu]);
    out.push_back(kHex[uuid[i] & 0x0fu]);
  }
  return out;
}

const char* status_name(DscStatus status) noexcept {
  switch (status) {
    case DscStatus::ok:
      return "ok";
    case DscStatus::invalid_argument:
      return "invalid_argument";
    case DscStatus::truncated:
      return "truncated";
    case DscStatus::invalid_magic:
      return "invalid_magic";
    case DscStatus::unsupported_version:
      return "unsupported_version";
    case DscStatus::unsupported_arch:
      return "unsupported_arch";
    case DscStatus::bounds_violation:
      return "bounds_violation";
    case DscStatus::misaligned:
      return "misaligned";
    case DscStatus::segment_overlap:
      return "segment_overlap";
    case DscStatus::invalid_mapping:
      return "invalid_mapping";
    case DscStatus::invalid_subcache:
      return "invalid_subcache";
    case DscStatus::missing_subcache:
      return "missing_subcache";
    case DscStatus::uuid_mismatch:
      return "uuid_mismatch";
    case DscStatus::address_violation:
      return "address_violation";
    case DscStatus::too_many_mappings:
      return "too_many_mappings";
    case DscStatus::plan_too_large:
      return "plan_too_large";
    case DscStatus::io_error:
      return "io_error";
    case DscStatus::file_not_found:
      return "file_not_found";
  }
  return "unknown";
}

DscStatus parse_header(const uint8_t* bytes, std::size_t size, DscHeader& out,
                       DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out = {};
  if (bytes == nullptr) {
    return set_error(error, DscStatus::invalid_argument, 0, 0, size);
  }
  if (size < kDscHeaderSize) {
    return set_error(error, DscStatus::truncated, 0, 0, size);
  }
  return parse_header_data(bytes, out, error);
}

DscStatus parse_mappings(const DscHeader& header, const uint8_t* bytes,
                         std::size_t size, std::vector<DscMapping>& mappings,
                         std::vector<DscSlideMapping>& slide_mappings,
                         DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  mappings.clear();
  slide_mappings.clear();
  if (bytes == nullptr) {
    return set_error(error, DscStatus::invalid_argument, 0, 0, size);
  }
  if (size < kDscHeaderSize) {
    return set_error(error, DscStatus::truncated, 0, 0, size);
  }
  const ByteReader reader = [bytes, size](
                                uint64_t offset, uint64_t length,
                                std::vector<uint8_t>& out) -> bool {
    if (offset > static_cast<uint64_t>(size) ||
        length > static_cast<uint64_t>(size) - offset ||
        length >
            static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
      return false;
    }
    const uint8_t* first = bytes + static_cast<std::size_t>(offset);
    out.assign(first, first + static_cast<std::size_t>(length));
    return true;
  };
  return parse_mappings_impl(header, static_cast<uint64_t>(size), reader,
                             mappings, slide_mappings, error);
}

DscStatus parse_subcache_array(const DscHeader& header, const uint8_t* bytes,
                               std::size_t size,
                               std::vector<DscSubcacheEntry>& out,
                               DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out.clear();
  if (bytes == nullptr) {
    return set_error(error, DscStatus::invalid_argument, 0, 0, size);
  }
  if (size < kDscHeaderSize) {
    return set_error(error, DscStatus::truncated, 0, 0, size);
  }
  const ByteReader reader = [bytes, size](
                                uint64_t offset, uint64_t length,
                                std::vector<uint8_t>& buf) -> bool {
    if (offset > static_cast<uint64_t>(size) ||
        length > static_cast<uint64_t>(size) - offset ||
        length >
            static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
      return false;
    }
    const uint8_t* first = bytes + static_cast<std::size_t>(offset);
    buf.assign(first, first + static_cast<std::size_t>(length));
    return true;
  };
  return parse_subcache_array_impl(header, static_cast<uint64_t>(size), reader,
                                   out, error);
}

DscStatus parse_cache_bytes(const uint8_t* bytes, std::size_t size,
                            DscCacheFile& out, DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out = {};
  out.contract_version = kDscContractVersion;
  if (bytes == nullptr) {
    return set_error(error, DscStatus::invalid_argument, 0, 0, size);
  }
  if (size < kDscHeaderSize) {
    return set_error(error, DscStatus::truncated, 0, 0, size);
  }
  DscStatus status = parse_header_data(bytes, out.header, error);
  if (status != DscStatus::ok) {
    return status;
  }
  const uint64_t file_size = static_cast<uint64_t>(size);
  status = validate_file_layout(out.header, file_size, error);
  if (status != DscStatus::ok) {
    return status;
  }
  status = parse_mappings(out.header, bytes, size, out.mappings,
                          out.slide_mappings, error);
  if (status != DscStatus::ok) {
    return status;
  }
  status = parse_subcache_array(out.header, bytes, size, out.subcache_entries,
                                error);
  if (status != DscStatus::ok) {
    return status;
  }
  out.file_size = file_size;
  return DscStatus::ok;
}

DscStatus parse_cache_file(const std::string& path, DscCacheFile& out,
                           DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out = {};
  out.contract_version = kDscContractVersion;
  if (path.empty()) {
    return set_error(error, DscStatus::invalid_argument, 0, 0, 0);
  }
  const int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) {
    const int saved_errno = errno;
    if (saved_errno == ENOENT) {
      return set_error(error, DscStatus::file_not_found, 0, 0, 0);
    }
    return set_error(error, DscStatus::io_error, 0, 0,
                     static_cast<uint64_t>(saved_errno));
  }
  struct CloseGuard {
    int fd = -1;
    explicit CloseGuard(int fd_) : fd(fd_) {}
    ~CloseGuard() {
      if (fd >= 0) {
        ::close(fd);
      }
    }
  } guard(fd);

  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    return set_error(error, DscStatus::io_error, 0, 0,
                     static_cast<uint64_t>(errno));
  }
  if (!S_ISREG(st.st_mode) || st.st_size < 0) {
    return set_error(error, DscStatus::io_error, 0, 0, 0);
  }
  const uint64_t file_size = static_cast<uint64_t>(st.st_size);
  if (file_size < kDscHeaderSize) {
    return set_error(error, DscStatus::truncated, 0, 0, file_size);
  }

  uint8_t header_bytes[kDscHeaderSize] = {};
  if (!pread_all(fd, 0, header_bytes, kDscHeaderSize)) {
    return set_error(error, DscStatus::io_error, 0, 0, 0);
  }
  DscStatus status = parse_header_data(header_bytes, out.header, error);
  if (status != DscStatus::ok) {
    return status;
  }
  status = validate_file_layout(out.header, file_size, error);
  if (status != DscStatus::ok) {
    return status;
  }

  const ByteReader reader = [fd](uint64_t offset, uint64_t length,
                                 std::vector<uint8_t>& buf) -> bool {
    if (length >
        static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
      return false;
    }
    if (length == 0) {
      return true;
    }
    buf.resize(static_cast<std::size_t>(length));
    return pread_all(fd, offset, buf.data(), static_cast<std::size_t>(length));
  };

  status = parse_mappings_impl(out.header, file_size, reader, out.mappings,
                               out.slide_mappings, error);
  if (status != DscStatus::ok) {
    return status;
  }
  status = parse_subcache_array_impl(out.header, file_size, reader,
                                     out.subcache_entries, error);
  if (status != DscStatus::ok) {
    return status;
  }
  out.file_size = file_size;
  out.path = path;
  return DscStatus::ok;
}

DscStatus load_shared_cache(const std::string& main_path, DscSharedCache& out,
                            DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out = {};
  out.contract_version = kDscContractVersion;
  if (main_path.empty()) {
    return set_error(error, DscStatus::invalid_argument, 0, 0, 0);
  }

  DscCacheFile main_file{};
  DscStatus status = parse_cache_file(main_path, main_file, error);
  if (status != DscStatus::ok) {
    return status;
  }
  out.main = std::move(main_file);

  for (std::size_t i = 0; i < out.main.subcache_entries.size(); ++i) {
    const DscSubcacheEntry& entry = out.main.subcache_entries[i];
    const uint32_t sub_index = static_cast<uint32_t>(i);
    const std::string sub_path = main_path + entry.file_suffix;
    DscCacheFile sub_file{};
    DscError sub_error{};
    status = parse_cache_file(sub_path, sub_file, &sub_error);
    if (status == DscStatus::file_not_found) {
      return set_error(error, DscStatus::missing_subcache, sub_index,
                       entry.vm_offset, entry.file_suffix.size());
    }
    if (status != DscStatus::ok) {
      if (error != nullptr) {
        *error = sub_error;
      }
      return status;
    }
    if (sub_file.header.arch_slice != out.main.header.arch_slice) {
      return set_error(error, DscStatus::invalid_subcache, sub_index,
                       static_cast<uint64_t>(sub_file.header.arch_slice), 0);
    }
    if (sub_file.header.uuid != entry.uuid) {
      return set_error(error, DscStatus::uuid_mismatch, sub_index, 0, 0);
    }
    DscSubcache sub{};
    sub.entry = entry;
    sub.header = sub_file.header;
    sub.file_size = sub_file.file_size;
    sub.mappings = std::move(sub_file.mappings);
    sub.slide_mappings = std::move(sub_file.slide_mappings);
    sub.loaded = true;
    sub.path = sub_path;
    out.subcaches.push_back(std::move(sub));
  }

  // symbolFileUUID validation: the .symbols subcache must carry that UUID. If
  // no declared subcache covers it, verify the conventional companion file
  // <main>.symbols directly (matching A8's inventory rule).
  if (out.main.header.has_symbol_file_uuid) {
    const Uuid& symbol_uuid = out.main.header.symbol_file_uuid;
    bool covered = false;
    for (std::size_t i = 0; i < out.subcaches.size(); ++i) {
      const DscSubcache& sub = out.subcaches[i];
      if (sub.header.uuid == symbol_uuid) {
        covered = true;
      }
      if (sub.entry.file_suffix == ".symbols" && sub.header.uuid != symbol_uuid) {
        return set_error(error, DscStatus::uuid_mismatch,
                         static_cast<uint32_t>(i), 0, 0);
      }
    }
    if (!covered) {
      const uint32_t next_index = static_cast<uint32_t>(out.subcaches.size());
      const std::string symbols_path = main_path + ".symbols";
      DscCacheFile symbols_file{};
      DscError symbols_error{};
      status = parse_cache_file(symbols_path, symbols_file, &symbols_error);
      if (status == DscStatus::file_not_found) {
        return set_error(error, DscStatus::missing_subcache, next_index, 0, 0);
      }
      if (status != DscStatus::ok) {
        if (error != nullptr) {
          *error = symbols_error;
        }
        return status;
      }
      if (symbols_file.header.arch_slice != out.main.header.arch_slice) {
        return set_error(
            error, DscStatus::invalid_subcache, next_index,
            static_cast<uint64_t>(symbols_file.header.arch_slice), 0);
      }
      if (symbols_file.header.uuid != symbol_uuid) {
        return set_error(error, DscStatus::uuid_mismatch, next_index, 0, 0);
      }
      DscSubcache symbols_sub{};
      symbols_sub.entry.uuid = symbol_uuid;
      symbols_sub.entry.vm_offset = 0;
      symbols_sub.entry.file_suffix = ".symbols";
      symbols_sub.header = symbols_file.header;
      symbols_sub.file_size = symbols_file.file_size;
      symbols_sub.mappings = std::move(symbols_file.mappings);
      symbols_sub.slide_mappings = std::move(symbols_file.slide_mappings);
      symbols_sub.loaded = true;
      symbols_sub.path = symbols_path;
      out.subcaches.push_back(std::move(symbols_sub));
    }
  }

  std::vector<DscMappingPlanEntry> segments;
  status = collect_segments(out, segments, error);
  if (status != DscStatus::ok) {
    return status;
  }
  return DscStatus::ok;
}

DscStatus build_mapping_plan(const DscSharedCache& cache,
                             DscMappingPlan& out, DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out = {};
  out.contract_version = kDscContractVersion;

  std::vector<DscMappingPlanEntry> segments;
  DscStatus status = collect_segments(cache, segments, error);
  if (status != DscStatus::ok) {
    return status;
  }
  if (segments.empty()) {
    return set_error(error, DscStatus::invalid_mapping, 0,
                     cache.main.file_size, 0);
  }
  if (segments.size() > kDscMaxPlanEntries) {
    return set_error(error, DscStatus::plan_too_large, kDscMaxPlanEntries, 0,
                     segments.size());
  }

  const DscHeader& header = cache.main.header;
  out.arch_slice = header.arch_slice;
  out.entry_count = static_cast<uint32_t>(segments.size());
  out.shared_region_start = header.shared_region_start;
  out.shared_region_size = header.shared_region_size;
  out.main_uuid = header.uuid;
  out.symbol_file_uuid = header.symbol_file_uuid;
  out.has_symbol_file_uuid = header.has_symbol_file_uuid;
  out.dyld_in_cache_mh = header.dyld_in_cache_mh;
  out.dyld_in_cache_entry = header.dyld_in_cache_entry;
  for (uint32_t i = 0; i < out.entry_count; ++i) {
    out.entries[i] = std::move(segments[i]);
  }
  return DscStatus::ok;
}

DscStatus load_shared_cache_plan(const std::string& main_path,
                                 DscSharedCache& out_cache,
                                 DscMappingPlan& out_plan, DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out_cache = {};
  out_plan = {};
  DscStatus status = load_shared_cache(main_path, out_cache, error);
  if (status != DscStatus::ok) {
    return status;
  }
  return build_mapping_plan(out_cache, out_plan, error);
}

DscStatus validate_mapping_plan(const DscMappingPlan& plan, DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  if (plan.contract_version != kDscContractVersion) {
    return set_error(error, DscStatus::invalid_argument, 0,
                     plan.contract_version, 0);
  }
  if (plan.arch_slice != ArchSlice::x86_64 &&
      plan.arch_slice != ArchSlice::x86_64h) {
    return set_error(error, DscStatus::unsupported_arch, 0,
                     static_cast<uint64_t>(plan.arch_slice), 0);
  }
  if (plan.entry_count == 0) {
    return set_error(error, DscStatus::invalid_mapping, 0, 0, 0);
  }
  if (plan.entry_count > kDscMaxPlanEntries) {
    return set_error(error, DscStatus::plan_too_large, kDscMaxPlanEntries, 0,
                     plan.entry_count);
  }
  if (plan.shared_region_start != 0 || plan.shared_region_size != 0) {
    if (plan.shared_region_size == 0) {
      return set_error(error, DscStatus::address_violation, 0,
                       plan.shared_region_start, plan.shared_region_size);
    }
    if ((plan.shared_region_start & kPageMask) != 0 ||
        (plan.shared_region_size & kPageMask) != 0) {
      return set_error(error, DscStatus::misaligned, 0,
                       plan.shared_region_start, plan.shared_region_size);
    }
    if (plan.shared_region_size > UINT64_MAX - plan.shared_region_start ||
        plan.shared_region_start + plan.shared_region_size >
            kDscGuestAddressSpaceEnd) {
      return set_error(error, DscStatus::address_violation, 0,
                       plan.shared_region_start, plan.shared_region_size);
    }
  }

  std::vector<SpanCheck> spans;
  spans.reserve(plan.entry_count);
  for (uint32_t i = 0; i < plan.entry_count; ++i) {
    const DscMappingPlanEntry& entry = plan.entries[i];
    if (entry.range.start == entry.range.end) {
      return set_error(error, DscStatus::invalid_mapping, i,
                       entry.range.start, 0);
    }
    if (entry.range.start > entry.range.end) {
      return set_error(error, DscStatus::address_violation, i,
                       entry.range.start, entry.range.end);
    }
    if ((entry.range.start & kPageMask) != 0 ||
        (entry.range.end & kPageMask) != 0) {
      return set_error(error, DscStatus::misaligned, i, entry.range.start,
                       entry.range.size());
    }
    if (entry.range.end > kDscGuestAddressSpaceEnd) {
      return set_error(error, DscStatus::address_violation, i,
                       entry.range.start, entry.range.size());
    }
    if (plan.shared_region_size != 0) {
      const uint64_t region_end =
          plan.shared_region_start + plan.shared_region_size;
      if (entry.range.start < plan.shared_region_start ||
          entry.range.end > region_end) {
        return set_error(error, DscStatus::address_violation, i,
                         entry.range.start, entry.range.size());
      }
    }
    const uint32_t init_bits = static_cast<uint32_t>(entry.initial_protection);
    const uint32_t max_bits = static_cast<uint32_t>(entry.maximum_protection);
    if ((max_bits & ~kProtectionMask) != 0 ||
        (init_bits & ~kProtectionMask) != 0 ||
        (init_bits & ~max_bits) != 0) {
      return set_error(error, DscStatus::invalid_mapping, i,
                       entry.range.start, entry.range.size());
    }
    if (entry.file_size > UINT64_MAX - entry.file_offset ||
        entry.slide_info_size > UINT64_MAX - entry.slide_info_offset) {
      return set_error(error, DscStatus::bounds_violation, i,
                       entry.file_offset, entry.file_size);
    }
    spans.push_back(SpanCheck{entry.range.start, entry.range.end, i});
  }
  return check_no_overlap(spans, error);
}

DscStatus to_reserve_batch_request(const DscMappingPlan& plan,
                                   ReserveBatchRequest& out,
                                   DscError* error) {
  if (error != nullptr) {
    *error = {};
  }
  out = {};
  DscStatus status = validate_mapping_plan(plan, error);
  if (status != DscStatus::ok) {
    return status;
  }
  out.contract_version = cider::api::kVmContractVersion;
  out.request_count = plan.entry_count;
  for (uint32_t i = 0; i < plan.entry_count; ++i) {
    ReserveRequest& request = out.requests[i];
    request = {};
    request.contract_version = cider::api::kVmContractVersion;
    request.flags = cider::api::kReserveFlagFixedNoreplace;
    request.protection = plan.entries[i].initial_protection;
    request.alignment = static_cast<uint32_t>(cider::api::kGuestPageSize);
    request.range = plan.entries[i].range;
  }
  return DscStatus::ok;
}

}  // namespace cider::cache
