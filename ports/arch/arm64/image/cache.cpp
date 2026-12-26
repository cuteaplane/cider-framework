// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: UnRosetta2 prepared arm64e shared cache premap planner.
// Follows the WSM prepared dyld_shared_cache layout: slide-zero mappings from
// mappingWithSlide (56-byte entries) or fallback mappingInfo (32-byte entries),
// UUID-checked subcaches, and a synthesized v4 Dynamic Region page.

#include "cache.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cider::unrosetta2 {
namespace {

// Public dyld_cache_header / mapping / subcache layout constants.
constexpr uint32_t kDscMappingInfoSize = 32;
constexpr uint32_t kDscMappingAndSlideInfoSize = 56;
constexpr uint32_t kDscSubcacheEntrySize = 56;
constexpr uint32_t kDscSubcacheEntryV1Size = 24;
constexpr uint32_t kDscMaxMappings = 4096;
constexpr uint32_t kDscMaxSubcaches = 256;

constexpr uint32_t kDscOffsetMappingOffset = 0x10;
constexpr uint32_t kDscOffsetMappingCount = 0x14;
constexpr uint32_t kDscOffsetUuid = 0x58;
constexpr uint32_t kDscOffsetSharedRegionSize = 0xE8;
constexpr uint32_t kDscOffsetMappingWithSlideOffset = 0x138;
constexpr uint32_t kDscOffsetMappingWithSlideCount = 0x13C;
constexpr uint32_t kDscOffsetCacheSubType = 0x1C8;
constexpr uint32_t kDscOffsetSubcacheArray = 0x188;
constexpr uint32_t kDscOffsetSubcacheCount = 0x18C;
constexpr uint32_t kDscOffsetDynamicDataOffset = 0x1F0;
constexpr uint32_t kDscOffsetDynamicDataMaxSize = 0x1F8;

constexpr uint64_t kMinHeaderBytes = 0x100;
constexpr uint32_t kProtectionMask = 0x7;

constexpr const char* kCachePaths[] = {
    "/System/Library/dyld/dyld_shared_cache_arm64e",
    "/System/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
};

bool fail(std::string& error, std::string message) {
  error = std::move(message);
  return false;
}

uint32_t read_u32(std::span<const std::byte> bytes, size_t offset) {
  uint32_t value = 0;
  for (unsigned i = 0; i < 4; ++i) {
    value |= static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset + i]))
             << (8u * i);
  }
  return value;
}

uint64_t read_u64(std::span<const std::byte> bytes, size_t offset) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(std::to_integer<uint8_t>(bytes[offset + i]))
             << (8u * i);
  }
  return value;
}

void put_u32(std::span<std::byte> bytes, size_t offset, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) {
    bytes[offset + i] = static_cast<std::byte>((value >> (8u * i)) & 0xFFu);
  }
}

void put_u64(std::span<std::byte> bytes, size_t offset, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    bytes[offset + i] = static_cast<std::byte>((value >> (8u * i)) & 0xFFu);
  }
}

struct Header {
  uint32_t mapping_offset = 0;
  uint32_t mapping_count = 0;
  uint64_t shared_region_size = 0;
  uint32_t slide_offset = 0;
  uint32_t slide_count = 0;
  uint32_t subcache_offset = 0;
  uint32_t subcache_count = 0;
  uint64_t dynamic_offset = 0;
  uint64_t dynamic_max_size = 0;
  std::array<uint8_t, 16> uuid{};
};

bool parse_header(std::span<const std::byte> bytes, Header& header,
                  std::string& error) {
  header = Header{};
  if (bytes.size() < kMinHeaderBytes) {
    return fail(error, "truncated dyld shared cache header");
  }
  if (std::memcmp(bytes.data(), "dyld_v1 ", 8) != 0) {
    return fail(error, "missing dyld_v1 shared cache magic");
  }
  header.mapping_offset = read_u32(bytes, kDscOffsetMappingOffset);
  header.mapping_count = read_u32(bytes, kDscOffsetMappingCount);
  for (size_t i = 0; i < header.uuid.size(); ++i) {
    header.uuid[i] =
        std::to_integer<uint8_t>(bytes[kDscOffsetUuid + i]);
  }
  // Older headers end where the fallback mapping table begins; read newer
  // fields only when the header extends past them (as WSM does).
  const uint64_t limit =
      std::min<uint64_t>(header.mapping_offset, bytes.size());
  if (limit >= kDscOffsetSharedRegionSize + 8) {
    header.shared_region_size =
        read_u64(bytes, kDscOffsetSharedRegionSize);
  }
  if (limit >= kDscOffsetMappingWithSlideCount + 4) {
    header.slide_offset = read_u32(bytes, kDscOffsetMappingWithSlideOffset);
    header.slide_count = read_u32(bytes, kDscOffsetMappingWithSlideCount);
  }
  if (limit >= kDscOffsetSubcacheCount + 4) {
    header.subcache_offset = read_u32(bytes, kDscOffsetSubcacheArray);
    header.subcache_count = read_u32(bytes, kDscOffsetSubcacheCount);
  }
  if (limit >= kDscOffsetDynamicDataOffset + 8) {
    header.dynamic_offset = read_u64(bytes, kDscOffsetDynamicDataOffset);
  }
  if (limit >= kDscOffsetDynamicDataMaxSize + 8) {
    header.dynamic_max_size =
        read_u64(bytes, kDscOffsetDynamicDataMaxSize);
  }
  return true;
}

std::string format_uuid(const std::array<uint8_t, 16>& uuid) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(36);
  for (size_t i = 0; i < uuid.size(); ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) {
      out.push_back('-');
    }
    out.push_back(kHex[uuid[i] >> 4]);
    out.push_back(kHex[uuid[i] & 0x0Fu]);
  }
  return out;
}

struct Mapping {
  uint64_t address = 0;
  uint64_t size = 0;
  uint64_t file_offset = 0;
  uint32_t max_prot = 0;
  uint32_t init_prot = 0;
};

bool parse_mappings(const InputFile& file, const Header& header,
                    std::vector<Mapping>& mappings, std::string& error) {
  mappings.clear();
  const bool slide =
      header.slide_count != 0 && header.slide_offset != 0;
  const uint32_t count = slide ? header.slide_count : header.mapping_count;
  const uint32_t table_offset = slide ? header.slide_offset : header.mapping_offset;
  const uint64_t stride =
      slide ? kDscMappingAndSlideInfoSize : kDscMappingInfoSize;
  if (count == 0) {
    return true;
  }
  if (count > kDscMaxMappings) {
    return fail(error, "too many dyld shared cache mappings");
  }
  const uint64_t table_bytes = static_cast<uint64_t>(count) * stride;
  const uint64_t file_size = file.bytes.size();
  if (table_offset < kMinHeaderBytes || table_offset > file_size ||
      table_bytes > file_size - table_offset) {
    return fail(error, slide ? "truncated mapping_with_slide_info"
                             : "truncated mapping_info");
  }

  mappings.reserve(count);
  for (uint32_t i = 0; i < count; ++i) {
    const size_t offset = table_offset + static_cast<size_t>(i) * stride;
    Mapping mapping;
    mapping.address = read_u64(file.bytes, offset);
    mapping.size = read_u64(file.bytes, offset + 8);
    mapping.file_offset = read_u64(file.bytes, offset + 16);
    if (slide) {
      mapping.max_prot = read_u32(file.bytes, offset + 48);
      mapping.init_prot = read_u32(file.bytes, offset + 52);
    } else {
      mapping.max_prot = read_u32(file.bytes, offset + 24);
      mapping.init_prot = read_u32(file.bytes, offset + 28);
    }
    if (mapping.size == 0) {
      return fail(error, "empty mapping in dyld shared cache");
    }
    if (mapping.file_offset > file_size ||
        mapping.size > file_size - mapping.file_offset) {
      return fail(error, "dyld shared cache mapping exceeds file length");
    }
    if (mapping.address >
        std::numeric_limits<uint64_t>::max() - mapping.size) {
      return fail(error, "dyld shared cache mapping address overflow");
    }
    if ((mapping.max_prot & ~kProtectionMask) != 0 ||
        (mapping.init_prot & ~kProtectionMask) != 0 ||
        (mapping.init_prot & ~mapping.max_prot) != 0) {
      return fail(error, "invalid dyld shared cache mapping protections");
    }
    mappings.push_back(mapping);
  }
  return true;
}

struct SubcacheEntry {
  std::array<uint8_t, 16> uuid{};
  std::string suffix;
};

bool valid_suffix(std::string_view suffix) {
  if (suffix.size() < 2 || suffix.size() > 32 || suffix[0] != '.') {
    return false;
  }
  char previous = 0;
  for (const char c : suffix) {
    if (c == '.' && previous == '.') {
      return false;
    }
    previous = c;
    const bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-' ||
                      c == '.';
    if (!safe) {
      return false;
    }
  }
  return true;
}

bool parse_subcache_entries(std::span<const std::byte> bytes,
                            const Header& header,
                            std::vector<SubcacheEntry>& entries,
                            std::string& error) {
  entries.clear();
  if (header.subcache_count == 0) {
    return true;
  }
  if (header.subcache_count > kDscMaxSubcaches) {
    return fail(error, "too many dyld shared cache subcaches");
  }
  const uint64_t offset = header.subcache_offset;
  if (offset < kMinHeaderBytes || offset > bytes.size()) {
    return fail(error, "invalid dyld shared cache subcache array offset");
  }
  const uint64_t remaining = bytes.size() - offset;
  // Modern headers use 56-byte entries with fileSuffix; shorter legacy
  // headers may still use 24-byte entries, whose suffix is implicit.
  const bool modern = header.mapping_offset > kDscOffsetCacheSubType ||
                      (remaining >= 24 &&
                       remaining / kDscSubcacheEntrySize >=
                           header.subcache_count &&
                       bytes[offset + 24] == std::byte{'.'});
  const uint64_t stride = modern ? kDscSubcacheEntrySize
                                 : kDscSubcacheEntryV1Size;
  const uint64_t table_bytes =
      static_cast<uint64_t>(header.subcache_count) * stride;
  if (table_bytes > remaining) {
    return fail(error, "truncated dyld shared cache subcache entries");
  }

  entries.reserve(header.subcache_count);
  for (uint32_t i = 0; i < header.subcache_count; ++i) {
    const size_t entry_offset =
        static_cast<size_t>(offset + static_cast<uint64_t>(i) * stride);
    SubcacheEntry entry;
    for (size_t j = 0; j < entry.uuid.size(); ++j) {
      entry.uuid[j] =
          std::to_integer<uint8_t>(bytes[entry_offset + j]);
    }
    if (modern) {
      const std::byte* raw = bytes.data() + entry_offset + 24;
      size_t length = 0;
      while (length < 32 && raw[length] != std::byte{0}) {
        ++length;
      }
      entry.suffix.assign(reinterpret_cast<const char*>(raw), length);
      if (!valid_suffix(entry.suffix)) {
        return fail(error, "invalid dyld shared cache subcache suffix");
      }
    } else {
      entry.suffix = ".";
      if (i + 1 < 10) {
        entry.suffix.push_back('0');
      }
      entry.suffix += std::to_string(i + 1);
    }
    entries.push_back(std::move(entry));
  }
  return true;
}

void append_segments(const InputFile& file,
                     const std::vector<Mapping>& mappings,
                     std::vector<Segment>& segments, uint64_t& max_end) {
  for (const Mapping& mapping : mappings) {
    const uint64_t end = mapping.address + mapping.size;
    if (end > max_end) {
      max_end = end;
    }
    Segment segment;
    segment.address = mapping.address;
    segment.size = mapping.size;
    segment.protection = mapping.init_prot;
    segment.data = file.bytes.subspan(
        static_cast<size_t>(mapping.file_offset),
        static_cast<size_t>(mapping.size));
    segment.fd = file.fd;
    segment.offset = mapping.file_offset;
    segment.max_protection = mapping.max_prot;
    segments.push_back(segment);
  }
}

bool append_dynamic_region(const std::string& guest_path, uint64_t dev,
                           uint64_t ino, const Header& header, Cache& cache,
                           std::vector<Segment>& segments, uint64_t& max_end,
                           std::string& error) {
  if (header.dynamic_offset == 0) {
    return true;
  }
  constexpr uint64_t kDynamicRegionSize = kPageSize;
  if (header.shared_region_size != 0 &&
      (header.dynamic_offset > header.shared_region_size ||
       kDynamicRegionSize >
           header.shared_region_size - header.dynamic_offset)) {
    return fail(error, "dyld shared cache dynamic region exceeds shared region");
  }
  if (header.dynamic_offset >
      std::numeric_limits<uint64_t>::max() - cache.base) {
    return fail(error, "dyld shared cache dynamic region address overflow");
  }
  const uint64_t address = cache.base + header.dynamic_offset;
  if (address > std::numeric_limits<uint64_t>::max() - kDynamicRegionSize) {
    return fail(error, "dyld shared cache dynamic region address overflow");
  }

  cache.dynamic_region.assign(kDynamicRegionSize, std::byte{0});
  const std::span<std::byte> region(cache.dynamic_region);
  std::memcpy(region.data(), "dyld_data    v4", 16);
  put_u64(region, 0x10, dev);
  put_u64(region, 0x18, ino);
  const uint64_t path_length = guest_path.size() + 1;
  const uint64_t runtime_path_offset = 0x70;
  const uint64_t cache_path_offset = runtime_path_offset + path_length;
  if (cache_path_offset > kDynamicRegionSize ||
      path_length > kDynamicRegionSize - cache_path_offset) {
    return fail(error, "dynamic region guest path is too long");
  }
  put_u32(region, 0x20, static_cast<uint32_t>(runtime_path_offset));
  put_u32(region, 0x24, static_cast<uint32_t>(cache_path_offset));
  put_u32(region, 0x58, static_cast<uint32_t>(path_length));
  put_u32(region, 0x5C, static_cast<uint32_t>(path_length));
  std::memcpy(region.data() + runtime_path_offset, guest_path.data(),
              guest_path.size());
  std::memcpy(region.data() + cache_path_offset, guest_path.data(),
              guest_path.size());

  cache.dynamic_address = address;
  if (address + kDynamicRegionSize > max_end) {
    max_end = address + kDynamicRegionSize;
  }
  Segment segment;
  segment.address = address;
  segment.size = kDynamicRegionSize;
  segment.protection = 1;      // VM_PROT_READ
  segment.max_protection = 1;  // VM_PROT_READ
  segment.data = std::span<const std::byte>(region);
  segment.fd = -1;
  segment.offset = 0;
  segments.push_back(segment);
  return true;
}

}  // namespace

bool load_cache(int root_fd, Cache& cache, std::vector<Segment>& segments,
                std::string& error) {
  error.clear();
  cache = Cache{};
  segments.clear();

  InputFile main_file;
  std::string cache_path;
  bool found = false;
  for (const char* candidate : kCachePaths) {
    std::string open_error;
    errno = 0;
    if (main_file.open(root_fd, candidate, open_error)) {
      cache_path = candidate;
      found = true;
      break;
    }
    if (errno == ENOENT || errno == ENOTDIR) {
      continue;
    }
    return fail(error, open_error.empty()
                            ? std::string("cannot open shared cache ") + candidate
                            : open_error);
  }
  if (!found) {
    return true;
  }

  Header header;
  std::string detail;
  if (!parse_header(main_file.bytes, header, detail)) {
    return fail(error, cache_path + ": " + detail);
  }
  std::vector<Mapping> main_mappings;
  if (!parse_mappings(main_file, header, main_mappings, detail)) {
    return fail(error, cache_path + ": " + detail);
  }
  if (main_mappings.empty()) {
    return fail(error, cache_path + ": dyld shared cache has no mappings");
  }
  std::vector<SubcacheEntry> subcaches;
  if (!parse_subcache_entries(main_file.bytes, header, subcaches, detail)) {
    return fail(error, cache_path + ": " + detail);
  }

  Cache loaded;
  loaded.base = main_mappings.front().address;
  loaded.uuid = format_uuid(header.uuid);
  const uint64_t main_dev = main_file.dev;
  const uint64_t main_ino = main_file.ino;
  loaded.files.push_back(std::move(main_file));

  uint64_t max_end = 0;
  std::vector<Segment> out;
  append_segments(loaded.files.front(), main_mappings, out, max_end);

  for (const SubcacheEntry& entry : subcaches) {
    const std::string sub_path = cache_path + entry.suffix;
    InputFile sub_file;
    std::string sub_error;
    errno = 0;
    if (!sub_file.open(root_fd, sub_path, sub_error)) {
      return fail(error, "cannot open shared cache subcache '" + entry.suffix +
                             "': " + sub_error);
    }
    Header sub_header;
    if (!parse_header(sub_file.bytes, sub_header, sub_error)) {
      return fail(error, "shared cache subcache '" + entry.suffix +
                             "': " + sub_error);
    }
    if (sub_header.uuid != entry.uuid) {
      return fail(error, "shared cache subcache '" + entry.suffix +
                             "' UUID mismatch: expected " +
                             format_uuid(entry.uuid) + ", got " +
                             format_uuid(sub_header.uuid));
    }
    std::vector<Mapping> sub_mappings;
    if (!parse_mappings(sub_file, sub_header, sub_mappings, sub_error)) {
      return fail(error, "shared cache subcache '" + entry.suffix +
                             "': " + sub_error);
    }
    loaded.files.push_back(std::move(sub_file));
    append_segments(loaded.files.back(), sub_mappings, out, max_end);
  }

  if (!append_dynamic_region(cache_path, main_dev, main_ino, header, loaded,
                             out, max_end, detail)) {
    return fail(error, cache_path + ": " + detail);
  }
  if (header.shared_region_size != 0) {
    loaded.size = header.shared_region_size;
  } else {
    loaded.size = max_end >= loaded.base ? max_end - loaded.base : 0;
  }
  cache = std::move(loaded);
  segments = std::move(out);
  return true;
}

}  // namespace cider::unrosetta2
