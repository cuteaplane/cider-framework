// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Common LP64 Darwin file ABI; no CPU backend, guest-memory pointer, or
// pathname authority. The Linux host resolves files and supplies metadata;
// this adapter only validates request bits and serializes bytes. Both native
// and translated callers can use the same record encoder. Upstream
// kernel/darwin.h owns stat64 and the kernel's Linux->Darwin normalization.
#include "darwin.h"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string_view>

namespace cider::upstream::bsd_abi {

// Darwin LP64 guests currently targeted by Cider are little-endian.
static_assert(std::endian::native == std::endian::little);

// Separate the older LP64/inode32 traps (188-190) from stat64's 144-byte ABI.
// Offsets follow XNU bsd/sys/stat.h user64_stat and user64_stat64.
struct StatInode32 {
  int32_t dev;
  uint32_t ino;
  uint16_t mode, nlink;
  uint32_t uid, gid;
  int32_t rdev;
  idroid::darwin::timespec_ atime, mtime, ctime;
  int64_t size, blocks;
  int32_t blksize;
  uint32_t flags, gen;
  int32_t spare;
  int64_t reserved[2];
};
static_assert(sizeof(StatInode32) == 120 && offsetof(StatInode32, size) == 72);
static_assert(sizeof(idroid::darwin::stat64_) == 144 && offsetof(idroid::darwin::stat64_, size) == 96);
inline StatInode32 stat_inode32(const idroid::darwin::stat64_& s) {
  return {s.dev, static_cast<uint32_t>(s.ino), s.mode, s.nlink, s.uid, s.gid,
          s.rdev, s.atime, s.mtime, s.ctime, s.size, s.blocks, s.blksize,
          s.flags, s.gen, 0, {}};
}

// Darwin attrlist (ATTR_BIT_MAP_COUNT=5) and the five attribute groups.
struct AttrList {
  uint16_t bitmapcount, reserved;
  uint32_t common, vol, dir, file, fork;
};
static_assert(sizeof(AttrList) == 24);

// The virtual APFS system mount and non-bulk vnode attributes.
inline constexpr uint32_t kRootFsid = 0x1000001;
inline constexpr uint32_t kAttrCmnKnown = 0x7fffffffu;
inline constexpr uint32_t kAttrDirKnown = 0x3fu;
inline constexpr uint32_t kAttrFileKnown = 0x37ffu;

constexpr uint32_t kReturned = 0x80000000u;
constexpr uint32_t kAttrError = 0x20000000u;
constexpr uint32_t kAttrName = 1;
constexpr uint64_t kPackInvalid = 8;
constexpr uint32_t kBulkFileMask = 0x363fu;
constexpr uint32_t kBulkDirMask = 0x3fu;
constexpr uint32_t kBulkExtMask = 0x1ffcu;

// Paths that belong to the read-only sealed system volume rather than the
// writable data volume or a synthetic overlay tree. This is purely lexical;
// callers still resolve and authorize the path through the VFS first.
inline bool sealed_system_path(std::string_view path) {
  auto under = [&](std::string_view root) {
    if (path.size() < root.size() || path.compare(0, root.size(), root) != 0) return false;
    return path.size() == root.size() || path[root.size()] == '/';
  };
  if (under("/System/Volumes")) return false;
  if (under("/usr/local")) return false;
  return under("/System") || under("/bin") || under("/sbin") || under("/usr") ||
         under("/Library/Apple/System");
}

// Positive Darwin errno. Validate before fetching or advancing a directory.
inline int validate_bulk_request(const AttrList& attrs, uint64_t options) {
  if (attrs.bitmapcount != 5 || attrs.reserved || attrs.vol ||
      (attrs.common & (kReturned | kAttrName)) != (kReturned | kAttrName) ||
      (attrs.dir & ~kBulkDirMask) || (attrs.file & ~kBulkFileMask) ||
      (attrs.fork & ~kBulkExtMask))
    return idroid::darwin::EINVAL_;
  // NOFOLLOW is already mandatory for bulk entries. REPORT_FULLSIZE is
  // implicit; a bulk entry is never truncated. There are no snapshot views.
  if (options & 0x40) return idroid::darwin::ENOTSUP_;
  constexpr uint64_t known_options = 1 | 2 | 4 | 8 | 0x20 | 0x200 | 0x800 | 0x1000;
  if (options & ~known_options) return idroid::darwin::EINVAL_;
  return 0;
}

// Linux getdents64 has a 19-byte fixed header. Access it by offsets: the
// kernel supplies variable-size records, not an array of C++ structures.
struct DirItem {
  int64_t next;
  std::string_view name;
  uint8_t type;
};
inline bool parse_dirent(const uint8_t* p, size_t left, DirItem& item, size_t& consumed) {
  if (!p || left < 20) return false;
  int64_t next = 0;
  uint16_t len = 0;
  std::memcpy(&next, p + 8, sizeof(next));
  std::memcpy(&len, p + 16, sizeof(len));
  if (len < 20 || len > left || (len & 7) || next < 0) return false;
  const auto* name = reinterpret_cast<const char*>(p + 19);
  const auto* nul = static_cast<const char*>(std::memchr(name, 0, len - 19));
  if (!nul || nul == name) return false;
  std::string_view text(name, static_cast<size_t>(nul - name));
  if (text.find('/') != std::string_view::npos) return false;
  item = {next, text, p[18]};
  consumed = len;
  return true;
}

// Metadata is a normalized Darwin stat, not a pointer into host or guest
// memory. The separately supplied link count preserves attrlist's u32 ABI.
struct FileMetadata {
  idroid::darwin::stat64_ stat{};
  uint32_t link_count = 0;
  bool birthtime_valid = false;
  bool flags_valid = false;
  uint32_t user_access = 0;
  uint64_t ext_flags = 0;
  std::optional<uint32_t> nchildren;
};

inline constexpr uint32_t vnode_type(uint32_t mode) {
  switch (mode & 0170000) {
    case 0100000: return 1;
    case 0040000: return 2;
    case 0060000: return 3;
    case 0020000: return 4;
    case 0120000: return 5;
    case 0140000: return 6;
    case 0010000: return 7;
    default: return 0;
  }
}

// Sizes of fixed/common fields in the LP64 Darwin attrlist wire format.
// Shared with the native ikernel getattrlist/setattrlist sizing passes. The
// final bit (RETURNED_ATTRS) describes the five u32 attribute sets, not a
// normal field in the bit iteration. Reference-sized fields are 8 bytes.
inline constexpr uint32_t common_attr_size(unsigned bit) {
  constexpr uint8_t sizes[32] = {8,4,8,4,4,8,8,8,4,16,16,16,16,16,32,4,
      4,4,4,4,4,4,8,16,16,8,8,8,16,4,4,20};
  return bit < 32 ? sizes[bit] : 0;
}

// attrlist records have four-byte-aligned fields; references are offsets
// measured from the reference itself. The complete record is eight-byte
// aligned. Build the fixed region first, then resolve its string references.
struct AttrRecord {
  std::array<uint8_t, 8192> bytes{};
  std::array<uint32_t, 5> returned{kReturned, 0, 0, 0, 0};
  struct Ref { size_t at; std::string_view text; };
  std::array<Ref, 4> refs{};
  size_t fixed = 24, nrefs = 0;
  bool ok = true;

  // Reuse the scratch space across directory entries. Only the prefix
  // returned by finish() is valid. Initialize every field and padding byte
  // in that prefix even if the previous record was only partially packed.
  void reset() {
    returned = {kReturned, 0, 0, 0, 0};
    fixed = 24;
    nrefs = 0;
    ok = true;
  }
  void zeros(size_t n) {
    if (n > bytes.size() - fixed) { ok = false; return; }
    std::memset(bytes.data() + fixed, 0, n);
    fixed += n;
  }
  void put(const void* data, size_t n) {
    if (n > bytes.size() - fixed) { ok = false; return; }
    std::memcpy(bytes.data() + fixed, data, n);
    fixed += n;
  }
  template<class T> void value(T n) { put(&n, sizeof(n)); }
  void ref(std::string_view string) {
    if (nrefs >= refs.size()) { ok = false; return; }
    refs[nrefs++] = {fixed, string};
    zeros(8);
  }
  void time(const idroid::darwin::timespec_& ts) {
    const int64_t pair[2] = {ts.sec, ts.nsec};
    put(pair, sizeof(pair));
  }
  void mark(size_t group, unsigned bit) { returned[group] |= uint32_t{1} << bit; }
  size_t finish() {
    size_t at = fixed;
    if (!ok) return 0;
    for (size_t i = 0; i < nrefs; ++i) {
      const auto& r = refs[i];
      if (r.text.size() >= bytes.size() || r.at > fixed || fixed - r.at < 8) return 0;
      size_t len = r.text.size() + 1;
      size_t padded = (len + 3) & ~size_t(3);
      if (padded > bytes.size() - at || at - r.at > INT32_MAX) return 0;
      uint32_t pair[2] = {static_cast<uint32_t>(at - r.at), static_cast<uint32_t>(len)};
      std::memcpy(bytes.data() + r.at, pair, sizeof(pair));
      if (!r.text.empty()) std::memcpy(bytes.data() + at, r.text.data(), r.text.size());
      std::memset(bytes.data() + at + r.text.size(), 0, padded - r.text.size());
      at += padded;
    }
    const size_t aligned = (at + 7) & ~size_t(7);
    if (aligned > bytes.size()) return 0;
    if (at != aligned) std::memset(bytes.data() + at, 0, aligned - at);
    const uint32_t len = static_cast<uint32_t>(aligned);
    std::memcpy(bytes.data(), &len, sizeof(len));
    std::memcpy(bytes.data() + 4, returned.data(), 20);
    return aligned;
  }
};

inline size_t pack_bulk_record(const AttrList& a, uint64_t options, std::string_view name,
                               std::string_view guest_path, const FileMetadata& meta,
                               uint64_t parent, int item_error, bool directory_hint,
                               AttrRecord& out) {
  out.reset();
  if (validate_bulk_request(a, options) || name.empty() || name.find('/') != std::string_view::npos)
    return 0;
  const auto& st = meta.stat;
  const bool pack_invalid = options & kPackInvalid;
  const bool valid = !item_error;
  const bool is_dir = valid ? vnode_type(st.mode) == 2 : directory_hint;
  // dev, ownership, mode and timestamps are normalized by the caller.
  const auto dev = static_cast<uint32_t>(st.dev);
  const uint32_t fsid[2] = {dev, 0x1a};
  const uint64_t size = st.size >= 0 ? st.size : 0;
  const uint64_t blocks = st.blocks >= 0 &&
      static_cast<uint64_t>(st.blocks) <= UINT64_MAX / 512
      ? static_cast<uint64_t>(st.blocks) * 512 : 0;
  constexpr uint8_t dsize[6] = {4,4,4,8,4,8};
  constexpr uint8_t fsize[14] = {4,8,8,4,4,4,4,4,8,8,8,0,8,8};
  constexpr uint8_t esize[13] = {0,0,8,8,8,8,4,8,8,8,8,8,4};

  // Error appears before name, not in bitmap order. On a successful record
  // Darwin omits it except in PACK_INVAL_ATTRS mode.
  if ((a.common & kAttrError) && (item_error || pack_invalid)) {
    out.value<uint32_t>(item_error);
    out.mark(0, 29);
  }
  for (unsigned bit = 0; bit < 31; ++bit) {
    if (!(a.common & (1u << bit)) || bit == 29) continue;
    bool present = false;
    if (bit == 0) { out.ref(name); present = true; }
    else if (valid) {
      present = true;
      switch (bit) {
        case 1: out.value(dev); break;
        case 2: out.put(fsid, sizeof(fsid)); break;
        case 3: out.value(vnode_type(st.mode)); break;
        case 4: out.value<uint32_t>(0); break; // VT_NON, no claimed native FS tag
        case 5: case 6: case 7: {
          const uint64_t ino = bit == 7 ? parent : st.ino;
          if (ino > UINT32_MAX) { present = false; break; }
          out.value(static_cast<uint32_t>(ino));
          out.value<uint32_t>(0); // no inode generation exposed by stat
          break;
        }
        case 8: out.value<uint32_t>(0x08000100); break; // UTF-8 text encoding
        case 9:
          if (meta.birthtime_valid) out.time(st.birthtime);
          else present = false;
          break;
        case 10: out.time(st.mtime); break;
        case 11: out.time(st.ctime); break;
        case 12: out.time(st.atime); break;
        case 15: out.value<uint32_t>(st.uid); break;
        case 16: out.value<uint32_t>(st.gid); break;
        case 17: out.value<uint32_t>(st.mode & 0177777); break;
        case 18: {
          if (!meta.flags_valid) { present = false; break; }
          out.value(st.flags);
          break;
        }
        case 21:
          if (vnode_type(st.mode) == 5) present = false;
          else out.value(meta.user_access);
          break;
        case 25: out.value<uint64_t>(st.ino); break;
        case 26: out.value(parent); break;
        case 27: out.ref(guest_path); break;
        default: present = false; break; // no invented ACLs, resource IDs, protection class
      }
    }
    if (present) out.mark(0, bit);
    else if (pack_invalid) out.zeros(common_attr_size(bit));
  }
  for (unsigned bit = 0; is_dir && bit < 6; ++bit) {
    if (!(a.dir & (1u << bit))) continue;
    bool present = valid;
    if (present) {
      switch (bit) {
        case 0: out.value<uint32_t>(meta.link_count); break;
        case 1:
          if (meta.nchildren) out.value(*meta.nchildren);
          else present = false;
          break;
        case 2: out.value<uint32_t>(0); break;
        case 3: out.value(blocks); break;
        case 4: out.value<uint32_t>(st.blksize); break;
        case 5: out.value(size); break;
        default: present = false; break;
      }
    }
    if (present) out.mark(2, bit);
    else if (pack_invalid) out.zeros(dsize[bit]);
  }
  for (unsigned bit = 0; !is_dir && bit < 14; ++bit) {
    if (!(a.file & (1u << bit))) continue;
    bool present = valid;
    if (present) {
      switch (bit) {
        case 0: out.value<uint32_t>(meta.link_count); break;
        case 1: case 9: out.value(size); break;
        case 2: case 10: out.value(blocks); break;
        case 3: out.value<uint32_t>(st.blksize); break;
        case 5: out.value<uint32_t>(st.rdev); break;
        default: present = false; break; // resource forks and legacy clumps not modeled
      }
    }
    if (present) out.mark(3, bit);
    else if (pack_invalid) out.zeros(fsize[bit]);
  }
  for (unsigned bit = 2; bit < 13; ++bit) {
    if (!(a.fork & (1u << bit))) continue;
    bool present = valid;
    if (present) {
      switch (bit) {
        case 2: case 5: out.ref(guest_path); break;
        case 4: out.value<uint64_t>(st.ino); break;
        case 6: out.value(dev); break;
        case 7: out.put(fsid, sizeof(fsid)); break;
        default: present = false; break;
      }
    }
    if (present) out.mark(4, bit);
    else if (pack_invalid) out.zeros(esize[bit]);
  }
  return out.finish();
}

}  // namespace cider::upstream::bsd_abi
