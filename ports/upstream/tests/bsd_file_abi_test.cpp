// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone synthetic Darwin file ABI contract. No host filesystem or guest
// CPU backend is needed; compile this same test with GCC and Clang.
#include "../bsd/file_abi.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/stat.h>

namespace abi = cider::upstream::bsd_abi;
namespace d = idroid::darwin;

template<class T>
T read(const abi::AttrRecord& r, size_t size, size_t at) {
  assert(at <= size && sizeof(T) <= size - at);
  T value{};
  std::memcpy(&value, r.bytes.data() + at, sizeof value);
  return value;
}
std::string_view reference(const abi::AttrRecord& r, size_t size, size_t at) {
  int32_t offset = read<int32_t>(r, size, at);
  uint32_t len = read<uint32_t>(r, size, at + 4);
  assert(offset > 0 && len > 0);
  assert(static_cast<size_t>(offset) <= size - at);
  size_t start = at + offset;
  assert(len <= size - start && r.bytes[start + len - 1] == 0);
  return {reinterpret_cast<const char*>(r.bytes.data() + start), len - 1};
}
void header(const abi::AttrRecord& r, size_t size, uint32_t common, uint32_t dir,
            uint32_t file, uint32_t fork) {
  assert(size >= 24 && size % 8 == 0 && size <= r.bytes.size());
  assert(read<uint32_t>(r, size, 0) == size);
  assert(read<uint32_t>(r, size, 4) == common);
  assert(read<uint32_t>(r, size, 8) == 0);
  assert(read<uint32_t>(r, size, 12) == dir);
  assert(read<uint32_t>(r, size, 16) == file);
  assert(read<uint32_t>(r, size, 20) == fork);
}
abi::FileMetadata metadata() {
  abi::FileMetadata m{};
  m.stat.dev = 0x10203;
  m.stat.mode = 0100640;
  m.stat.nlink = 3;
  m.stat.ino = 0x100000234ULL;
  m.stat.uid = 501;
  m.stat.gid = 20;
  m.stat.rdev = 7;
  m.stat.atime = {100, 123};
  m.stat.mtime = {101, 456};
  m.stat.ctime = {102, 789};
  m.stat.birthtime = {99, 12};
  m.stat.size = 15;
  m.stat.blocks = 8;
  m.stat.blksize = 4096;
  m.stat.flags = 0x20000;
  m.stat.gen = 12;
  m.link_count = 70000; // attrlist uses 32 bits, unlike stat64's 16-bit nlink
  m.birthtime_valid = true;
  m.flags_valid = true;
  m.user_access = 5;
  return m;
}
void stat_layout() {
  const auto m = metadata();
  const auto old = abi::stat_inode32(m.stat);
  assert(sizeof(old) == 120 && sizeof(m.stat) == 144);
  assert(old.dev == m.stat.dev && old.ino == 0x234);
  assert(old.mode == m.stat.mode && old.nlink == 3);
  assert(old.uid == 501 && old.gid == 20 && old.rdev == 7);
  assert(old.mtime.sec == 101 && old.mtime.nsec == 456);
  assert(old.size == 15 && old.blocks == 8 && old.blksize == 4096);
  assert(old.flags == 0x20000 && old.gen == 12);
  assert(!old.spare && !old.reserved[0] && !old.reserved[1]);
  int64_t size32, size64;
  std::memcpy(&size32, reinterpret_cast<const uint8_t*>(&old) + 72, 8);
  std::memcpy(&size64, reinterpret_cast<const uint8_t*>(&m.stat) + 96, 8);
  assert(size32 == 15 && size64 == 15);
}

constexpr uint32_t cmn = 0x80000001 | 8 | 0x02000000 | 0x08000000;
constexpr uint32_t ext = 0x14;
constexpr uint32_t file = 0x201;
constexpr uint32_t dir = 3;
constexpr abi::AttrList request{5, 0, cmn, 0, dir, file, ext};

void validation() {
  assert(abi::validate_bulk_request(request, 0) == 0);
  assert(abi::validate_bulk_request(request, 0x28) == 0);
  auto a = request;
  a.bitmapcount = 4;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  a = request; a.reserved = 1;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  a = request; a.common &= ~1u;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  a = request; a.common &= ~0x80000000u;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  a = request; a.vol = 1;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  a = request; a.dir |= 0x40;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  a = request; a.file |= 0x800;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  a = request; a.fork |= 1;
  assert(abi::validate_bulk_request(a, 0) == d::EINVAL_);
  assert(abi::validate_bulk_request(request, UINT64_C(0x100000000)) == d::EINVAL_);
  assert(abi::validate_bulk_request(request, 0x40) == d::ENOTSUP_);
}
void files() {
  abi::AttrRecord rec{};
  auto m = metadata();
  size_t len = abi::pack_bulk_record(request, 0, "file", "/dir/file", m, 9, 0, false, rec);
  header(rec, len, cmn, 0, file, ext);
  assert(reference(rec, len, 24) == "file");
  assert(read<uint32_t>(rec, len, 32) == 1);
  assert(read<uint64_t>(rec, len, 36) == m.stat.ino);
  assert(reference(rec, len, 44) == "/dir/file");
  assert(read<uint32_t>(rec, len, 52) == 70000);
  assert(read<uint64_t>(rec, len, 56) == 15);
  assert(reference(rec, len, 64) == "/dir/file");
  assert(read<uint64_t>(rec, len, 72) == m.stat.ino);

  // Unsupported ACL stays unclaimed. With PACK_INVAL_ATTRS its fixed slot
  // exists; without it the following requested attributes do not shift.
  auto a = request;
  a.common |= 0x00400000;
  assert(abi::pack_bulk_record(a, 0, "file", "/dir/file", m, 9, 0, false, rec) == len);
  size_t packed = abi::pack_bulk_record(a, 8, "file", "/dir/file", m, 9, 0, false, rec);
  assert(packed == len + 8);
  header(rec, packed, cmn, 0, file, ext);
  assert(read<uint64_t>(rec, packed, 36) == 0);
  assert(read<uint64_t>(rec, packed, 44) == m.stat.ino);
  assert(reference(rec, packed, 52) == "/dir/file");

  // The symlink type and length describe the link, not its target.
  m.stat.mode = 0120777;
  m.stat.size = 6;
  len = abi::pack_bulk_record(request, 0, "link", "/dir/link", m, 9, 0, false, rec);
  header(rec, len, cmn, 0, file, ext);
  assert(read<uint32_t>(rec, len, 32) == 5);
  assert(read<uint64_t>(rec, len, 56) == 6);

  m.stat.mode = 0040755;
  m.nchildren = 731;
  m.link_count = 2;
  len = abi::pack_bulk_record(request, 8, "sub", "/dir/sub", m, 9, 0, true, rec);
  header(rec, len, cmn, dir, 0, ext);
  assert(read<uint32_t>(rec, len, 32) == 2);
  assert(read<uint32_t>(rec, len, 52) == 2);
  assert(read<uint32_t>(rec, len, 56) == 731);
  assert(reference(rec, len, 60) == "/dir/sub");
}
void valid_metadata() {
  // Values supplied by the common kernel normalization, not invented flags.
  abi::AttrRecord r;
  const auto m = metadata();
  constexpr uint32_t fields = 0x80000001 | 0x200 | 0x400 | 0x800 | 0x1000 |
      0x8000 | 0x10000 | 0x20000 | 0x40000 | 0x200000 | 0x40000000;
  constexpr uint32_t supported = fields & ~0x40000000u;
  abi::AttrList a{5, 0, fields, 0, 0, 0, 0};
  size_t n = abi::pack_bulk_record(a, 0, "x", "/x", m, 9, 0, false, r);
  header(r, n, supported, 0, 0, 0);
  assert(read<int64_t>(r, n, 32) == 99);
  assert(read<int64_t>(r, n, 40) == 12);
  assert(read<int64_t>(r, n, 48) == 101);
  assert(read<int64_t>(r, n, 64) == 102);
  assert(read<int64_t>(r, n, 80) == 100);
  assert(read<uint32_t>(r, n, 96) == 501);
  assert(read<uint32_t>(r, n, 100) == 20);
  assert(read<uint32_t>(r, n, 104) == 0100640);
  assert(read<uint32_t>(r, n, 108) == 0x20000);
  assert(read<uint32_t>(r, n, 112) == 5);

  abi::AttrList fail{5, 0, cmn | abi::kAttrError, 0, 0, file, ext};
  n = abi::pack_bulk_record(fail, 0, "lost", "/dir/lost", m, 9, d::EACCES_, false, r);
  header(r, n, abi::kReturned | abi::kAttrError | abi::kAttrName, 0, 0, 0);
  assert(read<uint32_t>(r, n, 24) == d::EACCES_);
  assert(reference(r, n, 28) == "lost");

  // Ref arithmetic and data writes are bounded even for oversize strings.
  const std::string huge(8192, 'a');
  assert(abi::pack_bulk_record(request, 0, huge, "/x", m, 9, 0, false, r) == 0);
  assert(abi::pack_bulk_record(request, 0, "x", huge, m, 9, 0, false, r) == 0);
  assert(abi::pack_bulk_record(request, 0, "bad/name", "/x", m, 9, 0, false, r) == 0);
  // A rejected record can be followed by a completely fresh valid record.
  n = abi::pack_bulk_record(request, 0, "x", "/x", m, 9, 0, false, r);
  assert(n && reference(r, n, 24) == "x");

  // A failed pack can leave arbitrary bytes in the scratch record. Check
  // absent fields, both strings' NULs, and all 4/8-byte padding on reuse.
  abi::AttrList short_request{5, 0, abi::kReturned | abi::kAttrName |
      0x00400000u | 0x08000000u, 0, 0, 0, 0};
  for (size_t i = 1; i <= 8; ++i) {
    const std::string name(i, 'n'), path = "/dir/" + name;
    r.bytes.fill(0xa5);
    n = abi::pack_bulk_record(short_request, abi::kPackInvalid, name, path, m, 9, 0, false, r);
    header(r, n, short_request.common & ~0x00400000u, 0, 0, 0);
    assert(reference(r, n, 24) == name && reference(r, n, 40) == path);
    assert(read<uint64_t>(r, n, 32) == 0);
    const size_t path_at = 48 + ((name.size() + 4) & ~size_t(3));
    assert(n == ((path_at + path.size() + 8) & ~size_t(7)));
    for (size_t j = 48 + name.size(); j < path_at; ++j) assert(r.bytes[j] == 0);
    for (size_t j = path_at + path.size(); j < n; ++j) assert(r.bytes[j] == 0);
  }
}
// Compare the common sizing/type adapter to the original native ikernel
// formulas for every attr bit and all 16-bit mode patterns. Native type and
// sizing replacements must not change attribute layouts or permission bits.
void native_equivalence() {
  constexpr uint8_t native_sizes[32] = {8, 4, 8, 4, 4, 8, 8, 8, 4, 16, 16, 16, 16, 16, 32, 4,
      4, 4, 4, 4, 4, 4, 8, 16, 16, 8, 8, 8, 16, 4, 4, 20};
  for (unsigned i = 0; i < 32; ++i)
    assert(abi::common_attr_size(i) == native_sizes[i]);
  assert(abi::common_attr_size(32) == 0);
  assert(abi::common_attr_size(UINT32_MAX) == 0);
  auto native_type = [](mode_t m) -> uint32_t {
    if (S_ISREG(m)) return 1;
    if (S_ISDIR(m)) return 2;
    if (S_ISBLK(m)) return 3;
    if (S_ISCHR(m)) return 4;
    if (S_ISLNK(m)) return 5;
    if (S_ISSOCK(m)) return 6;
    if (S_ISFIFO(m)) return 7;
    return 0;
  };
  for (uint32_t mode = 0; mode <= UINT16_MAX; ++mode) {
    assert(abi::vnode_type(mode) == native_type(mode));
    assert(abi::vnode_type(mode | 0x12340000u) == native_type(mode | 0x12340000u));
  }
}

void directory_records() {
  std::array<uint8_t, 32> raw{};
  int64_t cookie = 0x123456789;
  uint16_t reclen = 32;
  std::memcpy(raw.data() + 8, &cookie, 8);
  std::memcpy(raw.data() + 16, &reclen, 2);
  raw[18] = 8; // Linux DT_REG
  std::memcpy(raw.data() + 19, "file", 5);
  abi::DirItem entry{};
  size_t consumed = 0;
  assert(abi::parse_dirent(raw.data(), raw.size(), entry, consumed));
  assert(entry.next == cookie && entry.name == "file" && entry.type == 8 && consumed == 32);
  assert(!abi::parse_dirent(nullptr, raw.size(), entry, consumed));
  assert(!abi::parse_dirent(raw.data(), 24, entry, consumed));
  reclen = 25;
  std::memcpy(raw.data() + 16, &reclen, 2);
  assert(!abi::parse_dirent(raw.data(), raw.size(), entry, consumed));
  reclen = 32;
  std::memcpy(raw.data() + 16, &reclen, 2);
  raw[20] = '/';
  assert(!abi::parse_dirent(raw.data(), raw.size(), entry, consumed));
  std::memset(raw.data() + 19, 'x', raw.size() - 19);
  assert(!abi::parse_dirent(raw.data(), raw.size(), entry, consumed));
  assert(entry.next == cookie && consumed == 32);
}

int main() {
  stat_layout();
  validation();
  files();
  valid_metadata();
  native_equivalence();
  directory_records();
  std::puts("PASS common Darwin file ABI: stat32/stat64, bulk records, metadata, native sizing/type equivalence, validation, dirent bounds");
}
