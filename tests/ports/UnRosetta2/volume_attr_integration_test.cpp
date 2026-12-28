// SPDX-License-Identifier: GPL-3.0-or-later
// Integration checks for Vfs root-volume attrlist dispatch using a real Vfs on
// an isolated temporary root and a synthetic guest-only volume snapshot.
#include "arch/arm64/machine/volume_info.h"
#include "darwin.h"
#include "upstream/bsd/guest_vfs.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace b = cider::upstream::bsd;
namespace d = idroid::darwin;
namespace v = cider::unrosetta2::volume;
namespace host_fs = std::filesystem;

namespace {

size_t g_checks = 0;
#define CHECK(expr) do { \
  ++g_checks; \
  if (!(expr)) throw std::runtime_error( \
      std::string(__func__) + ":" + std::to_string(__LINE__) + ": " #expr); \
} while (false)

constexpr uint8_t kSentinel = 0xa5;
constexpr uint64_t kFsoptNoFollow = 0x1;
constexpr uint64_t kFsoptPackInvalid = v::kPackInvalid;          // 0x8
constexpr uint64_t kFsoptReportFullsize = v::kReportFullSize;    // 0x4
constexpr uint64_t kFsoptListSnapshot = 0x40;
constexpr uint64_t kFsoptNoFollowAny = 0x800;
constexpr uint64_t kFsoptResolveBeneath = 0x1000;

// Synthetic guest-only UUIDv8 and geometry for this fixture (not a host ID).
constexpr v::Uuid kUuid{{0x71, 0x22, 0x33, 0x44, 0x55, 0x66, 0x87, 0x18,
                         0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x0a}};
constexpr v::Geometry kGeometry{8'000'000, 3'000'000, 2'500'000,
                                4096, 65536, 16384};
constexpr std::string_view kName = "guest-volume";
const v::RootVolumeSnapshot kSnapshot{
    v::VirtualVolumeUuid{kUuid}, kGeometry, kName};

uint32_t get32(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
void put32(uint8_t* p, uint32_t value) {
  for (unsigned shift = 0; shift < 32; shift += 8)
    p[shift / 8] = static_cast<uint8_t>(value >> shift);
}
void put64(uint8_t* p, uint64_t value) {
  put32(p, static_cast<uint32_t>(value));
  put32(p + 4, static_cast<uint32_t>(value >> 32));
}

b::AttrList make_attrs(uint32_t volume, uint32_t common = 0, uint32_t dir = 0,
                       uint32_t file = 0, uint32_t fork = 0) {
  b::AttrList attrs{};
  attrs.bitmapcount = 5;
  attrs.common = common;
  attrs.vol = volume;
  attrs.dir = dir;
  attrs.file = file;
  attrs.fork = fork;
  return attrs;
}

std::vector<uint8_t> expected_uuid() {
  std::vector<uint8_t> bytes(20, 0);
  put32(bytes.data(), 20);
  std::copy(kUuid.begin(), kUuid.end(), bytes.begin() + 4);
  return bytes;
}

std::vector<uint8_t> expected_uuid_returned() {
  std::vector<uint8_t> bytes(40, 0);
  put32(bytes.data(), 40);
  put32(bytes.data() + 4, v::kReturned);
  put32(bytes.data() + 8, v::kUuid);
  std::copy(kUuid.begin(), kUuid.end(), bytes.begin() + 24);
  return bytes;
}

constexpr uint32_t kGeometryBits =
    v::kSize | v::kSpaceFree | v::kSpaceAvail | v::kSpaceUsed |
    v::kMinAllocation | v::kAllocationClump | v::kIoBlockSize;

std::vector<uint8_t> expected_geometry() {
  std::vector<uint8_t> bytes(56, 0);
  put32(bytes.data(), 56);
  put64(bytes.data() + 4, kGeometry.total_bytes);
  put64(bytes.data() + 12, kGeometry.free_bytes);
  put64(bytes.data() + 20, kGeometry.available_bytes);
  put64(bytes.data() + 28, kGeometry.total_bytes - kGeometry.free_bytes);
  put64(bytes.data() + 36, kGeometry.minimum_allocation);
  put64(bytes.data() + 44, kGeometry.allocation_clump);
  put32(bytes.data() + 52, kGeometry.io_block_size);
  return bytes;
}

std::vector<uint8_t> expected_geometry_uuid() {
  std::vector<uint8_t> bytes(72, 0);
  put32(bytes.data(), 72);
  put64(bytes.data() + 4, kGeometry.total_bytes);
  put64(bytes.data() + 12, kGeometry.free_bytes);
  put64(bytes.data() + 20, kGeometry.available_bytes);
  put64(bytes.data() + 28, kGeometry.total_bytes - kGeometry.free_bytes);
  put64(bytes.data() + 36, kGeometry.minimum_allocation);
  put64(bytes.data() + 44, kGeometry.allocation_clump);
  put32(bytes.data() + 52, kGeometry.io_block_size);
  std::copy(kUuid.begin(), kUuid.end(), bytes.begin() + 56);
  return bytes;
}

std::vector<uint8_t> expected_full_record() {
  // Returned attrs (20), common NAME ref (8), fstype (4), geometry (52),
  // mount/name/mounted-device/fstypename refs (32), flags/encodings/caps/
  // uuid/extflags/owner and attributes (128), then variable strings (56).
  std::vector<uint8_t> bytes(288, 0);
  put32(bytes.data(), 288);
  put32(bytes.data() + 4, v::kReturned | v::kCommonName);
  put32(bytes.data() + 8, v::kSupportedVolume & ~v::kInfo);
  put32(bytes.data() + 32, 0x1a);
  put64(bytes.data() + 36, kGeometry.total_bytes);
  put64(bytes.data() + 44, kGeometry.free_bytes);
  put64(bytes.data() + 52, kGeometry.available_bytes);
  put64(bytes.data() + 60, kGeometry.total_bytes - kGeometry.free_bytes);
  put64(bytes.data() + 68, kGeometry.minimum_allocation);
  put64(bytes.data() + 76, kGeometry.allocation_clump);
  put32(bytes.data() + 84, kGeometry.io_block_size);
  put32(bytes.data() + 104, 0x5001);
  put32(bytes.data() + 172, 0);
  std::copy(kUuid.begin(), kUuid.end(), bytes.begin() + 156);
  for (size_t offset : {176, 196}) {
    put32(bytes.data() + offset, 0x7fffffff);
    put32(bytes.data() + offset + 4, v::kSupportedVolume & ~v::kInfo);
    put32(bytes.data() + offset + 8, 0x3f);
    put32(bytes.data() + offset + 12, 0x37ff);
  }
  // attrreference_t fields at 24, 88, 96, 108 and 216; targets 232, 248,
  // 252, 268 and 280.
  put32(bytes.data() + 24, 232 - 24);
  put32(bytes.data() + 28, static_cast<uint32_t>(kName.size() + 1));
  put32(bytes.data() + 88, 248 - 88);
  put32(bytes.data() + 92, 2);
  put32(bytes.data() + 96, 252 - 96);
  put32(bytes.data() + 100, static_cast<uint32_t>(kName.size() + 1));
  put32(bytes.data() + 108, 268 - 108);
  put32(bytes.data() + 112, 11);
  put32(bytes.data() + 216, 280 - 216);
  put32(bytes.data() + 220, 5);
  std::memcpy(bytes.data() + 232, kName.data(), kName.size());
  bytes[248] = '/';
  std::memcpy(bytes.data() + 252, kName.data(), kName.size());
  std::memcpy(bytes.data() + 268, "/dev/disk0", 10);
  std::memcpy(bytes.data() + 280, "apfs", 4);
  return bytes;
}

struct Buffer {
  std::array<uint8_t, 300> bytes{};
  Buffer() { bytes.fill(kSentinel); }
};

void check_exact(const std::vector<uint8_t>& expected, const Buffer& buffer) {
  CHECK(buffer.bytes.size() >= expected.size());
  CHECK(std::equal(expected.begin(), expected.end(), buffer.bytes.begin()));
  CHECK(std::all_of(buffer.bytes.begin() + static_cast<std::ptrdiff_t>(expected.size()),
                    buffer.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));
}

void write_file(const host_fs::path& name, std::string_view content) {
  std::ofstream stream(name, std::ios::binary | std::ios::trunc);
  CHECK(stream.good());
  stream.write(content.data(), static_cast<std::streamsize>(content.size()));
  stream.close();
  CHECK(stream.good());
  CHECK(::chmod(name.c_str(), 0600) == 0);
}

std::string read_file(const host_fs::path& name) {
  std::ifstream stream(name, std::ios::binary);
  CHECK(stream.good());
  std::string content((std::istreambuf_iterator<char>(stream)), {});
  CHECK(!stream.bad());
  return content;
}

std::string describe(const host_fs::path& name) {
  struct stat st{};
  CHECK(::lstat(name.c_str(), &st) == 0);
  std::string result = std::to_string(static_cast<unsigned>(st.st_mode));
  if (S_ISREG(st.st_mode)) {
    result += ":";
    result += read_file(name);
  } else if (S_ISLNK(st.st_mode)) {
    result += ":";
    result += host_fs::read_symlink(name).string();
  }
  return result;
}

using Tree = std::map<std::string, std::string>;
Tree snapshot_tree(const host_fs::path& root) {
  Tree tree;
  tree.emplace(".", describe(root));
  for (const auto& entry : host_fs::recursive_directory_iterator(root))
    tree.emplace(entry.path().lexically_relative(root).string(), describe(entry.path()));
  return tree;
}

struct Fixture {
  host_fs::path top, root;
  b::OwnedFd root_fd;

  Fixture() {
    char name[] = "/tmp/cider-volume-attr-int-XXXXXX";
    char* made = ::mkdtemp(name);
    CHECK(made != nullptr);
    top = made;
    try {
      root = top / "root";
      CHECK(::mkdir(root.c_str(), 0700) == 0);
      CHECK(::mkdir((root / "folder").c_str(), 0700) == 0);
      write_file(root / "sample", "volume-attr-integration-data");
      root_fd.reset(::open(root.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
      CHECK(root_fd.get() >= 0);
    } catch (...) {
      cleanup();
      throw;
    }
  }
  ~Fixture() { cleanup(); }
  Fixture(const Fixture&) = delete;
  Fixture& operator=(const Fixture&) = delete;

 private:
  void cleanup() noexcept {
    root_fd.reset();
    std::error_code error;
    if (!top.empty()) host_fs::remove_all(top, error);
    if (error) std::fprintf(stderr, "temporary fixture cleanup: %s\n", error.message().c_str());
  }
};

void init_vfs(b::Vfs& fs, Fixture& fixture) {
  std::string error;
  CHECK(fs.init(fixture.root_fd.get(), error));
}

size_t g_real_pack_calls = 0;

int pack_real(const b::AttrList& attrs, uint64_t options, uint8_t* out,
              size_t cap, size_t* written) {
  ++g_real_pack_calls;
  v::Record record{};
  const int err = v::pack_resolved_root(attrs, options, cap, kSnapshot, record);
  if (err) return err;
  if (record.written) {
    if (!out || record.written > cap) return d::EFAULT_;
    std::memcpy(out, record.bytes.data(), record.written);
  }
  *written = record.written;
  return 0;
}

struct SpyState {
  size_t calls = 0;
  b::AttrList attrs{};
  uint64_t options = 0;
  size_t cap = 0;
  uint8_t* out = nullptr;
  int result = 0;
} g_spy;

constexpr std::array<uint8_t, 8> kSpyBytes{
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

int spy_pack(const b::AttrList& attrs, uint64_t options, uint8_t* out,
             size_t cap, size_t* written) {
  ++g_spy.calls;
  g_spy.attrs = attrs;
  g_spy.options = options;
  g_spy.cap = cap;
  g_spy.out = out;
  if (g_spy.result) return g_spy.result;
  const size_t n = std::min(cap, kSpyBytes.size());
  if (n && out) std::memcpy(out, kSpyBytes.data(), n);
  if (written) *written = n;
  return 0;
}

void reset_spy() { g_spy = SpyState{}; }

void root_uuid_queries() {
  Fixture fixture;
  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&pack_real);
  g_real_pack_calls = 0;

  const auto uuid_record = expected_uuid();
  const b::AttrList uuid_attrs = make_attrs(v::kInfo | v::kUuid);

  Buffer direct;
  size_t written = 999;
  auto result = fs.getattrlist(d::AT_FDCWD_, "/", uuid_attrs, 0, direct.bytes.data(),
                               direct.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == uuid_record.size());
  check_exact(uuid_record, direct);

  Buffer info_only;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/", make_attrs(v::kInfo), 0,
                          info_only.bytes.data(), info_only.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == 4);
  CHECK(get32(info_only.bytes.data()) == 4);
  CHECK(std::all_of(info_only.bytes.begin() + 4, info_only.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  const auto opened = fs.open(d::AT_FDCWD_, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  CHECK(opened.err == 0);
  const int root_fd = static_cast<int>(opened.v0);

  Buffer via_fd;
  written = 999;
  result = fs.fgetattrlist(root_fd, uuid_attrs, 0, via_fd.bytes.data(),
                           via_fd.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == uuid_record.size());
  check_exact(uuid_record, via_fd);

  Buffer via_relative;
  written = 999;
  result = fs.getattrlist(root_fd, ".", uuid_attrs, 0, via_relative.bytes.data(),
                          via_relative.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == uuid_record.size());
  check_exact(uuid_record, via_relative);

  CHECK(fs.close(root_fd).err == 0);
  CHECK(g_real_pack_calls == 4);
}

void geometry_queries() {
  Fixture fixture;
  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&pack_real);
  g_real_pack_calls = 0;

  const auto geometry_record = expected_geometry();
  Buffer geometry_only;
  size_t written = 999;
  auto result = fs.getattrlist(d::AT_FDCWD_, "/",
                               make_attrs(v::kInfo | kGeometryBits), 0,
                               geometry_only.bytes.data(), geometry_only.bytes.size(),
                               &written);
  CHECK(result.err == 0);
  CHECK(written == geometry_record.size());
  check_exact(geometry_record, geometry_only);

  const auto combined_record = expected_geometry_uuid();
  Buffer combined;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/",
                          make_attrs(v::kInfo | v::kUuid | kGeometryBits), 0,
                          combined.bytes.data(), combined.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == combined_record.size());
  check_exact(combined_record, combined);

  const auto opened = fs.open(d::AT_FDCWD_, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  CHECK(opened.err == 0);
  const int root_fd = static_cast<int>(opened.v0);
  Buffer via_fd;
  written = 999;
  result = fs.fgetattrlist(root_fd, make_attrs(v::kInfo | v::kUuid | kGeometryBits),
                           0, via_fd.bytes.data(), via_fd.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == combined_record.size());
  check_exact(combined_record, via_fd);
  CHECK(fs.close(root_fd).err == 0);
  CHECK(g_real_pack_calls == 3);
}

void returned_attrs_and_full_record() {
  Fixture fixture;
  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&pack_real);
  g_real_pack_calls = 0;

  const auto returned_record = expected_uuid_returned();
  Buffer returned;
  size_t written = 999;
  auto result = fs.getattrlist(d::AT_FDCWD_, "/",
                               make_attrs(v::kInfo | v::kUuid, v::kReturned), 0,
                               returned.bytes.data(), returned.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == returned_record.size());
  check_exact(returned_record, returned);

  Buffer returned_packed;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/",
                          make_attrs(v::kInfo | v::kUuid, v::kReturned),
                          kFsoptPackInvalid | kFsoptReportFullsize,
                          returned_packed.bytes.data(), returned_packed.bytes.size(),
                          &written);
  CHECK(result.err == 0);
  CHECK(written == returned_record.size());
  check_exact(returned_record, returned_packed);

  std::vector<uint8_t> info_returned(24, 0);
  put32(info_returned.data(), 24);
  put32(info_returned.data() + 4, v::kReturned);
  Buffer marker_only;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/",
                          make_attrs(v::kInfo, v::kReturned), 0,
                          marker_only.bytes.data(), marker_only.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == info_returned.size());
  check_exact(info_returned, marker_only);

  const auto full_record = expected_full_record();
  Buffer full;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/",
                          make_attrs(v::kSupportedVolume,
                                     v::kReturned | v::kCommonName),
                          0, full.bytes.data(), full.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == full_record.size());
  check_exact(full_record, full);
  CHECK(g_real_pack_calls == 4);
}

void truncation_and_erange() {
  Fixture fixture;
  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&pack_real);
  g_real_pack_calls = 0;

  const auto uuid_record = expected_uuid();
  const b::AttrList uuid_attrs = make_attrs(v::kInfo | v::kUuid);

  for (const uint64_t options : {uint64_t{0}, kFsoptReportFullsize}) {
    for (size_t cap = 0; cap < 4; ++cap) {
      Buffer buffer;
      size_t written = 999;
      auto result = fs.getattrlist(d::AT_FDCWD_, "/", uuid_attrs, options,
                                   buffer.bytes.data(), cap, &written);
      CHECK(result.err == d::ERANGE_);
      CHECK(written == 0);
      CHECK(std::all_of(buffer.bytes.begin(), buffer.bytes.end(),
                        [](uint8_t byte) { return byte == kSentinel; }));
    }
  }

  size_t null_written = 999;
  auto null_result = fs.getattrlist(d::AT_FDCWD_, "/", uuid_attrs,
                                    kFsoptReportFullsize, nullptr, 0, &null_written);
  CHECK(null_result.err == d::ERANGE_);
  CHECK(null_written == 0);

  for (size_t cap = 4; cap <= 25; ++cap) {
    for (const uint64_t options : {uint64_t{0}, kFsoptReportFullsize}) {
      Buffer buffer;
      size_t written = 999;
      auto result = fs.getattrlist(d::AT_FDCWD_, "/", uuid_attrs, options,
                                   buffer.bytes.data(), cap, &written);
      const size_t expected_written = std::min<size_t>(cap, uuid_record.size());
      CHECK(result.err == 0);
      CHECK(written == expected_written);
      const uint32_t first = (options & kFsoptReportFullsize)
          ? static_cast<uint32_t>(uuid_record.size())
          : static_cast<uint32_t>(expected_written);
      CHECK(get32(buffer.bytes.data()) == first);
      CHECK(std::equal(uuid_record.begin() + 4,
                       uuid_record.begin() + static_cast<std::ptrdiff_t>(expected_written),
                       buffer.bytes.begin() + 4));
      CHECK(std::all_of(buffer.bytes.begin() + static_cast<std::ptrdiff_t>(expected_written),
                        buffer.bytes.end(),
                        [](uint8_t byte) { return byte == kSentinel; }));
    }
  }

  const auto full_record = expected_full_record();
  const b::AttrList full_attrs = make_attrs(v::kSupportedVolume,
                                            v::kReturned | v::kCommonName);
  {
    Buffer buffer;
    size_t written = 999;
    auto result = fs.getattrlist(d::AT_FDCWD_, "/", full_attrs, kFsoptReportFullsize,
                                 buffer.bytes.data(), 2, &written);
    CHECK(result.err == d::ERANGE_);
    CHECK(written == 0);
    CHECK(std::all_of(buffer.bytes.begin(), buffer.bytes.end(),
                      [](uint8_t byte) { return byte == kSentinel; }));
  }

  const size_t full_caps[] = {4, 7, 15, 24, 31, 40, 84, 91, 99, 100, 115, 116,
                              124, 125, 131, 135, 140, 151, 152, 153, 176, 195, 200, 215, 216, 231, 232, 287, 288};
  for (const size_t cap : full_caps) {
    for (const uint64_t options : {uint64_t{0}, kFsoptReportFullsize}) {
      Buffer buffer;
      size_t written = 999;
      auto result = fs.getattrlist(d::AT_FDCWD_, "/", full_attrs, options,
                                   buffer.bytes.data(), cap, &written);
      const size_t expected_written = std::min<size_t>(cap, full_record.size());
      CHECK(result.err == 0);
      CHECK(written == expected_written);
      const uint32_t first = (options & kFsoptReportFullsize)
          ? static_cast<uint32_t>(full_record.size())
          : static_cast<uint32_t>(expected_written);
      CHECK(get32(buffer.bytes.data()) == first);
      CHECK(std::equal(full_record.begin() + 4,
                       full_record.begin() + static_cast<std::ptrdiff_t>(expected_written),
                       buffer.bytes.begin() + 4));
      CHECK(std::all_of(buffer.bytes.begin() + static_cast<std::ptrdiff_t>(expected_written),
                        buffer.bytes.end(),
                        [](uint8_t byte) { return byte == kSentinel; }));
    }
  }

  const auto opened = fs.open(d::AT_FDCWD_, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  CHECK(opened.err == 0);
  const int root_fd = static_cast<int>(opened.v0);
  const auto returned_record = expected_uuid_returned();
  const b::AttrList returned_attrs = make_attrs(v::kInfo | v::kUuid, v::kReturned);
  for (size_t cap = 0; cap < 4; ++cap) {
    Buffer buffer;
    size_t written = 999;
    auto result = fs.fgetattrlist(root_fd, returned_attrs, kFsoptReportFullsize,
                                  buffer.bytes.data(), cap, &written);
    CHECK(result.err == d::ERANGE_);
    CHECK(written == 0);
    CHECK(std::all_of(buffer.bytes.begin(), buffer.bytes.end(),
                      [](uint8_t byte) { return byte == kSentinel; }));
  }
  for (const size_t cap : {4, 12, 25, 39, 40, 41}) {
    for (const uint64_t options : {uint64_t{0}, kFsoptReportFullsize}) {
      Buffer buffer;
      size_t written = 999;
      auto result = fs.fgetattrlist(root_fd, returned_attrs, options,
                                    buffer.bytes.data(), cap, &written);
      const size_t expected_written = std::min<size_t>(cap, returned_record.size());
      CHECK(result.err == 0);
      CHECK(written == expected_written);
      const uint32_t first = (options & kFsoptReportFullsize)
          ? static_cast<uint32_t>(returned_record.size())
          : static_cast<uint32_t>(expected_written);
      CHECK(get32(buffer.bytes.data()) == first);
      CHECK(std::equal(returned_record.begin() + 4,
                       returned_record.begin() + static_cast<std::ptrdiff_t>(expected_written),
                       buffer.bytes.begin() + 4));
      CHECK(std::all_of(buffer.bytes.begin() + static_cast<std::ptrdiff_t>(expected_written),
                        buffer.bytes.end(),
                        [](uint8_t byte) { return byte == kSentinel; }));
    }
  }
  CHECK(fs.close(root_fd).err == 0);

  if constexpr (std::numeric_limits<size_t>::max() > static_cast<size_t>(INT64_MAX)) {
    Buffer huge;
    size_t huge_written = 999;
    auto huge_result = fs.getattrlist(d::AT_FDCWD_, "/", uuid_attrs, 0,
                                      huge.bytes.data(),
                                      std::numeric_limits<size_t>::max(), &huge_written);
    CHECK(huge_result.err == d::EINVAL_);
    CHECK(huge_written == 0);
    CHECK(std::all_of(huge.bytes.begin(), huge.bytes.end(),
                      [](uint8_t byte) { return byte == kSentinel; }));
  }
  CHECK(g_real_pack_calls > 0);
}

void non_root_rejection() {
  Fixture fixture;
  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&pack_real);
  g_real_pack_calls = 0;

  const auto uuid_record = expected_uuid();
  const b::AttrList uuid_attrs = make_attrs(v::kInfo | v::kUuid);
  auto query_path = [&](int at, const std::string& name, uint64_t options) {
    Buffer buffer;
    size_t written = 999;
    const size_t before = g_real_pack_calls;
    const auto result = fs.getattrlist(at, name, uuid_attrs, options,
                                       buffer.bytes.data(), buffer.bytes.size(),
                                       &written);
    CHECK(result.err == 0);
    CHECK(written == uuid_record.size());
    check_exact(uuid_record, buffer);
    CHECK(g_real_pack_calls == before + 1);
  };
  auto query_fd = [&](int fd) {
    Buffer buffer;
    size_t written = 999;
    const size_t before = g_real_pack_calls;
    const auto result = fs.fgetattrlist(fd, uuid_attrs, 0, buffer.bytes.data(),
                                        buffer.bytes.size(), &written);
    CHECK(result.err == 0);
    CHECK(written == uuid_record.size());
    check_exact(uuid_record, buffer);
    CHECK(g_real_pack_calls == before + 1);
  };
  auto reject_path = [&](const std::string& name, int expected) {
    Buffer buffer;
    size_t written = 999;
    const size_t before = g_real_pack_calls;
    const auto result = fs.getattrlist(d::AT_FDCWD_, name, uuid_attrs, 0,
                                       buffer.bytes.data(), buffer.bytes.size(),
                                       &written);
    CHECK(result.err == expected);
    CHECK(written == 0);
    CHECK(std::all_of(buffer.bytes.begin(), buffer.bytes.end(),
                      [](uint8_t byte) { return byte == kSentinel; }));
    CHECK(g_real_pack_calls == before);
  };
  auto reject_fd = [&](int fd, int expected) {
    Buffer buffer;
    size_t written = 999;
    const size_t before = g_real_pack_calls;
    const auto result = fs.fgetattrlist(fd, uuid_attrs, 0, buffer.bytes.data(),
                                        buffer.bytes.size(), &written);
    CHECK(result.err == expected);
    CHECK(written == 0);
    CHECK(std::all_of(buffer.bytes.begin(), buffer.bytes.end(),
                      [](uint8_t byte) { return byte == kSentinel; }));
    CHECK(g_real_pack_calls == before);
  };

  // XNU getvolattrlist/fgetattrlist describes the containing volume for any
  // vnode, not only the mount point. Launchd and diagnosticd query volume
  // attributes through ordinary opened files.
  query_path(d::AT_FDCWD_, "/sample", 0);
  query_path(d::AT_FDCWD_, "/folder", 0);
  query_path(d::AT_FDCWD_, "/folder/../sample", 0);
  query_path(d::AT_FDCWD_, "/sample", kFsoptNoFollow);
  reject_path("/missing", d::ENOENT_);
  reject_fd(-1, d::EBADF_);

  const auto sample_opened = fs.open(d::AT_FDCWD_, "/sample", d::O_RDONLY_);
  CHECK(sample_opened.err == 0);
  const int sample_fd = static_cast<int>(sample_opened.v0);
  const auto folder_opened = fs.open(d::AT_FDCWD_, "/folder",
                                     d::O_RDONLY_ | d::O_DIRECTORY_);
  CHECK(folder_opened.err == 0);
  const int folder_fd = static_cast<int>(folder_opened.v0);

  query_fd(sample_fd);
  query_fd(folder_fd);
  query_path(folder_fd, ".", 0);

  CHECK(fs.close(sample_fd).err == 0);
  CHECK(fs.close(folder_fd).err == 0);
  CHECK(g_real_pack_calls == 7);
}

void unsupported_and_mixed_groups() {
  Fixture fixture;
  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&pack_real);
  g_real_pack_calls = 0;

  const b::AttrList uuid_attrs = make_attrs(v::kInfo | v::kUuid);

  auto vfs_rejects = [&](const b::AttrList& attrs, uint64_t options, int expected) {
    Buffer buffer;
    size_t written = 999;
    const size_t before = g_real_pack_calls;
    const auto result = fs.getattrlist(d::AT_FDCWD_, "/", attrs, options,
                                       buffer.bytes.data(), buffer.bytes.size(),
                                       &written);
    CHECK(result.err == expected);
    CHECK(written == 0);
    CHECK(std::all_of(buffer.bytes.begin(), buffer.bytes.end(),
                      [](uint8_t byte) { return byte == kSentinel; }));
    CHECK(g_real_pack_calls == before);
  };
  auto callback_rejects = [&](const b::AttrList& attrs, uint64_t options,
                              int expected) {
    Buffer buffer;
    size_t written = 999;
    const size_t before = g_real_pack_calls;
    const auto result = fs.getattrlist(d::AT_FDCWD_, "/", attrs, options,
                                       buffer.bytes.data(), buffer.bytes.size(),
                                       &written);
    CHECK(result.err == expected);
    CHECK(written == 0);
    CHECK(std::all_of(buffer.bytes.begin(), buffer.bytes.end(),
                      [](uint8_t byte) { return byte == kSentinel; }));
    CHECK(g_real_pack_calls == before + 1);
  };

  vfs_rejects(make_attrs(v::kInfo | v::kUuid, 0, 1), 0, d::EINVAL_);
  vfs_rejects(make_attrs(v::kInfo | v::kUuid, 0, 0, 1), 0, d::EINVAL_);
  vfs_rejects(make_attrs(v::kInfo | v::kUuid, 0, 0, 0, 1), 0, d::EINVAL_);
  vfs_rejects(make_attrs(v::kInfo | v::kUuid, 0, 1, 1, 1), 0, d::EINVAL_);

  b::AttrList malformed = uuid_attrs;
  malformed.bitmapcount = 4;
  vfs_rejects(malformed, 0, d::EINVAL_);
  malformed = uuid_attrs;
  malformed.bitmapcount = 6;
  vfs_rejects(malformed, 0, d::EINVAL_);
  malformed = uuid_attrs;
  malformed.reserved = 1;
  vfs_rejects(malformed, 0, d::EINVAL_);

  vfs_rejects(uuid_attrs, kFsoptListSnapshot, d::ENOTSUP_);
  vfs_rejects(uuid_attrs, 0x10, d::EINVAL_);
  vfs_rejects(uuid_attrs, uint64_t{1} << 63, d::EINVAL_);
  vfs_rejects(uuid_attrs, kFsoptResolveBeneath, d::ENOTSUP_);

  callback_rejects(make_attrs(v::kInfo | 0x01000000u), 0, d::EINVAL_);
  callback_rejects(make_attrs(v::kInfo | 0x100u), 0, d::ENOTSUP_);
  callback_rejects(make_attrs(v::kInfo | v::kUuid, 0x2u), 0, d::ENOTSUP_);
  callback_rejects(make_attrs(v::kInfo | v::kUuid, 0), kFsoptPackInvalid, d::EINVAL_);
  callback_rejects(make_attrs(v::kInfo | v::kUuid, v::kCommonName),
                   kFsoptPackInvalid, d::EINVAL_);

  const auto opened = fs.open(d::AT_FDCWD_, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  CHECK(opened.err == 0);
  const int root_fd = static_cast<int>(opened.v0);

  Buffer bulk_buffer;
  size_t bulk_written = 999;
  const size_t bulk_before = g_real_pack_calls;
  const auto bulk_result = fs.getattrlistbulk(root_fd, uuid_attrs, 0,
                                              bulk_buffer.bytes.data(),
                                              bulk_buffer.bytes.size(), &bulk_written);
  CHECK(bulk_result.err == d::EINVAL_);
  CHECK(bulk_written == 0);
  CHECK(std::all_of(bulk_buffer.bytes.begin(), bulk_buffer.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));
  CHECK(g_real_pack_calls == bulk_before);

  Buffer fd_buffer;
  size_t fd_written = 999;
  const size_t fd_before = g_real_pack_calls;
  const auto fd_result = fs.fgetattrlist(root_fd,
                                         make_attrs(v::kInfo | v::kUuid, 0, 1), 0,
                                         fd_buffer.bytes.data(), fd_buffer.bytes.size(),
                                         &fd_written);
  CHECK(fd_result.err == d::EINVAL_);
  CHECK(fd_written == 0);
  CHECK(std::all_of(fd_buffer.bytes.begin(), fd_buffer.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));
  CHECK(g_real_pack_calls == fd_before);

  CHECK(fs.close(root_fd).err == 0);
}

void callback_gate_and_option_forwarding() {
  Fixture fixture;
  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&spy_pack);
  reset_spy();

  const b::AttrList attrs = make_attrs(v::kInfo | v::kUuid);
  const uint64_t all_options = kFsoptNoFollow | kFsoptNoFollowAny |
                               kFsoptReportFullsize | kFsoptPackInvalid;
  const uint64_t expected_pack_options = kFsoptReportFullsize | kFsoptPackInvalid;

  Buffer direct;
  size_t written = 999;
  auto result = fs.getattrlist(d::AT_FDCWD_, "/", attrs, all_options,
                               direct.bytes.data(), 64, &written);
  CHECK(result.err == 0);
  CHECK(written == kSpyBytes.size());
  CHECK(g_spy.calls == 1);
  CHECK(g_spy.options == expected_pack_options);
  CHECK(g_spy.cap == 64);
  CHECK(g_spy.out == direct.bytes.data());
  CHECK(std::memcmp(&g_spy.attrs, &attrs, sizeof attrs) == 0);
  CHECK(std::equal(kSpyBytes.begin(), kSpyBytes.end(), direct.bytes.begin()));
  CHECK(std::all_of(direct.bytes.begin() + static_cast<std::ptrdiff_t>(kSpyBytes.size()),
                    direct.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  const auto opened = fs.open(d::AT_FDCWD_, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  CHECK(opened.err == 0);
  const int root_fd = static_cast<int>(opened.v0);

  reset_spy();
  Buffer via_fd;
  written = 999;
  result = fs.fgetattrlist(root_fd, attrs, all_options, via_fd.bytes.data(), 16,
                           &written);
  CHECK(result.err == 0);
  CHECK(written == kSpyBytes.size());
  CHECK(g_spy.calls == 1);
  CHECK(g_spy.options == expected_pack_options);
  CHECK(g_spy.cap == 16);
  CHECK(g_spy.out == via_fd.bytes.data());
  CHECK(std::memcmp(&g_spy.attrs, &attrs, sizeof attrs) == 0);
  CHECK(std::equal(kSpyBytes.begin(), kSpyBytes.end(), via_fd.bytes.begin()));
  CHECK(std::all_of(via_fd.bytes.begin() + static_cast<std::ptrdiff_t>(kSpyBytes.size()),
                    via_fd.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  reset_spy();
  g_spy.result = d::EIO_;
  Buffer failed;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/", attrs, 0, failed.bytes.data(), 64,
                          &written);
  CHECK(result.err == d::EIO_);
  CHECK(written == 0);
  CHECK(g_spy.calls == 1);
  CHECK(g_spy.options == 0);
  CHECK(g_spy.cap == 64);
  CHECK(g_spy.out == failed.bytes.data());
  CHECK(std::all_of(failed.bytes.begin(), failed.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  reset_spy();
  Buffer non_root;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/sample", attrs, 0,
                          non_root.bytes.data(), non_root.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == kSpyBytes.size());
  CHECK(g_spy.calls == 1);
  CHECK(g_spy.options == 0);
  CHECK(g_spy.cap == non_root.bytes.size());
  CHECK(g_spy.out == non_root.bytes.data());
  CHECK(std::equal(kSpyBytes.begin(), kSpyBytes.end(), non_root.bytes.begin()));
  CHECK(std::all_of(non_root.bytes.begin() + static_cast<std::ptrdiff_t>(kSpyBytes.size()),
                    non_root.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  reset_spy();
  Buffer mixed;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/", make_attrs(v::kInfo | v::kUuid, 0, 1),
                          0, mixed.bytes.data(), mixed.bytes.size(), &written);
  CHECK(result.err == d::EINVAL_);
  CHECK(written == 0);
  CHECK(g_spy.calls == 0);
  CHECK(std::all_of(mixed.bytes.begin(), mixed.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  reset_spy();
  Buffer beneath;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/", attrs, kFsoptResolveBeneath,
                          beneath.bytes.data(), beneath.bytes.size(), &written);
  CHECK(result.err == d::ENOTSUP_);
  CHECK(written == 0);
  CHECK(g_spy.calls == 0);
  CHECK(std::all_of(beneath.bytes.begin(), beneath.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  fs.set_volume_attr_pack(nullptr);
  reset_spy();
  Buffer gated;
  written = 999;
  result = fs.getattrlist(d::AT_FDCWD_, "/", attrs, 0, gated.bytes.data(),
                          gated.bytes.size(), &written);
  CHECK(result.err == d::EINVAL_);
  CHECK(written == 0);
  CHECK(g_spy.calls == 0);
  CHECK(std::all_of(gated.bytes.begin(), gated.bytes.end(),
                    [](uint8_t byte) { return byte == kSentinel; }));

  CHECK(fs.close(root_fd).err == 0);
}

void read_only_path_behavior() {
  Fixture fixture;
  const Tree before = snapshot_tree(fixture.root);

  b::Vfs fs;
  init_vfs(fs, fixture);
  fs.set_volume_attr_pack(&pack_real);
  g_real_pack_calls = 0;

  const auto uuid_record = expected_uuid();
  const b::AttrList uuid_attrs = make_attrs(v::kInfo | v::kUuid);
  for (const uint64_t options : {uint64_t{0}, kFsoptNoFollow, kFsoptNoFollowAny,
                                 kFsoptNoFollow | kFsoptNoFollowAny |
                                     kFsoptReportFullsize}) {
    Buffer buffer;
    size_t written = 999;
    const auto result = fs.getattrlist(d::AT_FDCWD_, "/", uuid_attrs, options,
                                       buffer.bytes.data(), buffer.bytes.size(),
                                       &written);
    CHECK(result.err == 0);
    CHECK(written == uuid_record.size());
    check_exact(uuid_record, buffer);
  }

  const auto opened = fs.open(d::AT_FDCWD_, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  CHECK(opened.err == 0);
  const int root_fd = static_cast<int>(opened.v0);
  Buffer fd_buffer;
  size_t written = 999;
  auto result = fs.fgetattrlist(root_fd, uuid_attrs, 0, fd_buffer.bytes.data(),
                                fd_buffer.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == uuid_record.size());
  check_exact(uuid_record, fd_buffer);

  Buffer relative_buffer;
  written = 999;
  result = fs.getattrlist(root_fd, ".", uuid_attrs, 0, relative_buffer.bytes.data(),
                          relative_buffer.bytes.size(), &written);
  CHECK(result.err == 0);
  CHECK(written == uuid_record.size());
  check_exact(uuid_record, relative_buffer);
  CHECK(fs.close(root_fd).err == 0);

  CHECK(fs.open(d::AT_FDCWD_, "/created", d::O_CREAT_ | d::O_RDWR_, 0600).err ==
        d::EROFS_);
  CHECK(fs.mkdir(d::AT_FDCWD_, "/newdir", 0700).err == d::EROFS_);
  CHECK(fs.unlink(d::AT_FDCWD_, "/sample", false).err == d::EROFS_);
  CHECK(g_real_pack_calls == 6);
  CHECK(snapshot_tree(fixture.root) == before);
}

} // namespace

int main() {
  struct Test { const char* name; void (*run)(); };
  const Test tests[] = {
      {"root UUID and fgetattrlist", root_uuid_queries},
      {"geometry fields", geometry_queries},
      {"returned attrs and full record", returned_attrs_and_full_record},
      {"truncation and ERANGE", truncation_and_erange},
      {"non-root rejection", non_root_rejection},
      {"unsupported and mixed groups", unsupported_and_mixed_groups},
      {"callback gate and option forwarding", callback_gate_and_option_forwarding},
      {"read-only path behavior", read_only_path_behavior},
  };
  size_t passed = 0;
  for (const auto& test : tests) {
    const size_t start = g_checks;
    try {
      test.run();
      std::printf("PASS %s (%zu checks)\n", test.name, g_checks - start);
      ++passed;
    } catch (const std::exception& error) {
      std::fprintf(stderr, "FAIL %s (%zu checks): %s\n", test.name,
                   g_checks - start, error.what());
    }
  }
  std::printf("volume_attr_integration: %zu/%zu groups PASS, %zu checks\n",
              passed, std::size(tests), g_checks);
  return passed == std::size(tests) ? 0 : 1;
}
