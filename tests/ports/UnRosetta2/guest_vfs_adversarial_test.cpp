// SPDX-License-Identifier: GPL-3.0-or-later
// Task 30: bounded defensive regression on ordinary self-created fixtures.
// The root-volume callback is a synthetic packing spy. No external target,
// out-of-root link, protected metadata or real guest material is exercised.
#include "upstream/bsd/guest_vfs.h"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace b = cider::upstream::bsd;
namespace d = idroid::darwin;
namespace fs = std::filesystem;

namespace {
size_t checks = 0;
#define CHECK(e) do { ++checks; if (!(e)) throw std::runtime_error( \
    std::string(__func__) + ":" + std::to_string(__LINE__) + ": " #e); } while (false)
constexpr int Cwd = d::AT_FDCWD_;
constexpr std::string_view Data = "task30-ordinary-data";
constexpr uint8_t Canary = 0x5a;
constexpr uint64_t NoFollow = 1;
constexpr uint64_t NoFollowAny = 0x800;
constexpr uint64_t ReportFullSize = 4;
constexpr uint32_t VolumeInfo = 0x80000000u;

std::string read_file(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  CHECK(in.good());
  std::string bytes((std::istreambuf_iterator<char>(in)), {});
  CHECK(!in.bad());
  return bytes;
}
void write_file(const fs::path& p, std::string_view bytes) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  CHECK(out.good());
  out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  out.close();
  CHECK(out.good() && ::chmod(p.c_str(), 0600) == 0);
}
void make_dir(const fs::path& p) { CHECK(::mkdir(p.c_str(), 0700) == 0); }

struct Entry {
  mode_t mode{};
  std::string bytes;
  bool operator==(const Entry&) const = default;
};
Entry entry(const fs::path& p) {
  struct stat st{};
  CHECK(::lstat(p.c_str(), &st) == 0);
  Entry e{st.st_mode, {}};
  if (S_ISREG(st.st_mode)) e.bytes = read_file(p);
  if (S_ISLNK(st.st_mode)) e.bytes = fs::read_symlink(p).string();
  return e;
}
using Snapshot = std::map<std::string, Entry>;
Snapshot snapshot(const fs::path& p) {
  Snapshot s;
  s.emplace(".", entry(p));
  for (const auto& item : fs::recursive_directory_iterator(p))
    s.emplace(item.path().lexically_relative(p).string(), entry(item.path()));
  return s;
}

struct Fixture {
  fs::path top, source, view, scratch;
  b::OwnedFd root_fd, view_fd, scratch_fd;
  Fixture() {
    char pattern[] = "/tmp/cider-vfs-task30-XXXXXX";
    const auto* made = ::mkdtemp(pattern);
    CHECK(made != nullptr);
    top = made;
    try {
      source = top / "source";
      view = top / "view";
      scratch = top / "scratch";
      for (const auto& root : {source, view}) {
        make_dir(root);
        make_dir(root / "folder");
        make_dir(root / "tmp");
        write_file(root / "folder" / "data", Data);
        write_file(root / "tmp" / "marker", "original-marker");
        // This benign link only names a sibling directory in the same root.
        CHECK(::symlink("folder", (root / "alias").c_str()) == 0);
      }
      make_dir(scratch);
      root_fd.reset(::open(source.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
      view_fd.reset(::open(view.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
      scratch_fd.reset(::open(scratch.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
      CHECK(root_fd.get() >= 0 && view_fd.get() >= 0 && scratch_fd.get() >= 0);
    } catch (...) {
      cleanup();
      throw;
    }
  }
  Fixture(const Fixture&) = delete;
  Fixture& operator=(const Fixture&) = delete;
  ~Fixture() { cleanup(); }
 private:
  void cleanup() noexcept {
    root_fd.reset(); view_fd.reset(); scratch_fd.reset();
    std::error_code ec;
    if (!top.empty()) fs::remove_all(top, ec);
    if (ec) std::fprintf(stderr, "fixture cleanup: %s\n", ec.message().c_str());
  }
};

void initialize(b::Vfs& vfs, const Fixture& f, bool writable) {
  std::string error;
  CHECK(vfs.init(writable ? f.view_fd.get() : f.root_fd.get(), error));
  if (writable) CHECK(vfs.enable_writable_root(error));
}
int open_file(b::Vfs& vfs, int at, const std::string& name, uint32_t flags,
              uint32_t mode = 0) {
  const auto r = vfs.open(at, name, flags, mode);
  CHECK(r.err == 0 && r.v0 < 512);
  return static_cast<int>(r.v0);
}
void check_read(b::Vfs& vfs, int at, const std::string& name) {
  const int fd = open_file(vfs, at, name, d::O_RDONLY_);
  std::array<char, 64> out{};
  const auto r = vfs.read(fd, out.data(), out.size(), nullptr);
  CHECK(r.err == 0 && r.v0 == Data.size());
  CHECK(std::string_view(out.data(), r.v0) == Data);
  CHECK(vfs.close(fd).err == 0);
}

// A symbolic policy model, deliberately not a dynamic path challenge. These
// predicates express the intended authorization contract, independently of
// concrete host path strings or VFS implementation details.
struct AbstractRequest {
  bool writable;
  bool represented_safely;
  bool confined_parent;
  bool ordinary_leaf;
  bool resolved_volume_vnode;
  bool valid_volume_request;
  bool callback_configured;
};
constexpr bool may_mutate(AbstractRequest r) {
  return r.writable && r.represented_safely && r.confined_parent && r.ordinary_leaf;
}
constexpr bool may_pack_volume(AbstractRequest r) {
  return r.represented_safely && r.resolved_volume_vnode && r.valid_volume_request &&
         r.callback_configured;
}
static_assert(may_mutate({true,true,true,true,false,false,false}));
static_assert(!may_mutate({false,true,true,true,false,false,false}));
static_assert(!may_mutate({true,false,true,true,false,false,false}));
static_assert(!may_mutate({true,true,false,true,false,false,false}));
static_assert(!may_mutate({true,true,true,false,false,false,false}));
static_assert(may_pack_volume({false,true,true,true,true,true,true}));
static_assert(!may_pack_volume({false,true,true,true,false,true,true}));
static_assert(!may_pack_volume({false,true,true,true,true,false,true}));
static_assert(!may_pack_volume({false,true,true,true,true,true,false}));
static_assert(!may_pack_volume({false,false,true,true,true,true,true}));

void readonly_socket_gate() {
  Fixture f;
  const auto before = snapshot(f.source);
  b::Vfs vfs;
  initialize(vfs, f, false);
  std::string output = "unchanged";
  // Existing synthetic parent; a rejection must not publish an output.
  CHECK(vfs.socket_host_path("/folder/channel", output) == d::EROFS_);
  CHECK(output == "unchanged");
  CHECK(!fs::exists(f.source / "folder" / "channel"));
  CHECK(vfs.mkdir(Cwd, "/folder/created", 0700).err == d::EROFS_);
  CHECK(vfs.setxattr(Cwd, "/folder/data", "cider.ordinary", "v", 1, 0).err == d::EROFS_);
  check_read(vfs, Cwd, "/folder/data");
  CHECK(snapshot(f.source) == before);
}

void normal_socket_resolution() {
  Fixture f;
  const auto before = snapshot(f.source);
  b::Vfs vfs;
  initialize(vfs, f, true);
  std::string a, bpath, c;
  CHECK(vfs.socket_host_path("/alias/one", a) == 0);
  CHECK(vfs.socket_host_path("/alias//two", bpath) == 0);
  CHECK(vfs.socket_host_path("/local/child/three", c) == 0);
  const auto expected = f.view / "folder" / "one";
  CHECK(fs::path(a) == expected);
  CHECK(fs::path(bpath) == f.view / "folder" / "two");
  CHECK(fs::path(c) == f.view / "local" / "child" / "three");
  CHECK(a != bpath && bpath != c && a != c);
  CHECK(fs::is_directory(f.view / "local" / "child"));
  CHECK(!fs::exists(expected));
  CHECK(!fs::exists(f.view / "local" / "child" / "three"));
  // Only bind a private local inode after independently verifying its exact
  // expected path; no listener or communication is involved.
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  CHECK(a.size() < sizeof(addr.sun_path));
  std::memcpy(addr.sun_path, a.c_str(), a.size() + 1);
  b::OwnedFd sock(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
  CHECK(sock.get() >= 0);
  const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + a.size() + 1);
  CHECK(::bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), len) == 0);
  struct stat st{};
  CHECK(::lstat(expected.c_str(), &st) == 0 && S_ISSOCK(st.st_mode));
  CHECK(snapshot(f.source) == before);
}

constexpr b::AttrList volume_attrs{5, 0, 0, VolumeInfo, 0, 0, 0};
constexpr b::AttrList name_attrs{5, 0, cider::upstream::bsd_abi::kAttrName, 0, 0, 0, 0};
using Buffer = std::array<uint8_t, 64>;
Buffer buffer() { Buffer result{}; result.fill(Canary); return result; }
struct Spy { unsigned calls = 0; uint64_t options = 0; } spy;
int pack_spy(const b::AttrList& attrs, uint64_t opts, uint8_t* out,
             size_t cap, size_t* written) {
  ++spy.calls;
  spy.options = opts;
  if (attrs.vol != VolumeInfo) return d::EINVAL_;
  if (cap < 4) return d::ERANGE_;
  const std::array<uint8_t, 4> record{4, 0, 0, 0};
  std::memcpy(out, record.data(), record.size());
  *written = record.size();
  return 0;
}
void check_record(const Buffer& out, size_t written) {
  CHECK(written == 4 && out[0] == 4 && out[1] == 0 && out[2] == 0 && out[3] == 0);
  CHECK(std::all_of(out.begin() + 4, out.end(), [](uint8_t x){return x == Canary;}));
}

void basic_input_validation() {
  Fixture f;
  const auto before = snapshot(f.view);
  b::Vfs vfs;
  initialize(vfs, f, true);
  vfs.set_volume_attr_pack(pack_spy);
  spy = {};
  for (const auto& name : {std::string{}, std::string(1024, 'q')}) {
    const int expected = name.empty() ? d::ENOENT_ : d::ENAMETOOLONG_;
    struct stat st{};
    st.st_size = 123;
    CHECK(vfs.open(Cwd, name, d::O_RDONLY_).err == expected);
    CHECK(vfs.stat(Cwd, name, true, st) == expected && st.st_size == 123);
    auto out = buffer(); size_t written = 999;
    CHECK(vfs.getattrlist(Cwd, name, volume_attrs, 0, out.data(), out.size(), &written).err == expected);
    CHECK(written == 0 && out == buffer() && spy.calls == 0);
    CHECK(vfs.setxattr(Cwd, name, "cider.ordinary", "v", 1, 0).err == expected);
  }
  for (const auto& name : {std::string{}, std::string("relative"), std::string("/")}) {
    std::string out = "unchanged";
    CHECK(vfs.socket_host_path(name, out) == d::EINVAL_ && out == "unchanged");
  }
  std::string out = "unchanged";
  CHECK(vfs.socket_host_path("/" + std::string(1023, 'q'), out) == d::ENAMETOOLONG_);
  CHECK(out == "unchanged" && snapshot(f.view) == before);
}

void internal_link_and_descriptor_lifecycle() {
  Fixture f;
  const auto before = snapshot(f.source);
  b::Vfs vfs;
  initialize(vfs, f, false);
  const int root = open_file(vfs, Cwd, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  const int dir = open_file(vfs, root, "folder", d::O_RDONLY_ | d::O_DIRECTORY_);
  check_read(vfs, dir, "data");
  check_read(vfs, Cwd, "/alias/data");
  CHECK(vfs.open(Cwd, "/alias/data", d::O_RDONLY_ | d::O_NOFOLLOW_ANY_).err == d::ELOOP_);
  struct stat st{};
  CHECK(vfs.stat(Cwd, "/alias", false, st) == 0 && S_ISLNK(st.st_mode));
  CHECK(vfs.stat(Cwd, "/alias", true, st) == 0 && S_ISDIR(st.st_mode));
  CHECK(vfs.fchdir(dir) == 0);
  check_read(vfs, Cwd, "data");
  CHECK(vfs.close(dir).err == 0);
  CHECK(vfs.fstat(dir, st) == d::EBADF_);
  CHECK(vfs.stat(dir, "data", false, st) == d::EBADF_);
  CHECK(vfs.open(dir, "data", d::O_RDONLY_).err == d::EBADF_);
  auto out = buffer(); size_t written = 123;
  CHECK(vfs.fgetattrlist(dir, name_attrs, 0, out.data(), out.size(), &written).err == d::EBADF_);
  CHECK(written == 0 && out == buffer());
  CHECK(vfs.close(root).err == 0);
  CHECK(snapshot(f.source) == before);
}

void root_volume_gate() {
  Fixture f;
  const auto before = snapshot(f.source);
  b::Vfs vfs, unconfigured;
  initialize(vfs, f, false);
  initialize(unconfigured, f, true);
  spy = {};
  vfs.set_volume_attr_pack(pack_spy);
  auto out = buffer(); size_t written = 123;
  CHECK(vfs.getattrlist(Cwd, "/", volume_attrs, NoFollow | ReportFullSize,
                         out.data(), out.size(), &written).err == 0);
  CHECK(spy.calls == 1 && spy.options == ReportFullSize);
  check_record(out, written);
  const int root = open_file(vfs, Cwd, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  out = buffer(); written = 123;
  CHECK(vfs.fgetattrlist(root, volume_attrs, 0, out.data(), out.size(), &written).err == 0);
  check_record(out, written);
  out = buffer(); written = 123;
  CHECK(vfs.getattrlist(root, ".", volume_attrs, 0, out.data(), out.size(), &written).err == 0);
  check_record(out, written);
  CHECK(spy.calls == 3);
  // Both the link and its target belong to the virtual root volume.
  // Follow options affect resolution only, not the packing callback.
  for (const auto opts : {uint64_t{0}, NoFollow, NoFollowAny}) {
    const auto calls = spy.calls;
    out = buffer(); written = 123;
    CHECK(vfs.getattrlist(Cwd, "/alias", volume_attrs, opts, out.data(), out.size(), &written).err == 0);
    check_record(out, written);
    CHECK(spy.calls == calls + 1 && spy.options == 0);
  }
  const int folder = open_file(vfs, root, "folder", d::O_RDONLY_ | d::O_DIRECTORY_);
  out = buffer(); written = 123;
  CHECK(vfs.fgetattrlist(folder, volume_attrs, 0, out.data(), out.size(), &written).err == 0);
  check_record(out, written);
  CHECK(spy.calls == 7 && spy.options == 0);
  CHECK(vfs.close(folder).err == 0);
  out = buffer(); written = 123;
  CHECK(unconfigured.getattrlist(Cwd, "/", volume_attrs, 0, out.data(), out.size(), &written).err == d::EINVAL_);
  CHECK(out == buffer() && written == 0 && spy.calls == 7);
  // A normal non-volume query on this same VFS must not dispatch the spy.
  CHECK(vfs.getattrlist(root, "folder", name_attrs, 0, out.data(), out.size(), &written).err == 0);
  CHECK(written > 0 && spy.calls == 7);
  out = buffer(); written = 123;
  CHECK(vfs.getattrlist(Cwd, "/", volume_attrs, 0, out.data(), 2, &written).err == d::ERANGE_);
  CHECK(out == buffer() && written == 0 && spy.calls == 8);
  auto malformed = volume_attrs; malformed.bitmapcount = 0;
  CHECK(vfs.getattrlist(Cwd, "/", malformed, 0, out.data(), out.size(), &written).err == d::EINVAL_);
  CHECK(spy.calls == 8 && written == 0 && out == buffer());
  vfs.set_volume_attr_pack(nullptr);
  CHECK(vfs.getattrlist(Cwd, "/", volume_attrs, 0, out.data(), out.size(), &written).err == d::EINVAL_);
  CHECK(spy.calls == 8 && written == 0 && out == buffer());
  CHECK(vfs.close(root).err == 0);
  CHECK(snapshot(f.source) == before);
}

void writable_view_and_scratch() {
  Fixture f;
  const auto before = snapshot(f.source);
  b::Vfs vfs;
  initialize(vfs, f, true);
  std::string error;
  CHECK(vfs.enable_writable_tmp(f.scratch_fd.get(), error));
  const int dir = open_file(vfs, Cwd, "/folder", d::O_RDONLY_ | d::O_DIRECTORY_);
  const int data = open_file(vfs, dir, "written", d::O_CREAT_ | d::O_RDWR_, 0600);
  const auto n = vfs.write(data, "view", 4);
  CHECK(n.err == 0 && n.v0 == 4);
  CHECK(vfs.close(data).err == 0 && vfs.close(dir).err == 0);
  CHECK(read_file(f.view / "folder" / "written") == "view");
  const int scratch = open_file(vfs, Cwd, "/tmp/scratch", d::O_CREAT_ | d::O_RDWR_, 0600);
  const auto m = vfs.write(scratch, "temp", 4);
  CHECK(m.err == 0 && m.v0 == 4);
  CHECK(vfs.close(scratch).err == 0);
  CHECK(read_file(f.scratch / "scratch") == "temp");
  CHECK(!fs::exists(f.view / "tmp" / "scratch"));
  CHECK(read_file(f.view / "tmp" / "marker") == "original-marker");
  CHECK(snapshot(f.source) == before);
}

} // namespace
int main() {
  const struct { const char* name; void (*run)(); } tests[] = {
    {"read-only socket authorization", readonly_socket_gate},
    {"ordinary in-view socket resolution", normal_socket_resolution},
    {"empty and length input validation", basic_input_validation},
    {"internal link and dirfd lifecycle", internal_link_and_descriptor_lifecycle},
    {"root-volume callback authorization", root_volume_gate},
    {"writable view and scratch routing", writable_view_and_scratch},
  };
  size_t passed = 0;
  for (const auto& test : tests) {
    try {
      test.run(); ++passed; std::printf("PASS %s\n", test.name);
    } catch (const std::exception& e) {
      std::fprintf(stderr, "FAIL %s: %s\n", test.name, e.what());
    }
  }
  std::printf("Task 30 ordinary defensive groups: %zu/%zu (%zu assertions); abstract policy: 10 static assertions\n",
              passed, std::size(tests), checks);
  return passed == std::size(tests) ? 0 : 1;
}
