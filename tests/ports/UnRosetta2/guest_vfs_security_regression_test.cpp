// SPDX-License-Identifier: GPL-3.0-or-later
// Defensive regression over self-created directories and ordinary data only.
// Not a proof of sandbox enforcement or Apple metadata protection.
#include "upstream/bsd/guest_vfs.h"
#include "darwin.h"

#include <algorithm>
#include <array>
#include <cerrno>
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
#include <vector>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace b = cider::upstream::bsd;
namespace d = idroid::darwin;
namespace path = std::filesystem;

namespace {

#define CHECK(expr) do { if (!(expr)) throw std::runtime_error( \
    std::string(__func__) + ":" + std::to_string(__LINE__) + ": " #expr); } while (false)

constexpr int Cwd = d::AT_FDCWD_;
constexpr uint64_t XattrNoFollow = 1;
constexpr std::string_view Sample = "synthetic-data";

void put(const path::path& name, std::string_view bytes) {
  std::ofstream stream(name, std::ios::binary | std::ios::trunc);
  CHECK(stream.good());
  stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  stream.close();
  CHECK(stream.good());
  CHECK(::chmod(name.c_str(), 0600) == 0);
}

std::string get(const path::path& name) {
  std::ifstream stream(name, std::ios::binary);
  CHECK(stream.good());
  std::string bytes((std::istreambuf_iterator<char>(stream)), {});
  CHECK(!stream.bad());
  return bytes;
}

void directory(const path::path& name) {
  CHECK(::mkdir(name.c_str(), 0700) == 0);
}

struct Entry {
  mode_t mode{};
  std::string content;
  bool xattr_supported = true;
  std::map<std::string, std::string> xattrs;
  bool operator==(const Entry&) const = default;
};
using Snapshot = std::map<std::string, Entry>;

Entry observe(const path::path& name) {
  struct stat st{};
  CHECK(::lstat(name.c_str(), &st) == 0);
  Entry result;
  result.mode = st.st_mode;
  if (S_ISREG(st.st_mode)) result.content = get(name);
  if (S_ISLNK(st.st_mode)) result.content = path::read_symlink(name).string();
  const auto n = ::llistxattr(name.c_str(), nullptr, 0);
  if (n < 0 && (errno == ENOTSUP || errno == EOPNOTSUPP)) {
    result.xattr_supported = false;
    return result;
  }
  CHECK(n >= 0);
  if (n == 0) return result;
  std::vector<char> names(static_cast<size_t>(n));
  CHECK(::llistxattr(name.c_str(), names.data(), names.size()) == n);
  for (size_t at = 0; at < names.size();) {
    const auto end = std::find(names.begin() + static_cast<std::ptrdiff_t>(at),
                               names.end(), '\0');
    CHECK(end != names.end());
    std::string key(names.begin() + static_cast<std::ptrdiff_t>(at), end);
    CHECK(!key.empty());
    const auto length = ::lgetxattr(name.c_str(), key.c_str(), nullptr, 0);
    CHECK(length >= 0);
    std::string data(static_cast<size_t>(length), '\0');
    if (length) CHECK(::lgetxattr(name.c_str(), key.c_str(), data.data(), data.size()) == length);
    result.xattrs.emplace(key, std::move(data));
    at = static_cast<size_t>(end - names.begin()) + 1;
  }
  return result;
}

Snapshot snapshot(const path::path& root) {
  Snapshot result;
  result.emplace(".", observe(root));
  // Recursive directory iteration does not follow symlinks by default.
  for (const auto& node : path::recursive_directory_iterator(root)) {
    const auto relative = node.path().lexically_relative(root).string();
    CHECK(!relative.empty());
    result.emplace(relative, observe(node.path()));
  }
  return result;
}

struct Fixture {
  path::path top, source, view, scratch;
  b::OwnedFd root_fd, view_fd, scratch_fd;

  Fixture() {
    char name[] = "/tmp/cider-vfs-defensive-XXXXXX";
    char* tmp = ::mkdtemp(name);
    CHECK(tmp != nullptr);
    top = tmp;
    try {
      source = top / "source";
      view = top / "view";
      scratch = top / "scratch";
      for (const auto& root : {source, view}) {
        directory(root);
        directory(root / "folder");
        directory(root / "tmp");
        put(root / "sample", Sample);
        put(root / "tmp" / "marker", "fixture-marker");
        // Benign internal relative link, entirely within its own fixture.
        CHECK(::symlink("sample", (root / "internal").c_str()) == 0);
      }
      directory(scratch);
      root_fd.reset(::open(source.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
      view_fd.reset(::open(view.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
      scratch_fd.reset(::open(scratch.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
      CHECK(root_fd.get() >= 0 && view_fd.get() >= 0 && scratch_fd.get() >= 0);
      CHECK(source != view && view != scratch);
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
    root_fd.reset(); view_fd.reset(); scratch_fd.reset();
    std::error_code error;
    if (!top.empty()) path::remove_all(top, error);
    if (error) std::fprintf(stderr, "temporary fixture cleanup: %s\n", error.message().c_str());
  }
};

void init(b::Vfs& fs, Fixture& fixture, bool writable) {
  std::string error;
  CHECK(fs.init(writable ? fixture.view_fd.get() : fixture.root_fd.get(), error));
  if (writable) CHECK(fs.enable_writable_root(error));
}

int opened(b::Vfs& fs, int at, const std::string& name, uint32_t flags,
           uint32_t permissions = 0) {
  const auto result = fs.open(at, name, flags, permissions);
  CHECK(result.err == 0 && result.v0 < 512);
  return static_cast<int>(result.v0);
}

void sample_read(b::Vfs& fs, int at, const std::string& name) {
  const int fd = opened(fs, at, name, d::O_RDONLY_);
  std::array<char, 32> buf{};
  const auto res = fs.read(fd, buf.data(), buf.size(), nullptr);
  CHECK(res.err == 0 && res.v0 == Sample.size());
  CHECK(std::string_view(buf.data(), res.v0) == Sample);
  CHECK(fs.close(fd).err == 0);
}

void readonly_operations() {
  Fixture fixture;
  const auto starting = snapshot(fixture.source);
  b::Vfs fs;
  init(fs, fixture, false);
  const int fd = opened(fs, Cwd, "/sample", d::O_RDONLY_);
  CHECK(fs.write(fd, "x", 1).err == d::EROFS_);
  CHECK(fs.close(fd).err == 0);
  CHECK(fs.open(Cwd, "/sample", d::O_WRONLY_).err == d::EROFS_);
  CHECK(fs.open(Cwd, "/new", d::O_CREAT_ | d::O_RDWR_, 0600).err == d::EROFS_);
  CHECK(fs.open(Cwd, "/sample", d::O_TRUNC_ | d::O_RDWR_).err == d::EROFS_);
  CHECK(fs.mkdir(Cwd, "/newdir", 0700).err == d::EROFS_);
  CHECK(fs.unlink(Cwd, "/sample", false).err == d::EROFS_);
  CHECK(fs.chmod(Cwd, "/sample", 0600, true).err == d::EROFS_);
  CHECK(fs.setxattr(Cwd, "/sample", "cider.fixture", "x", 1, 0).err == d::EROFS_);
  CHECK(snapshot(fixture.source) == starting);
}

void benign_path_resolution() {
  Fixture fixture;
  const auto starting = snapshot(fixture.source);
  b::Vfs fs;
  init(fs, fixture, false);
  sample_read(fs, Cwd, "/sample");
  // Parent component normalization stays entirely within the fixture.
  sample_read(fs, Cwd, "/folder/../sample");
  const int folder = opened(fs, Cwd, "/folder", d::O_RDONLY_ | d::O_DIRECTORY_);
  sample_read(fs, folder, "../sample");
  CHECK(fs.close(folder).err == 0);
  sample_read(fs, Cwd, "/internal");
  struct stat st{};
  CHECK(fs.stat(Cwd, "/internal", false, st) == 0 && S_ISLNK(st.st_mode));
  CHECK(fs.stat(Cwd, "/internal", true, st) == 0 && S_ISREG(st.st_mode));
  CHECK(fs.open(Cwd, "/internal", d::O_RDONLY_ | d::O_NOFOLLOW_).err == d::ELOOP_);
  std::array<char, 32> link{};
  const auto n = fs.readlink(Cwd, "/internal", link.data(), link.size());
  CHECK(n.err == 0 && std::string_view(link.data(), n.v0) == "sample");
  CHECK(snapshot(fixture.source) == starting);
}

void private_writable_view() {
  Fixture fixture;
  const auto starting = snapshot(fixture.source);
  b::Vfs fs;
  init(fs, fixture, true);
  std::string error;
  CHECK(!fs.enable_writable_tmp(fixture.view_fd.get(), error));
  CHECK(fs.enable_writable_tmp(fixture.scratch_fd.get(), error));
  const int created = opened(fs, Cwd, "/folder/new", d::O_CREAT_ | d::O_RDWR_, 0600);
  const auto wrote = fs.write(created, "view", 4);
  CHECK(wrote.err == 0 && wrote.v0 == 4);
  CHECK(fs.close(created).err == 0);
  CHECK(get(fixture.view / "folder" / "new") == "view");
  CHECK(fs.mkdir(Cwd, "/view-only", 0700).err == 0);
  CHECK(path::is_directory(fixture.view / "view-only"));
  CHECK(fs.unlink(Cwd, "/view-only", true).err == 0);
  CHECK(!path::exists(fixture.view / "view-only"));
  const int scratch = opened(fs, Cwd, "/tmp/session", d::O_CREAT_ | d::O_RDWR_, 0600);
  const auto tmp_write = fs.write(scratch, "scratch", 7);
  CHECK(tmp_write.err == 0 && tmp_write.v0 == 7);
  CHECK(fs.close(scratch).err == 0);
  CHECK(get(fixture.scratch / "session") == "scratch");
  CHECK(!path::exists(fixture.view / "tmp" / "session"));
  CHECK(!path::exists(fixture.source / "tmp" / "session"));
  CHECK(get(fixture.view / "tmp" / "marker") == "fixture-marker");
  CHECK(snapshot(fixture.source) == starting);
}

void bind_fixture_socket(const std::string& resolved, const path::path& expected) {
  // Independently verify that this normal helper output points inside the
  // explicitly selected synthetic view before making a local inode.
  CHECK(path::canonical(path::path(resolved).parent_path()) == path::canonical(expected.parent_path()));
  CHECK(path::path(resolved).filename() == expected.filename());
  CHECK(!path::exists(expected));
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  CHECK(resolved.size() < sizeof(address.sun_path));
  std::memcpy(address.sun_path, resolved.c_str(), resolved.size() + 1);
  b::OwnedFd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
  CHECK(fd.get() >= 0);
  const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + resolved.size() + 1);
  CHECK(::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), length) == 0);
  struct stat st{};
  CHECK(::lstat(expected.c_str(), &st) == 0 && S_ISSOCK(st.st_mode));
}

void ordinary_socket_paths() {
  Fixture fixture;
  const auto starting = snapshot(fixture.source);
  b::Vfs fs;
  init(fs, fixture, true);
  std::string alpha, beta;
  CHECK(fs.socket_host_path("/sockets/alpha", alpha) == 0);
  CHECK(fs.socket_host_path("/sockets/beta", beta) == 0);
  CHECK(!alpha.empty() && !beta.empty() && alpha != beta);
  CHECK(path::is_directory(fixture.view / "sockets"));
  CHECK(!path::exists(fixture.source / "sockets"));
  bind_fixture_socket(alpha, fixture.view / "sockets" / "alpha");
  bind_fixture_socket(beta, fixture.view / "sockets" / "beta");
  CHECK(snapshot(fixture.source) == starting);
}

void invalid_socket_inputs() {
  Fixture fixture;
  const auto starting = snapshot(fixture.source);
  const auto view_before = snapshot(fixture.view);
  b::Vfs fs;
  init(fs, fixture, true);
  for (const std::string& name : {std::string{}, std::string("relative"),
                                 std::string("/"), std::string("/..")}) {
    std::string result = "unchanged";
    CHECK(fs.socket_host_path(name, result) == d::EINVAL_);
    CHECK(result == "unchanged");
  }
  std::string out = "unchanged";
  CHECK(fs.socket_host_path("/" + std::string(1023, 'a'), out) == d::ENAMETOOLONG_);
  CHECK(out == "unchanged");
  CHECK(snapshot(fixture.source) == starting);
  CHECK(snapshot(fixture.view) == view_before);
}

void protection_metadata_readonly() {
  Fixture fixture;
  const auto starting = snapshot(fixture.source);
  b::Vfs fs;
  init(fs, fixture, false);
  // Only test read-only rejection. Do not manufacture a protection marker
  // or interpret a compatibility success as an enforcement guarantee.
  CHECK(fs.setxattr(Cwd, "/internal", "com.apple.rootless", "x", 1,
                    XattrNoFollow).err == d::EROFS_);
  CHECK(snapshot(fixture.source) == starting);
}

void invalid_descriptors() {
  Fixture fixture;
  const auto starting = snapshot(fixture.source);
  const auto view_before = snapshot(fixture.view);
  b::Vfs fs;
  init(fs, fixture, true);
  struct stat st{};
  st.st_size = 1234;
  CHECK(fs.open(-1, "sample", d::O_RDONLY_).err == d::EBADF_);
  CHECK(fs.stat(-1, "sample", false, st) == d::EBADF_ && st.st_size == 1234);
  CHECK(fs.fstat(-1, st) == d::EBADF_ && st.st_size == 1234);
  CHECK(fs.fchmod(-1, 0600).err == d::EBADF_);
  CHECK(fs.close(-1).err == d::EBADF_);
  CHECK(fs.open(Cwd, "/missing", d::O_RDONLY_).err == d::ENOENT_);
  CHECK(fs.stat(Cwd, "/missing", false, st) == d::ENOENT_);
  CHECK(fs.chmod(Cwd, "/missing", 0600, false).err == d::ENOENT_);
  CHECK(fs.open(Cwd, "", d::O_RDONLY_).err == d::ENOENT_);
  CHECK(fs.open(Cwd, "/sample", d::O_ACCMODE_).err == d::EINVAL_);
  const int ordinary = opened(fs, Cwd, "/sample", d::O_RDONLY_);
  CHECK(fs.open(ordinary, "child", d::O_RDONLY_).err == d::ENOTDIR_);
  CHECK(fs.close(ordinary).err == 0);
  CHECK(fs.fstat(ordinary, st) == d::EBADF_);
  int backing = 42;
  uint64_t size = 99;
  CHECK(fs.backing_fd(-1, &backing, &size) == d::EBADF_ && backing == -1 && size == 0);
  CHECK(snapshot(fixture.source) == starting);
  CHECK(snapshot(fixture.view) == view_before);
}

} // namespace

int main() {
  struct Test { const char* name; void (*run)(); };
  const Test tests[] = {
    {"read-only ordinary mutations", readonly_operations},
    {"in-root path and internal symlink", benign_path_resolution},
    {"private writable view and tmp", private_writable_view},
    {"local socket paths in writable view", ordinary_socket_paths},
    {"invalid socket input", invalid_socket_inputs},
    {"read-only protection metadata denial", protection_metadata_readonly},
    {"invalid descriptors and missing names", invalid_descriptors},
  };
  size_t passed = 0;
  for (const auto& test : tests) {
    try {
      test.run();
      std::printf("PASS %s\n", test.name);
      ++passed;
    } catch (const std::exception& error) {
      std::fprintf(stderr, "FAIL %s: %s\n", test.name, error.what());
    }
  }
  std::printf("VFS defensive groups: %zu/%zu passed (ordinary isolated fixtures only)\n",
              passed, std::size(tests));
  return passed == std::size(tests) ? 0 : 1;
}
