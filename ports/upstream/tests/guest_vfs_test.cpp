// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the guest-scoped filesystem adapter directly with synthetic data.
// The common VFS header has no ARM guest/register/backend dependency.
#include "upstream/bsd/guest_vfs.h"
#include "upstream/bsd/darwin_codesign.h"
#include "bsd_fd.h"
#include "../../../guest/installer/adhoc_sign.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace b = cider::upstream::bsd;
namespace d = idroid::darwin;
namespace abi = cider::upstream::bsd_abi;

struct Fixture {
  std::string top;
  b::OwnedFd root, scratch;
  Fixture() {
    char pattern[] = "/tmp/cider-guest-vfs-XXXXXX";
    const char* dir = ::mkdtemp(pattern);
    assert(dir);
    top = dir;
    assert(::mkdir((top + "/root").c_str(), 0700) == 0);
    assert(::mkdir((top + "/scratch").c_str(), 0700) == 0);
    root.reset(::open((top + "/root").c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    scratch.reset(::open((top + "/scratch").c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    assert(root.get() >= 0 && scratch.get() >= 0);
    b::OwnedFd file(::openat(root.get(), "sample", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    assert(file.get() >= 0 && ::write(file.get(), "abcdef", 6) == 6);
    assert(::mkdirat(root.get(), "folder", 0700) == 0);
    assert(::symlinkat("../outside", root.get(), "link") == 0);
    b::OwnedFd sentinel(::open((top + "/outside").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    assert(sentinel.get() >= 0 && ::write(sentinel.get(), "outside", 7) == 7);
  }
  ~Fixture() {
    root.reset(); scratch.reset();
    std::error_code error;
    std::filesystem::remove_all(top, error);
    assert(!error);
  }
  void source_unchanged() const {
    b::OwnedFd file(::openat(root.get(), "sample", O_RDONLY | O_CLOEXEC));
    std::array<char, 6> data{};
    assert(file.get() >= 0 && ::read(file.get(), data.data(), data.size()) == 6 &&
           std::memcmp(data.data(), "abcdef", 6) == 0);
    struct stat st{};
    assert(::fstatat(root.get(), "new", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT);
  }
};

void fd_io(b::Vfs& fs) {
  auto opened = fs.open(d::AT_FDCWD_, "/sample", d::O_RDONLY_ | d::O_NONBLOCK_ | d::O_APPEND_ | d::O_CLOEXEC_);
  assert(!opened.err && opened.v0 >= 3);
  const int fd = opened.v0;
  std::string name;
  assert(!fs.getpath(fd, name) && name == "/sample");
  struct stat identity{};
  assert(!fs.fstat(fd, identity));
  name.clear();
  assert(!fs.inode_path(identity.st_dev, identity.st_ino, name) && name == "/sample");
  assert(fs.inode_path(identity.st_dev + 1, identity.st_ino, name) == d::ENOENT_);
  std::array<char, 8> buf{};
  assert(fs.read(fd, buf.data(), 2, nullptr).v0 == 2 && std::memcmp(buf.data(), "ab", 2) == 0);
  const int64_t positional = 4;
  assert(fs.read(fd, buf.data(), 2, &positional).v0 == 2 && std::memcmp(buf.data(), "ef", 2) == 0);
  assert(fs.seek(fd, 0, SEEK_CUR).v0 == 2);
  assert(fs.control(fd, 1, 0).v0 == 1 && fs.control(fd, 3, 0).v0 == (d::O_NONBLOCK_ | d::O_APPEND_));
  auto duplicated = fs.duplicate(fd, 0, false);
  assert(!duplicated.err && duplicated.v0 != opened.v0);
  const int copy = duplicated.v0;
  assert(fs.control(copy, 1, 0).v0 == 0);
  assert(fs.read(copy, buf.data(), 2, nullptr).v0 == 2 && std::memcmp(buf.data(), "cd", 2) == 0);
  assert(fs.seek(fd, 0, SEEK_CUR).v0 == 4);
  assert(fs.seek(copy, -1, SEEK_SET).err == d::EINVAL_ && fs.seek(fd, 0, SEEK_CUR).v0 == 4);
  assert(fs.seek(copy, 0, 3).err == d::EINVAL_);
  int backing = -1;
  uint64_t size = 0;
  assert(!fs.backing_fd(copy, &backing, &size) && size == 6);
  b::OwnedFd keep(backing);
  const int mode = ::fcntl(backing, F_GETFL);
  assert((mode & O_ACCMODE) == O_RDONLY && (mode & O_NONBLOCK) && !(mode & O_APPEND));
  assert(::fcntl(backing, F_GETFD) & FD_CLOEXEC);
  fs.close_on_exec();
  assert(fs.control(fd, 1, 0).err == d::EBADF_ && fs.control(copy, 1, 0).err == 0);
  assert(fs.write(copy, "x", 1).err == d::EROFS_ && fs.write(copy, "x", 1, &positional).err == d::EROFS_);
  assert(!fs.close(copy).err && fs.close(copy).err == d::EBADF_);
  assert(fs.open(d::AT_FDCWD_, "/sample", d::O_WRONLY_).err == d::EROFS_);
  assert(fs.open(d::AT_FDCWD_, "/sample", d::O_TRUNC_).err == d::EROFS_);
  assert(fs.open(d::AT_FDCWD_, "/new", d::O_CREAT_).err == d::EROFS_);
  assert(fs.open(d::AT_FDCWD_, "/tmp/sample", d::O_CREAT_ | d::O_RDWR_).err == d::EROFS_);
}
void paths_and_directory(b::Vfs& fs) {
  struct stat st{};
  assert(!fs.stat(d::AT_FDCWD_, "/", true, st));
  std::string root;
  assert(!fs.inode_path(st.st_dev, st.st_ino, root) && root == "/");
  assert(!fs.stat(d::AT_FDCWD_, "/link", false, st) && S_ISLNK(st.st_mode));
  assert(fs.stat(d::AT_FDCWD_, "/link", true, st) == d::ENOENT_);
  assert(fs.open(d::AT_FDCWD_, "/link", d::O_RDONLY_).err == d::ENOENT_);
  assert(fs.open(d::AT_FDCWD_, "/../outside", d::O_RDONLY_).err == d::ENOENT_);
  std::array<char, 32> link{};
  const auto n = fs.readlink(d::AT_FDCWD_, "/link", link.data(), link.size());
  assert(!n.err && n.v0 == 10 && std::string(link.data(), n.v0) == "../outside");
  assert(!fs.chdir(d::AT_FDCWD_, "/folder"));
  std::string cwd;
  assert(!fs.getcwd(cwd) && cwd == "/folder");
  auto relative = fs.open(d::AT_FDCWD_, "../sample", d::O_RDONLY_);
  assert(!relative.err && !fs.close(relative.v0).err);
  auto opened = fs.open(d::AT_FDCWD_, "/", d::O_RDONLY_ | d::O_DIRECTORY_);
  assert(!opened.err);
  int fd = opened.v0;
  std::array<uint8_t, 4096> entries{};
  int64_t base = -1;
  auto got = fs.direntries(fd, entries.data(), entries.size(), &base);
  assert(!got.err && got.v0 > 0 && base == 0);
  bool file = false, dir = false;
  size_t offset = 0;
  idroid::bsd_fd::Listed item{};
  while (idroid::bsd_fd::listed_at(entries.data(), got.v0, &offset, &item)) {
    file |= std::string_view(item.name, item.namlen) == "sample";
    dir |= std::string_view(item.name, item.namlen) == "folder";
  }
  assert(file && dir && offset == got.v0);
  assert(fs.seek(fd, 0, SEEK_SET).v0 == 0);
  b::AttrList attr{5,0,abi::kReturned | abi::kAttrName,0,0,0,0};
  size_t written = 0;
  const auto bulk = fs.getattrlistbulk(fd, attr, 0, entries.data(), entries.size(), &written);
  assert(!bulk.err && bulk.v0 == 3 && written != 0);
  size_t count = 0;
  for (size_t i = 0; i < written;) {
    uint32_t len = 0;
    std::memcpy(&len, entries.data() + i, 4);
    assert(len >= 32 && len % 8 == 0 && len <= written - i);
    i += len; ++count;
  }
  assert(count == bulk.v0 && !fs.close(fd).err);
}
void listed_paths() {
  Fixture f;
  b::Vfs fs;
  std::string error;
  assert(fs.init(f.root.get(), error));
  for (int i = 0; i < 600; ++i) {
    auto name = "folder/item" + std::to_string(i);
    assert(::mkdirat(f.root.get(), name.c_str(), 0700) == 0);
  }
  struct stat st{};
  assert(!fs.stat(d::AT_FDCWD_, "/folder/item17", false, st));
  auto listing = fs.open(d::AT_FDCWD_, "/folder", d::O_RDONLY_ | d::O_DIRECTORY_);
  assert(!listing.err);
  b::AttrList attr{5,0,abi::kReturned | abi::kAttrName,0,0,0,0};
  std::array<uint8_t,4096> entries{};
  size_t count = 0, written = 0;
  for (;;) {
    auto batch = fs.getattrlistbulk(listing.v0, attr, 0, entries.data(), entries.size(), &written);
    assert(!batch.err);
    if (!batch.v0) break;
    count += batch.v0;
  }
  assert(count == 600 && !fs.close(listing.v0).err);
  std::string path;
  auto found = [&] {
    return !fs.inode_path(st.st_dev, st.st_ino, path) && path == "/folder/item17";
  };
  assert(fs.inode_path(st.st_dev + 1, st.st_ino, path) == d::ENOENT_);
  assert(found());
  const pid_t child = ::fork();
  assert(child >= 0);
  if (!child) {
    ::alarm(3);
    fs.close_on_fork();
    ::_exit(found() ? 0 : 1);
  }
  int status = 0;
  assert(::waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
  assert(!::renameat(f.root.get(), "folder/item17", f.root.get(), "folder/old"));
  assert(!::symlinkat("old", f.root.get(), "folder/item17"));
  assert(fs.inode_path(st.st_dev, st.st_ino, path) == d::ENOENT_);
}

void private_tmp(b::Vfs& fs, Fixture& f) {
  std::string error;
  assert(fs.enable_writable_tmp(f.scratch.get(), error));
  auto tmp = fs.open(d::AT_FDCWD_, "/tmp/sample", d::O_RDWR_ | d::O_CREAT_ | d::O_APPEND_ | d::O_NONBLOCK_ | d::O_CLOEXEC_, 0600);
  assert(!tmp.err);
  int fd = tmp.v0;
  assert(fs.write(fd, "xyz", 3).v0 == 3);
  assert(fs.seek(fd, 0, SEEK_SET).v0 == 0 && fs.write(fd, "!", 1).v0 == 1);
  const int64_t off = 0;
  assert(fs.write(fd, "Q", 1, &off).err == d::ENOTSUP_);
  assert(fs.seek(fd, 0, SEEK_SET).v0 == 0);
  std::array<char,4> bytes{};
  assert(fs.read(fd, bytes.data(), 4, nullptr).v0 == 4 && std::memcmp(bytes.data(), "xyz!", 4) == 0);
  assert(!fs.close(fd).err);
  assert(fs.rename(d::AT_FDCWD_, "/tmp/sample", d::AT_FDCWD_, "/sample").err == d::EROFS_);
  f.source_unchanged();
}
void profile_lookup(b::Vfs& fs, const Fixture& fixture) {
  const std::string dir = "/System/Library/Sandbox/Profiles/";
  const auto host = fixture.top + "/root" + dir;
  std::filesystem::create_directories(host);
  const auto add = [&](const char* leaf, char value) {
    b::OwnedFd file(::open((host + leaf).c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600));
    assert(file.get() >= 0 && ::write(file.get(), &value, 1) == 1);
  };
  const auto check = [&](const char* leaf, char value) {
    auto r = fs.open(d::AT_FDCWD_, dir + leaf, d::O_RDONLY_ | d::O_NOFOLLOW_ANY_);
    assert(!r.err);
    char data = 0;
    assert(fs.read(r.v0, &data, 1, nullptr).v0 == 1 && data == value);
    assert(!fs.close(r.v0).err);
  };
  add("example.sb", 'a');
  check("Example.sb", 'a');
  add("Example.sb", 'b');
  check("Example.sb", 'b');
  assert(fs.open(d::AT_FDCWD_, dir + "EXAMPLE.sb", 0).err == d::ENOENT_);
  assert(fs.open(d::AT_FDCWD_, dir + "missing.sb", 0).err == d::ENOENT_);
  assert(::symlink("example.sb", (host + "alias.sb").c_str()) == 0);
  assert(fs.open(d::AT_FDCWD_, dir + "Alias.sb", 0).err);
  assert(fs.open(d::AT_FDCWD_, "/Sample", 0).err == d::ENOENT_);
}

int main() {
  Fixture fixture;
  b::Vfs fs;
  std::string error;
  assert(fs.init(fixture.root.get(), error));
  fd_io(fs);
  paths_and_directory(fs);
  listed_paths();
  private_tmp(fs, fixture);
  profile_lookup(fs, fixture);
  std::puts("PASS guest-scoped VFS: paths, readonly root, offsets, FD lifecycle, attr ABI, isolated writable tmp");
}
