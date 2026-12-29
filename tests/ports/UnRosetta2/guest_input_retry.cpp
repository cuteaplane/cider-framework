// SPDX-License-Identifier: GPL-3.0-or-later
#include "host/linux/image/guest_input.h"

#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <span>
#include <string>

#define CHECK(expr) do { if (!(expr)) { \
  std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); std::exit(1); \
} } while (false)

namespace {
constexpr char kPath[] = "/dyld_shared_cache_arm64e.17";
constexpr int kFlags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
int expected_root;
std::span<const int> replies;

// A zero delegates to Linux. Reject extra calls immediately, even if a retry
// loop loses its bound.
int next_reply() {
  CHECK(!replies.empty());
  const int code = replies.front();
  replies = replies.subspan(1);
  return code;
}

void check_open(int root, std::initializer_list<int> sequence) {
  expected_root = root;
  replies = sequence;
  const int expected = replies.back();
  cider::unrosetta2::InputFile input;
  std::string error;
  errno = EAGAIN;
  const bool ok = input.open(root, kPath, error);
  const int code = errno;
  CHECK(replies.empty());
  CHECK(ok == (expected == 0));
  if (ok) {
    CHECK(error.empty() && input.fd >= 0);
    CHECK(input.bytes.size() == 1 && input.bytes[0] == std::byte{'*'});
  } else {
    CHECK(code == expected && input.fd == -1 && input.bytes.empty());
    CHECK(error == std::string(kPath) + ": " + std::strerror(expected));
  }
}
}  // namespace

// Link only this test and guest_input.cpp with --wrap=syscall and --wrap=open.
extern "C" long __real_syscall(long, ...) noexcept;
extern "C" long __wrap_syscall(long number, ...) noexcept {
  CHECK(number == SYS_openat2 && expected_root != AT_FDCWD);
  va_list args;
  va_start(args, number);
  const int dir = va_arg(args, int);
  const char* path = va_arg(args, const char*);
  const auto* how = va_arg(args, const open_how*);
  const size_t size = va_arg(args, size_t);
  va_end(args);
  CHECK(dir == expected_root && std::strcmp(path, kPath) == 0);
  CHECK(size == sizeof(*how) && how->flags == kFlags && how->mode == 0);
  CHECK(how->resolve == (RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS));
  if (const int code = next_reply()) {
    errno = code;
    return -1;
  }
  return __real_syscall(number, dir, path, how, size);
}

extern "C" int __wrap_open(const char* path, int flags, ...) {
  CHECK(expected_root == AT_FDCWD && std::strcmp(path, kPath) == 0 && flags == kFlags);
  errno = next_reply();
  return -1;
}

int main() {
  auto tmp = (std::filesystem::temp_directory_path() / "cider-input-XXXXXX").string();
  CHECK(mkdtemp(tmp.data()));
  const int root = openat(AT_FDCWD, tmp.c_str(), O_DIRECTORY | O_PATH | O_CLOEXEC);
  CHECK(root >= 0);
  const int fd = openat(root, kPath + 1, O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0 && write(fd, "*", 1) == 1 && close(fd) == 0);

  check_open(root, {0});
  check_open(root, {EAGAIN, 0});
  check_open(root, {EAGAIN, EAGAIN, EAGAIN, 0});
  check_open(root, {EAGAIN, EAGAIN, EAGAIN, EAGAIN});
  check_open(root, {EAGAIN, EACCES});
  check_open(root, {EAGAIN, EAGAIN, EAGAIN, EXDEV});
  for (int code : {EINTR, ENOENT, ELOOP, EXDEV, ENOSYS}) check_open(root, {code});
  check_open(AT_FDCWD, {EAGAIN});

  CHECK(unlinkat(root, kPath + 1, 0) == 0 && close(root) == 0);
  CHECK(rmdir(tmp.c_str()) == 0);
}
