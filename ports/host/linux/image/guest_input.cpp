// SPDX-License-Identifier: GPL-3.0-or-later

#include "guest_input.h"

#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

namespace cider::unrosetta2 {

InputFile::InputFile(InputFile&& other) noexcept { *this = std::move(other); }

InputFile& InputFile::operator=(InputFile&& other) noexcept {
  std::swap(fd, other.fd);
  std::swap(bytes, other.bytes);
  std::swap(dev, other.dev);
  std::swap(ino, other.ino);
  return *this;
}

InputFile::~InputFile() {
  if (!bytes.empty()) munmap(const_cast<std::byte*>(bytes.data()), bytes.size());
  if (fd >= 0) close(fd);
}

bool InputFile::open(int root_fd, const std::string& path, std::string& error) {
  auto fail = [&](int code) {
    error = path + ": " + std::strerror(code);
    errno = code;
    return false;
  };
  constexpr int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
  if (root_fd == AT_FDCWD) {
    fd = ::open(path.c_str(), flags);
  } else {
    // RESOLVE_IN_ROOT can return EAGAIN during a rename race. Repeat the
    // same confined lookup only, keeping absolute symlinks inside the guest.
    const open_how how{.flags = flags, .mode = 0,
                       .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS};
    constexpr int kMaxAttempts = 4;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
      fd = static_cast<int>(syscall(SYS_openat2, root_fd, path.c_str(), &how, sizeof how));
      if (fd >= 0 || errno != EAGAIN) break;
    }
  }
  if (fd < 0) return fail(errno);
  struct stat st{};
  if (fstat(fd, &st) != 0) return fail(errno);
  if (!S_ISREG(st.st_mode) || st.st_size <= 0) return fail(EINVAL);
  const auto size = static_cast<size_t>(st.st_size);
  void* data = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (data == MAP_FAILED) return fail(errno);
  bytes = {static_cast<const std::byte*>(data), size};
  dev = st.st_dev;
  ino = st.st_ino;
  return true;
}

}  // namespace cider::unrosetta2
