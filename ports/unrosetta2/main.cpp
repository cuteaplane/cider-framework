// SPDX-License-Identifier: GPL-3.0-or-later

#include "image.h"
#include "runtime.h"
#include "runner/cli.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>

int main(int argc, char** argv) {
  using namespace cider;
  if (argc < 2) {
    std::fprintf(stderr, "usage: unrosetta2 <static-arm64.macho> [args...]\n");
    return runner::kExitUsage;
  }
  int fd = open(argv[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) {
    std::perror(argv[1]);
    return runner::kExitImageError;
  }
  struct stat st{};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
    std::fprintf(stderr, "unrosetta2: expected a non-empty regular file: %s\n", argv[1]);
    close(fd);
    return runner::kExitImageError;
  }
  const auto size = static_cast<size_t>(st.st_size);
  void* file = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (file == MAP_FAILED) {
    std::perror(argv[1]);
    return runner::kExitImageError;
  }

  unrosetta2::Image image{};
  std::string error;
  int status = runner::kExitImageError;
  if (unrosetta2::parse_image({static_cast<const std::byte*>(file), size}, image, error)) {
    status = unrosetta2::run(image, {argv + 1, static_cast<size_t>(argc - 1)});
  } else {
    std::fprintf(stderr, "unrosetta2: %s: %s\n", argv[1], error.c_str());
  }
  munmap(file, size);
  return status;
}
