// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace cider::unrosetta2 {

// Metadata and mapping source refer to the same open file, including for FAT slices.
struct InputFile {
  int fd = -1;
  std::span<const std::byte> bytes;
  uint64_t dev = 0, ino = 0;

  InputFile() = default;
  InputFile(InputFile&& other) noexcept;
  InputFile& operator=(InputFile&& other) noexcept;
  ~InputFile();
  bool open(int root_fd, const std::string& path, std::string& error);
};

}  // namespace cider::unrosetta2
