// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <memory>
#include <string>

namespace cider::unrosetta2::native {

// Immutable and shareable across guests. No fixed Intel VA reservation,
// host dyld context, or file-backed executable pages.
class IntelImage {
 public:
  static std::unique_ptr<IntelImage> load(const std::string& path, std::string& error);
  IntelImage(const IntelImage&) = delete;
  ~IntelImage();

  uintptr_t move_entry() const { return move_; }
  uintptr_t fill_entry() const { return fill_; }

 private:
  IntelImage() = default;
  uint8_t* pages_ = nullptr;
  size_t size_ = 0;
  uintptr_t move_ = 0, fill_ = 0;
};

}  // namespace cider::unrosetta2::native
