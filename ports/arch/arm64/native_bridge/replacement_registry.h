// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/x86_64/cache/dsc_parser.h"

#include <span>
#include <string_view>

namespace cider::unrosetta2::native {

struct Leaf {
  std::string_view symbol;
  uint32_t image_offset;
  uint32_t bytes;  // Whole pages, including all reachable code and constants.
  std::string_view sha256;
};

struct Profile {
  std::string_view image;
  Leaf move, fill;
};

const Profile* select_profile(const cache::DscSharedCache& cache);
bool verify_pages(const Leaf& leaf, std::span<const uint8_t> pages);

}  // namespace cider::unrosetta2::native
