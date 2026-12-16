// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A banner_test.
// Verifies the official three-line welcome banner format and dynamic git
// short-hash injection via the CIDER_GIT_HASH compile macro.

#include <cstdio>
#include <string>
#include <string_view>

// This test is built by ports/CMakeLists.txt; the macro must come from CMake.
#ifndef CIDER_GIT_HASH
#error "CIDER_GIT_HASH must be defined by the Cider ports CMake build"
#endif

#include "runner/banner.h"

namespace {

constexpr std::string_view kExpectedHead =
    "ALL Drivers OK!\nHooray!\nWelcome to Cider Framework Environment alpha 0.1.";
constexpr std::string_view kExpectedTail = " !\n";

bool test_exact_three_lines_for_injected_hash() {
  const std::string banner = cider::runner::format_banner("abc1234");
  const std::string expected =
      std::string(kExpectedHead) + "abc1234" + std::string(kExpectedTail);
  if (banner != expected) {
    return false;
  }
  std::size_t newline_count = 0;
  for (char ch : banner) {
    if (ch == '\n') {
      ++newline_count;
    }
  }
  return newline_count == 3 && !banner.empty() && banner.back() == '\n';
}

bool test_default_macro_injection() {
  const std::string_view hash = CIDER_GIT_HASH;
  if (hash.empty()) {
    return false;
  }
  for (char ch : hash) {
    if (ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t') {
      return false;
    }
  }
  const std::string banner = cider::runner::format_banner();
  const std::string expected =
      std::string(kExpectedHead) + std::string(hash) + std::string(kExpectedTail);
  return banner == expected;
}

bool test_print_banner_stream() {
  std::FILE* file = std::tmpfile();
  if (file == nullptr) {
    return false;
  }
  const bool wrote = cider::runner::print_banner(file, "deadbee");
  if (!wrote) {
    std::fclose(file);
    return false;
  }
  if (std::fflush(file) != 0) {
    std::fclose(file);
    return false;
  }
  std::rewind(file);
  char buffer[256] = {};
  const std::size_t count = std::fread(buffer, 1, sizeof(buffer) - 1, file);
  std::fclose(file);
  const std::string expected =
      std::string(kExpectedHead) + "deadbee" + std::string(kExpectedTail);
  return count == expected.size() && std::string(buffer, count) == expected;
}

}  // namespace

int main() {
  if (!test_exact_three_lines_for_injected_hash()) {
    return 1;
  }
  if (!test_default_macro_injection()) {
    return 2;
  }
  if (!test_print_banner_stream()) {
    return 3;
  }
  if (!cider::runner::print_banner(stdout)) {
    return 4;
  }
  return 0;
}
