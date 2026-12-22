// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A startup banner.
//
// Prints the official three-line welcome banner once the Linux base drivers
// have loaded and the Cider runner starts:
//   ALL Drivers OK!
//   Hooray!
//   Welcome to Cider Framework Environment alpha 0.2.<CIDER_GIT_HASH> !
//
// CIDER_GIT_HASH is defined by ports/CMakeLists.txt from
// `git rev-parse --short HEAD` (falling back to `dev` when no commit exists).

#pragma once

#include <cstdio>
#include <string>
#include <string_view>

// CMake defines CIDER_GIT_HASH as a string literal. Keep a safe fallback for
// standalone header syntax checks outside the CMake build.
#ifndef CIDER_GIT_HASH
#define CIDER_GIT_HASH "dev"
#endif

namespace cider::runner {

inline constexpr std::string_view kBannerHead =
    "ALL Drivers OK!\nHooray!\nWelcome to Cider Framework Environment alpha 0.2.";
inline constexpr std::string_view kBannerTail = " !\n";
inline constexpr std::string_view kCommitHash = CIDER_GIT_HASH;

// Returns the exact three-line banner (including the trailing newline) with
// the supplied short commit hash token injected into the version line.
inline std::string format_banner(std::string_view git_hash = CIDER_GIT_HASH) {
  std::string banner;
  banner.reserve(kBannerHead.size() + git_hash.size() + kBannerTail.size());
  banner.append(kBannerHead);
  banner.append(git_hash);
  banner.append(kBannerTail);
  return banner;
}

// Writes the exact three-line banner to `stream` (stdout by default) and
// flushes it. Returns false when `stream` is null or the write fails.
inline bool print_banner(std::FILE* stream = stdout, std::string_view git_hash = CIDER_GIT_HASH) noexcept {
  if (stream == nullptr) {
    return false;
  }
  const bool wrote_head =
      std::fwrite(kBannerHead.data(), 1, kBannerHead.size(), stream) == kBannerHead.size();
  const bool wrote_hash =
      std::fwrite(git_hash.data(), 1, git_hash.size(), stream) == git_hash.size();
  const bool wrote_tail =
      std::fwrite(kBannerTail.data(), 1, kBannerTail.size(), stream) == kBannerTail.size();
  if (!wrote_head || !wrote_hash || !wrote_tail) {
    return false;
  }
  return std::fflush(stream) == 0;
}

}  // namespace cider::runner
