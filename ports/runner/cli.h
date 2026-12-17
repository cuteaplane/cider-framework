// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework shared host CLI front-end.
//
// Pure host-side argument parsing, startup banner, usage text and --root
// validation. Shared by the legacy `cider-legacy` runner (which keeps the
// B5/D3/D4 self-bridge, built only with CIDER_BUILD_LEGACY_BRIDGE=ON) and the
// default upstream-kernel `cider` boot entry so both executables expose
// identical CLI semantics without pulling any bridge code into `cider`.

#pragma once

#include <cstdio>
#include <string>
#include <vector>

namespace cider::runner {

inline constexpr int kExitOk = 0;
inline constexpr int kExitImageError = 1;
inline constexpr int kExitUsage = 2;
inline constexpr int kExitExecutionError = 4;

struct CliOptions {
  bool load_only = false;
  bool has_root = false;
  bool dyld_mode = false;
  std::string macho_path;
  std::string guest_path;
  std::string root_path;  // canonicalized absolute path when has_root is true
  std::vector<std::string> guest_args;
};

const char* usage_text() noexcept;
void print_usage(std::FILE* stream) noexcept;

// Validates and canonicalizes a --root directory argument. On failure `error`
// contains the complete diagnostic line (including trailing newline).
bool canonicalize_root(const std::string& raw, std::string& canonical,
                       std::string& error);

// Runs the shared CLI front half: writes the official three-line banner to
// stderr, parses arguments, validates --root and fills `out`.
// Returns true when the caller should proceed with `out`; returns false when
// the process should exit with `exit_code` (help, usage error or banner
// failure). Diagnostics are written to stderr exactly as the legacy runner
// did.
bool prepare_cli(int argc, char** argv, CliOptions& out, int& exit_code);

}  // namespace cider::runner
