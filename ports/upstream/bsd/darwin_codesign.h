// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace cider::upstream::bsd::codesign {

struct AttachedSignature {
  uint64_t end_offset = 0;
  uint8_t cdhash[20]{};
  uint8_t hash_type = 0;
  uint32_t flags = 0;
  uint8_t platform = 0;
  bool has_cms = false;
  // True only when the signed entitlements plist explicitly contains the
  // boolean com.apple.security.cs.disable-library-validation entitlement.
  bool disable_library_validation = false;
  // A non-boolean value can satisfy presence, but never boolean equality.
  struct Entitlement {
    std::string name;
    std::optional<bool> boolean;
  };
  bool entitlements_valid = false;
  std::vector<Entitlement> entitlements;
  char identifier[256]{};
  char team_id[64]{};
};

enum class ConstraintResult : uint32_t { Match = 0, NoMatch = 1, Invalid = 5 };
ConstraintResult match_constraint(const AttachedSignature& signature,
                                  std::span<const uint8_t> requirement);

// Reads the LC_CODE_SIGNATURE command of the thin Mach-O image starting at
// slice_offset and validates that embedded signature. Returns 0 on success,
// ENOENT when the image has no LC_CODE_SIGNATURE, or EBADEXEC when malformed.
int verify_macho_signature(int fd, uint64_t slice_offset, AttachedSignature& out);

// Selects the arm64e (or arm64) slice of a thin/fat Mach-O file and validates
// its embedded signature. Used for per-process main-image identity.
int probe_macho_signature(int fd, AttachedSignature& out);

// Validates the embedded Mach-O code signature blob stored at
// slice_offset + blob_offset in the open file `fd`, following XNU's
// cs_validate_csblob()/cs_validate_codedirectory() structure checks and
// verifying the CodeDirectory's special-slot and code-page hashes.
// Returns 0 on success, or a Darwin errno (EBADEXEC/E2BIG/...).
int verify_attached_signature(int fd, uint64_t slice_offset, uint64_t blob_offset,
                              uint64_t blob_size, AttachedSignature& out);

}  // namespace cider::upstream::bsd::codesign
