// SPDX-License-Identifier: GPL-3.0-or-later
//
// Host unit test for the boot layer's pure PlatformInfo/identity checks.
// Build/run directly with c++ -std=c++20 -Wall -Wextra -Wpedantic -Iports/upstream/boot
// on this file.

#include "platform_profile.h"

#include <cstdio>
#include <string>

namespace p = cider::upstream::platform;

namespace {
int g_failures = 0;

void check(bool ok, const char* label) {
  std::printf("%s %s\n", ok ? "PASS:" : "FAIL:", label);
  if (!ok) ++g_failures;
}
}  // namespace

int main() {
  std::string reason;

  // Default platform profile round-trips.
  const p::Profile def = p::default_profile();
  p::Profile parsed;
  check(p::validate_profile(def, reason), "default Intel profile validates");
  check(p::parse_profile_text(p::format_profile_text(def), parsed, reason) &&
            parsed.model == def.model && parsed.board_id == def.board_id &&
            parsed.product_name == def.product_name &&
            parsed.system_type == def.system_type,
        "platform text round-trips");

  // Conflicts are rejected.
  p::Profile wrong_board = def;
  wrong_board.board_id = "Mac-1111111111111111";
  check(!p::validate_profile(wrong_board, reason),
        "preset model with wrong board-id rejected");
  p::Profile wrong_product = def;
  wrong_product.product_name = "MacBookPro15,2";
  check(!p::validate_profile(wrong_product, reason),
        "product-name conflicting with model rejected");
  p::Profile wrong_target = def;
  wrong_target.target_type = "J313";
  check(!p::validate_profile(wrong_target, reason),
        "ARM target-type rejected for Intel");
  p::Profile wrong_sys = def;
  wrong_sys.system_type = 1;
  check(!p::validate_profile(wrong_sys, reason),
        "system-type conflicting with portable model rejected");
  check(!p::parse_profile_text("model=MacBookPro18,3\nboard_id=Mac-1111111111111111\n",
                               parsed, reason),
        "Apple Silicon model rejected");
  check(!p::parse_profile_text("model=MacBookPro16,2\n", parsed, reason),
        "profile without board-id rejected");

  // Legal custom Intel identity is accepted and preserved.
  const std::string custom_identity =
      "machine=MacBookPro15,2\nboard=MacBookPro15,2\ntarget_type=Mac\n"
      "hostname=Mac\nos_version=26.0\nos_build=25A1234\n";
  p::IdentityRecord id;
  check(p::parse_identity_text(custom_identity, id, reason) &&
            p::validate_identity_standalone(id, reason),
        "legal custom Intel identity accepted");
  const p::RuntimeIdentity runtime = p::runtime_from_identity(id);
  check(runtime.model == "MacBookPro15,2" && runtime.product_name == "MacBookPro15,2" &&
            runtime.target_type == "Mac",
        "custom identity maps to B3 runtime identity");

  // Legacy identity (no optional PlatformInfo keys) matches a full profile.
  p::Profile custom = def;
  custom.model = "MacBookPro15,2";
  custom.board_id = "Mac-1111111111111111";
  custom.product_name = "MacBookPro15,2";
  check(p::identity_matches_profile(id, custom, reason),
        "legacy identity matches custom profile");

  // Conflict between identity and platform profile is rejected.
  check(!p::identity_matches_profile(id, def, reason),
        "identity model conflict rejected");
  p::Profile other = custom;
  other.board_id = "Mac-2222222222222222";
  const std::string with_board_identity =
      "machine=MacBookPro15,2\nboard=MacBookPro15,2\ntarget_type=Mac\n"
      "board_id=Mac-1111111111111111\nproduct_name=MacBookPro15,2\nsystem_type=2\n"
      "hostname=Mac\nos_version=26.0\nos_build=25A1234\n";
  p::IdentityRecord with_board;
  check(p::parse_identity_text(with_board_identity, with_board, reason) &&
            p::validate_identity_standalone(with_board, reason) &&
            !p::identity_matches_profile(with_board, other, reason),
        "mismatched board_id profile/identity rejected");

  // Apple Silicon identity (old fallback) is rejected.
  const std::string arm_identity =
      "machine=MacBookPro18,3\nboard=J313AP\ntarget_type=J313\n"
      "hostname=Mac\nos_build=24H241\nos_version=15.8.3\n";
  p::IdentityRecord arm;
  check(p::parse_identity_text(arm_identity, arm, reason) &&
            !p::validate_identity_standalone(arm, reason),
        "Apple Silicon J313 identity rejected");

  if (g_failures != 0) {
    std::printf("platform_profile_test: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("platform_profile_test: all checks passed\n");
  return 0;
}
