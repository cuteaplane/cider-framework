// SPDX-License-Identifier: GPL-3.0-or-later
//
// Pure PlatformInfo / identity parsing and consistency checks shared by the
// Cider boot layer and its host tests.
//
// The same invariant as tools/fwprep/intel_platform.go: model (SystemProductName
// / IODeviceTree model / hw.model), board-id (SMBIOS BoardProduct), product-name,
// target-type and system-type must agree, and serials/UUIDs/network identifiers
// are never part of this profile.

#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cider::upstream::platform {

inline constexpr char kDefaultModel[] = "MacBookPro16,2";
inline constexpr char kDefaultBoardID[] = "Mac-5F9802EFE386AA28";
inline constexpr char kDefaultTargetType[] = "Mac";
inline constexpr int kDefaultSystemType = 2;
inline constexpr char kPlatformTargetType[] = "Mac";

inline std::string trim(std::string_view in) {
  std::size_t b = 0;
  while (b < in.size() && std::isspace(static_cast<unsigned char>(in[b]))) ++b;
  std::size_t e = in.size();
  while (e > b && std::isspace(static_cast<unsigned char>(in[e - 1]))) --e;
  return std::string(in.substr(b, e - b));
}

struct Profile {
  std::string model;
  std::string board_id;
  std::string product_name;
  std::string target_type;
  int system_type = 0;
  bool has_board_id = false;
  bool has_product_name = false;
  bool has_target_type = false;
  bool has_system_type = false;
};

struct IdentityRecord {
  std::string machine;
  std::string board;
  std::string target_type;
  std::string hostname;
  std::string os_build;
  std::string os_version;
  std::string kern_version;
  std::string board_id;
  std::string product_name;
  int system_type = 0;
  bool has_board_id = false;
  bool has_product_name = false;
  bool has_system_type = false;
};

// The three strings the guest's B3 sysctl snapshot needs for hw.model /
// hw.product / hw.target / hw.targettype. board-id remains an IORegistry/profile
// consistency field.
struct RuntimeIdentity {
  std::string model;
  std::string product_name;
  std::string target_type;
};

inline Profile default_profile() {
  return Profile{kDefaultModel, kDefaultBoardID, kDefaultModel, kDefaultTargetType,
                 kDefaultSystemType, true, true, true, true};
}

inline bool split_model(const std::string& model_in, std::string& family, int& major) {
  const std::string model = trim(model_in);
  if (model.rfind("Mac", 0) != 0 || model.size() <= 3) return false;
  std::size_t i = 3;
  std::size_t letters_begin = i;
  while (i < model.size() && std::isalpha(static_cast<unsigned char>(model[i]))) ++i;
  family = model.substr(letters_begin, i - letters_begin);
  const std::size_t digits_begin = i;
  while (i < model.size() && std::isdigit(static_cast<unsigned char>(model[i]))) ++i;
  if (i == digits_begin || i >= model.size() || model[i] != ',') return false;
  major = std::atoi(model.substr(digits_begin, i - digits_begin).c_str());
  ++i;
  const std::size_t minor_begin = i;
  while (i < model.size() && std::isdigit(static_cast<unsigned char>(model[i]))) ++i;
  if (i == minor_begin || i != model.size()) return false;
  return true;
}

inline bool model_is_apple_silicon(const std::string& model) {
  std::string family;
  int major = 0;
  if (!split_model(model, family, major)) return false;
  if (family == "BookPro") return major >= 17;
  if (family == "BookAir") return major >= 10;
  if (family == "Book") return major >= 11;
  if (family == "mini") return major >= 9;
  if (family.empty()) return major >= 13;
  return false;
}

inline int system_type_for_model(const std::string& model) {
  std::string family;
  int major = 0;
  if (!split_model(model, family, major)) return 0;
  if (family.rfind("Book", 0) == 0) return 2;
  if (family == "mini" || family == "Pro") return 1;
  return 0;
}

inline bool valid_board_id(const std::string& board_id) {
  if (board_id.size() != 20 || board_id.compare(0, 4, "Mac-") != 0) return false;
  for (std::size_t i = 4; i < board_id.size(); ++i) {
    const char c = board_id[i];
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return false;
  }
  return true;
}

inline bool valid_model(const std::string& model, std::string& reason) {
  std::string family;
  int major = 0;
  if (!split_model(model, family, major)) {
    reason = "invalid Intel Mac model \"" + model + "\"";
    return false;
  }
  if (model_is_apple_silicon(model)) {
    reason = "model \"" + model + "\" is an Apple Silicon Mac; the Intel guest cannot use it";
    return false;
  }
  return true;
}

inline bool validate_profile(Profile p, std::string& reason) {
  p.model = trim(p.model);
  p.board_id = trim(p.board_id);
  p.product_name = trim(p.product_name);
  p.target_type = trim(p.target_type);
  if (p.product_name.empty()) p.product_name = p.model;
  if (p.target_type.empty()) p.target_type = kPlatformTargetType;
  if (p.system_type == 0) p.system_type = system_type_for_model(p.model);
  if (!valid_model(p.model, reason)) return false;
  if (!valid_board_id(p.board_id)) {
    reason = "invalid board-id \"" + p.board_id + "\"";
    return false;
  }
  if (p.product_name != p.model) {
    reason = "product-name \"" + p.product_name + "\" conflicts with model \"" + p.model + "\"";
    return false;
  }
  if (p.target_type != kPlatformTargetType) {
    reason = "target-type \"" + p.target_type + "\" conflicts with Intel target-type \"Mac\"";
    return false;
  }
  if (p.system_type != 1 && p.system_type != 2) {
    reason = "system-type must be 1 (desktop) or 2 (portable)";
    return false;
  }
  const int want = system_type_for_model(p.model);
  if (want != 0 && want != p.system_type) {
    reason = "system-type conflicts with model \"" + p.model + "\"";
    return false;
  }
  if (p.model == kDefaultModel && p.board_id != kDefaultBoardID) {
    reason = "board-id \"" + p.board_id + "\" conflicts with preset " + p.model;
    return false;
  }
  return true;
}

inline std::vector<std::pair<std::string, std::string>> parse_lines(const std::string& text) {
  std::vector<std::pair<std::string, std::string>> out;
  std::size_t pos = 0;
  while (pos <= text.size()) {
    std::size_t nl = text.find('\n', pos);
    if (nl == std::string::npos) nl = text.size();
    std::string line = text.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const std::size_t eq = line.find('=');
    if (eq != std::string::npos && eq > 0) {
      out.emplace_back(line.substr(0, eq), line.substr(eq + 1));
    }
    if (nl >= text.size()) break;
    pos = nl + 1;
  }
  return out;
}

inline std::string lookup_last(const std::vector<std::pair<std::string, std::string>>& kv,
                               const char* key, bool* present = nullptr) {
  if (present) *present = false;
  for (auto it = kv.rbegin(); it != kv.rend(); ++it) {
    if (it->first == key) {
      if (present) *present = true;
      return it->second;
    }
  }
  return {};
}

inline bool parse_profile_text(const std::string& text, Profile& out, std::string& reason) {
  const auto kv = parse_lines(text);
  Profile p;
  p.model = trim(lookup_last(kv, "model"));
  p.board_id = trim(lookup_last(kv, "board_id"));
  p.product_name = trim(lookup_last(kv, "product_name"));
  p.target_type = trim(lookup_last(kv, "target_type"));
  std::string sys = trim(lookup_last(kv, "system_type", &p.has_system_type));
  p.has_board_id = !p.board_id.empty();
  p.has_product_name = !p.product_name.empty();
  p.has_target_type = !p.target_type.empty();
  if (p.model.empty()) {
    reason = "platform profile has no model";
    return false;
  }
  if (p.board_id.empty()) {
    reason = "platform profile has no board_id";
    return false;
  }
  if (p.has_system_type && !sys.empty()) {
    char* end = nullptr;
    const long n = std::strtol(sys.c_str(), &end, 10);
    if (end == sys.c_str() || *end != '\0') {
      reason = "platform profile system_type is not an integer";
      return false;
    }
    p.system_type = static_cast<int>(n);
  }
  if (p.system_type == 0) p.system_type = system_type_for_model(p.model);
  if (!validate_profile(p, reason)) return false;
  out = p;
  return true;
}

inline std::string format_profile_text(const Profile& p) {
  return "model=" + p.model + "\n" +
         "board_id=" + p.board_id + "\n" +
         "product_name=" + p.product_name + "\n" +
         "target_type=" + p.target_type + "\n" +
         "system_type=" + std::to_string(p.system_type) + "\n";
}

inline bool parse_identity_text(const std::string& text, IdentityRecord& out, std::string& reason) {
  const auto kv = parse_lines(text);
  IdentityRecord id;
  id.machine = trim(lookup_last(kv, "machine"));
  id.board = trim(lookup_last(kv, "board"));
  id.target_type = trim(lookup_last(kv, "target_type"));
  id.hostname = trim(lookup_last(kv, "hostname"));
  id.os_build = trim(lookup_last(kv, "os_build"));
  id.os_version = trim(lookup_last(kv, "os_version"));
  id.kern_version = trim(lookup_last(kv, "kern_version"));
  id.board_id = trim(lookup_last(kv, "board_id", &id.has_board_id));
  id.product_name = trim(lookup_last(kv, "product_name", &id.has_product_name));
  std::string sys = trim(lookup_last(kv, "system_type", &id.has_system_type));
  id.has_board_id = id.has_board_id && !id.board_id.empty();
  id.has_product_name = id.has_product_name && !id.product_name.empty();
  id.has_system_type = id.has_system_type && !sys.empty();
  if (id.has_system_type) {
    char* end = nullptr;
    const long n = std::strtol(sys.c_str(), &end, 10);
    if (end == sys.c_str() || *end != '\0') {
      reason = "identity system_type is not an integer";
      return false;
    }
    id.system_type = static_cast<int>(n);
  }
  out = id;
  return true;
}

inline bool validate_identity_standalone(const IdentityRecord& id, std::string& reason) {
  if (id.machine.empty()) {
    reason = "machine is not a Mac model";
    return false;
  }
  if (!valid_model(id.machine, reason)) return false;
  if (id.board.empty()) {
    reason = "missing board";
    return false;
  }
  if (id.board != id.machine) {
    reason = "board \"" + id.board + "\" conflicts with machine \"" + id.machine + "\"";
    return false;
  }
  if (id.target_type.empty()) {
    reason = "missing target_type";
    return false;
  }
  if (id.target_type != kPlatformTargetType) {
    reason = "target_type \"" + id.target_type + "\" is not the Intel Mac target";
    return false;
  }
  if (id.os_build.empty()) {
    reason = "missing os_build";
    return false;
  }
  if (id.os_version.empty()) {
    reason = "missing os_version";
    return false;
  }
  if (id.has_board_id && !valid_board_id(id.board_id)) {
    reason = "invalid board_id \"" + id.board_id + "\"";
    return false;
  }
  if (id.has_product_name && id.product_name != id.machine) {
    reason = "product_name \"" + id.product_name + "\" conflicts with machine \"" + id.machine + "\"";
    return false;
  }
  if (id.has_system_type) {
    if (id.system_type != 1 && id.system_type != 2) {
      reason = "identity system_type must be 1 or 2";
      return false;
    }
    const int want = system_type_for_model(id.machine);
    if (want != 0 && want != id.system_type) {
      reason = "identity system_type conflicts with model \"" + id.machine + "\"";
      return false;
    }
  }
  return true;
}

inline bool identity_matches_profile(const IdentityRecord& id, const Profile& profile,
                                     std::string& reason) {
  if (!validate_identity_standalone(id, reason)) return false;
  if (id.machine != profile.model) {
    reason = "identity machine \"" + id.machine + "\" conflicts with platform model \"" + profile.model + "\"";
    return false;
  }
  if (id.board != profile.model) {
    reason = "identity board \"" + id.board + "\" conflicts with platform model \"" + profile.model + "\"";
    return false;
  }
  if (id.target_type != profile.target_type) {
    reason = "identity target_type \"" + id.target_type + "\" conflicts with platform target-type \"" + profile.target_type + "\"";
    return false;
  }
  if (id.has_board_id && id.board_id != profile.board_id) {
    reason = "identity board_id \"" + id.board_id + "\" conflicts with platform board-id \"" + profile.board_id + "\"";
    return false;
  }
  if (id.has_product_name && id.product_name != profile.product_name) {
    reason = "identity product_name \"" + id.product_name + "\" conflicts with platform product-name \"" + profile.product_name + "\"";
    return false;
  }
  if (id.has_system_type && id.system_type != profile.system_type) {
    reason = "identity system_type conflicts with platform system-type";
    return false;
  }
  return true;
}

inline std::string format_identity_text(const Profile& p, const std::string& os_version,
                                        const std::string& os_build,
                                        const std::string& kern_version) {
  std::string out;
  out += "machine=" + p.model + "\n";
  out += "board=" + p.model + "\n";
  out += "target_type=" + p.target_type + "\n";
  out += "board_id=" + p.board_id + "\n";
  out += "product_name=" + p.product_name + "\n";
  out += "system_type=" + std::to_string(p.system_type) + "\n";
  out += "hostname=Mac\n";
  if (!os_version.empty()) out += "os_version=" + os_version + "\n";
  if (!os_build.empty()) out += "os_build=" + os_build + "\n";
  if (!kern_version.empty()) out += "kern_version=" + kern_version + "\n";
  return out;
}

inline RuntimeIdentity runtime_from_profile(const Profile& p) {
  return RuntimeIdentity{p.model, p.product_name, p.target_type};
}

inline RuntimeIdentity runtime_from_identity(const IdentityRecord& id) {
  RuntimeIdentity out;
  out.model = id.machine;
  out.product_name = id.has_product_name ? id.product_name : id.machine;
  out.target_type = id.target_type;
  return out;
}

}  // namespace cider::upstream::platform
