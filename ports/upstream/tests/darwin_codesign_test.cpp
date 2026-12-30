// SPDX-License-Identifier: GPL-3.0-or-later
// Focused synthetic signatures for entitlement parsing and F_CHECK_LV policy.
#include "upstream/bsd/darwin_codesign.h"
#include "upstream/bsd/guest_vfs.h"
#include "../../../guest/installer/adhoc_sign.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <string>
#include <vector>
#include <unistd.h>

namespace b = cider::upstream::bsd;
namespace c = cider::upstream::bsd::codesign;
namespace d = idroid::darwin;

namespace {
constexpr char kEntitlement[] = "com.apple.security.cs.disable-library-validation";

void be32(std::vector<uint8_t>& out, size_t at, uint32_t value) {
  out[at + 0] = static_cast<uint8_t>(value >> 24);
  out[at + 1] = static_cast<uint8_t>(value >> 16);
  out[at + 2] = static_cast<uint8_t>(value >> 8);
  out[at + 3] = static_cast<uint8_t>(value);
}
void le32(std::vector<uint8_t>& out, size_t at, uint32_t value) {
  out[at + 0] = static_cast<uint8_t>(value);
  out[at + 1] = static_cast<uint8_t>(value >> 8);
  out[at + 2] = static_cast<uint8_t>(value >> 16);
  out[at + 3] = static_cast<uint8_t>(value >> 24);
}

struct Slot {
  uint32_t type;
  std::vector<uint8_t> bytes;
};

std::vector<uint8_t> blob(uint32_t magic, const std::vector<uint8_t>& payload) {
  std::vector<uint8_t> out(8 + payload.size(), 0);
  be32(out, 0, magic);
  be32(out, 4, static_cast<uint32_t>(out.size()));
  std::memcpy(out.data() + 8, payload.data(), payload.size());
  return out;
}

std::vector<uint8_t> superblob(const std::vector<Slot>& slots) {
  size_t size = 12 + slots.size() * 8;
  for (const auto& slot : slots) size += slot.bytes.size();
  std::vector<uint8_t> out(size, 0);
  be32(out, 0, 0xfade0cc0);
  be32(out, 4, static_cast<uint32_t>(size));
  be32(out, 8, static_cast<uint32_t>(slots.size()));
  size_t at = 12 + slots.size() * 8;
  for (size_t i = 0; i < slots.size(); ++i) {
    be32(out, 12 + i * 8, slots[i].type);
    be32(out, 16 + i * 8, static_cast<uint32_t>(at));
    std::memcpy(out.data() + at, slots[i].bytes.data(), slots[i].bytes.size());
    at += slots[i].bytes.size();
  }
  return out;
}

std::vector<uint8_t> xml_entitlement(bool enabled) {
  const std::string xml = std::string("<plist><dict><key>") + kEntitlement +
                           "</key>" + (enabled ? "<true/>" : "<false/>") +
                           "</dict></plist>";
  return {xml.begin(), xml.end()};
}

std::vector<uint8_t> der_entitlement(bool enabled) {
  std::vector<uint8_t> pair{0x0c, static_cast<uint8_t>(sizeof(kEntitlement) - 1)};
  pair.insert(pair.end(), kEntitlement, kEntitlement + sizeof(kEntitlement) - 1);
  pair.insert(pair.end(), {0x01, 0x01, static_cast<uint8_t>(enabled ? 0xff : 0x00)});
  std::vector<uint8_t> dict{0xb0, static_cast<uint8_t>(pair.size() + 2), 0x30,
                            static_cast<uint8_t>(pair.size())};
  dict.insert(dict.end(), pair.begin(), pair.end());
  std::vector<uint8_t> body{0x02, 0x01, 0x01};
  body.insert(body.end(), dict.begin(), dict.end());
  std::vector<uint8_t> der{0x70, static_cast<uint8_t>(body.size())};
  der.insert(der.end(), body.begin(), body.end());
  return der;
}

std::vector<uint8_t> binary_entitlement(bool enabled) {
  std::vector<uint8_t> objects{0x5f, 0x10, static_cast<uint8_t>(sizeof(kEntitlement) - 1)};
  objects.insert(objects.end(), kEntitlement, kEntitlement + sizeof(kEntitlement) - 1);
  const auto boolean_offset = static_cast<uint8_t>(8 + objects.size());
  objects.push_back(static_cast<uint8_t>(enabled ? 0x09 : 0x08));
  objects.insert(objects.end(), {0xd1, 0x00, 0x01});
  const uint8_t table = static_cast<uint8_t>(8 + objects.size());
  std::vector<uint8_t> out{'b', 'p', 'l', 'i', 's', 't', '0', '0'};
  out.insert(out.end(), objects.begin(), objects.end());
  out.insert(out.end(), {8, boolean_offset, static_cast<uint8_t>(boolean_offset + 1)});
  std::array<uint8_t, 32> trailer{};
  trailer[6] = 1;
  trailer[7] = 1;
  trailer[15] = 3;
  trailer[23] = 2;
  trailer[31] = table;
  out.insert(out.end(), trailer.begin(), trailer.end());
  return out;
}

std::vector<uint8_t> signed_image(const std::vector<uint8_t>& xml, bool with_der,
                                  const char* team, uint8_t platform, uint32_t flags,
                                  uint32_t version = 0x20400, bool bad_linkage = false) {
  const auto xml_blob = blob(0xfade7171, xml);
  const auto der_blob = blob(0xfade7172, der_entitlement(true));
  const auto cms_blob = blob(0xfade0c01, {1, 2, 3, 4});
  constexpr char identifier[] = "com.cider.lv-test";
  const uint32_t cd_header = version >= 0x20600 ? 108 : version >= 0x20500 ? 96 : 88;
  const uint32_t special_slots = with_der ? 7 : 5;
  const size_t hash_offset = cd_header + sizeof(identifier) + std::strlen(team) + 1 +
                             special_slots * 32;
  std::vector<uint8_t> cd(hash_offset + 32, 0);
  be32(cd, 0, 0xfade0c02);
  be32(cd, 4, static_cast<uint32_t>(cd.size()));
  be32(cd, 8, version);
  be32(cd, 12, flags);
  be32(cd, 16, static_cast<uint32_t>(hash_offset));
  be32(cd, 20, cd_header);
  be32(cd, 24, special_slots);
  be32(cd, 28, 1);
  be32(cd, 32, 256);
  cd[36] = 32;
  cd[37] = 2;
  cd[38] = platform;
  cd[39] = 12;
  be32(cd, 48, cd_header + sizeof(identifier));
  if (bad_linkage) {
    assert(version >= 0x20600);
    cd[96] = 2;
    be32(cd, 100, static_cast<uint32_t>(cd.size()));
    be32(cd, 104, 1);
  }
  std::memcpy(cd.data() + cd_header, identifier, sizeof(identifier));
  std::memcpy(cd.data() + cd_header + sizeof(identifier), team, std::strlen(team) + 1);
  uint8_t digest[32]{};
  adhoc_sha256(xml_blob.data(), xml_blob.size(), digest);
  std::memcpy(cd.data() + hash_offset - 5 * 32, digest, sizeof digest);
  if (with_der) {
    adhoc_sha256(der_blob.data(), der_blob.size(), digest);
    std::memcpy(cd.data() + hash_offset - 7 * 32, digest, sizeof digest);
  }
  std::vector<Slot> slots{{0, cd}, {5, xml_blob}};
  if (with_der) slots.push_back({7, der_blob});
  slots.push_back({0x10000, cms_blob});
  auto signature = superblob(slots);
  std::vector<uint8_t> image(256 + signature.size(), 0);
  le32(image, 0, 0xfeedfacf);
  le32(image, 16, 1);
  le32(image, 20, 16);
  le32(image, 32, 0x1d);
  le32(image, 36, 16);
  le32(image, 40, 256);
  le32(image, 44, static_cast<uint32_t>(signature.size()));
  adhoc_sha256(image.data(), 256, digest);
  const size_t cd_offset = 12 + slots.size() * 8;
  std::memcpy(signature.data() + cd_offset + hash_offset, digest, sizeof digest);
  std::memcpy(image.data() + 256, signature.data(), signature.size());
  return image;
}

void write_file(const std::string& path, const std::vector<uint8_t>& data) {
  b::OwnedFd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700));
  assert(fd.get() >= 0);
  assert(::write(fd.get(), data.data(), data.size()) == static_cast<ssize_t>(data.size()));
}

std::vector<uint8_t> query(std::string key, std::string steps = {}, std::string extra = {}) {
  const auto source = "<dict><key>ccat</key><integer>0</integer>"
      "<key>comp</key><integer>1</integer><key>reqs</key><dict>"
      "<key>entitlements</key><dict><key>$query</key><array><array>"
      "<integer>1</integer><string>" + key + "</string></array>" + steps + "</array></dict>" +
      extra + "</dict><key>vers</key><integer>1</integer></dict>";
  AdhocPlistVal* root = nullptr;
  assert(adhoc_plist_parse_xml(reinterpret_cast<const uint8_t*>(source.data()), source.size(), &root));
  uint8_t *xml = nullptr, *der = nullptr;
  size_t xml_size = 0, der_size = 0;
  assert(adhoc_plist_emit(root, &xml, &xml_size, &der, &der_size));
  std::vector<uint8_t> result(der, der + der_size);
  adhoc_plist_free(root);
  free(xml);
  free(der);
  return result;
}

const std::string equals_true = "<array><integer>5</integer><true/></array>";
const std::string equals_false = "<array><integer>5</integer><false/></array>";

void check_constraints(b::Vfs& fs) {
  using R = c::ConstraintResult;
  auto valid = query(kEntitlement);
  assert(fs.match_main_constraint(valid) == R::Match);
  assert(fs.match_main_constraint(query("test.missing")) == R::NoMatch);
  assert(fs.match_main_constraint(query(kEntitlement, {}, "<key>other</key><true/>")) == R::Invalid);
  auto boolean = query(kEntitlement, equals_true);
  assert(fs.match_main_constraint(boolean) == R::Match);
  assert(fs.match_main_constraint(query(kEntitlement, equals_false)) == R::NoMatch);
  assert(fs.match_main_constraint(query("test.missing", equals_false)) == R::NoMatch);
  assert(fs.match_main_constraint(query(kEntitlement, equals_true + equals_true)) == R::Invalid);
  assert(fs.match_main_constraint(query(kEntitlement,
      "<array><integer>5</integer><integer>1</integer></array>")) == R::Invalid);
  assert(fs.match_main_constraint(query(kEntitlement,
      "<array><integer>6</integer><true/></array>")) == R::Invalid);
  constexpr std::array<uint8_t, 3> der_true = {1, 1, 0xff};
  auto value = std::search(boolean.begin(), boolean.end(), der_true.begin(), der_true.end());
  assert(value != boolean.end());
  value[2] = 1;  // Noncanonical DER true.
  assert(fs.match_main_constraint(boolean) == R::Invalid);
  for (size_t i = 0; i < valid.size(); ++i)
    assert(fs.match_main_constraint(std::span(valid).first(i)) == R::Invalid);
  valid.push_back(0);
  assert(fs.match_main_constraint(valid) == R::Invalid);
}

void check_lv(b::Vfs& fs, const char* target, int expected) {
  auto fd = fs.open(d::AT_FDCWD_, target, d::O_RDONLY_);
  assert(!fd.err);
  std::string message;
  assert(fs.check_library_validation(fd.v0, 0, message) == expected);
  assert(!fs.close(fd.v0).err);
}
}  // namespace

int main() {
  char pattern[] = "/tmp/cider-codesign-lv-XXXXXX";
  const char* top = ::mkdtemp(pattern);
  assert(top);
  assert(::mkdir((std::string(top) + "/root").c_str(), 0700) == 0);
  b::OwnedFd root(::open((std::string(top) + "/root").c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
  assert(root.get() >= 0);
  const std::string root_path = std::string(top) + "/root/";
  write_file(root_path + "entitled", signed_image(xml_entitlement(true), true, "MAINTEAM", 27, 0));
  write_file(root_path + "binary", signed_image(binary_entitlement(true), false, "MAINTEAM", 27, 0));
  write_file(root_path + "malformed", signed_image({'<', 'p', 'l', 'i', 's', 't', '>'}, true,
                                                     "MAINTEAM", 27, 0));
  write_file(root_path + "no-entitlement", signed_image(xml_entitlement(false), true,
                                                          "MAINTEAM", 27, 0));
  write_file(root_path + "false", signed_image(xml_entitlement(false), false, "MAINTEAM", 27, 0));
  const std::string text = "<dict><key>test.string</key><string>true</string></dict>";
  write_file(root_path + "string", signed_image({text.begin(), text.end()}, false, "MAINTEAM", 27, 0));
  write_file(root_path + "different-team", signed_image(xml_entitlement(false), true,
                                                          "OTHERTEAM", 0, 0));
  write_file(root_path + "same-team", signed_image(xml_entitlement(false), true,
                                                     "MAINTEAM", 0, 0));
  write_file(root_path + "unsigned", {'n', 'o', 't', ' ', 'M', 'a', 'c', 'h', '-', 'O'});

  std::string error;
  b::Vfs fs;
  assert(fs.init(root.get(), error));
  fs.set_main_executable("/entitled");
  check_constraints(fs);
  check_lv(fs, "/different-team", 0);
  check_lv(fs, "/unsigned", d::EPERM_);
  fs.set_main_executable("/binary");
  check_lv(fs, "/different-team", 0);
  fs.set_main_executable("/malformed");
  assert(fs.match_main_constraint(query(kEntitlement)) == c::ConstraintResult::Invalid);
  check_lv(fs, "/different-team", d::EPERM_);
  fs.set_main_executable("/no-entitlement");
  // The XML and DER slots disagree.
  assert(fs.match_main_constraint(query(kEntitlement, equals_true)) == c::ConstraintResult::Invalid);
  check_lv(fs, "/different-team", d::EPERM_);
  check_lv(fs, "/same-team", 0);
  fs.set_main_executable("/false");
  assert(fs.match_main_constraint(query(kEntitlement)) == c::ConstraintResult::Match);
  assert(fs.match_main_constraint(query(kEntitlement, equals_true)) == c::ConstraintResult::NoMatch);
  assert(fs.match_main_constraint(query(kEntitlement, equals_false)) == c::ConstraintResult::Match);
  fs.set_main_executable("/string");
  assert(fs.match_main_constraint(query("test.string")) == c::ConstraintResult::Match);
  assert(fs.match_main_constraint(query("test.string", equals_true)) == c::ConstraintResult::NoMatch);
  assert(fs.match_main_constraint(query("test.string", equals_false)) == c::ConstraintResult::NoMatch);
  fs.set_main_executable("/entitled");
  check_lv(fs, "/same-team", 0);

  c::AttachedSignature parsed{};
  b::OwnedFd main_fd(::open((root_path + "binary").c_str(), O_RDONLY | O_CLOEXEC));
  assert(main_fd.get() >= 0 && c::probe_macho_signature(main_fd.get(), parsed) == 0 &&
         parsed.disable_library_validation);
  main_fd.reset();
  // The 0x20500 layout places the identifier at byte 96, where 0x20600
  // starts its linkage fields. Both must verify the actual code pages.
  for (const auto version : {0x20500u, 0x20600u}) {
    auto image = signed_image(xml_entitlement(false), false, "MAINTEAM", 27, 0, version);
    const auto path = root_path + std::to_string(version);
    write_file(path, image);
    b::OwnedFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    assert(fd.get() >= 0 && c::probe_macho_signature(fd.get(), parsed) == 0);
    assert(std::string(parsed.identifier) == "com.cider.lv-test");
    if (version == 0x20600u) {
      write_file(path, signed_image(xml_entitlement(false), false, "MAINTEAM", 27, 0,
                                    version, true));
      assert(c::probe_macho_signature(fd.get(), parsed) != 0);
    }
    image[255] ^= 1;
    write_file(path, image);
    assert(c::probe_macho_signature(fd.get(), parsed) != 0);
  }
  std::error_code ignored;
  std::filesystem::remove_all(top, ignored);
  assert(!ignored);
  return 0;
}
