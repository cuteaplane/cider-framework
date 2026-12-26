// SPDX-License-Identifier: GPL-3.0-or-later
// Pure generic document tests. No startup configuration, policy filtering,
// filesystem traversal or Apple files.
#include "arch/arm64/machine/launchd_profile_filter.h"

#include <bit>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace p = cider::unrosetta2::plist_document;
namespace {
unsigned checks{}, groups{};
void check(bool ok, const char* expression, int line) {
  ++checks;
  if (!ok) throw std::runtime_error("line " + std::to_string(line) + ": " + expression);
}
#define CHECK(...) check(static_cast<bool>((__VA_ARGS__)), #__VA_ARGS__, __LINE__)

template<class T> p::Value v(T x) { return p::Value(p::Value::Storage{std::move(x)}); }
p::Value text(std::string s) { return v(std::move(s)); }
p::Value integer(int64_t x) { return v(x); }
p::Value dict(p::Value::Dictionary d) { return v(std::move(d)); }
p::Value array(p::Value::Array a) { return v(std::move(a)); }

p::Bytes unhex(std::string_view s) {
  CHECK(s.size() % 2 == 0);
  auto nibble = [](char c) -> unsigned {
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a') + 10;
    throw std::runtime_error("invalid synthetic fixture hex");
  };
  p::Bytes result;
  for (size_t i = 0; i < s.size(); i += 2)
    result.push_back(static_cast<uint8_t>((nibble(s[i]) << 4) | nibble(s[i + 1])));
  return result;
}
void append_be(p::Bytes& bytes, uint64_t value, size_t width) {
  for (size_t i = width; i; --i) bytes.push_back(static_cast<uint8_t>(value >> ((i - 1) * 8)));
}
p::Bytes fixture(const std::vector<p::Bytes>& objects, uint64_t root, uint8_t ref_width = 1) {
  p::Bytes result{'b','p','l','i','s','t','0','0'};
  std::vector<size_t> offsets;
  for (const auto& obj : objects) {
    offsets.push_back(result.size());
    result.insert(result.end(), obj.begin(), obj.end());
  }
  const uint64_t table = result.size();
  for (const auto x : offsets) append_be(result, x, 4);
  result.insert(result.end(), 6, 0);
  result.push_back(4);
  result.push_back(ref_width);
  append_be(result, objects.size(), 8);
  append_be(result, root, 8);
  append_be(result, table, 8);
  return result;
}

const p::Bytes& python_fixture() {
  // CPython 3.14.4 plistlib.dumps(FMT_BINARY, sort_keys=False), purely invented
  // demo document, including narrow ints, UTF16, UID, date and shared leaves.
  static const auto bytes = unhex(
      "62706c6973743030d70102030405060708090a0b0c0d13557469746c6557656e61626c656455636f"
      "756e7457756e69636f64655372617753696473547768656e5464656d6f09102a63732bd83ddc0842"
      "00ffa50e0f1011128011000813fffffffffffffff923400400000000000033400000000000000008"
      "171d252b33373b404546484f52585a5b5c656e000000000000010100000000000000140000000000"
      "0000000000000000000077");
  return bytes;
}
p::Value python_value() {
  return dict({{"title", text("demo")}, {"enabled", v(true)}, {"count", integer(42)},
               {"unicode", text("猫🐈")}, {"raw", v(p::Bytes{0,255})},
               {"ids", array({v(p::Uid{17}), p::Value{}, v(false), integer(-7), v(2.5)})},
               {"when", v(p::Date{2})}});
}
p::Value demo_tree() {
  return dict({
      {"collection", text("ordinary exhibits")},
      {"futureMetadata", dict({{"unfamiliar-number", integer(-17)}, {"unfamiliar-bytes", v(p::Bytes{7,0,4,255})}})},
      {"records", array({
        dict({{"kind", text("painting")}, {"title", text("Blue sky")}, {"extra", v(false)}}),
        dict({{"kind", text("book")}, {"title", text("中文📖")}, {"pages", integer(72)}}),
        dict({{"kind", text("sculpture")}, {"title", text(std::string("small\0piece", 11))},
              {"dimensions", array({v(2.5), v(1.0), v(0.125)})}})
      })},
      {"longText", text(std::string(270, 'q'))},
      {"empty", array({text(""), v(p::Bytes{}), array({}), dict({}), p::Value{}})},
      {"integers", array({integer(std::numeric_limits<int64_t>::min()), integer(0),
                          integer(std::numeric_limits<int64_t>::max())})},
      {"uid", v(p::Uid{std::numeric_limits<uint64_t>::max()})},
      {"date", v(p::Date{-1.25})},
      {"negativeZero", v(-0.0)}
  });
}

void reject_parse(const p::Bytes& input, p::Code expected = p::Code::ok) {
  auto sentinel = text("preserve me");
  auto out = sentinel;
  const auto err = p::parse(input, out);
  CHECK(static_cast<bool>(err));
  if (expected != p::Code::ok) CHECK(err.code == expected);
  CHECK(out == sentinel);
}
void reject_write(const p::Value& input, p::Code expected) {
  const p::Bytes sentinel{0xde, 0xad, 0xbe, 0xef};
  auto out = sentinel;
  const auto err = p::write(input, out);
  CHECK(static_cast<bool>(err) && err.code == expected);
  CHECK(out == sentinel);
}

void cross_reference() {
  p::Value parsed;
  CHECK(python_fixture().size() == 171);
  CHECK(!p::parse(python_fixture(), parsed));
  CHECK(parsed == python_value());
  p::Bytes encoded;
  CHECK(!p::write(parsed, encoded));
  p::Value reparsed;
  CHECK(!p::parse(encoded, reparsed) && reparsed == parsed);
}

void round_trip() {
  const auto input = demo_tree();
  p::Bytes a, b;
  CHECK(!p::write(input, a));
  CHECK(!p::write(input, b) && a == b);
  p::Value parsed;
  CHECK(!p::parse(a, parsed) && parsed == input);
  p::Bytes again;
  CHECK(!p::write(parsed, again) && again == a);
  const auto& d = std::get<p::Value::Dictionary>(parsed.data);
  CHECK(d[0].first == "collection" && d[1].first == "futureMetadata");
  CHECK(d[2].first == "records");
  CHECK(std::signbit(std::get<double>(d.back().second.data)));
  for (const auto& primitive : {p::Value{}, v(true), v(false), integer(-1), v(0.25),
                                v(p::Date{0}), v(p::Uid{0}), v(p::Bytes{}), text(""),
                                array({}), dict({})}) {
    p::Bytes data;
    p::Value value;
    CHECK(!p::write(primitive, data));
    CHECK(!p::parse(data, value) && value == primitive);
  }
}

void independent_markers() {
  struct Case { p::Bytes record; p::Value expected; };
  const std::vector<Case> cases{
    {{0x10,0xff}, integer(255)},
    {{0x11,0xff,0xfe}, integer(65534)},
    {{0x12,0xff,0xff,0xff,0xff}, integer(4294967295LL)},
    {{0x22,0x3f,0xc0,0,0}, v(1.5)}, // 32-bit real
    {{0x82,0x01,0x02,0x03}, v(p::Uid{0x010203})},
    {{0x5f,0x10,4,'t','e','s','t'}, text("test")}, // extended length
    {{0x62,0xd8,0x3d,0xdc,0x08}, text("🐈")}, // surrogate pair
    {{0x00,0x0f,0x0f}, p::Value{}}, // ordinary fill bytes
  };
  for (const auto& c : cases) {
    p::Value parsed;
    CHECK(!p::parse(fixture({c.record}, 0), parsed));
    CHECK(parsed == c.expected);
  }
  // Repeated object references are legal values; no identity or aliasing APIs.
  p::Value shared;
  CHECK(!p::parse(fixture({{0x51,'a'}, {0xa2,0,0}}, 1), shared));
  CHECK(shared == array({text("a"), text("a")}));
  p::Bytes encoded;
  CHECK(!p::write(shared, encoded));
  p::Value expanded;
  CHECK(!p::parse(encoded, expanded) && expanded == shared);
  // Offset table order is independent of object reference order.
  auto swapped = fixture({{0x08}, {0xa1,1}}, 0);
  const size_t table = swapped.size() - 32 - 8;
  for (size_t i = 0; i < 4; ++i) std::swap(swapped[table + i], swapped[table + 4 + i]);
  p::Value reordered;
  CHECK(!p::parse(swapped, reordered) && reordered == array({v(false)}));
}

void invalid_documents() {
  reject_parse({});
  // Every truncated prefix of the independently generated fixture.
  const auto& data = python_fixture();
  for (size_t n = 1; n < data.size(); ++n)
    reject_parse(p::Bytes(data.begin(), data.begin() + static_cast<ptrdiff_t>(n)));
  auto altered = data;
  altered[0] = 'x';
  reject_parse(altered, p::Code::malformed);
  altered = data;
  altered[altered.size() - 32 + 6] = 0;
  reject_parse(altered, p::Code::malformed);
  altered = data;
  altered[altered.size() - 32 + 7] = 9;
  reject_parse(altered, p::Code::malformed);
  altered = data;
  altered[altered.size() - 1] = 0xff;
  reject_parse(altered, p::Code::malformed);

  reject_parse(fixture({{0x41}}, 0), p::Code::malformed); // short data
  reject_parse(fixture({{0x5f,0x08}}, 0), p::Code::malformed); // missing integer length
  reject_parse(fixture({{0x5f,0x11,0}}, 0), p::Code::malformed); // short length
  reject_parse(fixture({{0x51,0xff}}, 0), p::Code::malformed);
  reject_parse(fixture({{0x61,0xd8,0}}, 0), p::Code::malformed);
  reject_parse(fixture({{0x61,0xdc,0}}, 0), p::Code::malformed);
  reject_parse(fixture({{0x62,0xd8,0,0,0x41}}, 0), p::Code::malformed);
  reject_parse(fixture({{0xa1,1}}, 0), p::Code::malformed); // missing object
  reject_parse(fixture({{0xa1,0}}, 0), p::Code::malformed); // cycle
  reject_parse(fixture({{0xd1,0,1},{0x08}}, 0), p::Code::malformed); // cycle via dict
  reject_parse(fixture({{0x08},{0x09},{0xd1,0,1}}, 2), p::Code::malformed); // non-string key
  reject_parse(fixture({{0x51,'x'},{0x08},{0xd2,0,0,1,1}}, 2), p::Code::malformed);
  reject_parse(fixture({{0xc0}}, 0), p::Code::unsupported); // unsupported container set
  reject_parse(fixture({{0x14}}, 0), p::Code::unsupported); // 128-bit integer subset
  reject_parse(fixture({{0x88}}, 0), p::Code::unsupported); // >64-bit UID
  reject_parse(fixture({{0x08},{0x09}}, 0), p::Code::unsupported); // unused object
  reject_parse(fixture({{0x08,0x09}}, 0), p::Code::malformed); // non-fill after object
  reject_parse(fixture({{0x23,0x7f,0xf0,0,0,0,0,0,0}}, 0), p::Code::unsupported); // infinite real
  auto duplicate_offset = fixture({{0x08},{0xa1,0}}, 1);
  const size_t table = duplicate_offset.size() - 32 - 8;
  for (size_t i = 0; i < 4; ++i) duplicate_offset[table + 4 + i] = duplicate_offset[table + i];
  reject_parse(duplicate_offset, p::Code::malformed);
}

void limits_and_shared_expansion() {
  reject_parse(p::Bytes(p::max_document_bytes + 1), p::Code::limit);
  auto too_many = fixture({{0x08}}, 0);
  const size_t trailer = too_many.size() - 32;
  // A valid positive object count just beyond the codec's documented cap.
  const uint64_t count = p::max_objects + 1;
  for (size_t i = 0; i < 8; ++i)
    too_many[trailer + 8 + i] = static_cast<uint8_t>(count >> ((7 - i) * 8));
  reject_parse(too_many, p::Code::limit);
  p::Bytes many{0xaf,0x11,0x01,0x00};
  many.insert(many.end(), 256, 0);
  auto next = p::Bytes{0xaf,0x11,0x01,0x00};
  next.insert(next.end(), 256, 1);
  reject_parse(fixture({{0x08}, many, next}, 2), p::Code::limit);
  // Shared payload is charged each time it becomes an expanded value.
  p::Bytes blob{0x4f,0x12,0x00,0x80,0x00,0x00};
  // Instead use a 1 MiB payload (within wire limit), referenced nine times.
  blob[3] = 0x10;
  blob.insert(blob.end(), 1024 * 1024, 1);
  p::Bytes repeats{0xa9}; repeats.insert(repeats.end(), 9, 0);
  reject_parse(fixture({blob, repeats}, 1), p::Code::limit);
  std::vector<p::Bytes> deep{{0}};
  for (size_t i = 1; i <= p::max_depth; ++i)
    deep.push_back({0xa1, static_cast<uint8_t>(i - 1)});
  reject_parse(fixture(deep, deep.size() - 1), p::Code::limit);
  // Writer limits preserve output after a rejected oversized ordinary value.
  reject_write(v(p::Bytes(p::max_payload_bytes + 1, 0)), p::Code::limit);
  reject_write(v(p::Bytes(p::max_payload_bytes, 0)), p::Code::limit); // overhead exceeds wire limit
  reject_write(array(p::Value::Array(p::max_objects + 1)), p::Code::limit);
  p::Value nested;
  for (size_t i = 0; i < p::max_depth; ++i) {
    p::Value::Array wrap;
    wrap.push_back(std::move(nested));
    nested = array(std::move(wrap));
  }
  reject_write(nested, p::Code::limit);
}

void invalid_values() {
  reject_write(dict({{"same", integer(1)}, {"same", integer(2)}}), p::Code::malformed);
  reject_write(text(std::string("\xc0\x80", 2)), p::Code::malformed);
  reject_write(text(std::string("\xed\xa0\x80", 3)), p::Code::malformed);
  reject_write(text(std::string("\xf4\x90\x80\x80", 4)), p::Code::malformed);
  reject_write(text(std::string("\xe2\x82", 2)), p::Code::malformed);
  reject_write(dict({{std::string("\xff", 1), p::Value{}}}), p::Code::malformed);
  reject_write(v(std::numeric_limits<double>::infinity()), p::Code::unsupported);
  reject_write(v(std::numeric_limits<double>::quiet_NaN()), p::Code::unsupported);
  reject_write(v(p::Date{std::numeric_limits<double>::infinity()}), p::Code::unsupported);
}

template<class F> void group(const char* name, F f) {
  const unsigned before = checks;
  f();
  ++groups;
  std::printf("PASS %s (%u checks)\n", name, checks - before);
}
} // namespace

int main(int argc, char** argv) {
  try {
    if (argc == 2 && std::strcmp(argv[1], "--emit-hex") == 0) {
      p::Bytes encoded;
      CHECK(!p::write(python_value(), encoded));
      for (const uint8_t b : encoded) std::printf("%02x", static_cast<unsigned>(b));
      std::puts("");
      return 0;
    }
    CHECK(argc == 1);
    group("independently generated CPython fixture", cross_reference);
    group("generic ordered round trip and deterministic writer", round_trip);
    group("generic marker cases and shared references", independent_markers);
    group("malformed, truncated and unsupported documents", invalid_documents);
    group("size, expansion and depth limits", limits_and_shared_expansion);
    group("invalid values and transactional rejection", invalid_values);
    std::printf("PASS %u groups; %u checks\n", groups, checks);
    return 0;
  } catch (const std::exception& e) {
    std::fprintf(stderr, "FAIL after %u groups/%u checks: %s\n", groups, checks, e.what());
    return 1;
  }
}
