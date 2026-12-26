// SPDX-License-Identifier: GPL-3.0-or-later
// Generic bplist00 document format reference: Python 3.14 plistlib's public
// binary plist reader/writer. Independent C++ implementation, no boot policy.
#include "launchd_profile_filter.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>
#include <new>
#include <string_view>
#include <type_traits>
#include <unordered_set>

namespace cider::unrosetta2::plist_document {
namespace {
constexpr std::string_view magic = "bplist00";
constexpr size_t trailer_size = 32;

uint64_t get_be(std::span<const uint8_t> bytes) noexcept {
  uint64_t value = 0;
  for (const auto b : bytes) value = (value << 8) | b;
  return value;
}
bool read_utf8(std::string_view s, size_t& pos, uint32_t& scalar) noexcept {
  if (pos >= s.size()) return false;
  const auto first = static_cast<uint8_t>(s[pos++]);
  if (first < 0x80) { scalar = first; return true; }
  unsigned count;
  uint32_t minimum;
  if (first >= 0xc2 && first <= 0xdf) { count = 1; scalar = first & 31; minimum = 0x80; }
  else if (first >= 0xe0 && first <= 0xef) { count = 2; scalar = first & 15; minimum = 0x800; }
  else if (first >= 0xf0 && first <= 0xf4) { count = 3; scalar = first & 7; minimum = 0x10000; }
  else return false;
  if (s.size() - pos < count) return false;
  while (count--) {
    const auto next = static_cast<uint8_t>(s[pos++]);
    if ((next & 0xc0) != 0x80) return false;
    scalar = (scalar << 6) | (next & 63);
  }
  return scalar >= minimum && scalar <= 0x10ffff && !(scalar >= 0xd800 && scalar <= 0xdfff);
}
bool add_utf8(std::string& s, uint32_t c, size_t limit) {
  const size_t n = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  if (s.size() > limit || n > limit - s.size()) return false;
  if (n == 1) s.push_back(static_cast<char>(c));
  else {
    const uint8_t lead = n == 2 ? 0xc0 : n == 3 ? 0xe0 : 0xf0;
    s.push_back(static_cast<char>(lead | (c >> (6 * (n - 1)))));
    for (size_t i = n - 1; i; --i)
      s.push_back(static_cast<char>(0x80 | ((c >> (6 * (i - 1))) & 63)));
  }
  return true;
}

class Parser {
 public:
  explicit Parser(std::span<const uint8_t> bytes) : bytes_(bytes) {}
  Error run(Value& out) {
    if (bytes_.size() > max_document_bytes) return {Code::limit, 0};
    if (bytes_.size() < magic.size() + trailer_size ||
        !std::equal(magic.begin(), magic.end(), bytes_.begin()))
      return {Code::malformed, 0};
    const size_t trailer = bytes_.size() - trailer_size;
    const uint8_t offset_width = bytes_[trailer + 6];
    ref_width_ = bytes_[trailer + 7];
    const uint64_t n = get_be(bytes_.subspan(trailer + 8, 8));
    const uint64_t root = get_be(bytes_.subspan(trailer + 16, 8));
    const uint64_t table = get_be(bytes_.subspan(trailer + 24, 8));
    if (!width_ok(offset_width) || !width_ok(ref_width_) || !n ||
        root >= n || table < magic.size() || table > trailer)
      return {Code::malformed, trailer};
    if (n > max_objects) return {Code::limit, trailer};
    // Check multiplication and all table boundaries before selecting spans.
    if (n > (trailer - static_cast<size_t>(table)) / offset_width ||
        n * offset_width != trailer - table)
      return {Code::malformed, trailer};
    offsets_.reserve(static_cast<size_t>(n));
    ends_.resize(static_cast<size_t>(n));
    active_.resize(static_cast<size_t>(n));
    seen_.resize(static_cast<size_t>(n));
    std::vector<std::pair<size_t, size_t>> physical;
    physical.reserve(static_cast<size_t>(n));
    for (size_t i = 0; i < n; ++i) {
      const size_t p = static_cast<size_t>(table) + i * offset_width;
      const uint64_t offset = get_be(bytes_.subspan(p, offset_width));
      if (offset < magic.size() || offset >= table) return {Code::malformed, p};
      offsets_.push_back(static_cast<size_t>(offset));
      physical.emplace_back(static_cast<size_t>(offset), i);
    }
    std::sort(physical.begin(), physical.end());
    for (size_t i = magic.size(); i < physical.front().first; ++i)
      if (bytes_[i] != 0x0f) return {Code::malformed, i};
    for (size_t i = 0; i < physical.size(); ++i) {
      const size_t end = i + 1 < physical.size() ? physical[i + 1].first : static_cast<size_t>(table);
      if (end <= physical[i].first) return {Code::malformed, physical[i].first};
      ends_[physical[i].second] = end;
    }
    if (!object(static_cast<size_t>(root), 0, out)) return error_;
    for (size_t i = 0; i < seen_.size(); ++i)
      if (!seen_[i]) return {Code::unsupported, offsets_[i]}; // strict document subset
    return {};
  }

 private:
  struct Cursor { size_t p{}, end{}; };
  static bool width_ok(unsigned w) noexcept { return w >= 1 && w <= 8; }
  bool fail(Code code, size_t pos) noexcept { error_ = {code, pos}; return false; }
  bool take(Cursor& c, size_t n, std::span<const uint8_t>& out) noexcept {
    if (n > c.end - c.p) return fail(Code::malformed, c.p);
    out = bytes_.subspan(c.p, n);
    c.p += n;
    return true;
  }
  bool be(Cursor& c, size_t n, uint64_t& value) noexcept {
    std::span<const uint8_t> bytes;
    if (!take(c, n, bytes)) return false;
    value = get_be(bytes);
    return true;
  }
  bool count(Cursor& c, unsigned low, size_t& n) noexcept {
    uint64_t value = low;
    if (low == 15) {
      uint64_t marker;
      if (!be(c, 1, marker)) return false;
      if ((marker >> 4) != 1) return fail(Code::malformed, c.p - 1);
      if ((marker & 15) > 3) return fail(Code::unsupported, c.p - 1);
      if (!be(c, size_t{1} << (marker & 15), value)) return false;
    }
    if (value > max_document_bytes) return fail(Code::limit, c.p);
    n = static_cast<size_t>(value);
    return true;
  }
  bool payload(size_t n, size_t pos) noexcept {
    if (n > max_payload_bytes - payload_) return fail(Code::limit, pos);
    payload_ += n;
    return true;
  }
  bool reference(Cursor& c, size_t& index) noexcept {
    uint64_t id;
    if (!be(c, ref_width_, id)) return false;
    if (id >= offsets_.size()) return fail(Code::malformed, c.p - ref_width_);
    index = static_cast<size_t>(id);
    return true;
  }
  bool string(Cursor& c, size_t len, bool unicode, Value& value) {
    if (unicode && len > (c.end - c.p) / 2) return fail(Code::malformed, c.p);
    std::span<const uint8_t> raw;
    if (!take(c, unicode ? len * 2 : len, raw)) return false;
    std::string result;
    if (!unicode) {
      if (!payload(len, c.p)) return false;
      for (const auto x : raw) if (x > 127) return fail(Code::malformed, c.p - len);
      if (len) result.assign(reinterpret_cast<const char*>(raw.data()), len);
    } else {
      const size_t budget = max_payload_bytes - payload_;
      for (size_t i = 0; i < len; ++i) {
        uint32_t cp = static_cast<uint32_t>(get_be(raw.subspan(i * 2, 2)));
        if (cp >= 0xd800 && cp <= 0xdbff) {
          if (++i >= len) return fail(Code::malformed, c.p - 2);
          const uint32_t lo = static_cast<uint32_t>(get_be(raw.subspan(i * 2, 2)));
          if (lo < 0xdc00 || lo > 0xdfff) return fail(Code::malformed, c.p - 2 * (len - i));
          cp = 0x10000 + ((cp - 0xd800) << 10) + lo - 0xdc00;
        } else if (cp >= 0xdc00 && cp <= 0xdfff) {
          return fail(Code::malformed, c.p - 2 * (len - i));
        }
        if (!add_utf8(result, cp, budget)) return fail(Code::limit, c.p);
      }
      if (!payload(result.size(), c.p)) return false;
    }
    value.data = std::move(result);
    return true;
  }
  bool array(Cursor& c, size_t count, size_t depth, Value& value) {
    if (count > max_objects) return fail(Code::limit, c.p);
    if (count > (c.end - c.p) / ref_width_) return fail(Code::malformed, c.p);
    Value::Array result;
    for (size_t i = 0; i < count; ++i) {
      size_t ref;
      Value child;
      if (!reference(c, ref) || !object(ref, depth + 1, child)) return false;
      result.push_back(std::move(child));
    }
    value.data = std::move(result);
    return true;
  }
  bool dictionary(Cursor& c, size_t count, size_t depth, Value& value) {
    if (count > max_objects) return fail(Code::limit, c.p);
    if (count > (c.end - c.p) / (2 * ref_width_)) return fail(Code::malformed, c.p);
    Cursor keys{c.p, c.p + count * ref_width_};
    Cursor vals{keys.end, keys.end + count * ref_width_};
    Value::Dictionary result;
    std::unordered_set<std::string> seen_keys;
    for (size_t i = 0; i < count; ++i) {
      size_t k, v;
      Value key, child;
      if (!reference(keys, k) || !object(k, depth + 1, key)) return false;
      auto* name = std::get_if<std::string>(&key.data);
      if (!name || !seen_keys.insert(*name).second) return fail(Code::malformed, offsets_[k]);
      if (!reference(vals, v) || !object(v, depth + 1, child)) return false;
      result.emplace_back(std::move(*name), std::move(child));
    }
    c.p = vals.end;
    value.data = std::move(result);
    return true;
  }
  bool object(size_t index, size_t depth, Value& value) {
    const size_t start = offsets_[index];
    if (depth >= max_depth || expanded_ == max_expanded_nodes) return fail(Code::limit, start);
    if (active_[index]) return fail(Code::malformed, start);
    ++expanded_;
    const bool first_visit = !seen_[index];
    active_[index] = 1;
    seen_[index] = 1;
    Cursor c{start, ends_[index]};
    uint64_t marker;
    if (!be(c, 1, marker)) return false;
    const unsigned high = static_cast<unsigned>(marker >> 4);
    const unsigned low = static_cast<unsigned>(marker & 15);
    uint64_t raw;
    size_t len;
    switch (high) {
      case 0:
        if (low == 0) value.data = std::monostate{};
        else if (low == 8 || low == 9) value.data = (low == 9);
        else return fail(Code::unsupported, start);
        break;
      case 1:
        if (low > 3) return fail(Code::unsupported, start);
        if (!be(c, size_t{1} << low, raw)) return false;
        value.data = low == 3 ? std::bit_cast<int64_t>(raw) : static_cast<int64_t>(raw);
        break;
      case 2: {
        if (low != 2 && low != 3) return fail(Code::unsupported, start);
        if (!be(c, size_t{1} << low, raw)) return false;
        const double d = low == 2 ? static_cast<double>(std::bit_cast<float>(static_cast<uint32_t>(raw)))
                                  : std::bit_cast<double>(raw);
        if (!std::isfinite(d)) return fail(Code::unsupported, start);
        value.data = d;
        break;
      }
      case 3: {
        if (low != 3) return fail(Code::unsupported, start);
        if (!be(c, 8, raw)) return false;
        const double d = std::bit_cast<double>(raw);
        if (!std::isfinite(d)) return fail(Code::unsupported, start);
        value.data = Date{d};
        break;
      }
      case 4: {
        if (!count(c, low, len)) return false;
        std::span<const uint8_t> data;
        if (!take(c, len, data) || !payload(len, c.p)) return false;
        value.data = Bytes(data.begin(), data.end());
        break;
      }
      case 5: case 6:
        if (!count(c, low, len) || !string(c, len, high == 6, value)) return false;
        break;
      case 8:
        if (low > 7) return fail(Code::unsupported, start);
        if (!be(c, low + 1, raw)) return false;
        value.data = Uid{raw};
        break;
      case 10:
        if (!count(c, low, len) || !array(c, len, depth, value)) return false;
        break;
      case 13:
        if (!count(c, low, len) || !dictionary(c, len, depth, value)) return false;
        break;
      default: return fail(Code::unsupported, start);
    }
    // Shared references may repeat this object. Validate physical padding
    // only once per offset so a large fill region is not scanned per alias.
    if (first_visit)
      for (size_t i = c.p; i < c.end; ++i)
        if (bytes_[i] != 0x0f) return fail(Code::malformed, i);
    active_[index] = 0;
    return true;
  }
  std::span<const uint8_t> bytes_;
  std::vector<size_t> offsets_, ends_;
  std::vector<uint8_t> active_, seen_;
  unsigned ref_width_{};
  size_t expanded_{}, payload_{};
  Error error_{};
};

class Writer {
 public:
  Error run(const Value& root, Bytes& out) {
    uint64_t top;
    for (char c : magic) bytes_.push_back(static_cast<uint8_t>(c));
    if (!object(root, 0, top)) return error_;
    const uint64_t table_offset = bytes_.size();
    for (uint64_t offset : offsets_) if (!be(offset, 8)) return error_;
    if (!room(trailer_size)) return error_;
    bytes_.insert(bytes_.end(), 6, 0);
    bytes_.push_back(8); // offset width
    bytes_.push_back(4); // object reference width
    if (!be(offsets_.size(), 8) || !be(top, 8) || !be(table_offset, 8)) return error_;
    out = std::move(bytes_);
    return {};
  }
 private:
  bool fail(Code c) noexcept { error_ = {c, 0}; return false; }
  bool room(size_t n) noexcept {
    return n <= max_document_bytes - bytes_.size() || fail(Code::limit);
  }
  bool payload(size_t n) noexcept {
    if (n > max_payload_bytes - payload_) return fail(Code::limit);
    payload_ += n;
    return true;
  }
  bool byte(uint8_t x) {
    if (!room(1)) return false;
    bytes_.push_back(x);
    return true;
  }
  bool be(uint64_t x, size_t width) {
    if (!room(width)) return false;
    for (size_t i = width; i; --i)
      bytes_.push_back(static_cast<uint8_t>(x >> (8 * (i - 1))));
    return true;
  }
  bool record(uint64_t& id) {
    if (offsets_.size() == max_objects) return fail(Code::limit);
    id = offsets_.size();
    offsets_.push_back(bytes_.size());
    return true;
  }
  bool length(uint8_t type, size_t n) {
    if (n < 15) return byte(type | static_cast<uint8_t>(n));
    return byte(type | 15) && byte(0x13) && be(n, 8);
  }
  bool write_string(std::string_view text, uint64_t& id) {
    if (!payload(text.size())) return false;
    bool ascii = true;
    size_t units = 0, pos = 0;
    while (pos < text.size()) {
      uint32_t cp;
      if (!read_utf8(text, pos, cp)) return fail(Code::malformed);
      ascii &= cp < 0x80;
      units += cp > 0xffff ? 2 : 1;
    }
    if (!record(id)) return false;
    if (ascii) {
      if (!length(0x50, text.size()) || !room(text.size())) return false;
      for (const auto c : text) bytes_.push_back(static_cast<uint8_t>(c));
      return true;
    }
    if (!length(0x60, units) || units > max_document_bytes / 2 || !room(units * 2))
      return fail(Code::limit);
    pos = 0;
    while (pos < text.size()) {
      uint32_t cp;
      if (!read_utf8(text, pos, cp)) return fail(Code::malformed);
      if (cp <= 0xffff) { if (!be(cp, 2)) return false; }
      else {
        cp -= 0x10000;
        if (!be(0xd800 | (cp >> 10), 2) || !be(0xdc00 | (cp & 1023), 2)) return false;
      }
    }
    return true;
  }
  bool object(const Value& value, size_t depth, uint64_t& id) {
    if (depth >= max_depth || expanded_ == max_expanded_nodes) return fail(Code::limit);
    ++expanded_;
    if (const auto* s = std::get_if<std::string>(&value.data)) return write_string(*s, id);
    if (const auto* elements = std::get_if<Value::Array>(&value.data)) {
      if (elements->size() > max_objects) return fail(Code::limit);
      std::vector<uint64_t> refs;
      for (const auto& e : *elements) {
        uint64_t ref;
        if (!object(e, depth + 1, ref)) return false;
        refs.push_back(ref);
      }
      if (!record(id) || !length(0xa0, refs.size())) return false;
      for (const auto ref : refs) if (!be(ref, 4)) return false;
      return true;
    }
    if (const auto* dict = std::get_if<Value::Dictionary>(&value.data)) {
      if (dict->size() > max_objects / 2) return fail(Code::limit);
      std::unordered_set<std::string_view> unique;
      std::vector<uint64_t> keys, vals;
      for (const auto& [key, child] : *dict) {
        uint64_t k, v;
        if (key.size() > max_payload_bytes - payload_) return fail(Code::limit);
        if (!unique.insert(key).second) return fail(Code::malformed);
        if (depth + 1 >= max_depth || expanded_ == max_expanded_nodes) return fail(Code::limit);
        ++expanded_;
        if (!write_string(key, k) || !object(child, depth + 1, v)) return false;
        keys.push_back(k);
        vals.push_back(v);
      }
      if (!record(id) || !length(0xd0, keys.size())) return false;
      for (const auto k : keys) if (!be(k, 4)) return false;
      for (const auto v : vals) if (!be(v, 4)) return false;
      return true;
    }
    if (!record(id)) return false;
    if (std::holds_alternative<std::monostate>(value.data)) return byte(0);
    if (const auto* b = std::get_if<bool>(&value.data)) return byte(*b ? 9 : 8);
    if (const auto* n = std::get_if<int64_t>(&value.data))
      return byte(0x13) && be(std::bit_cast<uint64_t>(*n), 8);
    if (const auto* r = std::get_if<double>(&value.data)) {
      if (!std::isfinite(*r)) return fail(Code::unsupported);
      return byte(0x23) && be(std::bit_cast<uint64_t>(*r), 8);
    }
    if (const auto* d = std::get_if<Date>(&value.data)) {
      if (!std::isfinite(d->seconds)) return fail(Code::unsupported);
      return byte(0x33) && be(std::bit_cast<uint64_t>(d->seconds), 8);
    }
    if (const auto* u = std::get_if<Uid>(&value.data))
      return byte(0x87) && be(u->value, 8);
    if (const auto* data = std::get_if<Bytes>(&value.data)) {
      if (!payload(data->size()) || !length(0x40, data->size()) || !room(data->size())) return false;
      bytes_.insert(bytes_.end(), data->begin(), data->end());
      return true;
    }
    return fail(Code::unsupported);
  }
  Bytes bytes_;
  std::vector<uint64_t> offsets_;
  size_t expanded_{}, payload_{};
  Error error_{};
};
} // namespace

static_assert(std::is_nothrow_move_assignable_v<Value>);
Error parse(std::span<const uint8_t> input, Value& output) {
  try {
    Value candidate;
    if (const auto e = Parser(input).run(candidate); e) return e;
    output = std::move(candidate);
    return {};
  } catch (const std::bad_alloc&) { return {Code::allocation, 0}; }
}
Error write(const Value& input, Bytes& output) {
  try {
    Bytes candidate;
    if (const auto e = Writer().run(input, candidate); e) return e;
    output = std::move(candidate);
    return {};
  } catch (const std::bad_alloc&) { return {Code::allocation, 0}; }
}

} // namespace cider::unrosetta2::plist_document
