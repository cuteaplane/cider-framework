// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Generic binary property-list document codec. Historical filename only:
// this module does NOT define boot profiles, filter jobs or directories,
// modify startup policy, or read/write any host or guest file.
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace cider::unrosetta2::plist_document {

using Bytes = std::vector<uint8_t>;
struct Date {
  double seconds{}; // seconds relative to the bplist date epoch
  bool operator==(const Date&) const = default;
};
struct Uid {
  uint64_t value{};
  bool operator==(const Uid&) const = default;
};
struct Entry;
struct Value {
  using Array = std::vector<Value>;
  using Dictionary = std::vector<Entry>;
  // Dictionary order is preserved; duplicate keys are rejected.
  using Storage = std::variant<std::monostate, bool, int64_t, double, Date, Uid,
                               Bytes, std::string, Array, Dictionary>;
  Storage data;
  Value();
  explicit Value(Storage);
  Value(const Value&);
  Value(Value&&) noexcept;
  Value& operator=(const Value&);
  Value& operator=(Value&&) noexcept;
  ~Value();
  bool operator==(const Value&) const;
};
struct Entry {
  std::string first;
  Value second;
  bool operator==(const Entry&) const = default;
};
inline Value::Value() = default;
inline Value::Value(Storage s) : data(std::move(s)) {}
inline Value::Value(const Value&) = default;
inline Value::Value(Value&&) noexcept = default;
inline Value& Value::operator=(const Value&) = default;
inline Value& Value::operator=(Value&&) noexcept = default;
inline Value::~Value() = default;
inline bool Value::operator==(const Value&) const = default;

enum class Code { ok, malformed, unsupported, limit, allocation };
struct Error {
  Code code{Code::ok};
  size_t offset{}; // input byte offset for decode; 0 if not applicable
  explicit operator bool() const noexcept { return code != Code::ok; }
};

inline constexpr size_t max_document_bytes = 8 * 1024 * 1024;
inline constexpr size_t max_payload_bytes = 8 * 1024 * 1024;
inline constexpr size_t max_objects = 16384;
inline constexpr size_t max_expanded_nodes = 65536;
inline constexpr size_t max_depth = 64;

// bplist00 only. Supported: null/bool, signed int64 (narrow widths unsigned),
// finite real/date, UID <= 64 bits, data, ASCII/UTF16 strings, arrays, ordered
// dictionaries with unique string keys. Unknown types, cycles, unreachable
// objects, malformed unicode, and values outside these bounds are rejected.
// Shared references expand to values under a global expansion budget. Non-fill
// bytes between objects and malformed trailers are rejected.
//
// Outputs remain unchanged on all errors. Successful writing is deterministic
// for the same ordered value tree; original wire encoding/aliasing is not
// preserved. This codec contains NO schema or policy-specific transformation.
Error parse(std::span<const uint8_t> input, Value& output);
Error write(const Value& input, Bytes& output);

} // namespace cider::unrosetta2::plist_document
