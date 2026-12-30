// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic non-identity guest spans, no runner/host VM or filesystem needed.
#include "api/guest_memory.h"

#include <array>
#include <cassert>
#include <cstdio>

namespace a = cider::api;
using P = a::MemoryProtection;
struct Region {
  uint64_t begin;
  uint8_t* backing;
  size_t size;
  P protection;
};
struct Fixture {
  std::array<uint8_t, 4> first{1, 2, 3, 4};
  std::array<uint8_t, 8> second{5, 6, 7, 8, 9, 10, 11, 12};
  std::array<uint8_t, 2> last{13, 14};
  // The guest addresses are adjacent, with separate non-identity host arrays.
  std::array<Region, 3> regions{{
    {0x1000, first.data(), first.size(), P::read | P::write},
    {0x1004, second.data(), second.size(), P::read | P::write},
    {0x1100, last.data(), last.size(), P::read},
  }};
  mutable unsigned calls = 0;
  static a::GuestSpan resolve(const void* opaque, uint64_t addr, size_t n, P access) {
    const auto& fixture = *static_cast<const Fixture*>(opaque);
    ++fixture.calls;
    for (const auto& r : fixture.regions) {
      if (addr < r.begin || addr - r.begin >= r.size) continue;
      if (!a::has_protection(r.protection, access)) return {};
      const size_t offset = addr - r.begin;
      return {r.backing + offset, std::min(n, r.size - offset)};
    }
    return {};
  }
  a::GuestMemoryView view() const { return {this, resolve}; }
};

void segmented_copy() {
  Fixture f;
  a::GuestCopyRange read, write;
  std::array<uint8_t, 8> dst{};
  assert(read.prepare(f.view(), 0x1002, dst.size(), P::read));
  assert(read.copy_in(dst.data(), dst.size()));
  assert((dst == std::array<uint8_t, 8>{3, 4, 5, 6, 7, 8, 9, 10}));
  assert(!read.copy_out(dst.data(), dst.size()));
  assert(!read.copy_in(dst.data(), dst.size() + 1));
  assert(!read.copy_in(nullptr, 1));
  assert(write.prepare(f.view(), 0x1002, dst.size(), P::write));
  std::array<uint8_t, 8> values{21, 22, 23, 24, 25, 26, 27, 28};
  // A short I/O result writes only a prefix, including across the boundary.
  assert(!write.copy_in(dst.data(), dst.size()));
  assert(!write.copy_out(values.data(), values.size() + 1));
  assert(!write.copy_out(nullptr, 1));
  assert(write.copy_out(values.data(), 3));
  assert((f.first == std::array<uint8_t,4>{1, 2, 21, 22}));
  assert((f.second == std::array<uint8_t,8>{23, 6, 7, 8, 9, 10, 11, 12}));
}
void reusing_split_ranges() {
  Fixture f;
  // Make all three backings adjacent. The last is initially read-only.
  f.regions[2].begin = 0x100c;
  a::GuestCopyRange range;
  std::array<uint8_t, 12> bytes{};
  assert(range.prepare(f.view(), 0x1002, bytes.size(), P::read));
  assert(range.copy_in(bytes.data(), bytes.size()));
  assert((bytes == std::array<uint8_t, 12>{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}));

  // A failed third lookup cannot publish either of the two writable spans.
  bytes.fill(42);
  assert(!range.prepare(f.view(), 0x1002, bytes.size(), P::write));
  assert(!range.copy_out(bytes.data(), 1) && f.first[2] == 3);
  f.regions[2].protection = P::read | P::write;
  assert(range.prepare(f.view(), 0x1002, bytes.size(), P::write));
  assert(range.copy_out(bytes.data(), bytes.size() - 1));
  assert(f.first[2] == 42 && f.second.back() == 42 && f.last[0] == 42 && f.last[1] == 14);

  // Reusing the object for short I/O must drop the old three-span plan.
  assert(range.prepare(f.view(), 0x100b, 3, P::write));
  auto saved = range;
  assert(range.prepare(f.view(), 0x1000, 1, P::write));
  bytes.fill(9);
  assert(saved.copy_out(bytes.data(), 2));
  assert(f.second.back() == 9 && f.last[0] == 9 && f.last[1] == 14);
  assert(range.copy_out(bytes.data(), 1) && f.first[0] == 9);
}
void failure_atomicity() {
  Fixture f;
  a::GuestCopyRange span;
  const auto old_first = f.first;
  const auto old_second = f.second;
  std::array<uint8_t, 16> src{};
  assert(span.prepare(f.view(), 0x1000, 12, P::write));
  // Release/reprepare is used after permission changes, so a failed prepare
  // must not retain a prior valid plan or a newly validated prefix.
  f.regions[1].protection = P::read;
  assert(!span.prepare(f.view(), 0x1000, 12, P::write));
  assert(!span.copy_out(src.data(), 4));
  assert(f.first == old_first && f.second == old_second);
  f.regions[1].protection = P::write;
  assert(!span.prepare(f.view(), 0x1000, 12, P::read));
  assert(!span.copy_in(src.data(), 1));
  f.regions[1].protection = P::read | P::write;
  assert(!span.prepare(f.view(), 0x1000, 13, P::write));  // hole
  assert(!span.copy_out(src.data(), 4));
  assert(f.first == old_first && f.second == old_second);
  assert(!span.prepare(f.view(), 0x1100, 1, P::write));
  const auto before = f.calls;
  assert(!span.prepare(f.view(), UINT64_MAX - 2, 3, P::read));
  assert(!span.prepare(f.view(), UINT64_MAX, 1, P::read));
  assert(!span.prepare(f.view(), 0x1000, 1, P::execute));
  assert(f.calls == before);
  assert(span.prepare({}, UINT64_MAX, 0, P::write));
  assert(span.copy_out(nullptr, 0));
  assert(!span.copy_out(src.data(), 1));
  assert(!span.prepare({}, 0x1000, 1, P::read));
  // A malformed provider is rejected when it reports more than requested.
  a::GuestMemoryView overlong{&f, [](const void* context, uint64_t, size_t n, P) -> a::GuestSpan {
    const auto* fixture = static_cast<const Fixture*>(context);
    return {const_cast<uint8_t*>(fixture->first.data()), n+1};
  }};
  assert(!span.prepare(overlong, 0x1000, 1, P::read));
}
void copy_operations() {
  Fixture f;
  a::SpanGuestCopy backend(f.view());
  const auto copy = a::bind_guest_copy_operations(backend);
  a::VmError error{};
  std::array<uint8_t, 6> data{};
  assert(copy.copy_in(data.data(), 0x1002, data.size(), error) == a::VmStatus::ok);
  assert((data == std::array<uint8_t, 6>{3,4,5,6,7,8}));
  assert(error.status == a::VmStatus::ok);
  std::array<uint8_t, 6> values{11,12,13,14,15,16};
  assert(copy.copy_out(0x1002, values.data(), values.size(), error) == a::VmStatus::ok);
  const auto first = f.first;
  const auto second = f.second;
  f.regions[1].protection = P::read;
  assert(copy.copy_out(0x1002, data.data(), data.size(), error) == a::VmStatus::unmapped);
  assert(error.status == a::VmStatus::unmapped && error.failing_start == 0x1002 &&
         error.failing_size == data.size());
  assert(f.first == first && f.second == second);
  f.regions[1].protection = P::write;
  const auto initial = data;
  assert(copy.copy_in(data.data(), 0x1002, data.size(), error) == a::VmStatus::unmapped);
  assert(data == initial);
  assert(copy.copy_out(UINT64_MAX, nullptr, 0, error) == a::VmStatus::ok);
  assert(copy.copy_in(nullptr, UINT64_MAX, 0, error) == a::VmStatus::ok);
  assert(copy.copy_out(UINT64_MAX, data.data(), 1, error) == a::VmStatus::overflow);
  assert(copy.copy_in(nullptr, 0x1000, 1, error) == a::VmStatus::invalid_argument);
  const a::GuestCopyOperations empty{};
  assert(empty.copy_out(0x1000, data.data(), 1, error) == a::VmStatus::invalid_argument);
  assert(empty.copy_in(data.data(), 0x1000, 1, error) == a::VmStatus::invalid_argument);
}

void copy_operation_equivalence() {
  // BSD one-shot copyout used prepare+copy and returned EFAULT on any
  // failed range preparation. Compare that path with the new operation on
  // non-null staging buffers, including cross-span faults and length zero.
  constexpr uint64_t addresses[] = {0, 0xfff, 0x1000, 0x1002, 0x1004, 0x100b,
      0x100c, 0x1100, UINT64_MAX - 2, UINT64_MAX};
  constexpr P modes[] = {P::none, P::read, P::write, P::read | P::write};
  std::array<uint8_t, 16> values{};
  values.fill(0xaa);
  for (P mode : modes) for (auto addr : addresses) for (size_t n = 0; n <= values.size(); ++n) {
    Fixture old, current;
    old.regions[1].protection = current.regions[1].protection = mode;
    a::GuestCopyRange previous;
    const bool expected = previous.prepare(old.view(), addr, n, P::write);
    if (expected) assert(previous.copy_out(values.data(), n));
    a::SpanGuestCopy backend(current.view());
    auto provider = a::bind_guest_copy_operations(backend);
    a::VmError error{};
    assert((provider.copy_out(addr, values.data(), n, error) == a::VmStatus::ok) == expected);
    assert(old.first == current.first && old.second == current.second && old.last == current.last);
  }
}

void strings() {
  Fixture f;
  f.first = {'a','b','c','d'};
  f.second = {'e','f',0,'g','h','i','j','k'};
  std::string path;
  assert(a::copy_guest_string(f.view(), 0x1001, 6, path) == a::GuestStringStatus::ok);
  assert(path == "bcdef");  // NUL inclusive exact length across span boundary
  assert(a::copy_guest_string(f.view(), 0x1001, 5, path) == a::GuestStringStatus::too_long);
  assert(path.empty());
  f.regions[1].protection = P::write;
  assert(a::copy_guest_string(f.view(), 0x1001, 6, path) == a::GuestStringStatus::fault);
  assert(path.empty());
  f.first[3] = 0;
  const auto before = f.calls;
  assert(a::copy_guest_string(f.view(), 0x1001, 1024, path) == a::GuestStringStatus::ok);
  assert(path == "bc" && f.calls == before + 1);  // no access beyond the NUL
  f.last = {'z', 0};
  assert(a::copy_guest_string(f.view(), 0x1100, 1024, path) == a::GuestStringStatus::ok);
  assert(path == "z");
  f.last[1] = 'q';
  assert(a::copy_guest_string(f.view(), 0x1100, 1024, path) == a::GuestStringStatus::fault);
  assert(path.empty());
  assert(a::copy_guest_string(f.view(), UINT64_MAX, 1024, path) == a::GuestStringStatus::fault);
  assert(a::copy_guest_string(f.view(), 0x1000, 0, path) == a::GuestStringStatus::too_long);
  assert(a::copy_guest_string(f.view(), 0x1003, 1, path) == a::GuestStringStatus::ok && path.empty());
}
int main() {
  segmented_copy();
  reusing_split_ranges();
  failure_atomicity();
  copy_operations();
  copy_operation_equivalence();
  strings();
  std::puts("PASS: non-identity guest copy, full preflight, short I/O, copy-operation provider, bounded path strings");
}
