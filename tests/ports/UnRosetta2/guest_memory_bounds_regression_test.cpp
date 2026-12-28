// SPDX-License-Identifier: GPL-3.0-or-later
// Bounds and failure-atomicity regressions for the ARM64 guest memory view and
// api::GuestCopyRange helpers. Uses only synthetic fixture buffers.

#include "arch/arm64/vm/guest_memory_view.h"
#include "api/guest_memory.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <string>

namespace a = cider::api;
namespace u2 = cider::unrosetta2;
using P = a::MemoryProtection;
using S = a::VmStatus;

namespace {
constexpr P None = P::none;
constexpr P R = P::read;
constexpr P W = P::write;
constexpr P X = P::execute;
constexpr P RW = P::read | P::write;
constexpr uint64_t kTop = std::numeric_limits<uint64_t>::max();
constexpr std::array<P, 8> kInvalidMasks{
    None,
    X,
    static_cast<P>(3u),
    static_cast<P>(5u),
    static_cast<P>(6u),
    static_cast<P>(7u),
    static_cast<P>(8u),
    static_cast<P>(0xffffffffu),
};

unsigned checks = 0;

[[noreturn]] void fail(int line, const char* expression) {
  std::fprintf(stderr, "FAIL line %d: %s\n", line, expression);
  std::exit(1);
}
}  // namespace

#define CHECK(condition)                                       \
  do {                                                         \
    ++checks;                                                  \
    if (!(condition)) fail(__LINE__, #condition);              \
  } while (false)

namespace {

struct GuestFixture {
  static constexpr uint64_t base = 0x1'8000'0000ULL;

  std::array<uint8_t, 8> a{1, 2, 3, 4, 5, 6, 7, 8};
  std::array<uint8_t, 8> b{11, 12, 13, 14, 15, 16, 17, 18};
  std::array<uint8_t, 8> c{21, 22, 23, 24, 25, 26, 27, 28};
  std::array<uint8_t, 8> d{31, 32, 33, 34, 35, 36, 37, 38};
  std::array<uint8_t, 8> e{41, 42, 43, 44, 45, 46, 47, 48};
  std::array<uint8_t, 8> top{71, 72, 73, 74, 75, 76, 77, 78};
  u2::Guest guest;

  GuestFixture() {
    constexpr uint32_t read = u2::Read;
    constexpr uint32_t write = u2::Write;
    constexpr uint32_t exec = u2::Execute;
    constexpr uint32_t rw = read | write;
    guest.mappings.push_back({base, base + 8, rw, rw, a.data(), 1});
    guest.mappings.push_back({base + 8, base + 16, rw, rw, b.data(), 2});
    // Hole [base + 16, base + 32).
    guest.mappings.push_back({base + 32, base + 40, read, read, c.data(), 3});
    guest.mappings.push_back({base + 40, base + 48, exec, exec, d.data(), 4});
    guest.mappings.push_back({base + 48, base + 56, write, write, e.data(), 5});
    guest.mappings.push_back({base + 64, base + 72, rw, rw, nullptr, 6});
    guest.mappings.push_back({kTop - 8, kTop, rw, rw, top.data(), 7});
  }

  ~GuestFixture() {
    // These fixtures borrow stack buffers, so release the descriptors before
    // Guest::~Guest would otherwise unmap them.
    guest.mappings.clear();
  }
};

void test_mapping_changes() {
  GuestFixture first, next;
  constexpr uint64_t base = GuestFixture::base;
  const auto compare = [](const u2::Guest& g) {
    // Use a linear reference, including adjacent records within one guest page.
    for (unsigned offset = 0; offset <= 72; ++offset) {
      const auto addr = base + offset;
      for (uint32_t access : {1u, 2u, 3u, 4u, 8u}) {
        for (unsigned length : {0u, 1u, 4u, 8u, 9u}) {
          uint8_t* expected = nullptr;
          uint64_t epoch = 0;
          for (const auto& m : g.mappings) {
            if (m.begin <= addr && addr < m.end && m.host &&
                length <= m.end - addr && (m.protection & access) == access) {
              expected = m.host + (addr - m.begin);
              if (length) epoch = m.epoch;
              break;
            }
          }
          CHECK(g.translate(addr, length, access) == expected);
          CHECK(g.wait_identity(addr, length, access) == epoch);
        }
      }
    }
  };
  auto& g = first.guest;
  compare(g);
  CHECK(g.translate(base + 40, 4, u2::Execute) == first.d.data());
  auto& records = g.mappings;
  records.reserve(records.capacity() + 1);
  records.erase(records.begin());
  CHECK(g.translate(base + 40, 4, u2::Execute) == first.d.data());
  CHECK(next.guest.translate(base + 40, 4, u2::Execute) == next.d.data());
  CHECK(g.translate(base + 40, 0, 0) == first.d.data());
  CHECK(!g.translate(base + 16, 0, 0));
  CHECK(g.translate(base + 8, 8, u2::Write) == first.b.data());
  records.front() = {base + 8, base + 16, u2::Read, u2::Read, first.a.data(), 42};
  CHECK(g.wait_identity(base + 8, 8, u2::Read) == 42);
  CHECK(!g.translate(base + 8, 8, u2::Write));
  CHECK(g.translate(base + 8, 8, u2::Read) == first.a.data());
  compare(g);
  compare(next.guest);
  records.clear();
  compare(g);
}

void test_real_guest_translate_and_view() {
  GuestFixture f;
  const auto view = u2::guest_memory_view(f.guest);
  CHECK(view.context == &f.guest);
  CHECK(view.resolve != nullptr);

  // Direct translate checks: one contiguous mapping only, and address+size
  // overflow is refused before any host pointer is formed.
  CHECK(f.guest.translate(GuestFixture::base, 8, u2::Read) == f.a.data());
  CHECK(f.guest.translate(GuestFixture::base, 9, u2::Read) == nullptr);
  CHECK(f.guest.translate(GuestFixture::base + 4, 8, u2::Read) == nullptr);
  CHECK(f.guest.translate(GuestFixture::base + 4, 4, u2::Write) == f.a.data() + 4);
  CHECK(f.guest.translate(GuestFixture::base + 32, 1, u2::Write) == nullptr);
  CHECK(f.guest.translate(GuestFixture::base + 40, 1, u2::Execute) == f.d.data());
  CHECK(f.guest.translate(GuestFixture::base + 40, 1, u2::Read) == nullptr);
  CHECK(f.guest.translate(GuestFixture::base + 48, 1, u2::Read) == nullptr);
  CHECK(f.guest.translate(GuestFixture::base + 48, 1, u2::Write) == f.e.data());
  CHECK(f.guest.translate(GuestFixture::base + 64, 1, u2::Read) == nullptr);
  CHECK(f.guest.translate(kTop - 4, 5, u2::Read) == nullptr);
  CHECK(f.guest.translate(kTop - 4, 4, u2::Read) == f.top.data() + 4);

  auto resolve = [&](uint64_t addr, size_t limit, P mode) {
    return view.resolve(view.context, addr, limit, mode);
  };

  // Zero length and invalid protection masks never produce a span.
  for (P mode : {R, W}) {
    const auto span = resolve(GuestFixture::base, 0, mode);
    CHECK(span.data == nullptr && span.size == 0);
  }
  for (P bad : kInvalidMasks) {
    const auto base_span = resolve(GuestFixture::base, 4, bad);
    CHECK(base_span.data == nullptr && base_span.size == 0);
    const auto top_span = resolve(kTop - 8, 4, bad);
    CHECK(top_span.data == nullptr && top_span.size == 0);
  }

  auto span = resolve(GuestFixture::base, 9, R);
  CHECK(span.data == f.a.data() && span.size == 8);  // clipped at mapping end
  CHECK(span.data[0] == 1 && span.data[7] == 8);
  span = resolve(GuestFixture::base + 4, 8, R);
  CHECK(span.data == f.a.data() + 4 && span.size == 4);
  span = resolve(GuestFixture::base + 4, 4, W);
  CHECK(span.data == f.a.data() + 4 && span.size == 4);
  span = resolve(GuestFixture::base + 8, 8, R);
  CHECK(span.data == f.b.data() && span.size == 8);
  span = resolve(GuestFixture::base + 8, 3, W);
  CHECK(span.data == f.b.data() && span.size == 3);

  // Holes, adjacent permission changes, execute-only and null-host mappings.
  CHECK(resolve(GuestFixture::base - 1, 1, R).size == 0);
  CHECK(resolve(GuestFixture::base + 16, 1, R).size == 0);
  CHECK(resolve(GuestFixture::base + 31, 1, W).size == 0);
  span = resolve(GuestFixture::base + 32, 2, R);
  CHECK(span.data == f.c.data() && span.size == 2);
  CHECK(resolve(GuestFixture::base + 32, 2, W).size == 0);
  span = resolve(GuestFixture::base + 39, 2, R);
  CHECK(span.data == f.c.data() + 7 && span.size == 1);
  CHECK(resolve(GuestFixture::base + 40, 1, R).size == 0);
  CHECK(resolve(GuestFixture::base + 40, 1, W).size == 0);
  span = resolve(GuestFixture::base + 48, 2, W);
  CHECK(span.data == f.e.data() && span.size == 2);
  CHECK(resolve(GuestFixture::base + 48, 2, R).size == 0);
  CHECK(resolve(GuestFixture::base + 64, 1, R).size == 0);
  CHECK(resolve(GuestFixture::base + 64, 1, W).size == 0);

  // Top-of-address-space clipping and overflow boundaries.
  span = resolve(kTop - 8, 9, R);
  CHECK(span.data == f.top.data() && span.size == 8);
  span = resolve(kTop - 4, 8, R);
  CHECK(span.data == f.top.data() + 4 && span.size == 4);
  span = resolve(kTop - 4, 4, W);
  CHECK(span.data == f.top.data() + 4 && span.size == 4);
  span = resolve(kTop - 3, 8, R);
  CHECK(span.data == f.top.data() + 5 && span.size == 3);
  CHECK(resolve(kTop, 1, R).data == nullptr);
  CHECK(resolve(kTop, 1, W).size == 0);

  // checked_guest_span validation and one-contiguous-range clipping.
  auto checked = [&](uint64_t addr, size_t limit, P access) {
    return a::checked_guest_span(view, addr, limit, access);
  };
  span = checked(GuestFixture::base, 8, R);
  CHECK(span.data == f.a.data() && span.size == 8);
  span = checked(GuestFixture::base + 4, 8, W);
  CHECK(span.data == f.a.data() + 4 && span.size == 4);
  CHECK(checked(GuestFixture::base + 16, 1, R).size == 0);
  CHECK(checked(GuestFixture::base + 32, 1, W).size == 0);
  span = checked(GuestFixture::base + 32, 1, R);
  CHECK(span.data == f.c.data() && span.size == 1);
  CHECK(checked(GuestFixture::base, 0, R).size == 0);
  for (P bad : kInvalidMasks) {
    CHECK(checked(GuestFixture::base, 4, bad).size == 0);
    CHECK(checked(GuestFixture::base, 0, bad).size == 0);
  }
  CHECK(checked(kTop, 1, R).size == 0);
  CHECK(checked(kTop, 0, R).size == 0);
  span = checked(kTop - 4, 8, R);
  CHECK(span.data == f.top.data() + 4 && span.size == 4);
  span = checked(kTop - 3, 8, R);
  CHECK(span.data == f.top.data() + 5 && span.size == 3);
  span = checked(kTop - 4, 4, W);
  CHECK(span.data == f.top.data() + 4 && span.size == 4);
}

void test_real_guest_copy_range() {
  GuestFixture f;
  const auto view = u2::guest_memory_view(f.guest);
  a::GuestCopyRange range;

  // Read across adjacent, separately backed mappings.
  std::array<uint8_t, 12> out{};
  CHECK(range.prepare(view, GuestFixture::base + 4, out.size(), R));
  CHECK(range.copy_in(out.data(), out.size()));
  CHECK((out == std::array<uint8_t, 12>{5, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18}));

  std::array<uint8_t, 9> nine{};
  CHECK(range.prepare(view, GuestFixture::base, nine.size(), R));
  CHECK(range.copy_in(nine.data(), nine.size()));
  CHECK((nine == std::array<uint8_t, 9>{1, 2, 3, 4, 5, 6, 7, 8, 11}));

  // A range spanning a hole fails and invalidates the previous valid plan.
  const auto out_before = out;
  CHECK(!range.prepare(view, GuestFixture::base + 4, 13, R));
  CHECK(!range.copy_in(out.data(), 4));
  CHECK(out == out_before);

  // Zero length is valid at any address, including holes and UINT64_MAX, and
  // does not invoke the provider.
  CHECK(range.prepare(view, GuestFixture::base + 16, 0, R));
  CHECK(range.copy_in(nullptr, 0));
  CHECK(!range.copy_out(nullptr, 0));
  CHECK(range.prepare(view, kTop, 0, W));
  CHECK(range.copy_out(nullptr, 0));
  CHECK(!range.copy_in(nullptr, 0));
  for (P bad : kInvalidMasks) {
    CHECK(!range.prepare(view, GuestFixture::base, 0, bad));
    CHECK(!range.copy_in(nullptr, 0));
    CHECK(!range.copy_out(nullptr, 0));
  }

  // Write across two mappings; failure paths leave guest bytes untouched.
  std::array<uint8_t, 12> values{101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112};
  CHECK(range.prepare(view, GuestFixture::base + 4, values.size(), W));
  CHECK(range.copy_out(values.data(), values.size()));
  CHECK((f.a == std::array<uint8_t, 8>{1, 2, 3, 4, 101, 102, 103, 104}));
  CHECK((f.b == std::array<uint8_t, 8>{105, 106, 107, 108, 109, 110, 111, 112}));

  const auto a_before = f.a;
  const auto b_before = f.b;
  std::array<uint8_t, 16> sentinel{};
  sentinel.fill(0xcc);
  const auto sentinel_before = sentinel;
  CHECK(!range.copy_in(sentinel.data(), values.size()));
  CHECK(sentinel == sentinel_before);
  CHECK(!range.copy_out(nullptr, 1));
  CHECK(!range.copy_out(values.data(), values.size() + 1));
  CHECK(f.a == a_before && f.b == b_before);

  // A failed prepare re-protection clears the previously valid write plan.
  CHECK(!range.prepare(view, GuestFixture::base + 32, 1, W));
  CHECK(!range.copy_out(values.data(), 1));
  CHECK(f.a == a_before && f.b == b_before);
  CHECK(!range.prepare(view, GuestFixture::base + 40, 1, R));
  CHECK(!range.prepare(view, GuestFixture::base + 40, 1, W));
  CHECK(!range.prepare(view, GuestFixture::base + 64, 1, R));
  CHECK(!range.prepare(view, GuestFixture::base + 64, 1, W));
  CHECK(!range.prepare(view, GuestFixture::base + 32, 4, W));
  CHECK((f.c == std::array<uint8_t, 8>{21, 22, 23, 24, 25, 26, 27, 28}));

  // Write-only mappings work for copy_out only.
  std::array<uint8_t, 4> e_values{201, 202, 203, 204};
  CHECK(!range.prepare(view, GuestFixture::base + 48, e_values.size(), R));
  CHECK(range.prepare(view, GuestFixture::base + 48, e_values.size(), W));
  CHECK(!range.copy_in(sentinel.data(), e_values.size()));
  CHECK(range.copy_out(e_values.data(), e_values.size()));
  CHECK((f.e == std::array<uint8_t, 8>{201, 202, 203, 204, 45, 46, 47, 48}));

  // Top-of-space exact boundary and overflow refusal.
  std::array<uint8_t, 8> top_out{};
  CHECK(range.prepare(view, kTop - 8, top_out.size(), R));
  CHECK(range.copy_in(top_out.data(), top_out.size()));
  CHECK((top_out == std::array<uint8_t, 8>{71, 72, 73, 74, 75, 76, 77, 78}));
  CHECK(!range.prepare(view, kTop - 8, 9, R));
  CHECK(!range.copy_in(top_out.data(), top_out.size()));
  CHECK(!range.prepare(view, kTop, 1, R));
  CHECK(range.prepare(view, kTop, 0, R));
  CHECK(range.copy_in(nullptr, 0));

  std::array<uint8_t, 4> top_values{81, 82, 83, 84};
  CHECK(range.prepare(view, kTop - 4, top_values.size(), W));
  CHECK(range.copy_out(top_values.data(), top_values.size()));
  CHECK((f.top == std::array<uint8_t, 8>{71, 72, 73, 74, 81, 82, 83, 84}));
  CHECK(!range.prepare(view, kTop - 4, 5, W));
  CHECK(!range.copy_out(top_values.data(), top_values.size()));
  CHECK((f.top == std::array<uint8_t, 8>{71, 72, 73, 74, 81, 82, 83, 84}));

  // Exact end-of-mapping and hole boundaries.
  std::array<uint8_t, 8> b_read{};
  CHECK(range.prepare(view, GuestFixture::base + 8, b_read.size(), R));
  CHECK(range.copy_in(b_read.data(), b_read.size()));
  CHECK(b_read == f.b);
  CHECK(!range.prepare(view, GuestFixture::base + 8, b_read.size() + 1, R));

  for (P bad : kInvalidMasks) CHECK(!range.prepare(view, GuestFixture::base, 4, bad));
  CHECK(!range.copy_in(nullptr, 0));
  CHECK(!range.copy_out(nullptr, 0));
}

struct SyntheticRegion {
  uint64_t begin;
  uint8_t* data;
  size_t size;
  P protection;
};

struct SyntheticMemory {
  std::array<uint8_t, 4> first{1, 2, 3, 4};
  std::array<uint8_t, 8> second{5, 6, 7, 8, 9, 10, 11, 12};
  std::array<uint8_t, 4> read_only{31, 32, 33, 34};
  std::array<uint8_t, 4> write_only{41, 42, 43, 44};
  std::array<uint8_t, 2> last{51, 52};
  std::array<uint8_t, 4> execute_only{61, 62, 63, 64};
  std::array<uint8_t, 8> top{71, 72, 73, 74, 75, 76, 77, 78};

  // first and second are adjacent; read_only and write_only are adjacent;
  // holes separate the later mappings.
  std::array<SyntheticRegion, 7> regions{{
      {0x1000, first.data(), first.size(), RW},
      {0x1004, second.data(), second.size(), RW},
      {0x100c, read_only.data(), read_only.size(), R},
      {0x1010, write_only.data(), write_only.size(), W},
      {0x1100, last.data(), last.size(), R},
      {0x1200, execute_only.data(), execute_only.size(), X},
      {kTop - 8, top.data(), top.size(), RW},
  }};

  mutable uint64_t calls = 0;
  mutable uint64_t last_addr = 0;
  mutable size_t last_limit = 0;
  mutable P last_access = None;
  mutable unsigned mode = 0;  // 0 normal, 1 overlong, 2 null data, 3 zero size

  static a::GuestSpan resolve(const void* context, uint64_t addr, size_t limit, P access) {
    const auto& self = *static_cast<const SyntheticMemory*>(context);
    ++self.calls;
    self.last_addr = addr;
    self.last_limit = limit;
    self.last_access = access;
    if (self.mode == 1) {
      const size_t inflated =
          limit == std::numeric_limits<size_t>::max() ? limit : limit + 1;
      return {self.regions[0].data, inflated};
    }
    if (self.mode == 2) return {nullptr, limit ? limit : size_t{1}};
    if (self.mode == 3) return {self.regions[0].data, 0};
    for (const auto& region : self.regions) {
      if (addr < region.begin || addr - region.begin >= region.size) continue;
      if (!a::has_protection(region.protection, access) || !limit) return {};
      const size_t offset = static_cast<size_t>(addr - region.begin);
      return {region.data + offset, std::min(limit, region.size - offset)};
    }
    return {};
  }

  a::GuestMemoryView view() const { return {this, resolve}; }
};

void test_synthetic_span_validation() {
  SyntheticMemory mem;
  const auto view = mem.view();

  CHECK(a::checked_guest_span({}, 0x1000, 1, R).size == 0);
  CHECK(a::checked_guest_span({&mem, nullptr}, 0x1000, 1, R).size == 0);
  CHECK(mem.calls == 0);

  auto span = a::checked_guest_span(view, 0x1000, 0, R);
  CHECK(span.data == nullptr && span.size == 0 && mem.calls == 0);
  span = a::checked_guest_span(view, kTop, 1, R);
  CHECK(span.data == nullptr && span.size == 0 && mem.calls == 0);
  span = a::checked_guest_span(view, kTop, std::numeric_limits<size_t>::max(), W);
  CHECK(span.data == nullptr && span.size == 0 && mem.calls == 0);
  for (P bad : kInvalidMasks) {
    span = a::checked_guest_span(view, 0x1000, 1, bad);
    CHECK(span.data == nullptr && span.size == 0 && mem.calls == 0);
    span = a::checked_guest_span(view, 0x1000, 0, bad);
    CHECK(span.data == nullptr && span.size == 0 && mem.calls == 0);
  }

  span = a::checked_guest_span(view, 0x1002, 8, R);
  CHECK(span.data == mem.first.data() + 2 && span.size == 2);
  CHECK(mem.calls == 1 && mem.last_addr == 0x1002 && mem.last_limit == 8 &&
        mem.last_access == R);

  span = a::checked_guest_span(view, 0x1002, 1, W);
  CHECK(span.data == mem.first.data() + 2 && span.size == 1);
  CHECK(mem.calls == 2 && mem.last_addr == 0x1002 && mem.last_limit == 1 &&
        mem.last_access == W);

  span = a::checked_guest_span(view, 0x100b, 4, R);
  CHECK(span.data == mem.second.data() + 7 && span.size == 1);
  CHECK(mem.last_addr == 0x100b && mem.last_limit == 4);

  // checked_guest_span clamps the provider limit at UINT64_MAX - addr.
  span = a::checked_guest_span(view, kTop - 3, 9, R);
  CHECK(span.data == mem.top.data() + 5 && span.size == 3);
  CHECK(mem.last_addr == kTop - 3 && mem.last_limit == 3 && mem.last_access == R);
  auto before = mem.calls;
  span = a::checked_guest_span(view, kTop, 1, R);
  CHECK(span.data == nullptr && span.size == 0 && mem.calls == before);

  span = a::checked_guest_span(view, kTop - 4, std::numeric_limits<size_t>::max(), W);
  CHECK(span.data == mem.top.data() + 4 && span.size == 4);
  CHECK(mem.last_addr == kTop - 4 && mem.last_limit == 4 && mem.last_access == W);

  // Malformed provider results are rejected even when a span would otherwise
  // look usable.
  before = mem.calls;
  mem.mode = 1;
  span = a::checked_guest_span(view, 0x1000, 2, R);
  CHECK(span.data == nullptr && span.size == 0 && mem.calls == before + 1);
  before = mem.calls;
  mem.mode = 2;
  span = a::checked_guest_span(view, 0x1000, 2, R);
  CHECK(span.data == nullptr && span.size == 0 && mem.calls == before + 1);
  before = mem.calls;
  mem.mode = 3;
  span = a::checked_guest_span(view, 0x1000, 2, R);
  CHECK(span.data == nullptr && span.size == 0 && mem.calls == before + 1);
  mem.mode = 0;

  span = a::checked_guest_span(view, 0x1000, 100, R);
  CHECK(span.data == mem.first.data() && span.size == 4);
  CHECK(a::checked_guest_span(view, 0x100c, 10, W).size == 0);
  CHECK(a::checked_guest_span(view, 0x1010, 10, R).size == 0);
  CHECK(a::checked_guest_span(view, 0x1200, 10, R).size == 0);
  CHECK(a::checked_guest_span(view, 0x1200, 10, W).size == 0);
}

void test_synthetic_copy_range() {
  SyntheticMemory mem;
  const auto view = mem.view();
  a::GuestCopyRange range;

  // Zero-length prepare never resolves and sets direction afterward.
  CHECK(range.prepare(view, kTop, 0, R));
  CHECK(mem.calls == 0);
  CHECK(range.copy_in(nullptr, 0));
  CHECK(!range.copy_out(nullptr, 0));
  CHECK(range.prepare(view, 0x1014, 0, W));
  CHECK(mem.calls == 0);
  CHECK(!range.copy_in(nullptr, 0));
  CHECK(range.copy_out(nullptr, 0));
  for (P bad : kInvalidMasks) {
    CHECK(!range.prepare(view, 0x1000, 0, bad));
    CHECK(!range.copy_in(nullptr, 0));
    CHECK(!range.copy_out(nullptr, 0));
  }
  for (P bad : kInvalidMasks) CHECK(!range.prepare(view, 0x1000, 1, bad));
  CHECK(mem.calls == 0);

  // Overflow in address+size fails before any provider call.
  CHECK(!range.prepare(view, kTop - 3, 4, R));
  CHECK(!range.prepare(view, kTop, 1, W));
  CHECK(mem.calls == 0);
  CHECK(range.prepare(view, kTop - 3, 3, R));
  CHECK(mem.calls == 1 && mem.last_addr == kTop - 3 && mem.last_limit == 3);
  std::array<uint8_t, 3> top3{};
  CHECK(range.copy_in(top3.data(), top3.size()));
  CHECK((top3 == std::array<uint8_t, 3>{76, 77, 78}));

  // Read across two adjacent, non-identity mappings.
  std::array<uint8_t, 8> out{};
  auto before = mem.calls;
  CHECK(range.prepare(view, 0x1002, out.size(), R));
  CHECK(mem.calls == before + 2);
  CHECK(range.copy_in(out.data(), out.size()));
  CHECK((out == std::array<uint8_t, 8>{3, 4, 5, 6, 7, 8, 9, 10}));

  std::array<uint8_t, 8> dst{};
  dst.fill(0xee);
  CHECK(range.copy_in(dst.data(), 3));
  CHECK((dst == std::array<uint8_t, 8>{3, 4, 5, 0xee, 0xee, 0xee, 0xee, 0xee}));

  std::array<uint8_t, 16> wide{};
  wide.fill(0xdd);
  const auto dst_before = dst;
  CHECK(!range.copy_in(dst.data(), out.size() + 1));
  CHECK(dst == dst_before);
  CHECK(!range.copy_in(nullptr, 1));
  CHECK(dst == dst_before);

  const auto first_before = mem.first;
  const auto second_before = mem.second;
  CHECK(!range.copy_out(wide.data(), out.size()));
  CHECK(mem.first == first_before && mem.second == second_before);

  // Read across RW and read-only mappings.
  std::array<uint8_t, 14> cross{};
  CHECK(range.prepare(view, 0x1002, cross.size(), R));
  CHECK(range.copy_in(cross.data(), cross.size()));
  CHECK((cross == std::array<uint8_t, 14>{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 31, 32, 33, 34}));

  // One byte into write-only is not readable and invalidates the prior plan.
  std::array<uint8_t, 15> dst15{};
  dst15.fill(0xaa);
  const auto dst15_before = dst15;
  CHECK(!range.prepare(view, 0x1002, 15, R));
  CHECK(!range.copy_in(dst15.data(), 14));
  CHECK(dst15 == dst15_before);

  // Write across first+second only.
  std::array<uint8_t, 10> values{101, 102, 103, 104, 105, 106, 107, 108, 109, 110};
  CHECK(range.prepare(view, 0x1002, values.size(), W));
  CHECK(range.copy_out(values.data(), values.size()));
  CHECK((mem.first == std::array<uint8_t, 4>{1, 2, 101, 102}));
  CHECK((mem.second == std::array<uint8_t, 8>{103, 104, 105, 106, 107, 108, 109, 110}));

  // Copy-out failures leave destination bytes untouched.
  const auto first_saved = mem.first;
  const auto second_saved = mem.second;
  const auto read_only_saved = mem.read_only;
  std::array<uint8_t, 16> copy_source{};
  copy_source.fill(0x77);
  CHECK(!range.copy_out(nullptr, 1));
  CHECK(!range.copy_out(copy_source.data(), values.size() + 1));
  CHECK(!range.copy_in(wide.data(), values.size()));
  CHECK(mem.first == first_saved && mem.second == second_saved &&
        mem.read_only == read_only_saved);

  // Short write covers a prefix spanning the mapping boundary.
  std::array<uint8_t, 3> prefix{201, 202, 203};
  CHECK(range.copy_out(prefix.data(), prefix.size()));
  CHECK((mem.first == std::array<uint8_t, 4>{1, 2, 201, 202}));
  CHECK((mem.second == std::array<uint8_t, 8>{203, 104, 105, 106, 107, 108, 109, 110}));

  // Write crossing into read-only fails and invalidates the plan.
  std::array<uint8_t, 11> wide_source{};
  wide_source.fill(0xbb);
  const auto first_after = mem.first;
  const auto second_after = mem.second;
  const auto read_only_after = mem.read_only;
  CHECK(!range.prepare(view, 0x1002, 11, W));
  CHECK(!range.copy_out(wide_source.data(), 10));
  CHECK(mem.first == first_after && mem.second == second_after &&
        mem.read_only == read_only_after);

  // Adjacent permission boundary: read crosses, write does not.
  std::array<uint8_t, 2> boundary{};
  CHECK(range.prepare(view, 0x100b, boundary.size(), R));
  CHECK(range.copy_in(boundary.data(), boundary.size()));
  CHECK((boundary == std::array<uint8_t, 2>{110, 31}));
  CHECK(!range.prepare(view, 0x100b, boundary.size(), W));
  CHECK(mem.first == first_after && mem.second == second_after &&
        mem.read_only == read_only_after);

  // Write-only exact boundary works for write only; the following hole fails.
  std::array<uint8_t, 1> write_last{99};
  CHECK(range.prepare(view, 0x1013, 1, W));
  CHECK(range.copy_out(write_last.data(), 1));
  CHECK((mem.write_only == std::array<uint8_t, 4>{41, 42, 43, 99}));
  CHECK(!range.prepare(view, 0x1014, 1, R));
  CHECK(!range.prepare(view, 0x1014, 1, W));
  CHECK(range.prepare(view, 0x1014, 0, R));
  CHECK(range.copy_in(nullptr, 0));
  CHECK(!range.copy_in(nullptr, 1));

  // Execute-only mappings reject both data directions.
  CHECK(!range.prepare(view, 0x1200, 1, R));
  CHECK(!range.prepare(view, 0x1200, 1, W));

  // Zero-length prepare replaces any old plan; failed prepare clears it.
  CHECK(range.prepare(view, 0x1000, 4, W));
  CHECK(range.prepare(view, 0x1000, 0, R));
  CHECK(range.copy_in(nullptr, 0));
  CHECK(!range.copy_out(nullptr, 0));
  CHECK(!range.copy_out(wide_source.data(), 1));
  CHECK(range.prepare(view, 0x1000, 4, R));
  CHECK(!range.prepare(view, 0x1000, 4, X));
  CHECK(!range.copy_in(nullptr, 0));
  CHECK(!range.copy_out(nullptr, 0));

  // Malformed provider spans reject prepare and invalidate an older plan.
  CHECK(range.prepare(view, 0x1000, 4, R));
  mem.mode = 1;
  CHECK(!range.prepare(view, 0x1000, 4, R));
  mem.mode = 0;
  CHECK(!range.copy_in(nullptr, 0));
  CHECK(range.prepare(view, 0x1000, 4, R));
  mem.mode = 2;
  CHECK(!range.prepare(view, 0x1000, 4, R));
  mem.mode = 0;
  CHECK(!range.copy_in(nullptr, 0));
  CHECK(range.prepare(view, 0x1000, 4, R));
  mem.mode = 3;
  CHECK(!range.prepare(view, 0x1000, 4, R));
  mem.mode = 0;
  CHECK(!range.copy_in(nullptr, 0));

  // Top-of-space write boundary and overflow.
  std::array<uint8_t, 4> top_values{81, 82, 83, 84};
  CHECK(range.prepare(view, kTop - 4, top_values.size(), W));
  CHECK(range.copy_out(top_values.data(), top_values.size()));
  CHECK((mem.top == std::array<uint8_t, 8>{71, 72, 73, 74, 81, 82, 83, 84}));
  CHECK(!range.prepare(view, kTop - 4, 5, W));
  CHECK(!range.copy_out(top_values.data(), top_values.size()));
  CHECK((mem.top == std::array<uint8_t, 8>{71, 72, 73, 74, 81, 82, 83, 84}));
}

void test_span_guest_copy() {
  SyntheticMemory mem;
  a::SpanGuestCopy backend(mem.view());
  const auto copy = a::bind_guest_copy_operations(backend);
  a::VmError error{};

  std::array<uint8_t, 14> dst{};
  dst.fill(0xee);
  CHECK(copy.copy_in(dst.data(), 0x1002, 8, error) == S::ok);
  CHECK(error.status == S::ok && error.failing_start == 0 && error.failing_size == 0);
  CHECK((dst == std::array<uint8_t, 14>{3, 4, 5, 6, 7, 8, 9, 10, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee}));

  std::array<uint8_t, 10> values{101, 102, 103, 104, 105, 106, 107, 108, 109, 110};
  CHECK(copy.copy_out(0x1002, values.data(), values.size(), error) == S::ok);
  CHECK(error.status == S::ok && error.failing_start == 0 && error.failing_size == 0);
  CHECK((mem.first == std::array<uint8_t, 4>{1, 2, 101, 102}));
  CHECK((mem.second == std::array<uint8_t, 8>{103, 104, 105, 106, 107, 108, 109, 110}));

  // A cross-range copy-out fault reports unmapped and touches no bytes.
  const auto first_before = mem.first;
  const auto second_before = mem.second;
  const auto read_only_before = mem.read_only;
  std::array<uint8_t, 11> wide{};
  wide.fill(0xdd);
  CHECK(copy.copy_out(0x1002, wide.data(), wide.size(), error) == S::unmapped);
  CHECK(error.status == S::unmapped && error.failing_start == 0x1002 &&
        error.failing_size == 11);
  CHECK(mem.first == first_before && mem.second == second_before &&
        mem.read_only == read_only_before);

  std::array<uint8_t, 15> wide_in{};
  wide_in.fill(0xdd);
  const auto dst_before = dst;
  CHECK(copy.copy_in(dst.data(), 0x1002, wide_in.size(), error) == S::unmapped);
  CHECK(error.status == S::unmapped && error.failing_start == 0x1002 &&
        error.failing_size == 15);
  CHECK(dst == dst_before);

  std::array<uint8_t, 2> pair{91, 92};
  CHECK(copy.copy_out(0x100c, pair.data(), 1, error) == S::unmapped);
  CHECK(copy.copy_in(pair.data(), 0x1010, 1, error) == S::unmapped);
  CHECK(copy.copy_out(0x1200, pair.data(), 1, error) == S::unmapped);
  CHECK(copy.copy_in(pair.data(), 0x1200, 1, error) == S::unmapped);

  std::array<uint8_t, 1> one{};
  CHECK(copy.copy_in(one.data(), 0x100c, 1, error) == S::ok && one[0] == 31);
  CHECK(copy.copy_out(0x1010, pair.data(), 1, error) == S::ok && mem.write_only[0] == 91);

  // Null pointers fail with invalid_argument and leave bytes untouched.
  const auto first_before_null = mem.first;
  CHECK(copy.copy_out(0x1000, nullptr, 1, error) == S::invalid_argument);
  CHECK(error.status == S::invalid_argument && error.failing_start == 0x1000 &&
        error.failing_size == 1);
  CHECK(mem.first == first_before_null);

  const auto dst_before_null = dst;
  CHECK(copy.copy_in(nullptr, 0x1000, 1, error) == S::invalid_argument);
  CHECK(error.status == S::invalid_argument && error.failing_start == 0x1000 &&
        error.failing_size == 1);
  CHECK(dst == dst_before_null);

  // Zero-length copies with null pointers are valid at any address.
  CHECK(copy.copy_out(kTop, nullptr, 0, error) == S::ok);
  CHECK(error.status == S::ok && error.failing_start == 0 && error.failing_size == 0);
  CHECK(copy.copy_in(nullptr, kTop, 0, error) == S::ok);
  CHECK(error.status == S::ok && error.failing_start == 0 && error.failing_size == 0);
  CHECK(copy.copy_out(0x1000, nullptr, 0, error) == S::ok);
  CHECK(copy.copy_in(nullptr, 0x1000, 0, error) == S::ok);

  // Overflow classification and error payload.
  CHECK(copy.copy_out(kTop, pair.data(), 1, error) == S::overflow);
  CHECK(error.status == S::overflow && error.failing_start == kTop &&
        error.failing_size == 1);
  CHECK(copy.copy_in(dst.data(), kTop, 1, error) == S::overflow);
  CHECK(error.status == S::overflow && error.failing_start == kTop &&
        error.failing_size == 1);
  CHECK(copy.copy_out(kTop - 3, pair.data(), 4, error) == S::overflow);
  CHECK(error.status == S::overflow && error.failing_start == kTop - 3 &&
        error.failing_size == 4);

  std::array<uint8_t, 4> top4{};
  CHECK(copy.copy_in(top4.data(), kTop - 4, top4.size(), error) == S::ok);
  CHECK((top4 == std::array<uint8_t, 4>{75, 76, 77, 78}));

  const a::GuestCopyOperations empty{};
  CHECK(empty.copy_in(dst.data(), 0x1000, 1, error) == S::invalid_argument);
  CHECK(error.status == S::invalid_argument && error.failing_start == 0x1000 &&
        error.failing_size == 1);
  CHECK(empty.copy_out(0x1000, pair.data(), 1, error) == S::invalid_argument);
  CHECK(error.status == S::invalid_argument && error.failing_start == 0x1000 &&
        error.failing_size == 1);

  const a::SpanGuestCopy no_view{a::GuestMemoryView{}};
  CHECK(no_view.copy_in(nullptr, kTop, 0, error) == S::ok);
  CHECK(no_view.copy_out(kTop, nullptr, 0, error) == S::ok);
  CHECK(no_view.copy_in(dst.data(), 0x1000, 1, error) == S::unmapped);
  CHECK(error.status == S::unmapped && error.failing_start == 0x1000 &&
        error.failing_size == 1);
  CHECK(no_view.copy_out(0x1000, pair.data(), 1, error) == S::unmapped);
  CHECK(error.status == S::unmapped && error.failing_start == 0x1000 &&
        error.failing_size == 1);
}

void test_strings() {
  SyntheticMemory mem;
  const auto view = mem.view();

  std::string out = "stale";
  const auto calls = mem.calls;
  CHECK(a::copy_guest_string(view, 0x1001, 0, out) == a::GuestStringStatus::too_long);
  CHECK(out.empty() && mem.calls == calls);

  mem.first = {'a', 'b', 'c', 0};
  out = "stale";
  CHECK(a::copy_guest_string(view, 0x1000, 100, out) == a::GuestStringStatus::ok);
  CHECK(out == "abc" && mem.calls == calls + 1);  // stops at the NUL, no extra span

  out = "stale";
  const auto exact_calls = mem.calls;
  CHECK(a::copy_guest_string(view, 0x1001, 3, out) == a::GuestStringStatus::ok);
  CHECK(out == "bc" && mem.calls == exact_calls + 1);

  out = "stale";
  CHECK(a::copy_guest_string(view, 0x1001, 2, out) == a::GuestStringStatus::too_long);
  CHECK(out.empty());

  mem.first[0] = 0;
  out = "stale";
  CHECK(a::copy_guest_string(view, 0x1000, 100, out) == a::GuestStringStatus::ok);
  CHECK(out.empty());

  // NUL exactly at the end of the allowed range across an adjacent span.
  mem.first = {'x', 'y', 'z', 'w'};
  mem.second = {'p', 'q', 0, 'r', 's', 't', 'u', 'v'};
  out = "stale";
  CHECK(a::copy_guest_string(view, 0x1002, 5, out) == a::GuestStringStatus::ok);
  CHECK(out == "zwpq");
  out = "stale";
  CHECK(a::copy_guest_string(view, 0x1002, 4, out) == a::GuestStringStatus::too_long);
  CHECK(out.empty());

  // A fault after a readable prefix discards the partial snapshot.
  mem.first = {'1', '2', '3', '4'};
  mem.second = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'};
  mem.read_only = {'i', 'j', 'k', 'l'};
  out = "stale";
  CHECK(a::copy_guest_string(view, 0x1002, 100, out) == a::GuestStringStatus::fault);
  CHECK(out.empty());

  out = "stale";
  CHECK(a::copy_guest_string({}, 0x1000, 4, out) == a::GuestStringStatus::fault);
  CHECK(out.empty());

  out = "stale";
  const auto max_calls = mem.calls;
  CHECK(a::copy_guest_string(view, kTop, 8, out) == a::GuestStringStatus::fault);
  CHECK(out.empty() && mem.calls == max_calls);

  // Two readable bytes at the top, then a wrapped next address faults.
  out = "stale";
  const auto wrap_calls = mem.calls;
  CHECK(a::copy_guest_string(view, kTop - 2, 10, out) == a::GuestStringStatus::fault);
  CHECK(out.empty() && mem.calls == wrap_calls + 1);

  out = "stale";
  const auto zero_calls = mem.calls;
  CHECK(a::copy_guest_string(view, kTop, 0, out) == a::GuestStringStatus::too_long);
  CHECK(out.empty() && mem.calls == zero_calls);
}

}  // namespace

int main() {
  test_mapping_changes();
  test_real_guest_translate_and_view();
  test_real_guest_copy_range();
  test_synthetic_span_validation();
  test_synthetic_copy_range();
  test_span_guest_copy();
  test_strings();
  std::printf("PASS: guest memory view and copy-range bounds regressions (%u checks)\n", checks);
  return 0;
}
