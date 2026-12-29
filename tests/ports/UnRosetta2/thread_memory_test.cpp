// SPDX-License-Identifier: GPL-3.0-or-later
// Per-byte reference model for the ARM thread adapter. No backend or firmware.
#include "arch/arm64/threads/thread_guest_access.h"

#include <algorithm>
#include <array>
#include <cstdio>

namespace cider::unrosetta2 {
Guest::~Guest() = default;
uint8_t* Guest::translate(uint64_t addr, uint64_t size, uint32_t rights) const {
  for (const auto& m : mappings)
    if (m.begin <= addr && addr < m.end && size <= m.end - addr &&
        (m.protection & rights) == rights && m.host) return m.host + (addr - m.begin);
  return nullptr;
}
}  // namespace cider::unrosetta2

using namespace cider::unrosetta2;
namespace mem = cider::unrosetta2::thread::memory;
constexpr uint64_t base = 0x1000;
#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; } } while (false)

int main() {
  // A split execute-only instruction, two unrelated RW backings, then RO
  // followed by a hole and WO. Real VM mappings are normally much larger.
  std::array<unsigned, 32> rights{};
  std::array<uint8_t, 32> backing{};
  Guest guest;
  auto add = [&](unsigned low, unsigned high, unsigned mode, unsigned offset) {
    guest.mappings.push_back({base + low, base + high, mode, mode, backing.data() + offset});
    std::fill(rights.begin() + low, rights.begin() + high, mode);
  };
  add(0, 2, Execute, 16);
  add(2, 4, Execute, 4);
  add(4, 8, Read | Write, 0);
  add(8, 13, Read | Write, 24);
  add(13, 16, Read, 10);
  add(18, 24, Write, 18);
  CHECK(mem::instruction(guest, base) && !mem::instruction(guest, base + 1) &&
        !mem::instruction(guest, base + 4) && !mem::instruction(guest, UINT64_MAX - 3));
  for (unsigned start = 0; start < rights.size(); ++start) {
    for (unsigned n = 0; n <= rights.size() - start; ++n) {
      const auto allowed = [&](unsigned mode) {
        for (unsigned i = start; i < start + n; ++i)
          if ((rights[i] & mode) != mode) return false;
        return true;
      };
      for (unsigned mode : {unsigned(Read), unsigned(Write), unsigned(Read | Write)})
        CHECK(mem::accessible(guest, base + start, n, mode) == allowed(mode));
      for (unsigned j = 0; j < backing.size(); ++j) backing[j] = static_cast<uint8_t>(j + 1);
      const auto before = backing;
      std::array<uint8_t,32> expected = backing, dst{}, src{};
      for (unsigned i = 0; i < n; ++i) src[i] = static_cast<uint8_t>(0xf0 - i);
      const int read_err = mem::read(guest, base + start, dst.data(), n);
      CHECK(read_err == (allowed(Read) ? 0 : idroid::darwin::EFAULT_));
      if (read_err) CHECK((dst == std::array<uint8_t,32>{}));
      else for (unsigned i = 0; i < n; ++i) CHECK(dst[i] == *guest.translate(base + start + i, 1, Read));
      if (allowed(Write)) for (unsigned i = 0; i < n; ++i)
        expected[guest.translate(base + start + i, 1, Write) - backing.data()] = src[i];
      const int write_err = mem::write(guest, base + start, src.data(), n);
      CHECK(write_err == (allowed(Write) ? 0 : idroid::darwin::EFAULT_));
      CHECK(backing == (write_err ? before : expected));
    }
  }
  cider::api::GuestCopyRange out;
  CHECK(!mem::prepare(out, guest, base + 5, 4, mem::Mode::write));
  CHECK(mem::prepare(out, guest, 0, 4, mem::Mode::write) == idroid::darwin::EFAULT_);
  uint32_t value = 0;
  CHECK(!out.copy_out(&value, sizeof(value)) && !mem::accessible(guest, UINT64_MAX - 1, 4, Read));
  CHECK(!mem::read(guest, 0, nullptr, 0) && !mem::write(guest, 0, nullptr, 0));
  CHECK(mem::read(guest, base + 4, nullptr, 4) == idroid::darwin::EFAULT_);
  CHECK(mem::write(guest, base + 4, nullptr, 4) == idroid::darwin::EFAULT_);

  // A warmed wait word must follow current permissions and backing. Across
  // a guest page boundary, a denied suffix cannot publish even the prefix.
  constexpr uint64_t edge = 2 * kPageSize;
  std::array<uint8_t, 4> left{1, 2, 3, 4}, right{5, 6, 7, 8};
  guest.mappings = {{edge - 4, edge, Read | Write, Read | Write, left.data()},
                    {edge, edge + 4, Read, Read | Write, right.data()}};
  std::array<uint8_t, 8> word{};
  CHECK(!mem::read(guest, edge - 4, word.data(), word.size()));
  CHECK((word == std::array<uint8_t, 8>{1, 2, 3, 4, 5, 6, 7, 8}));
  word.fill(9);
  CHECK(mem::write(guest, edge - 4, word.data(), word.size()) == idroid::darwin::EFAULT_);
  CHECK((left == std::array<uint8_t, 4>{1, 2, 3, 4}));
  CHECK(!mem::read(guest, edge, word.data(), 4) && word[0] == 5);
  guest.mappings[1].protection = Write;
  CHECK(mem::read(guest, edge, word.data(), 4) == idroid::darwin::EFAULT_);
  CHECK(!mem::write(guest, edge - 4, word.data(), word.size()));
  CHECK(left[0] == 5 && right[0] == 9);
  guest.mappings[1].host = left.data();
  guest.mappings[1].protection = Read;
  CHECK(!mem::read(guest, edge, word.data(), 4) && word[0] == 5);
  std::puts("PASS: split X-only fetch, 560 permission/range cases, failed copies leave both sides unchanged");
}
