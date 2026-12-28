// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <array>
#include <cassert>
#include <cstring>
#include <span>

using namespace cider;
using namespace cider::unrosetta2;

namespace {
constexpr uint64_t code = 0x100000000;
constexpr uint64_t page = arch::arm64::kPageSize;
constexpr uint32_t rw = Read | Write;
constexpr uint32_t svc = 0xd4001001;

void exercise(uint64_t boundary) {
  // LDR/STR W1, X1 and Q1, then LDRH/STRH W1 at [X0], each followed by SVC.
  constexpr std::array<uint32_t, 19> ops{
      0xb9400001, svc, 0xb9000001, svc, 0xf9400001, svc, 0xf9000001, svc,
      0x3dc00001, svc, 0x3d800001, svc, 0x79400001, svc, 0x79000001, svc,
      0xb9400001, 0xb9400002, svc};  // ldr w1,[x0]; ldr w2,[x0]; svc
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {boundary - page, page, rw, {}, -1, 0, rw},
      {boundary, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  guest.sp = boundary + page - 16;
  auto engine = create_engine(guest);
  assert(engine);
  auto* left = guest.translate(boundary - 16, 16, rw);
  auto* right = guest.translate(boundary, 16, rw);
  assert(left && right);
  constexpr std::array<unsigned, 4> widths{4, 8, 16, 2};
  constexpr std::array<uint64_t, 2> pattern{0x1020304050607080, 0x90a0b0c0d0e0f001};
  for (size_t i = 0; i < widths.size(); ++i) {
    const auto width = widths[i];
    for (unsigned n = width - 1; n; --n) {
      const auto address = boundary - n;
      assert(!guest.translate(address, width, Read));
      auto run = [&](bool write, bool fault) {
        thread::CpuContext cpu{};
        cpu.pc = code + 16 * i + (write ? 8 : 0);
        cpu.sp = guest.sp;
        cpu.x[0] = address;
        if (write) {
          cpu.q[1] = pattern;
          cpu.x[1] = pattern[0];
        }
        const auto result = engine->run(guest, cpu, 32);
        assert(result.stop == (fault ? api::ExecutionStop::Fault : api::ExecutionStop::Syscall));
        if (fault) {
          assert(result.error && std::strstr(result.error, write ? "write fault" : "read fault"));
        } else if (!write) {
          if (width == 16) assert(cpu.q[1] == pattern);
          else assert(cpu.x[1] == (pattern[0] & (UINT64_MAX >> (64 - width * 8))));
        }
      };
      const auto* bytes = reinterpret_cast<const uint8_t*>(pattern.data());
      std::memcpy(left + 16 - n, bytes, n);
      std::memcpy(right, bytes + n, width - n);
      run(false, false);
      std::memset(left, 0, 16);
      std::memset(right, 0, 16);
      run(true, false);
      assert(!std::memcmp(left + 16 - n, pattern.data(), n));
      assert(!std::memcmp(right, bytes + n, width - n));
      assert(guest.protect(boundary, page, Read) == 0);
      run(false, false);
      std::memset(left, 0, 16);
      run(true, true);
      for (int j = 0; j < 16; ++j) assert(left[j] == 0);
      assert(guest.protect(boundary, page, 0) == 0);
      run(false, true);
      assert(guest.protect(boundary, page, rw) == 0);
    }
  }

  // Consecutive reads in one block may share the translation. Between
  // quanta the same guest address may lose access or point to a new page.
  auto read_pair = [&](uint64_t address, bool fault, uint32_t expected = 0) {
    thread::CpuContext cpu{};
    cpu.pc = code + sizeof(ops) - 12;
    cpu.sp = guest.sp;
    cpu.x[0] = address;
    const auto result = engine->run(guest, cpu, 32);
    if (fault) {
      assert(result.stop == api::ExecutionStop::Fault);
      assert(result.error && std::strstr(result.error, "read fault"));
    } else {
      assert(result.stop == api::ExecutionStop::Syscall);
      assert(cpu.x[1] == expected && cpu.x[2] == expected);
    }
  };
  const uint32_t marker = 0x12345678;
  std::memcpy(right, &marker, sizeof marker);
  // Exercise every 4 KiB JIT entry within this guest page, including
  // nonzero byte offsets, before taking it out of the writable table.
  for (size_t off = 0; off < page; off += 4096) {
    thread::CpuContext cpu{};
    cpu.pc = code + 8;  // str w1,[x0]
    cpu.sp = guest.sp;
    cpu.x[0] = boundary + off + 13;
    cpu.x[1] = marker + off;
    assert(engine->run(guest, cpu, 32).stop == api::ExecutionStop::Syscall);
    uint32_t stored;
    std::memcpy(&stored, right + off + 13, sizeof stored);
    assert(stored == marker + off);
    read_pair(boundary + off + 13, false, stored);
  }
  // Above-table addresses must never alias a populated lower page.
  read_pair(boundary + arch::arm64::kGuestAddressLimit, true);
  assert(guest.protect(boundary, page, Read) == 0);
  read_pair(boundary, false, marker);
  read_pair(boundary | (uint64_t{0xab} << 56), false, marker);
  // Warm the direct load path at each 4 KiB offset. The same page must
  // still reject all store widths, including a store within a cached block.
  for (size_t off = 0; off < page; off += 4096) {
    read_pair(boundary + off + 13, false, marker + off);
    for (size_t i = 0; i < widths.size(); ++i) {
      const auto address = boundary + off + 16;
      std::array<uint8_t, 16> before{};
      const auto* bytes = guest.translate(address, before.size(), Read);
      assert(bytes);
      std::memcpy(before.data(), bytes, before.size());
      thread::CpuContext cpu{};
      cpu.pc = code + 16 * i + 8;
      cpu.sp = guest.sp;
      cpu.x[0] = address;
      cpu.x[1] = pattern[0];
      cpu.q[1] = pattern;
      const auto result = engine->run(guest, cpu, 32);
      assert(result.stop == api::ExecutionStop::Fault);
      assert(result.error && std::strstr(result.error, "write fault"));
      assert(!std::memcmp(before.data(), bytes, before.size()));
    }
  }
  assert(guest.protect(boundary, page, 0) == 0);
  for (size_t off = 0; off < page; off += 4096) read_pair(boundary + off, true);
  assert(guest.protect(boundary, page, Read) == 0);
  read_pair(boundary, false, marker);
  uint64_t out = 0;
  assert(!guest.map_anonymous_fixed_replace(boundary, page, Read, &out) && out == boundary);
  read_pair(boundary, false);
  assert(guest.deallocate(boundary, page) == 0);
  read_pair(boundary, true);
}
}  // namespace

int main() {
  exercise(0x300004000);
  exercise(0x74815e8000);
  exercise(arch::arm64::kGuestAddressLimit - page);
}
