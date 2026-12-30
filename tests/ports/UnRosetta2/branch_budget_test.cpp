// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <span>
#include <string>
#include <vector>

using namespace cider;
using namespace cider::unrosetta2;

namespace {
constexpr uint64_t code = 0x100000000;
constexpr uint64_t page = arch::arm64::kPageSize;
constexpr uint32_t rw = Read | Write;
constexpr uint32_t svc = 0xd4001001;

// Looking up a new target from running guest code can compile it under
// guest MXCSR. Growing compiler tables must not raise guest FPSR.IXC.
void lookup_fpsr() {
  constexpr size_t blocks = 256;
  constexpr uint32_t fdiv = 0x1e621820;  // fdiv d0,d1,d2
  constexpr uint32_t ix = 1u << 4;
  for (bool indirect : {false, true}) {
    std::vector<uint32_t> ops;
    for (size_t i = 0; i < blocks; ++i) {
      ops.push_back(fdiv);
      ops.push_back(indirect ? 0xd61f0080 : 0x14000002);  // br x4 or b +8
      ops.push_back(svc);
      ops.push_back(0xd53b4423);  // mrs x3,fpsr
      ops.push_back(svc);
    }
    Guest guest;
    std::vector<Segment> segments{
        {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute}};
    std::string error;
    assert(guest.install(segments, error));
    guest.pc = code;
    auto engine = create_engine(guest);
    assert(engine);
    for (unsigned pass : {0, 1}) {
      for (size_t i = 0; i < blocks; ++i) {
        const bool inexact = (i + pass) % 3 == 0;
        thread::CpuContext cpu{};
        cpu.pc = code + 20 * i;
        cpu.x[4] = cpu.pc + 12;
        cpu.q[1][0] = 0x3ff0000000000000ULL;  // 1
        cpu.q[2][0] = inexact ? 0x4008000000000000ULL : 0x4000000000000000ULL;  // 3 or 2
        cpu.fpcr = (i % 4) << 22;
        cpu.fpsr = 1u << 27;  // existing cumulative saturation flag
        const uint32_t expected = cpu.fpsr | (inexact ? ix : 0);
        const auto run = engine->run(guest, cpu, 4);
        assert(run.stop == api::ExecutionStop::Syscall && run.pc == cpu.x[4] + 8);
        assert(cpu.x[3] == expected && cpu.fpsr == expected && cpu.fpcr == (i % 4) << 22);
      }
    }
  }
}

// A cold, linked or invalidated direct branch must finish at the same PC
// when the slice ends. Only the next slice may execute the destination.
void relink_after_write(uint64_t base) {
  const uint64_t target = base + page;
  constexpr uint32_t rx = Read | Execute;
  constexpr uint32_t cbz = 0xb4000000u | ((page / 4) << 5);
  const std::array<uint32_t, 2> source{cbz, svc};  // cbz x0, target
  const std::array<uint32_t, 2> dest{0xd28000e1, svc};  // mov x1,#7
  Guest guest;
  std::vector<Segment> segments{
      {base, page, rx, std::as_bytes(std::span(source)), -1, 0, rx},
      {target, page, rx, std::as_bytes(std::span(dest)), -1, 0, rx | Write}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = base;
  auto engine = create_engine(guest);
  assert(engine);
  auto branch = [&](bool taken, uint64_t value, size_t budget) {
    thread::CpuContext cpu{};
    cpu.pc = base;
    cpu.x[0] = !taken;
    cpu.nzcv = 0xa0000000;
    const auto run = engine->run(guest, cpu, budget);
    const uint64_t next = taken ? target : base + 4;
    assert(run.stop == (budget == 1 ? api::ExecutionStop::Budget : api::ExecutionStop::Syscall));
    assert(run.pc == cpu.pc && cpu.pc == (budget == 1 ? next : next + (taken ? 8 : 4)));
    assert(cpu.x[1] == (budget == 1 || !taken ? 0 : value));
    assert(cpu.nzcv == 0xa0000000);
  };
  auto check = [&](uint64_t value) {
    for (bool taken : {true, false})
      for (size_t budget : {1, 3, 1, 3}) branch(taken, value, budget);
  };
  check(7);
  assert(guest.protect(target, page, rw) == 0);
  auto* bytes = guest.translate(target, 4, Write);
  assert(bytes);
  const uint32_t replacement = 0xd2800121;  // mov x1,#9
  std::memcpy(bytes, &replacement, sizeof(replacement));
  assert(guest.protect(target, page, rx) == 0);
  check(9);
}

// A direct forward jump, then a loop ending in TBNZ. Its first three
// iterations take the back edge. Neither branch writes the guest flags.
void bit_loop() {
  constexpr uint32_t rx = Read | Execute;
  const std::array<uint32_t, 6> ops{
      0x14000002, svc,        // b +8
      0x91000400,             // add x0,x0,#1
      0xd1000421,             // sub x1,x1,#1
      0x3717ffc1, svc};       // tbnz w1,#2,-8
  Guest guest;
  std::vector<Segment> segments{
      {code, page, rx, std::as_bytes(std::span(ops)), -1, 0, rx}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  for (size_t i = 0; i <= 4; ++i) {
    thread::CpuContext cpu{};
    cpu.pc = code;
    cpu.x[1] = 7;
    cpu.nzcv = 0xf0000000;
    const auto run = engine->run(guest, cpu, 1 + 3 * i);
    assert(run.stop == api::ExecutionStop::Budget);
    assert(cpu.pc == code + (i == 4 ? 20 : 8) && run.pc == cpu.pc);
    assert(cpu.x[0] == i && cpu.x[1] == 7 - i && cpu.nzcv == 0xf0000000);
  }
}

// CMP followed by B.cond. Exercise the host flags when the conditional
// branch precedes the budget subtraction, including unsigned and signed
// overflow. Each outcome must still publish NZCV at the boundary.
void compare_and_branch() {
  constexpr uint32_t rx = Read | Execute;
  std::vector<uint32_t> ops;
  for (unsigned cond = 0; cond < 14; ++cond) {
    ops.insert(ops.end(), {0xeb01001fu, 0x54000040u | cond, svc, svc});
  }
  Guest guest;
  std::vector<Segment> segments{
      {code, page, rx, std::as_bytes(std::span(ops)), -1, 0, rx}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  constexpr std::array<uint64_t, 5> inputs{0, 1, INT64_MAX, uint64_t{1} << 63, UINT64_MAX};
  for (auto x : inputs) {
    for (auto y : inputs) {
      const auto diff = x - y;
      const bool n = diff >> 63, z = diff == 0, c = x >= y, v = ((x ^ y) & (x ^ diff)) >> 63;
      const uint32_t nzcv = (unsigned(n) << 31) | (z << 30) | (c << 29) | (v << 28);
      const bool even[] = {z, c, n, v, c && !z, n == v, !z && n == v};
      for (unsigned cond = 0; cond < 14; ++cond) {
        const bool taken = even[cond / 2] != bool(cond & 1);
        const uint64_t start = code + cond * 16;
        for (size_t budget : {2, 3}) {
          thread::CpuContext cpu{};
          cpu.pc = start;
          cpu.x[0] = x;
          cpu.x[1] = y;
          const auto run = engine->run(guest, cpu, budget);
          assert(run.stop == (budget == 2 ? api::ExecutionStop::Budget : api::ExecutionStop::Syscall));
          assert(cpu.pc == start + (taken ? 12 : 8) + (budget == 3 ? 4 : 0));
          assert(cpu.pc == run.pc && cpu.nzcv == nzcv);
          assert(cpu.x[0] == x && cpu.x[1] == y);
        }
      }
    }
  }
}
// Linux can expose Dynarmic's mapping names. Check the actual allocation
// where available and still run all branch tests on older kernels.
void check_dispatch_size() {
#if defined(__linux__) && defined(__x86_64__)
  const char* compact = std::getenv("CIDER_COMPACT_DISPATCH");
  const size_t kib = compact && std::strcmp(compact, "1") == 0 ? 512 : 4096;
  std::ifstream maps("/proc/self/maps");
  std::string line;
  bool named_code = false, named_table = false;
  while (std::getline(maps, line)) {
    if (line.ends_with("[anon:a64:codecache]")) named_code = true;
    if (!line.ends_with("[anon:a64:fastdispatch]")) continue;
    named_table = true;
    unsigned long lo, hi;
    assert(std::sscanf(line.c_str(), "%lx-%lx", &lo, &hi) == 2);
    assert(hi - lo == (kib << 10));
  }
  assert(!named_code || named_table);
#endif
}

// More targets than the initial lock-free table could hold. Private JITs
// must keep resolving indirect hits from their regular block descriptors,
// including after a single executable page is rewritten.
void private_dispatch_growth() {
  constexpr size_t count = 16384;
  constexpr uint64_t targets = code + page;
  constexpr uint64_t alias = targets + (1ull << 32);
  constexpr uint32_t rx = Read | Execute;
  constexpr std::array<uint32_t, 2> branch{0xd61f0040, svc};  // br x2
  constexpr std::array<uint32_t, 2> other{0xd2800121, svc};  // mov x1,#9
  std::vector<uint32_t> ops;
  for (uint32_t i = 0; i < count; ++i) {
    ops.push_back(0xd2800001 | (i << 5));  // mov x1,#i
    ops.push_back(svc);
  }
  Guest guest;
  std::vector<Segment> segments{
      {code, page, rx, std::as_bytes(std::span(branch)), -1, 0, rx},
      {alias, page, rx, std::as_bytes(std::span(other)), -1, 0, rx},
      {targets, 8 * count, rx, std::as_bytes(std::span(ops)), -1, 0, rx | Write}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  check_dispatch_size();
  auto check = [&](uint64_t target, uint64_t expected) {
    thread::CpuContext cpu{};
    cpu.pc = code;
    cpu.x[1] = UINT64_MAX;
    cpu.x[2] = target;
    const auto run = engine->run(guest, cpu, 3);
    assert(run.stop == api::ExecutionStop::Syscall);
    assert(cpu.x[1] == expected && run.pc == cpu.pc && cpu.pc == cpu.x[2] + 8);
  };
  for (size_t i = 0; i < count; ++i) check(targets + i * 8, i);
  // Same low PC word and FPCR, different high word. The dispatch slot
  // collides, so the full descriptor must be checked after each eviction.
  for (int i = 0; i < 4; ++i) {
    check(alias, 9);
    check(targets, 0);
  }
  constexpr size_t changed = count / 2;
  constexpr uint64_t address = targets + 8 * changed;
  check(address, changed);
  assert(guest.protect(address, page, rw) == 0);
  constexpr uint32_t replacement = 0xd28000e1;  // mov x1,#7
  auto* bytes = guest.translate(address, sizeof replacement, Write);
  assert(bytes);
  std::memcpy(bytes, &replacement, sizeof replacement);
  assert(guest.protect(address, page, rx) == 0);
  for (size_t i = count; i-- > 0;) check(targets + i * 8, i == changed ? 7 : i);
}

// Reuse the same nested callee from two sites in distinct mappings.
// Interrupt the call and return paths, then rewrite one continuation.
void nested_returns() {
  constexpr uint32_t rx = Read | Execute;
  constexpr uint64_t other = code + (1u << 20);
  constexpr uint64_t callee = code + page;
  constexpr uint32_t blr = 0xd63f0040;  // blr x2
  constexpr std::array<uint32_t, 4> a{0, blr, 0xd28000e1, svc};     // mov x1,#7
  constexpr std::array<uint32_t, 5> b{0, 0, blr, 0xd2800121, svc};  // mov x1,#9
  constexpr std::array<uint32_t, 5> nested{
      0xaa1e03e6, 0x94000003,  // mov x6,x30; bl +12
      0xaa0603fe, 0xd65f03c0,  // mov x30,x6; ret
      0xd65f03c0};             // ret
  Guest guest;
  std::vector<Segment> segments{
      {code, page, rx, std::as_bytes(std::span(a)), -1, 0, rx | Write},
      {callee, page, rx, std::as_bytes(std::span(nested)), -1, 0, rx},
      {other, page, rx, std::as_bytes(std::span(b)), -1, 0, rx}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code + 4;
  auto engine = create_engine(guest);
  assert(engine);
  const auto check = [&](uint64_t target, uint64_t value) {
    struct Stop {
      unsigned budget;
      uint64_t pc;
      uint64_t lr;
    };
    for (auto [budget, next, lr] : std::array<Stop, 6>{{
             {8, target + 8, target}, {6, target, target}, {8, target + 8, target},
             {4, callee + 8, callee + 8}, {3, callee + 16, callee + 8}, {1, callee, target}}}) {
      thread::CpuContext cpu{};
      cpu.pc = target - 4;
      cpu.x[2] = callee;
      cpu.nzcv = 0x60000000;
      auto run = engine->run(guest, cpu, budget);
      assert(cpu.pc == next && run.pc == next && cpu.x[30] == lr);
      if (budget < 8) {
        assert(run.stop == api::ExecutionStop::Budget && cpu.x[1] == 0);
        run = engine->run(guest, cpu, 8 - budget);
      }
      assert(run.stop == api::ExecutionStop::Syscall && cpu.pc == target + 8 && run.pc == cpu.pc);
      assert(cpu.x[1] == value && cpu.x[6] == target && cpu.x[30] == target);
      assert(cpu.x[2] == callee && cpu.nzcv == 0x60000000);
    }
  };
  check(code + 8, 7);
  check(other + 12, 9);
  check(code + 8, 7);
  assert(guest.protect(code, page, rw) == 0);
  constexpr uint32_t replacement = 0xd2800161;  // mov x1,#11
  auto* bytes = guest.translate(code + 8, sizeof replacement, Write);
  assert(bytes);
  std::memcpy(bytes, &replacement, sizeof replacement);
  assert(guest.protect(code, page, rx) == 0);
  check(code + 8, 11);
  check(other + 12, 9);
}

// Reuse one target across all source registers and FPCR rounding modes.
// FRINTI makes it observable if dispatch selected a block for a different mode.
void indirect_rounding() {
  std::vector<uint32_t> ops{0x1e67c020, svc};  // frinti d0,d1
  for (unsigned reg = 0; reg < 31; ++reg) {
    ops.push_back(0xd61f0000 | (reg << 5));  // br xn
    ops.push_back(0xd63f0000 | (reg << 5));  // blr xn
    ops.push_back(0xd65f0000 | (reg << 5));  // ret xn
  }
  Guest guest;
  std::string error;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute}};
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  // Vary the ignored top byte on consecutive probes of the same entry.
  // Changing FPCR must still select the correct translation.
  constexpr struct {
    unsigned mode;
    uint64_t tag;
  } probes[]{{0, 0}, {0, 0x80}, {1, 0x80}, {1, 0xff}, {2, 0}, {3, 0x55}, {0, 0xff}};
  for (unsigned reg = 0; reg < 31; ++reg) {
    for (unsigned op : {0, 1, 2}) {
      for (const auto [mode, tag] : probes) {
        thread::CpuContext cpu{};
        cpu.pc = code + 8 + 12 * reg + 4 * op;
        for (unsigned i = 0; i < cpu.x.size(); ++i) cpu.x[i] = 0x1000 + i;
        cpu.x[reg] = code | (tag << 56);
        auto expected = cpu.x;
        if (op == 1) expected[30] = cpu.pc + 4;
        cpu.q[1][0] = 0x3ff4000000000000ULL;  // 1.25
        cpu.fpcr = mode << 22;
        cpu.nzcv = 0x90000000;
        // A probe compares a tag-free descriptor. An exhausted slice
        // must still expose the original (possibly tagged) guest PC.
        auto stopped = cpu;
        const auto exit = engine->run(guest, stopped, 1);
        assert(exit.stop == api::ExecutionStop::Budget && exit.pc == cpu.x[reg]);
        assert(stopped.pc == exit.pc && stopped.x == expected && stopped.q == cpu.q);
        assert(stopped.nzcv == cpu.nzcv && stopped.fpcr == cpu.fpcr && stopped.fpsr == 0);
        const auto run = engine->run(guest, cpu, 3);
        assert(run.stop == api::ExecutionStop::Syscall && run.pc == code + 8);
        assert(cpu.pc == run.pc && cpu.x == expected && cpu.nzcv == 0x90000000);
        assert(cpu.fpcr == (mode << 22) && cpu.fpsr == 0);
        assert(cpu.q[0][0] == (mode == 1 ? 0x4000000000000000ULL : 0x3ff0000000000000ULL));
      }
    }
  }
}

// BR, BLR and RET must expose their destination at a slice boundary,
// even when the target translation is already in the dispatcher cache.
void indirect_budget() {
  constexpr uint64_t target = code + 8;
  constexpr uint32_t blr = 0xd63f0040;
  for (uint32_t op : {0xd61f0040u, blr, 0xd65f0040u}) {  // br/blr/ret x2
    const std::array<uint32_t, 8> ops{
        op, svc, 0xd28000e1, svc,  // target: mov x1,#7; svc
        0x91000421, op,            // loop: add x1,x1,#1; branch x2
        0xd51b4403, svc};          // msr fpcr,x3; svc
    Guest guest;
    std::string error;
    std::vector<Segment> segments{
        {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute}};
    assert(guest.install(segments, error));
    guest.pc = code;
    auto engine = create_engine(guest);
    assert(engine);
    for (size_t budget : {1, 3, 1, 3}) {
      thread::CpuContext cpu{};
      cpu.pc = code;
      cpu.x[2] = target;
      cpu.x[30] = 123;
      cpu.nzcv = 0x60000000;
      const auto run = engine->run(guest, cpu, budget);
      const bool stop = budget == 1;
      assert(run.stop == (stop ? api::ExecutionStop::Budget : api::ExecutionStop::Syscall));
      assert(run.pc == cpu.pc && cpu.pc == target + (stop ? 0 : 8));
      assert(cpu.x[1] == (stop ? 0 : 7) && cpu.x[2] == target);
      assert(cpu.x[30] == (op == blr ? code + 4 : 123) && cpu.nzcv == 0x60000000);
    }
    thread::CpuContext cpu{};
    constexpr auto loop = code + 16;
    cpu.pc = cpu.x[2] = loop;
    for (size_t iterations : {1, 4096, 17}) {
      const auto before = cpu.x[1];
      const auto run = engine->run(guest, cpu, 2 * iterations);
      assert(run.stop == api::ExecutionStop::Budget && run.pc == loop && cpu.pc == loop);
      assert(cpu.x[1] == before + iterations && cpu.x[2] == loop);
      assert(cpu.x[30] == (op == blr ? loop + 8 : 0));
    }
    // FPCR writes also dispatch indirectly, using the updated mode.
    cpu.pc = code + 24;
    cpu.x[3] = 1u << 22;
    const auto change = engine->run(guest, cpu, 1);
    assert(change.stop == api::ExecutionStop::Budget && change.pc == code + 28);
    assert(cpu.pc == change.pc && cpu.fpcr == cpu.x[3]);
    assert(engine->run(guest, cpu, 1).stop == api::ExecutionStop::Syscall);
  }
}
}  // namespace

int main() {
  lookup_fpsr();
  indirect_rounding();
  indirect_budget();
  nested_returns();
  private_dispatch_growth();
  relink_after_write(code);
  // Cross a 4 GiB boundary on the taken path. The two exits have
  // different high words and the fallthrough has bit 31 set.
  relink_after_write(code - page);
  relink_after_write((uint64_t{127} << 32) - page);
  relink_after_write((uint64_t{127} << 32) + 0x80000000);
  bit_loop();
  compare_and_branch();
}
