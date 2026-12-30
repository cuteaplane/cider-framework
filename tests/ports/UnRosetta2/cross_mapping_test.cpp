// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <new>
#include <sched.h>
#include <span>
#include <sys/wait.h>
#include <unistd.h>

using namespace cider;
using namespace cider::unrosetta2;

namespace {
constexpr uint64_t code = 0x100000000;
constexpr uint64_t page = arch::arm64::kPageSize;
constexpr uint32_t rw = Read | Write;
constexpr uint32_t svc = 0xd4001001;

constexpr uint32_t ldr_zero = 0xf940001fu;  // ldr xzr,[x0]
constexpr uint32_t str_q3 = 0x3d800003u;    // str q3,[x0]
constexpr uint32_t ldxr = 0xc85f7c04u;      // ldxr x4,[x0]
constexpr uint32_t ldadd = 0xf8220004u;     // ldadd x2,x4,[x0]
constexpr uint32_t cas = 0xc8a47c01u;       // cas x4,x1,[x0]

// Every value before the potential abort is overwritten later in the same
// block. Forwarding reads must not move the earlier writes past the fault.
// Even an unused read into XZR must still take the fault.
void fault_registers(uint32_t access, bool tagged) {
  const bool store = access != ldr_zero && access != ldxr;
  const std::array<uint32_t, 12> ops{
      0x52824681, 0x9100cc22,  // mov w1,#0x1234; add x2,x1,#0x33
      0xd10083ff, 0x4f02e743,  // sub sp,sp,#32; movi v3.16b,#0x5a
      0xeb01003f,              // cmp x1,x1
      access,
      0xd2800121, 0xd2800102,  // mov x1,#9; mov x2,#8
      0x910083ff, 0x4f00e563,  // add sp,sp,#32; movi v3.16b,#11
      0xeb02003f, svc};        // cmp x1,x2; svc
  constexpr uint64_t data = code + page;
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  guest.sp = data + page - 16;
  auto engine = create_engine(guest);
  assert(engine);
  uint64_t value = 0;
  for (bool fault : {false, true, false}) {
    assert(guest.protect(data, page, fault ? (store ? Read : 0) : rw) == 0);
    thread::CpuContext cpu{};
    cpu.pc = code;
    cpu.sp = guest.sp;
    cpu.x[0] = tagged ? data | 0xab00000000000000ULL : data;
    cpu.x[1] = UINT64_MAX;
    cpu.x[4] = access == cas ? 0 : UINT64_MAX;
    const auto saved = cpu.x[4];
    const auto run = engine->run(guest, cpu, 32);
    if (access == ldadd || access == cas) {
      uint64_t observed;
      const auto* bytes = guest.translate(data, sizeof(observed), Read);
      assert(bytes);
      std::memcpy(&observed, bytes, sizeof(observed));
      if (!fault) {
        assert(cpu.x[4] == value);
        if (access == ldadd) value += 0x1267;
        else if (value == saved) value = 0x1234;
      }
      assert(observed == value);
    }
    assert(run.stop == (fault ? api::ExecutionStop::Fault : api::ExecutionStop::Syscall));
    if (fault) {
      assert(cpu.x[4] == saved);
      assert(run.error && std::strstr(run.error, tagged ? "0xab00000100004000" : "0x100004000"));
    }
    assert(cpu.pc == code + (fault ? 5 * sizeof(uint32_t) : sizeof(ops)));
    assert(run.pc == cpu.pc);
    assert(cpu.sp == guest.sp - (fault ? 32 : 0));
    assert(cpu.x[1] == (fault ? 0x1234 : 9));
    assert(cpu.x[2] == (fault ? 0x1267 : 8));
    const uint64_t lane = fault ? 0x5a5a5a5a5a5a5a5aULL : 0x0b0b0b0b0b0b0b0bULL;
    assert(cpu.q[3][0] == lane && cpu.q[3][1] == lane);
    assert(cpu.nzcv == (fault ? 0x60000000 : 0x20000000));
  }
}

// A fixed code-relative address must still see each replacement and permission
// change. Include a load/store in the last slot of the 39-bit guest tables.
void constant_table_slots(uint64_t data, uint32_t offset) {
  const uint64_t base = data - page;
  const uint64_t address = data + offset;
  const uint32_t pages = (page + offset) >> 12;
  const std::array<uint32_t, 5> ops{
      0x90000011u | ((pages & 3) << 29) | ((pages >> 2) << 5),  // adrp x17, address@PAGE
      0x91000231u | ((offset & 4095) << 10),                    // add x17,x17,#offset
      0xf9400230u,  // ldr x16,[x17]
      0xf9000222u,  // str x2,[x17]
      svc};
  Guest guest;
  std::vector<Segment> segments{
      {base, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = base;
  auto engine = create_engine(guest);
  assert(engine);
  auto visit = [&](uint32_t access, uint64_t previous) {
    thread::CpuContext cpu{};
    cpu.pc = base;
    cpu.x[2] = previous + 23;
    cpu.x[16] = UINT64_MAX;
    cpu.nzcv = 0x60000000;
    const auto run = engine->run(guest, cpu, 16);
    assert(run.stop == (access == rw ? api::ExecutionStop::Syscall : api::ExecutionStop::Fault));
    assert(run.pc == cpu.pc && cpu.pc == base + (!access ? 8 : access == Read ? 12 : 20));
    assert(cpu.x[17] == address && cpu.x[16] == (access ? previous : UINT64_MAX));
    assert(cpu.x[2] == previous + 23 && cpu.nzcv == 0x60000000);
    if (access != rw)
      assert(run.error && std::strstr(run.error, access ? "write fault" : "read fault"));
    if (access) {
      auto* bytes = guest.translate(address, sizeof(previous), Read);
      const auto expected = access == rw ? previous + 23 : previous;
      assert(bytes && !std::memcmp(bytes, &expected, sizeof(expected)));
    }
  };
  visit(rw, 0);
  visit(rw, 23);
  assert(!guest.protect(data, page, Read));
  visit(Read, 46);
  visit(Read, 46);
  assert(!guest.protect(data, page, 0));
  visit(0, 46);
  assert(!guest.protect(data, page, rw));
  visit(rw, 46);
  uint64_t out = 0;
  assert(!guest.map_anonymous_fixed_replace(data, page, rw, &out) && out == data);
  visit(rw, 0);
  assert(!guest.deallocate(data, page));
  visit(0, 0);
}

// A W read leaves the high half of X intact. A W write clears it, even
// when the next X read can reuse the result without a register reload.
void mixed_width_registers() {
  constexpr uint64_t data = code + page;
  constexpr std::array<uint32_t, 8> ops{
      0x2a0103e2, 0xaa0103e3,  // mov w2,w1; mov x3,x1
      0x11000464, 0x91000485,  // add w4,w3,#1; add x5,x4,#1
      0xf9400006,              // ldr x6,[x0]
      0x110004c7, 0x910004c8,  // add w7,w6,#1; add x8,x6,#1
      svc};
  constexpr std::array<uint64_t, 1> value{0x11223344ffffffffULL};
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, Read, std::as_bytes(std::span(value)), -1, 0, Read}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  for (bool fault : {false, true, false}) {
    assert(guest.protect(data, page, fault ? 0 : Read) == 0);
    thread::CpuContext cpu{};
    cpu.pc = code;
    cpu.x.fill(UINT64_MAX);
    cpu.x[0] = data;
    cpu.x[1] = 0x87654321fffffffeULL;
    const auto run = engine->run(guest, cpu, 32);
    assert(run.stop == (fault ? api::ExecutionStop::Fault : api::ExecutionStop::Syscall));
    assert(cpu.pc == code + (fault ? 4 * sizeof(uint32_t) : sizeof(ops)));
    assert(cpu.x[2] == 0xfffffffe && cpu.x[3] == cpu.x[1]);
    assert(cpu.x[4] == 0xffffffff && cpu.x[5] == 0x100000000ULL);
    assert(cpu.x[6] == (fault ? UINT64_MAX : value[0]));
    assert(cpu.x[7] == (fault ? UINT64_MAX : 0));
    assert(cpu.x[8] == (fault ? UINT64_MAX : value[0] + 1));
  }
}

// Keep sixteen sources live across the first set of DUPs. The second set
// aliases the inputs, and all outputs must be visible on a later fault.
void broadcast_lanes() {
  constexpr uint64_t data = code + page;
  constexpr size_t words = 34;
  std::array<uint32_t, 2 * words> ops{};
  for (unsigned lane = 0; lane < 2; ++lane) {
    auto* block = ops.data() + lane * words;
    for (unsigned i = 0; i < 16; ++i) {
      const uint32_t dup = 0x4e080400u | (lane << 20) | (i << 5);
      block[i] = dup | (i + 16);       // dup v(i+16).2d, vi.d[lane]
      block[i + 16] = dup | i;         // dup vi.2d, vi.d[lane]
    }
    block[32] = ldr_zero;
    block[33] = svc;
  }
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, Read, {}, -1, 0, Read}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  for (bool fault : {false, true, false}) {
    assert(guest.protect(data, page, fault ? 0 : Read) == 0);
    for (unsigned lane = 0; lane < 2; ++lane) {
      thread::CpuContext cpu{};
      const auto pc = code + lane * words * sizeof(uint32_t);
      cpu.pc = pc;
      cpu.x[0] = data;
      for (unsigned i = 0; i < 16; ++i)
        cpu.q[i] = {0x8000111122223333ULL + i, 0x7ff00000abcd0001ULL + i};
      const auto input = cpu.q;
      const auto run = engine->run(guest, cpu, 64);
      assert(run.stop == (fault ? api::ExecutionStop::Fault : api::ExecutionStop::Syscall));
      assert(cpu.pc == pc + (fault ? 32 : words) * sizeof(uint32_t));
      for (unsigned i = 0; i < 32; ++i) {
        const auto expected = input[i % 16][lane];
        assert(cpu.q[i][0] == expected && cpu.q[i][1] == expected);
      }
      assert(cpu.fpsr == 0);
    }
  }
}

// Put the only extremum in each possible lane, including the lanes lost
// by a wrong shuffle. D forms must ignore the high half and clear it on write.
void integer_reductions() {
  std::vector<uint32_t> ops;
  for (unsigned shape : {0u, 1u, 4u, 5u, 6u}) {
    for (unsigned op = 0; op < 4; ++op) {
      // [SU]M{AX,IN}V b1/h1/s1, v1.<arrangement>
      ops.push_back(0x0e30a821u | ((shape & 4) << 28) | ((shape & 3) << 22) |
                    ((op & 2) << 28) | ((op & 1) << 16));
      ops.push_back(svc);
    }
  }
  Guest guest;
  std::string error;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute}};
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  for (size_t i = 0; i < ops.size(); i += 2) {
    const auto insn = ops[i];
    const unsigned width = 1u << ((insn >> 22) & 3);
    const unsigned lanes = (insn & (1u << 30) ? 16 : 8) / width;
    const bool minimum = insn & (1u << 16);
    const bool is_unsigned = insn & (1u << 29);
    const uint32_t sign = 1u << (8 * width - 1);
    const uint32_t winner = minimum == is_unsigned ? sign - 1 : sign;
    const uint32_t other = winner == sign ? sign - 1 : sign;
    for (unsigned lane = 0; lane <= lanes; ++lane) {
      thread::CpuContext cpu{};
      const auto pc = code + i * 4;
      cpu.pc = pc;
      cpu.nzcv = 0xa0000000;
      cpu.fpsr = 1u << 27;
      auto* bytes = reinterpret_cast<std::byte*>(cpu.q[1].data());
      for (unsigned j = 0; j < 16 / width; ++j) {
        const auto value = j == lane || j >= lanes ? winner : other;
        std::memcpy(bytes + j * width, &value, width);
      }
      const auto run = engine->run(guest, cpu, 2);
      assert(run.stop == api::ExecutionStop::Syscall && cpu.pc == pc + 8);
      assert(cpu.q[1][0] == (lane == lanes ? other : winner) && cpu.q[1][1] == 0);
      assert(cpu.nzcv == 0xa0000000 && cpu.fpsr == (1u << 27));
    }
  }
}

// Split page tables use the monitor callbacks for exclusive stores, even
// on a writable page. Check every width with and without a reservation.
void exclusive_stores() {
  constexpr uint64_t data = code + page;
  constexpr uint32_t clrex = 0xd5033f5f;
  constexpr uint32_t nop = 0xd503201f;
  constexpr unsigned cases = 5 * 2 * 2;
  std::array<uint32_t, cases * 4> ops{};
  for (unsigned i = 0; i < cases; ++i) {
    const unsigned size = i / 4;
    const uint32_t order = (i & 2) ? 0x8000 : 0;
    // LDXR and LDXP read into x3 and optionally x5. STXR and STXP set w4.
    ops[4 * i] = order | (size == 4 ? 0xc87f1403u : 0x085f7c03u | (size << 30));
    ops[4 * i + 1] = (i & 1) ? clrex : nop;
    ops[4 * i + 2] = order | (size == 4 ? 0xc8240801u : 0x08047c01u | (size << 30));
    ops[4 * i + 3] = svc;
  }
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  constexpr std::array<uint64_t, 2> original{0x8877665544332211ULL, 0xffeeddccbbaa0099ULL};
  constexpr std::array<uint64_t, 2> desired{0x1020304050607080ULL, 0xa1b2c3d4e5f60718ULL};
  auto* bytes = guest.translate(data, sizeof(original), Write);
  assert(bytes);
  for (unsigned i = 0; i < cases; ++i) {
    const unsigned width = 1u << (i / 4);
    const bool clear = i & 1;
    std::memcpy(bytes, original.data(), sizeof(original));
    thread::CpuContext cpu{};
    cpu.pc = code + i * 16;
    cpu.x[0] = data;
    cpu.x[1] = desired[0];
    cpu.x[2] = desired[1];
    cpu.x[4] = UINT64_MAX;
    const auto run = engine->run(guest, cpu, 16);
    assert(run.stop == api::ExecutionStop::Syscall && cpu.pc == code + (i + 1) * 16);
    assert(cpu.x[3] == (width >= 8 ? original[0] : original[0] & ((1ULL << (8 * width)) - 1)));
    if (width == 16) assert(cpu.x[5] == original[1]);
    assert(cpu.x[4] == (clear ? 1 : 0));
    auto expected = original;
    if (!clear) std::memcpy(expected.data(), desired.data(), width);
    assert(!std::memcmp(bytes, expected.data(), sizeof(expected)));
  }
}

// Split LDXR / STXR across a real budget stop. Identical registers and
// bytes must not let a different thread or a remapped page inherit it.
void exclusive_reservations() {
  constexpr uint64_t data = code + page;
  constexpr std::array<uint32_t, 6> ops{
      ldxr, 0xd61f0260,      // ldxr x4,[x0]; br x19
      0xc8037c01, svc,       // stxr w3,x1,[x0]; svc
      ldxr, svc};
  Guest guest;
  std::string error;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw}};
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  enum Stop { Resume, Switch, Reprotect, Syscall };
  for (auto stop : {Resume, Switch, Reprotect, Syscall, Resume}) {
    auto* bytes = guest.translate(data, 8, rw);
    assert(bytes);
    std::memset(bytes, 0, 8);
    thread::CpuContext cpu{};
    cpu.pc = stop == Syscall ? code + 16 : code;
    cpu.x[0] = data;
    cpu.x[1] = 42;
    cpu.x[3] = UINT64_MAX;
    cpu.x[19] = code + 8;
    const auto load = engine->run(guest, cpu, 2);
    assert(load.stop == (stop == Syscall ? RunStop::Syscall : RunStop::Budget));
    assert(cpu.pc == (stop == Syscall ? code + 24 : code + 8) && cpu.x[4] == 0);
    if (stop == Switch) engine->clear_exclusive();
    if (stop == Reprotect) {
      assert(!guest.protect(data, page, Read));
      assert(!guest.protect(data, page, rw));
    }
    cpu.pc = code + 8;
    assert(engine->run(guest, cpu, 2).stop == RunStop::Syscall);
    assert(cpu.x[3] == (stop == Resume ? 0 : 1));
    uint64_t actual;
    std::memcpy(&actual, guest.translate(data, 8, Read), 8);
    assert(actual == (stop == Resume ? 42 : 0));
  }
}

// Acquire-release LSE operations with X0 as address, X2 as operand and
// X4 as old value (also expected value for CAS). Cover all scalar widths.
void table_atomics() {
  constexpr uint64_t data = 0x7480000000;
  constexpr uint64_t original = 0x9876543210abcdefULL;
  constexpr uint64_t operand = 0xfedcba9876543211ULL;
  constexpr std::array<uint32_t, 3> opcodes{0x38e20004, 0x38e28004, 0x08e4fc02};
  std::vector<uint32_t> ops;
  for (unsigned width = 0; width < 4; ++width) {
    for (uint32_t opcode : opcodes) {
      ops.push_back(opcode | (width << 30));
      ops.push_back(svc);
    }
  }
  // Populate the readable table on a protected mapping before retrying.
  const auto load_pc = code + ops.size() * 4;
  ops.insert(ops.end(), {0xf9400004u, svc});  // ldr x4,[x0]
  Guest guest;
  std::string error;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw}};
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  for (unsigned width = 0; width < 4; ++width) {
    const uint64_t mask = UINT64_MAX >> (64 - (8u << width));
    for (unsigned op = 0; op < opcodes.size(); ++op) {
      const auto pc = code + (width * opcodes.size() + op) * 8;
      for (auto offset : {page - 8, uint64_t{1}}) {
        auto* bytes = guest.translate(data + offset, 8, rw);
        assert(bytes);
        for (bool mismatch : {false, true}) {
          std::memcpy(bytes, &original, 8);
          thread::CpuContext cpu{};
          cpu.pc = pc;
          cpu.x[0] = data + offset;
          cpu.x[2] = operand;
          cpu.x[4] = original ^ uint64_t{mismatch};
          auto result = engine->run(guest, cpu, 16);
          assert(result.stop == api::ExecutionStop::Syscall && cpu.pc == pc + 8);
          assert(cpu.x[4] == (original & mask) && cpu.x[2] == operand);
          uint64_t actual;
          std::memcpy(&actual, bytes, 8);
          const auto next = op == 0 ? original + operand : op == 2 && mismatch ? original : operand;
          assert(actual == ((original & ~mask) | (next & mask)));
        }
      }
      // A stale 27-bit index mask on a 16 KiB table would accept VA
      // bits 39 and 40 and issue the atomic beyond the writable table.
      for (unsigned bit : {39u, 40u}) {
        thread::CpuContext invalid{};
        invalid.pc = pc;
        invalid.x[0] = data | (uint64_t{1} << bit);
        invalid.x[2] = operand;
        invalid.x[4] = original;
        const auto fault = engine->run(guest, invalid, 16);
        assert(fault.stop == api::ExecutionStop::Fault && invalid.pc == pc);
        assert(invalid.x[4] == original);
      }
      assert(guest.protect(data, page, Read) == 0);
      thread::CpuContext cpu{};
      cpu.pc = load_pc;
      cpu.x[0] = data;
      assert(engine->run(guest, cpu, 16).stop == api::ExecutionStop::Syscall);
      const auto saved = cpu.x[4];
      cpu.pc = pc;
      cpu.x[2] = operand;
      const auto result = engine->run(guest, cpu, 16);
      assert(result.stop == api::ExecutionStop::Fault && cpu.pc == pc && cpu.x[4] == saved);
      assert(guest.protect(data, page, rw) == 0);
    }
  }
}

#if defined(__x86_64__)
constexpr uint32_t caspal = 0x4864fc06;  // caspal x4,x5,x6,x7,[x0]

// A split lock or misaligned CMPXCHG16B must not terminate the host.
void atomic_alignment() {
  constexpr uint64_t data = code + page;
  constexpr std::array<uint32_t, 4> ops{ldadd, svc, caspal, svc};
  Guest guest;
  std::string error;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw}};
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  const std::array<uint8_t, 80> zero{};
  auto* bytes = guest.translate(data, zero.size(), rw);
  assert(bytes);
  for (bool pair : {false, true}) {
    thread::CpuContext cpu{};
    cpu.pc = code + (pair ? 8 : 0);
    cpu.x[0] = (data + (pair ? 1 : 63)) | (0xabULL << 56);
    cpu.x[2] = cpu.x[6] = 1;
    const auto pc = cpu.pc;
    const auto run = engine->run(guest, cpu, 2);
    assert(run.stop == api::ExecutionStop::Fault && cpu.pc == pc && run.pc == pc);
    assert(run.error && std::strstr(run.error, pair ? "0xab00000100004001" : "0xab0000010000403f"));
    assert(!std::memcmp(bytes, zero.data(), zero.size()));
  }
}

// Each round awards exactly two tickets. Neither process can issue its
// next request until both have finished, so CASP needs at most one retry.
void atomic_contention(bool pair) {
  constexpr uint64_t data = code + page;
  constexpr unsigned rounds = 16384;
  const std::array<uint32_t, 2> ops{pair ? caspal : ldadd, svc};
  struct Shared {
    uint64_t low;
    uint64_t high;
    alignas(64) std::atomic<unsigned> arrivals;
    alignas(64) uint64_t tickets[2][rounds];
  };
  static_assert(offsetof(Shared, high) == 8);
  static_assert(std::atomic<unsigned>::is_always_lock_free);
  Guest guest;
  std::string error;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute}};
  assert(guest.install(segments, error));
  guest.pc = code;
  uint64_t out = 0;
  // MAP_SHARED before fork. Only the coordination word uses host atomics.
  assert(!guest.map_anonymous(data, sizeof(Shared), rw, true, &out, true) && out == data);
  auto* bytes = guest.translate(data, sizeof(Shared), rw);
  assert(bytes);
  auto* shared = new (bytes) Shared{};
  shared->high = UINT64_MAX;

  using Clock = std::chrono::steady_clock;
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  const pid_t child = fork();
  assert(child >= 0);
  const unsigned side = child == 0;
  auto compete = [&] {
    auto engine = create_engine(guest);
    assert(engine);
    thread::CpuContext cpu{};
    // Untagged LDADD uses the writable table. Force the other LDADD and
    // both CASPALs through the top-byte callback on the same backing.
    cpu.x[0] = data | (side ? 0xabULL << 56 : pair ? 0xcdULL << 56 : 0);
    cpu.x[2] = 1;
    for (unsigned i = 0; i < rounds; ++i) {
      shared->arrivals.fetch_add(1, std::memory_order_acq_rel);
      for (unsigned spins = 0; shared->arrivals.load(std::memory_order_acquire) < 2 * (i + 1);
           ++spins) {
        if (spins % 64 == 63) {
          if (Clock::now() >= deadline) return false;
          sched_yield();
        }
      }
      const uint64_t first = 2 * i;
      for (uint64_t expected = first; ; ++expected) {
        cpu.pc = code;
        cpu.x[4] = pair ? expected : UINT64_MAX;
        cpu.x[5] = ~expected;
        cpu.x[6] = expected + 1;
        cpu.x[7] = ~(expected + 1);
        const auto run = engine->run(guest, cpu, 2);
        if (run.stop != api::ExecutionStop::Syscall || cpu.pc != code + 8) return false;
        const uint64_t old = cpu.x[4];
        if (pair && cpu.x[5] != ~old) return false;
        if (!pair || old == expected) {
          shared->tickets[side][i] = old;
          break;
        }
        if (expected != first || old != first + 1) return false;
      }
    }
    return true;
  };
  if (!child) {
    alarm(6);
    _exit(compete() ? 0 : 1);
  }
  const bool ok = compete();
  int status = 0;
  for (;;) {
    const pid_t result = waitpid(child, &status, WNOHANG);
    if (result == child) break;
    assert(result == 0 || (result < 0 && errno == EINTR));
    if (!ok || Clock::now() >= deadline) {
      kill(child, SIGKILL);
      while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
      assert(false && "atomic contention failed or timed out");
    }
    usleep(1000);
  }
  assert(ok && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert(shared->low == 2 * rounds);
  assert(shared->high == (pair ? ~shared->low : UINT64_MAX));
  for (unsigned i = 0; i < rounds; ++i) {
    const auto a = shared->tickets[0][i], b = shared->tickets[1][i];
    assert((a == 2 * i && b == a + 1) || (b == 2 * i && a == b + 1));
  }
}

#endif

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
    auto run = [&](uint64_t address, bool write, bool fault) {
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
    // Warm the same load/store sites with every low byte. The next
    // byte stays nonzero, including when the address is aligned.
    auto* interior = guest.translate(boundary + 0x500, 256 + width, rw);
    assert(interior);
    for (unsigned low = 0; low < 256; ++low) {
      const auto address = boundary + 0x500 + low;
      std::memset(interior + low, 0, width + 1);
      run(address, true, false);
      assert(!std::memcmp(interior + low, pattern.data(), width));
      assert(interior[low + width] == 0);
      run(address, false, false);
    }
    for (unsigned n = width - 1; n; --n) {
      const auto address = boundary - n;
      assert(!guest.translate(address, width, Read));
      const auto* bytes = reinterpret_cast<const uint8_t*>(pattern.data());
      std::memcpy(left + 16 - n, bytes, n);
      std::memcpy(right, bytes + n, width - n);
      run(address, false, false);
      std::memset(left, 0, 16);
      std::memset(right, 0, 16);
      run(address, true, false);
      assert(!std::memcmp(left + 16 - n, pattern.data(), n));
      assert(!std::memcmp(right, bytes + n, width - n));
      assert(guest.protect(boundary, page, Read) == 0);
      run(address, false, false);
      std::memset(left, 0, 16);
      run(address, true, true);
      for (int j = 0; j < 16; ++j) assert(left[j] == 0);
      assert(guest.protect(boundary, page, 0) == 0);
      run(address, false, true);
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
  // Exercise every 4 KiB subrange of the same guest page, including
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

// Both Q accesses must fit on the same 4 KiB fast page. The guest may
// revoke either 16 KiB mapping even after this instruction has run.
void offset_pairs() {
  constexpr uint64_t data = code + page, boundary = data + page;
  constexpr struct {
    uint32_t op;
    bool store;
    int offset;
    int writeback;
    size_t width;
  } cases[] = {
      {0xacc17c03, false, 0, 32, 16},   // ldp q3,q31,[x0],#32
      {0xac817c03, true, 0, 32, 16},    // stp q3,q31,[x0],#32
      {0xad427c03, false, 64, 0, 16},   // ldp q3,q31,[x0,#64]
      {0xadbe7c03, true, -64, -64, 16}, // stp q3,q31,[x0,#-64]!
      {0xa97c1003, false, -64, 0, 8},   // ldp x3,x4,[x0,#-64]
      {0xa9041003, true, 64, 0, 8},     // stp x3,x4,[x0,#64]
  };
  std::array<uint32_t, 2 * std::size(cases)> ops{};
  for (size_t i = 0; i < std::size(cases); ++i) {
    ops[2 * i] = cases[i].op;
    ops[2 * i + 1] = svc;
  }
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw},
      {boundary, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  for (size_t i = 0; i < std::size(cases); ++i) {
    const auto& test = cases[i];
    const bool store = test.store;
    const size_t width = test.width;
    const auto pc = code + 8 * i;
    for (unsigned denied : {0u, 1u, 2u, 3u, 0u}) {
      for (size_t left = 0; left <= 2 * width; ++left) {
        for (uint64_t tag : {0ULL, 0xab00000000000000ULL}) {
          std::array<uint8_t, 64> bytes{};
          for (size_t j = 0; j < bytes.size(); ++j) bytes[j] = 5 * j + 3;
          std::memcpy(guest.translate(boundary - 32, 32, Write), bytes.data(), 32);
          std::memcpy(guest.translate(boundary, 32, Write), bytes.data() + 32, 32);
          const uint32_t perm = store ? uint32_t(Read) : 0u;
          if (denied & 1) assert(!guest.protect(data, page, perm));
          if (denied & 2) assert(!guest.protect(boundary, page, perm));

          const auto address = tag | (boundary - left);
          thread::CpuContext cpu{};
          cpu.pc = pc;
          cpu.x[0] = address - test.offset;
          cpu.x[3] = 42;
          cpu.x[4] = 43;
          cpu.q[3] = {44, 45};
          cpu.q[31] = {46, 47};
          cpu.nzcv = 0x60000000;
          auto expected = cpu;
          // The integer LDP backend reads high first. Q pairs and both
          // kinds of STP start with the low address.
          size_t done = 0, pos = 0;
          for (; done < 2 * width; done += width) {
            pos = width == 8 && !store ? width - done : done;
            if (((denied & 1) && pos < left) || ((denied & 2) && pos + width > left)) break;
            void* reg = width == 16 ? static_cast<void*>(expected.q[pos ? 31 : 3].data())
                                    : static_cast<void*>(&expected.x[pos ? 4 : 3]);
            auto* ptr = bytes.data() + 32 - left + pos;
            if (store) std::memcpy(ptr, reg, width);
            else std::memcpy(reg, ptr, width);
          }
          const bool fault = done != 2 * width;
          if (fault) {
            expected = cpu;  // No register writeback, even on a second access fault.
          } else {
            expected.x[0] += test.writeback;
          }
          const auto run = engine->run(guest, cpu, 2);
          assert(run.stop == (fault ? api::ExecutionStop::Fault : api::ExecutionStop::Syscall));
          assert(run.pc == cpu.pc && cpu.pc == (fault ? pc : pc + 8));
          assert(cpu.x == expected.x && cpu.q == expected.q && cpu.nzcv == expected.nzcv);
          if (fault) {
            char msg[96];
            std::snprintf(msg, sizeof msg, "%s fault at %#llx (size %zu)", store ? "write" : "read",
                          static_cast<unsigned long long>(address + pos), width);
            assert(run.error && std::strstr(run.error, msg));
          }
          if (denied & 1) assert(!guest.protect(data, page, rw));
          if (denied & 2) assert(!guest.protect(boundary, page, rw));
          assert(!std::memcmp(guest.translate(boundary - 32, 32, Read), bytes.data(), 32));
          assert(!std::memcmp(guest.translate(boundary, 32, Read), bytes.data() + 32, 32));
        }
      }
    }
  }
}

// The frontend reads the high half of LDP first. A fault in either half
// must preserve both destinations and the post-indexed base, even with XZR.
void load_pair() {
  constexpr uint64_t data = code + page;
  constexpr uint64_t boundary = data + page;
  constexpr std::array<uint32_t, 4> ops{
      0xa8c10801, svc,   // ldp x1,x2,[x0],#16
      0xa8c17c01, svc};  // ldp x1,xzr,[x0],#16
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw},
      {boundary, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  std::array<uint8_t, 48> bytes{};
  for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = 3 * i + 1;
  std::memcpy(guest.translate(boundary - 32, 32, Write), bytes.data(), 32);
  std::memcpy(guest.translate(boundary, 16, Write), bytes.data() + 32, 16);
  auto check = [&](size_t left, bool discard, uint64_t tag, int fault_offset) {
    const auto pc = code + (discard ? 8 : 0);
    const auto address = (boundary - left) | tag;
    thread::CpuContext cpu{};
    cpu.pc = pc;
    cpu.x[0] = address;
    cpu.x[1] = cpu.x[2] = UINT64_MAX;
    cpu.nzcv = 0xa0000000;
    const auto run = engine->run(guest, cpu, 2);
    assert(run.pc == cpu.pc && cpu.nzcv == 0xa0000000);
    if (fault_offset >= 0) {
      assert(run.stop == api::ExecutionStop::Fault && cpu.pc == pc);
      assert(cpu.x[0] == address && cpu.x[1] == UINT64_MAX && cpu.x[2] == UINT64_MAX);
      char expected[80];
      std::snprintf(expected, sizeof expected, "read fault at %#llx (size 8)",
                    static_cast<unsigned long long>(address + fault_offset));
      assert(run.error && std::strstr(run.error, expected));
    } else {
      uint64_t values[2];
      std::memcpy(values, bytes.data() + 32 - left, sizeof values);
      assert(run.stop == api::ExecutionStop::Syscall && cpu.pc == pc + 8);
      assert(cpu.x[0] == address + 16 && cpu.x[1] == values[0]);
      assert(cpu.x[2] == (discard ? UINT64_MAX : values[1]));
    }
  };
  for (auto rights : {rw, uint32_t(Read), 0u, rw}) {
    assert(guest.protect(data, page, rights) == 0);
    assert(guest.protect(boundary, page, rights) == 0);
    for (size_t left = 0; left <= 32; ++left) {
      for (bool discard : {false, true}) {
        check(left, discard, 0, rights ? -1 : 8);
        check(left, discard, 0xab00000000000000ULL, rights ? -1 : 8);
      }
    }
  }
  for (bool deny_high : {true, false}) {
    assert(guest.protect(data, page, deny_high ? rw : 0) == 0);
    assert(guest.protect(boundary, page, deny_high ? 0 : rw) == 0);
    for (size_t left = 1; left < 16; ++left)
      for (bool discard : {false, true}) check(left, discard, 0, deny_high || left > 8 ? 8 : 0);
  }
}

// STP writes low first. If only the upper store fails, the first eight
// bytes stay written but post-index writeback must not take place.
void store_pair() {
  constexpr uint64_t data = code + page;
  constexpr uint64_t boundary = data + page;
  constexpr std::array<uint32_t, 6> ops{
      0xa8810801, svc,  // stp x1,x2,[x0],#16
      0xa8817c1f, svc,  // stp xzr,xzr,[x0],#16
      0xa9000000, svc};  // stp x0,x0,[x0]
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw},
      {boundary, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  constexpr uint64_t lo = 0x1122334455667788ULL, hi = 0x99aabbccddeeff00ULL;
  auto check = [&](unsigned denied, size_t left, uint64_t tag, unsigned variant) {
    std::array<uint8_t, 48> expected, observed;
    expected.fill(0x5a);
    std::memcpy(guest.translate(boundary - 32, 32, Write), expected.data(), 32);
    std::memcpy(guest.translate(boundary, 16, Write), expected.data() + 32, 16);
    if (denied & 1) assert(guest.protect(data, page, Read) == 0);
    if (denied & 2) assert(guest.protect(boundary, page, Read) == 0);
    const auto address = tag | (boundary - left);
    const auto pc = code + 8 * variant;
    thread::CpuContext cpu{};
    cpu.pc = pc;
    cpu.x[0] = address;
    cpu.x[1] = lo;
    cpu.x[2] = hi;
    cpu.nzcv = 0xa0000000;
    const uint64_t values[][2] = {{lo, hi}, {0, 0}, {address, address}};
    size_t written = 0;
    for (const auto value : values[variant]) {
      if (((denied & 1) && written < left) || ((denied & 2) && written + 8 > left)) break;
      std::memcpy(expected.data() + 32 - left + written, &value, 8);
      written += 8;
    }
    const auto run = engine->run(guest, cpu, 2);
    assert(run.pc == cpu.pc && cpu.nzcv == 0xa0000000);
    assert(cpu.x[1] == lo && cpu.x[2] == hi);
    if (written == 16) {
      assert(run.stop == api::ExecutionStop::Syscall && cpu.pc == pc + 8);
      assert(cpu.x[0] == address + (variant == 2 ? 0 : 16));
    } else {
      assert(run.stop == api::ExecutionStop::Fault && cpu.pc == pc && cpu.x[0] == address);
      char message[80];
      std::snprintf(message, sizeof message, "write fault at %#llx (size 8)",
                    static_cast<unsigned long long>(address + written));
      assert(run.error && std::strstr(run.error, message));
    }
    std::memcpy(observed.data(), guest.translate(boundary - 32, 32, Read), 32);
    std::memcpy(observed.data() + 32, guest.translate(boundary, 16, Read), 16);
    assert(observed == expected);
    if (denied & 1) assert(guest.protect(data, page, rw) == 0);
    if (denied & 2) assert(guest.protect(boundary, page, rw) == 0);
  };
  for (unsigned denied : {0u, 1u, 2u, 3u, 0u}) {
    for (size_t left = 0; left <= 32; ++left) {
      for (unsigned variant = 0; variant < 3; ++variant) {
        check(denied, left, 0, variant);
        check(denied, left, 0xab00000000000000ULL, variant);
      }
    }
  }
}

// Vary the number of live values before and after LDP. CASP's last use
// of x0 must survive spilling those values for the 128-bit host callback.
void casp_spills() {
  constexpr uint64_t data = code + 2 * page;
  std::vector<uint32_t> ops;
  struct Site {
    uint64_t start, casp;
    unsigned live;
  };
  std::vector<Site> sites;
  auto pc = [&] { return code + ops.size() * 4; };
  auto inc = [&](unsigned i) {
    ops.push_back(0x91000400u + 33 * (12 + i));  // add xn,xn,#1
  };
  for (unsigned before = 0; before <= 14; ++before) {
    for (unsigned live = before; live <= 14; ++live) {
      const auto start = pc();
      for (unsigned i = 0; i < before; ++i) inc(i);
      ops.push_back(0xa9401402);  // ldp x2,x5,[x0]
      for (unsigned i = before; i < live; ++i) inc(i);
      ops.push_back(0xaa0203e4);  // mov x4,x2
      sites.push_back({start, pc(), live});
      ops.push_back(0x4864fc06);  // caspal x4,x5,x6,x7,[x0]
      for (unsigned i = 0; i < live; ++i) inc(i);
      ops.push_back(svc);
    }
  }
  assert(pc() <= data);
  Guest guest;
  std::vector<Segment> segments{
      {code, 2 * page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  using Pair = std::array<uint64_t, 2>;
  Pair current{17, 19};
  std::memcpy(guest.translate(data, sizeof current, Write), current.data(), sizeof current);
  for (bool deny : {false, true, false}) {
    assert(guest.protect(data, page, deny ? uint32_t(Read) : rw) == 0);
    for (const auto& site : sites) {
      thread::CpuContext cpu{};
      cpu.pc = site.start;
      cpu.x[0] = data;
      cpu.x[6] = current[0] + 3;
      cpu.x[7] = current[1] + 5;
      const auto run = engine->run(guest, cpu, 64);
      assert(run.stop == (deny ? api::ExecutionStop::Fault : api::ExecutionStop::Syscall));
      assert(cpu.pc == site.casp + (deny ? 0 : 8 + 4 * site.live) && run.pc == cpu.pc);
      assert(cpu.x[0] == data && cpu.x[2] == current[0]);
      assert(cpu.x[4] == current[0] && cpu.x[5] == current[1]);
      assert(cpu.x[6] == current[0] + 3 && cpu.x[7] == current[1] + 5);
      for (unsigned i = 0; i < site.live; ++i) assert(cpu.x[12 + i] == (deny ? 1 : 2));
      if (!deny) current = {cpu.x[6], cpu.x[7]};
      assert(!std::memcmp(guest.translate(data, sizeof current, Read), current.data(), sizeof current));
    }
  }
  // Enter directly at CASPAL with one mismatching half. Both expected
  // registers must receive the old value and neither half may be stored.
  for (unsigned half : {0u, 1u}) {
    thread::CpuContext cpu{};
    cpu.pc = sites.front().casp;
    cpu.x[0] = data | 0xab00000000000000ULL;
    cpu.x[4] = current[0];
    cpu.x[5] = current[1];
    ++cpu.x[4 + half];
    const auto run = engine->run(guest, cpu, 2);
    assert(run.stop == api::ExecutionStop::Syscall && cpu.pc == sites.front().casp + 8);
    assert(cpu.x[4] == current[0] && cpu.x[5] == current[1]);
    assert(!std::memcmp(guest.translate(data, sizeof current, Read), current.data(), sizeof current));
  }
}

void large_table_invalidation() {
  constexpr uint64_t base = 0x7480000000;
  constexpr uint64_t size = 64ULL << 20;
  constexpr uint64_t first = base + page;
  constexpr uint64_t length = size - 2 * page;
  constexpr std::array<uint32_t, 3> ops{0xf9400001, 0xf9000002, svc};  // ldr x1,[x0]; str x2,[x0]
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  uint64_t out = 0;
  assert(guest.map_anonymous(base, size, rw, true, &out) == 0 && out == base);
  auto visit = [&](uint64_t address, uint32_t protection, uint64_t expected) {
    thread::CpuContext cpu{};
    cpu.pc = code;
    cpu.x[0] = address;
    cpu.x[1] = UINT64_MAX;
    cpu.x[2] = expected + 1;
    const auto run = engine->run(guest, cpu, 8);
    assert(run.stop == (protection == rw ? api::ExecutionStop::Syscall : api::ExecutionStop::Fault));
    assert(cpu.pc == code + (protection == rw ? 12 : protection == Read ? 4 : 0));
    assert(cpu.x[1] == (protection ? expected : UINT64_MAX));
  };
  // Both unaligned edges share a host table page with a writable neighbor.
  auto check = [&](uint32_t protection, uint64_t inside, uint64_t outside) {
    visit(base, rw, outside);
    visit(first, protection, inside);
    visit(base + size / 2, protection, inside);
    visit(first + length - 8, protection, inside);
    visit(first + length, rw, outside);
  };
  check(rw, 0, 0);
  assert(guest.protect(first, length, Read) == 0);
  check(Read, 1, 1);
  assert(guest.protect(first, length, 0) == 0);
  check(0, 1, 2);
  assert(guest.protect(first, length, rw) == 0);
  check(rw, 1, 3);
  assert(guest.deallocate(first, length) == 0);
  check(0, 2, 4);
  assert(guest.map_anonymous(first, length, 0, true, &out) == 0 && out == first);
  check(0, 0, 5);
  assert(guest.protect(first, length, rw) == 0);
  check(rw, 0, 6);
}

// Each private table fault exit supplies the high word of the faulting PC.
// Exercise every high word with bit 31 set in the low word. A successful
// tagged callback must also restore the table for an untagged access in the
// same block, including after an earlier visit faulted.
void table_fault_pcs() {
  constexpr uint64_t data = code + page;
  constexpr uint64_t tag = 0xabull << 56;
  constexpr uint64_t top = arch::arm64::kGuestAddressLimit >> 32;
  constexpr std::array<uint32_t, 4> ops{
      0xc8dffc01,  // ldar x1,[x0]
      0xf9400043,  // ldr x3,[x2]
      0xc89ffc81,  // stlr x1,[x4]
      svc};
  constexpr auto entry = [](uint64_t high) { return (high << 32) | 0xffff0000; };
  Guest guest;
  std::vector<Segment> segments{{data, page, rw, {}, -1, 0, rw}};
  for (uint64_t high = 0; high < top; ++high)
    segments.push_back({entry(high), page, Read | Execute, std::as_bytes(std::span(ops)),
                        -1, 0, Read | Execute});
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = entry(0);
  auto engine = create_engine(guest);
  assert(engine);
  auto* bytes = guest.translate(data, 24, rw);
  assert(bytes);
  for (uint64_t high = 0; high < top; ++high) {
    for (int fail : {0, 2, -1}) {
      const std::array<uint64_t, 3> words{0x123456789abcdef0ull + high, 47 + high, 0};
      std::memcpy(bytes, words.data(), sizeof(words));
      thread::CpuContext cpu{};
      cpu.pc = entry(high);
      cpu.x[0] = tag | (data + (fail == 0 ? page : 0));
      cpu.x[2] = data + 8;
      cpu.x[4] = tag | (data + (fail == 2 ? page : 16));
      const auto result = engine->run(guest, cpu, 4);
      assert(result.stop == (fail < 0 ? api::ExecutionStop::Syscall : api::ExecutionStop::Fault));
      assert(result.pc == cpu.pc && cpu.pc == entry(high) + (fail < 0 ? 16 : fail * 4));
      assert(cpu.x[1] == (fail == 0 ? 0 : words[0]));
      assert(cpu.x[3] == (fail == 0 ? 0 : words[1]));
      uint64_t out;
      std::memcpy(&out, bytes + 16, sizeof(out));
      assert(out == (fail < 0 ? words[0] : 0));
    }
  }
}

// Fill several cold pages, then revisit each translated block with a different
// path through its misalignment test, callback, abort and return branches.
void many_table_fallbacks() {
  constexpr size_t blocks = 256;
  constexpr uint64_t data = code + page;
  constexpr uint64_t boundary = data + page;
  std::array<uint32_t, 4 * blocks> ops{};
  for (size_t i = 0; i < blocks; ++i) {
    ops[4 * i] = 0xf9400001;      // ldr x1,[x0]
    ops[4 * i + 1] = 0x91000421;  // add x1,x1,#1
    ops[4 * i + 2] = 0xf9000001;  // str x1,[x0]
    ops[4 * i + 3] = svc;
  }
  Guest guest;
  std::vector<Segment> segments{
      {code, page, Read | Execute, std::as_bytes(std::span(ops)), -1, 0, Read | Execute},
      {data, page, rw, {}, -1, 0, rw},
      {boundary, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engine = create_engine(guest);
  assert(engine);
  auto visit = [&](uint64_t address, uint32_t protection, uint64_t initial) {
    assert(guest.protect(boundary, page, protection) == 0);
    uint64_t value = initial;
    for (size_t i = 0; i < blocks; ++i) {
      const uint64_t pc = code + 16 * ((i * 113) % blocks);
      thread::CpuContext cpu{};
      cpu.pc = pc;
      cpu.x[0] = address;
      cpu.x[1] = UINT64_MAX;
      const auto run = engine->run(guest, cpu, 4);
      const bool fault = protection != rw;
      assert(run.stop == (fault ? api::ExecutionStop::Fault : api::ExecutionStop::Syscall));
      assert(run.pc == cpu.pc && cpu.pc == pc + (!protection ? 0 : fault ? 8 : 16));
      assert(cpu.x[1] == (protection ? value + 1 : UINT64_MAX));
      if (!fault) ++value;
    }
    return value;
  };
  visit(data + 1, rw, 0);
  const auto value = visit(boundary - 3, rw, 0);
  visit(boundary - 3, Read, value);
  visit(boundary - 3, 0, value);
  visit(boundary - 3, rw, value);
}
}  // namespace

int main() {
  constant_table_slots(arch::arm64::kGuestAddressLimit - page, page - 8);
  constant_table_slots(code + page, 4093);  // across two 4 KiB host pages
  constant_table_slots(code + page, 13);    // unaligned, in one slot
  casp_spills();
  load_pair();
  offset_pairs();
  store_pair();
  table_fault_pcs();
  many_table_fallbacks();
  large_table_invalidation();
  mixed_width_registers();
  broadcast_lanes();
  integer_reductions();
  exclusive_stores();
  exclusive_reservations();
  table_atomics();
#if defined(__x86_64__)
  atomic_alignment();
  atomic_contention(false);
  atomic_contention(true);
#endif
  for (bool tagged : {false, true})
    for (uint32_t op : {ldr_zero, str_q3, ldxr, ldadd, cas}) fault_registers(op, tagged);
  exercise(0x300004000);
  exercise(0x74815e8000);
  exercise(arch::arm64::kGuestAddressLimit - page);
}
