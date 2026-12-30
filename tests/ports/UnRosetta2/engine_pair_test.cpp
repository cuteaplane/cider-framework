// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/exec/dynarmic_pair.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <array>
#include <barrier>
#include <cassert>
#include <cstring>
#include <span>
#include <string>
#include <thread>
#include <vector>

using namespace cider;
using namespace cider::unrosetta2;

namespace {
using Cpu = thread::CpuContext;
constexpr uint64_t code = 0x100000000, page = arch::arm64::kPageSize;
constexpr uint64_t data = code + page, dest = data + page;
constexpr uint32_t rw = Read | Write, rx = Read | Execute, svc = 0xd4001001;
constexpr uint64_t reserve = code + 24, store = code + 32, cas = code + 40;
constexpr uint64_t load = code + 48, retry = code + 56;
constexpr std::array<uint32_t, 21> ops{
    0xd53bd045, 0xd53bd066,  // mrs x5,tpidr_el0; mrs x6,tpidrro_el0
    0xf8220004, 0xf1000421,  // ldadd x2,x4,[x0]; subs x1,x1,#1
    0x54ffffc1, svc,         // b.ne -8
    0xc85f7c04, 0xd61f0260,  // ldxr x4,[x0]; br x19 (budget boundary)
    0xc8037c01, svc,         // stxr w3,x1,[x0]
    0xc8a47c01, svc,         // cas x4,x1,[x0]
    0xf9400005, svc,         // ldr x5,[x0]
    0xc85f7c04, 0x91000484,  // ldxr x4,[x0]; add x4,x4,#1
    0xc8037c04, 0x35ffffa3,  // stxr w3,x4,[x0]; cbnz w3,-12
    0xf1000421, 0x54ffff61,  // subs x1,x1,#1; b.ne -20
    svc};

Cpu context(uint64_t pc, uint64_t value = 0) {
  Cpu cpu{};
  cpu.pc = pc;
  cpu.x[0] = data;
  cpu.x[1] = value;
  cpu.x[2] = 1;
  cpu.x[3] = UINT64_MAX;
  cpu.x[19] = store;
  return cpu;
}

void parallel(auto worker) {
  std::barrier start(2);
  std::thread other([&] {
    start.arrive_and_wait();
    worker(1);
  });
  start.arrive_and_wait();
  worker(0);
  other.join();
}
}  // namespace

int main() {
  Guest guest;
  std::string error;
  std::vector<Segment> segments{
      {code, page, rx, std::as_bytes(std::span(ops)), -1, 0, rx},
      {data, page, rw, {}, -1, 0, rw}};
  assert(guest.install(segments, error));
  guest.pc = code;
  auto engines = create_engine_pair(guest);
  auto* observer = guest.observer;
  assert(engines[0] && engines[1] && observer);
  auto rejected = create_engine_pair(guest);
  assert(!rejected[0] && !rejected[1] && guest.observer == observer);

  auto word = [&] {
    uint64_t value;
    const auto* p = guest.translate(data, sizeof(value), Read);
    assert(p);
    std::memcpy(&value, p, sizeof(value));
    return value;
  };
  auto run = [&](unsigned i, Cpu cpu, size_t budget = 2, RunStop stop = RunStop::Syscall) {
    const auto result = engines[i]->run(guest, cpu, budget);
    assert(result.stop == stop && result.pc == cpu.pc);
    return cpu;
  };
  auto fault = [&](unsigned i, uint64_t pc, const char* reason) {
    auto cpu = context(pc);
    const auto result = engines[i]->run(guest, cpu, 8);
    assert(result.stop == RunStop::Fault && result.pc == pc && cpu.pc == pc);
    assert(result.error && std::strstr(result.error, reason));
  };

  // Direct writable table versus a tagged callback on the same word.
  parallel([&](unsigned i) {
    auto cpu = context(code, 50000);
    if (i) cpu.x[0] |= 0xabULL << 56;
    cpu.tpidr_el0 = 0x400 + i;
    cpu.tpidrro_el0 = 0x900 - i;
    cpu = run(i, cpu, 200000);
    assert(cpu.pc == reserve && !cpu.x[1]);
    assert(cpu.x[5] == 0x400 + i && cpu.x[6] == 0x900 - i);
    assert(cpu.tpidr_el0 == cpu.x[5] && cpu.tpidrro_el0 == cpu.x[6]);
  });
  assert(word() == 100000);

  // Count only successful stores. A stuck retry loop must exhaust its budget.
  parallel([&](unsigned i) {
    const auto cpu = run(i, context(retry, 4096), 500000);
    assert(cpu.pc == code + sizeof(ops) && !cpu.x[1] && !cpu.x[3]);
  });
  constexpr uint64_t total = 100000 + 2 * 4096;
  assert(word() == total);

  auto begin = [&](unsigned i, uint64_t next) {
    auto cpu = run(i, context(reserve, next), 2, RunStop::Budget);
    assert(cpu.pc == store && cpu.x[4] == word());
    return cpu;
  };
  // Resume the exact saved context on the same CPU without another entry.
  for (unsigned i : {0, 1}) {
    const auto next = word() + 1;
    assert(run(i, begin(i, next)).x[3] == 0 && word() == next);
  }
  const auto original = word();
  // Even a read-only B entry breaks A's reservation under the pair policy.
  auto pending = begin(0, 89);
  assert(run(1, context(load)).x[5] == original);
  assert(run(0, pending).x[3] == 1 && word() == original);

  pending = begin(0, original);
  const auto peer = begin(1, 88);
  assert(run(0, pending).x[3] == 1);
  assert(run(1, peer).x[3] == 1 && word() == original);

  // CAS ABA restores the bytes but must not restore CPU 0's reservation.
  pending = begin(0, 89);
  auto exchange = [&](uint64_t old, uint64_t next) {
    auto cpu = context(cas, next);
    cpu.x[4] = old;
    assert(run(1, cpu).x[4] == old && word() == next);
  };
  exchange(original, 33);
  exchange(33, original);
  assert(run(0, pending).x[3] == 1 && word() == original);

  // Revoke a live reservation without running the peer. Race the lazy
  // read-table fill after each protection change, then reject a write.
  for (unsigned i : {0, 1}) {
    pending = begin(i, 1);
    assert(!guest.protect(data, page, Read));
    assert(!guest.protect(data, page, rw));
    assert(run(i, pending).x[3] == 1 && word() == original);
    assert(!guest.protect(data, page, Read));
    parallel([&](unsigned id) { assert(run(id, context(load)).x[5] == original); });
    fault(i, code + 8, "write fault");
    assert(word() == original);
    assert(!guest.protect(data, page, rw));
  }

  uint64_t out = 0;
  assert(!guest.map_anonymous_fixed_replace(data, page, rw, &out) && out == data);
  for (unsigned i : {0, 1}) assert(run(i, context(load)).x[5] == 0);
  for (unsigned n : {5, 19, 1}) {
    assert(!guest.map_anonymous_fixed_replace(dest, page, rw, &out) && out == dest);
    const std::array<uint32_t, 2> block{0x91000000u | (n << 10), svc};  // add x0,x0,#n
    auto* bytes = guest.translate(dest, sizeof(block), rw);
    assert(bytes);
    std::memcpy(bytes, block.data(), sizeof(block));
    for (unsigned i : {0, 1}) fault(i, dest, "instruction fetch fault");
    assert(!guest.protect(dest, page, rx));
    for (unsigned i : {0, 1}) assert(run(i, context(dest)).x[0] == data + n);
  }

  engines[0].reset();
  assert(guest.observer == observer);
  assert(!guest.deallocate(data, page));
  fault(1, load, "read fault");
  engines[1].reset();
  assert(!guest.observer);
}
