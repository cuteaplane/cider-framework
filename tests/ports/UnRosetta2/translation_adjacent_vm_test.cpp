// SPDX-License-Identifier: GPL-3.0-or-later
// A translated direct predecessor must lose its fall-through path as soon
// as the executable successor is replaced, even at the same guest address.
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <span>
#include <vector>

#ifdef NDEBUG
#error "translation_adjacent_vm_test requires assertions (-UNDEBUG)"
#endif

using namespace cider;
using namespace cider::unrosetta2;
using Stop = api::ExecutionStop;

int main() {
  constexpr uint64_t page = arch::arm64::kPageSize;
  constexpr uint64_t dest = 0x200000000, source = dest - page, data = dest + page;
  constexpr uint32_t rw = Read | Write, rx = Read | Execute;
  constexpr std::array<uint32_t, 2> first{
      0x91000400, 0x14000000 | (page / 4 - 1)};  // add x0,x0,#1; b dest
  Guest guest;
  std::vector<Segment> segments{
      {source, page, rx, std::as_bytes(std::span(first)), -1, 0, rx},
      {data, page, rw, {}, -1, 0, rw}};
  std::string error;
  assert(guest.install(segments, error));
  guest.pc = source;
  auto engine = create_engine(guest);
  assert(engine);
  auto replace = [&](uint32_t n) {
    uint64_t out = 0;
    assert(!guest.map_anonymous_fixed_replace(dest, page, rw, &out) && out == dest);
    const std::array<uint32_t, 4> second{
        0x91000000 | (n << 10),  // add x0,x0,#n
        0xf9000100, 0xf9400122,  // str x0,[x8]; ldr x2,[x9]
        0xd4001001};             // svc #0x80
    auto* p = guest.translate(dest, sizeof(second), Write);
    assert(p);
    std::memcpy(p, second.data(), sizeof(second));
    assert(!guest.protect(dest, page, rx));
  };
  char fault_address[32]{};
  std::snprintf(fault_address, sizeof(fault_address), "%#llx", static_cast<unsigned long long>(data + page));
  auto check = [&](uint64_t n) {
    for (bool stop : {false, false, true}) {
      thread::CpuContext cpu{};
      cpu.pc = source;
      cpu.x[8] = data;
      cpu.x[9] = data + page;
      cpu.nzcv = 0xa0000000;
      if (stop) {
        const auto boundary = engine->run(guest, cpu, 2);
        assert(boundary.stop == Stop::Budget && boundary.pc == dest && cpu.pc == dest);
        assert(cpu.x[0] == 1);
        cpu.x[0] += 100;  // Re-enter from the scheduler with changed state.
      }
      const uint64_t value = 1 + n + (stop ? 100 : 0);
      const auto fault = engine->run(guest, cpu, 16);
      assert(fault.stop == Stop::Fault && fault.pc == dest + 8 && cpu.pc == dest + 8);
      assert(fault.error && std::strstr(fault.error, fault_address));
      auto* p = guest.translate(data, sizeof(value), rw);
      assert(p && !std::memcmp(p, &value, sizeof(value)));
      assert(cpu.x[0] == value && cpu.x[2] == 0 && cpu.nzcv == 0xa0000000);
      // Redirect the faulting load. The preceding store must not replay.
      const uint64_t marker = ~value;
      std::memcpy(p, &marker, sizeof(marker));
      cpu.x[9] = data;
      const auto done = engine->run(guest, cpu, 8);
      assert(done.stop == Stop::Syscall && done.pc == dest + 16 && cpu.pc == dest + 16);
      assert(cpu.x[0] == value && cpu.x[2] == marker && cpu.nzcv == 0xa0000000);
    }
  };
  replace(7);
  check(7);
  const auto pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    replace(23);
    check(23);
    _exit(0);
  }
  int status = 0;
  assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  check(7);
  // Revoke execute permission after both paths are warm. Expiring at
  // the edge still takes precedence over fetching from the revoked page.
  assert(!guest.protect(dest, page, Read));
  for (size_t budget : {2, 3, 3}) {
    thread::CpuContext cpu{};
    cpu.pc = source;
    const auto result = engine->run(guest, cpu, budget);
    assert(result.pc == dest && cpu.x[0] == 1);
    assert(result.stop == (budget == 2 ? Stop::Budget : Stop::Fault));
    if (budget > 2) assert(result.error && std::strstr(result.error, "instruction fetch fault"));
  }
  replace(9);
  check(9);
  engine.reset();
  engine = create_engine(guest);
  assert(engine);
  check(9);
}
