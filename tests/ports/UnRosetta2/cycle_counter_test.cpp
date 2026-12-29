// SPDX-License-Identifier: GPL-3.0-or-later
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <cstdlib>

namespace {
namespace a64 = Dynarmic::A64;
constexpr uint64_t start = 0x1000;
constexpr uint64_t data = 0x2000;

// Force the slow memory callbacks and sample the guest counter inside a
// loop. CNTPCT with wall_clock_cntpct disabled flushes and reloads ticks.
struct Counter final : a64::UserCallbacks {
  uint64_t elapsed = 0, limit = 0, word = 0, reads = 0, writes = 0;
  uint64_t shorten = 0;

  uint32_t MemoryRead32(uint64_t addr) override {
    constexpr std::array<uint32_t, 7> ops{
        0x9100058c, 0x14000001,  // add x12,x12,#1; b +4
        0xd53be021, 0xf9400003,  // mrs x1,cntpct_el0; ldr x3,[x0]
        0x8b0c0063, 0xf9000003,  // add x3,x3,x12; str x3,[x0]
        0xd61f0040};             // br x2
    return ops.at((addr - start) / 4);
  }
  uint64_t MemoryRead64(uint64_t addr) override {
    assert(addr == data);
    ++reads;
    return word;
  }
  void MemoryWrite64(uint64_t addr, uint64_t value) override {
    assert(addr == data);
    ++writes;
    word = value;
  }
  void AddTicks(uint64_t ticks) override {
    elapsed += ticks;
    if (shorten && elapsed == 2) limit = shorten;
    assert(elapsed <= limit);
  }
  uint64_t GetTicksRemaining() override { return limit - elapsed; }
  uint64_t GetCNTPCT() override { return elapsed; }
  uint8_t MemoryRead8(uint64_t) override { std::abort(); }
  uint16_t MemoryRead16(uint64_t) override { std::abort(); }
  a64::Vector MemoryRead128(uint64_t) override { std::abort(); }
  void MemoryWrite8(uint64_t, uint8_t) override { std::abort(); }
  void MemoryWrite16(uint64_t, uint16_t) override { std::abort(); }
  void MemoryWrite32(uint64_t, uint32_t) override { std::abort(); }
  void MemoryWrite128(uint64_t, a64::Vector) override { std::abort(); }
  void InterpreterFallback(uint64_t, size_t) override { std::abort(); }
  void CallSVC(uint32_t) override { std::abort(); }
  void ExceptionRaised(uint64_t, a64::Exception) override { std::abort(); }
};

void check(bool split, bool pinned) {
  Counter counter;
  Dynarmic::ExclusiveMonitor monitor{1};
  std::array<void*, 32> pages{};
  a64::UserConfig config{};
  config.callbacks = &counter;
  config.global_monitor = &monitor;
  config.enable_cycle_counting = true;
  config.wall_clock_cntpct = false;
  config.page_table = pages.data();
  config.page_table_address_space_bits = 16;
  config.writable_page_table_offset = split ? sizeof(pages) / 2 : 0;
  config.code_cache_size = 32 * 1024 * 1024;
  if (pinned) config.pinned_regs[0] = 12;
  a64::Jit jit(config);
  jit.SetPC(start);
  jit.SetRegister(0, data);
  jit.SetRegister(2, start);
  for (uint64_t n : {1, 4096, 17}) {
    const auto before = jit.GetRegister(12);
    counter.elapsed = counter.reads = counter.writes = counter.word = 0;
    counter.shorten = n == 17 ? 7 * n : 0;
    counter.limit = counter.shorten ? (uint64_t{1} << 33) : 7 * n;
    assert(!jit.Run());
    assert(jit.GetPC() == start && jit.GetRegister(12) == before + n);
    assert(counter.elapsed == n * 7 && jit.GetRegister(1) == n * 7 - 5);
    assert(counter.reads == n && counter.writes == n);
    assert(counter.word == n * before + n * (n + 1) / 2);
  }
  counter.shorten = counter.elapsed = 0;
  counter.limit = 7;
  for (uint64_t i = 1; i <= 7; ++i) {
    assert(jit.Step() == Dynarmic::HaltReason::Step);
    assert(counter.elapsed == i && jit.GetPC() == start + (i % 7) * 4);
  }
}
}  // namespace

int main() {
  check(false, false);
  check(true, false);
  check(true, true);
}
