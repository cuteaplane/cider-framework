// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise real private A64 translations with a split table, including cold
// links installed by RegisterBlock and warm links installed during emission.
#pragma once

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <memory>
#include <string_view>
#include <sys/mman.h>
#include <vector>

#ifdef NDEBUG
#error "translation tests require assertions (-UNDEBUG)"
#endif

namespace {
namespace a64 = Dynarmic::A64;
using Dynarmic::HaltReason;
constexpr uint64_t page = 4096, a = 0x1000, b = 0x2000, c = 0x3000;
constexpr uint64_t data = 0x6000;
constexpr uint32_t branch(uint64_t from, uint64_t to) {
  return 0x14000000 | (((to - from) / 4) & 0x03ffffff);
}
constexpr uint32_t add(unsigned reg, unsigned imm = 1) {
  return 0x91000000 | (imm << 10) | (reg << 5) | reg;
}
using Block = std::array<uint32_t, 8>;

// The private stage only adds this field when NativeBridge is built.
template<class Config>
bool guard_entry(Config& config, uint64_t& bypass, uint64_t entry) {
  if constexpr (requires { config.bulk_loops; }) {
    config.bulk_loops[0] = {entry, &bypass, 64};
    return true;
  }
  return false;
}

struct PathOptions {
  uint64_t next = 0, start = a;
  bool wall_clock = true, full_table = false;
};

struct Machine final : a64::UserCallbacks {
  Dynarmic::ExclusiveMonitor monitor{1};
  std::array<void*, 32> pages{};
  static constexpr size_t entries = 1ULL << (39 - 12);
  static constexpr size_t table_bytes = 2 * entries * sizeof(void*);
  void** wide = nullptr;
  std::map<uint64_t, std::vector<uint32_t>> code;
  std::array<uint64_t, page / 8> memory{};
  uint64_t tls = 0x112233, tls_ro = 0xaabbcc, bypass = 0;
  uint64_t ticks = 0, limit = 0, fault = 0;
  bool guarded = false;
  uint64_t last_fetch = 0;
  std::unique_ptr<a64::Jit> jit;

  explicit Machine(bool link, uint64_t guard = 0, PathOptions options = {}) {
    a64::UserConfig config{};
    config.callbacks = this;
    config.global_monitor = &monitor;
    config.tpidr_el0 = &tls;
    config.tpidrro_el0 = &tls_ro;
    config.enable_cycle_counting = true;
    config.wall_clock_cntpct = options.wall_clock;
    config.check_halt_on_memory_access = true;
    config.code_cache_size = 32 * 1024 * 1024;
    config.page_table = pages.data();
    config.page_table_address_space_bits = 16;
    config.writable_page_table_offset = sizeof(pages) / 2;
    config.silently_mirror_page_table = false;
    config.absolute_offset_page_table = true;
    config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    config.only_detect_misalignment_via_page_table_on_page_boundary = true;
    if (!link) config.optimizations &= ~Dynarmic::OptimizationFlag::BlockLinking;
    if (guard) guarded = guard_entry(config, bypass, guard);
    if (options.full_table) {
      // Exercise the production 39-bit group emitter against the small
      // reference table. Only the few accessed pages need backing RAM.
      wide = static_cast<void**>(mmap(nullptr, table_bytes, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
      assert(wide != MAP_FAILED);
      config.page_table = wide;
      config.page_table_address_space_bits = 39;
      config.writable_page_table_offset = table_bytes / 2;
    }
    if (options.next) {
#ifdef CIDER_DYNARMIC_COUNTED_PATHS
      config.max_side_exits = 1;
      using Paths = std::unordered_map<uint64_t, uint64_t>;
      config.counted_paths = std::make_shared<const Paths>(Paths{{options.start, options.next}});
#else
      std::abort();
#endif
    }
    jit = std::make_unique<a64::Jit>(config);
  }

  ~Machine() {
    jit.reset();
    if (wide) munmap(wide, table_bytes);
  }
  void*& slot(uint64_t va, bool write) {
    if (wide) return wide[(write ? entries : 0) + va / page];
    return pages.at((write ? 16 : 0) + va / page);
  }

  void install(uint64_t pc, Block block) {
    assert(pc % page == 0);
    if (code.contains(pc)) jit->InvalidateCacheRange(pc, page);
    code[pc].assign(block.begin(), block.end());
  }
  void reset(uint64_t pc, uint64_t seed) {
    for (size_t i = 0; i < 31; ++i) jit->SetRegister(i, seed + 0x123456789abcdef1ULL * (i + 1));
    for (size_t i = 0; i < 32; ++i) jit->SetVector(i, {seed - i, seed + i});
    jit->SetPC(pc);
    jit->SetSP(0xef80);
    jit->SetPstate((seed & 15) << 28);
    jit->SetFpcr((seed & 3) << 22);
    jit->SetFpsr(0x8000001);
    bypass = 0;
  }
  HaltReason run(uint64_t budget, bool step = false) {
    ticks = fault = 0;
    limit = budget;
    return step ? jit->Step() : jit->Run();
  }
  uint32_t MemoryRead32(uint64_t pc) override {
    last_fetch = pc;
    return code.at(pc - pc % page).at((pc % page) / 4);
  }
  // A group that spans differently mapped pages replays the whole
  // group through callbacks, including successful leading accesses.
  uint64_t access(uint64_t addr, bool write, uint64_t value = 0) {
    assert(!fault && addr % 8 == 0 && addr >= data && addr < data + 2 * page);
    if (auto* bias = slot(addr, write)) {
      auto* host = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(bias) + addr);
      if (write) std::memcpy(host, &value, sizeof(value));
      else std::memcpy(&value, host, sizeof(value));
    } else {
      fault = addr;
      jit->HaltExecution(HaltReason::MemoryAbort);
    }
    return value;
  }
  uint64_t MemoryRead64(uint64_t addr) override { return access(addr, false); }
  void MemoryWrite64(uint64_t addr, uint64_t value) override { access(addr, true, value); }
  bool MemoryWriteExclusive64(uint64_t addr, uint64_t value, uint64_t expected) override {
    if (access(addr, false) != expected || fault) return false;
    access(addr, true, value);
    return !fault;
  }
  void AddTicks(uint64_t n) override { ticks += n; }
  uint64_t GetTicksRemaining() override { return limit > ticks ? limit - ticks : 0; }
  uint64_t GetCNTPCT() override { return ticks; }
  uint8_t MemoryRead8(uint64_t) override { std::abort(); }
  uint16_t MemoryRead16(uint64_t) override { std::abort(); }
  a64::Vector MemoryRead128(uint64_t) override { std::abort(); }
  void MemoryWrite8(uint64_t, uint8_t) override { std::abort(); }
  void MemoryWrite16(uint64_t, uint16_t) override { std::abort(); }
  void MemoryWrite32(uint64_t, uint32_t) override { std::abort(); }
  void MemoryWrite128(uint64_t, a64::Vector) override { std::abort(); }
  void InterpreterFallback(uint64_t, size_t) override { std::abort(); }
  void CallSVC(uint32_t) override { jit->HaltExecution(HaltReason::UserDefined1); }
  void ExceptionRaised(uint64_t, a64::Exception) override { std::abort(); }
};

struct Comparison {
  Machine reference, candidate;
  unsigned runs = 0;

  explicit Comparison(uint64_t guard = 0, uint64_t next = 0)
      : reference(false, guard), candidate(true, guard, {.next = next, .full_table = next != 0}) {}
  void install(uint64_t pc, Block code) {
    reference.install(pc, code);
    candidate.install(pc, code);
  }
  void seed(uint64_t pc, uint64_t n) {
    reference.reset(pc, n);
    candidate.reset(pc, n);
  }
  void compare(uint64_t budget, HaltReason expected = {}, bool step = false) {
    const auto left = reference.run(budget, step);
    const auto right = candidate.run(budget, step);
    const auto& ref = *reference.jit;
    const auto& jit = *candidate.jit;
    assert(left == expected && right == left);
    if (reference.ticks != candidate.ticks || reference.fault != candidate.fault) {
      std::fprintf(stderr, "case %u budget %lu pc %lx/%lx ticks %lu/%lu fault %lx/%lx\n",
                   runs, budget, ref.GetPC(), jit.GetPC(), reference.ticks, candidate.ticks,
                   reference.fault, candidate.fault);
      std::abort();
    }
    assert(ref.GetPC() == jit.GetPC() && ref.GetSP() == jit.GetSP());
    assert(ref.GetRegisters() == jit.GetRegisters() && ref.GetVectors() == jit.GetVectors());
    assert(ref.GetPstate() == jit.GetPstate() && ref.GetFpcr() == jit.GetFpcr() && ref.GetFpsr() == jit.GetFpsr());
    assert(reference.tls == candidate.tls && reference.tls_ro == candidate.tls_ro);
    assert(reference.memory == candidate.memory && reference.bypass == candidate.bypass);
    ++runs;
  }
};
}  // namespace
