// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise real private A64 translations with a split table, including cold
// links installed by RegisterBlock and warm links installed during emission.
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <map>
#include <memory>
#include <string_view>

#ifdef NDEBUG
#error "translation_adjacent_test requires assertions (-UNDEBUG)"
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
bool guard_entry(Config& config, uint64_t& bypass) {
  if constexpr (requires { config.bulk_loops; }) {
    config.bulk_loops[0] = {b, &bypass, 64};
    return true;
  }
  return false;
}

struct Machine final : a64::UserCallbacks {
  Dynarmic::ExclusiveMonitor monitor{1};
  std::array<void*, 32> pages{};
  std::map<uint64_t, Block> code;
  std::array<uint64_t, page / 8> memory{};
  uint64_t tls = 0x112233, tls_ro = 0xaabbcc, bypass = 0;
  uint64_t ticks = 0, limit = 0, fault = 0;
  bool guarded = false;
  std::unique_ptr<a64::Jit> jit;

  explicit Machine(bool link, bool guard = false) {
    a64::UserConfig config{};
    config.callbacks = this;
    config.global_monitor = &monitor;
    config.tpidr_el0 = &tls;
    config.tpidrro_el0 = &tls_ro;
    config.enable_cycle_counting = true;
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
    if (guard) guarded = guard_entry(config, bypass);
    jit = std::make_unique<a64::Jit>(config);
  }

  void install(uint64_t pc, Block block) {
    assert(pc % page == 0);
    if (code.contains(pc)) jit->InvalidateCacheRange(pc, page);
    code[pc] = block;
  }
  void reset(uint64_t pc, uint64_t seed) {
    for (size_t i = 0; i < 31; ++i) jit->SetRegister(i, seed + 0x123456789abcdef1ULL * (i + 1));
    for (size_t i = 0; i < 32; ++i) jit->SetVector(i, {seed - i, seed + i});
    jit->SetPC(pc);
    jit->SetSP(0xef80);
    jit->SetPstate((seed & 15) << 28);
    jit->SetFpcr((seed & 3) << 22);
    jit->SetFpsr(0x8000011);
    bypass = 0;
  }
  HaltReason run(uint64_t budget, bool step = false) {
    ticks = fault = 0;
    limit = budget;
    return step ? jit->Step() : jit->Run();
  }
  uint32_t MemoryRead32(uint64_t pc) override {
    return code.at(pc - pc % page).at((pc % page) / 4);
  }
  uint64_t MemoryRead64(uint64_t addr) override {
    fault = addr;
    jit->HaltExecution(HaltReason::MemoryAbort);
    return 0;
  }
  void MemoryWrite64(uint64_t addr, uint64_t) override {
    fault = addr;
    jit->HaltExecution(HaltReason::MemoryAbort);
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

  explicit Comparison(bool guard = false) : reference(false, guard), candidate(true, guard) {}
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
    assert(reference.ticks == candidate.ticks && reference.fault == candidate.fault);
    assert(ref.GetPC() == jit.GetPC() && ref.GetSP() == jit.GetSP());
    assert(ref.GetRegisters() == jit.GetRegisters() && ref.GetVectors() == jit.GetVectors());
    assert(ref.GetPstate() == jit.GetPstate() && ref.GetFpcr() == jit.GetFpcr() && ref.GetFpsr() == jit.GetFpsr());
    assert(reference.tls == candidate.tls && reference.tls_ro == candidate.tls_ro);
    assert(reference.memory == candidate.memory && reference.bypass == candidate.bypass);
    ++runs;
  }
};

// A dedicated two-block fixture proves a fall-through link was installed.
// Zydis calls the original JG "jnle". Only the adjacent arm emits JLE.
void check_link_shape(bool baseline) {
  Machine m(true);
  m.install(a, {add(0), branch(a + 4, b)});
  m.install(b, {add(1), branch(b + 4, a)});
  m.reset(a, 0);
  assert(!m.run(128));
  const auto count = [&] {
    const auto lines = m.jit->Disassemble();
    return std::count_if(lines.begin(), lines.end(), [](const auto& line) {
      return line.find("  jle ") != std::string_view::npos;
    });
  };
  assert(count() == (baseline ? 0 : 1));
  // The old successor is physically adjacent but no longer valid. The
  // replacement is appended elsewhere and must use the normal taken JG.
  m.install(b, {add(1, 7), branch(b + 4, a)});
  const auto before = m.jit->GetRegister(1);
  assert(!m.run(4) && m.jit->GetRegister(1) == before + 7);
  assert(count() == 0);
  m.jit->ClearCache();
  assert(!m.run(4) && m.jit->GetRegister(1) == before + 14);
  assert(count() == (baseline ? 0 : 1));
}

void check_boundaries(Comparison& t, uint64_t pc) {
  const auto next = pc + page;
  t.install(pc, {0xf1000400, branch(pc + 4, next)});  // subs x0,x0,#1
  t.install(next, {0x9a020021, branch(next + 4, pc)});  // adc x1,x1,x2
  for (uint64_t seed = 0; seed < 16; ++seed) {
    // Enter the successor independently, including after changing every
    // register. A short slice retains the original block-level semantics.
    for (auto start : {pc, next}) {
      for (unsigned budget : {1, 2, 3, 4, 5, 6, 127, 8192}) {
        t.seed(start, seed);
        for (auto* m : {&t.reference, &t.candidate}) m->jit->SetRegister(0, seed & 1 ? 0 : 1);
        t.compare(budget);
        const auto blocks = (budget + 1) / 2;
        assert(t.candidate.ticks == 2 * blocks);
        assert(t.candidate.jit->GetPC() == (blocks % 2 ? (start == pc ? next : pc) : start));
      }
    }
  }
  t.seed(pc, 0);
  for (auto expected : {pc + 4, next, next + 4, pc}) {
    t.compare(1, HaltReason::Step, true);
    assert(t.candidate.ticks == 1 && t.candidate.jit->GetPC() == expected);
  }
}

void check_replacement(Comparison& t) {
  t.install(a, {add(0), branch(a + 4, b)});
  t.install(b, {add(1), branch(b + 4, a)});
  t.install(c, {0xd61f0260});  // br x19
  unsigned dx = 1, dy = 1;
  for (unsigned i = 1; i <= 16; ++i) {
    // Alternate invalidating each end, keeping the other translation live.
    if (i % 2 == 0) {
      dx = i;
      t.install(a, {add(0, dx), branch(a + 4, b)});
    } else if (i > 1) {
      dy = i;
      t.install(b, {add(1, dy), branch(b + 4, a)});
    }
    for (uint64_t start : {a, b, c, a}) {
      t.seed(start, i * 4);
      for (auto* m : {&t.reference, &t.candidate}) m->jit->SetRegister(19, b);
      const auto x = t.candidate.jit->GetRegister(0);
      const auto y = t.candidate.jit->GetRegister(1);
      t.compare(start == c ? 5 : 4);
      assert(t.candidate.jit->GetRegister(0) == x + dx);
      assert(t.candidate.jit->GetRegister(1) == y + dy);
    }
  }
  t.install(b, {0xd4001001});  // svc #0x80
  for (unsigned i = 0; i < 2; ++i) {
    t.seed(a, 0);
    t.compare(2);
    assert(t.candidate.jit->GetPC() == b && t.candidate.ticks == 2);
    t.compare(1, HaltReason::UserDefined1);
    assert(t.candidate.jit->GetPC() == b + 4);
  }
}

void check_faults(Comparison& t) {
  t.install(a, {add(0), branch(a + 4, b)});
  // First write succeeds. The second access faults unless both data slots
  // refer to the same backing. Leave the translations live across remaps.
  for (bool store : {false, true}) {
    t.install(b, {0xf9000100, add(1), store ? 0xf9000121u : 0xf9400122u, add(3), branch(b + 16, a)});
    for (unsigned i = 0; i < 8; ++i) {
      const bool alias = i % 3 == 1;
      t.seed(a, i * 4);
      for (auto* m : {&t.reference, &t.candidate}) {
        m->jit->SetRegister(8, data);
        m->jit->SetRegister(9, data + page);
        m->memory.fill(0);
        auto* ptr = reinterpret_cast<uint8_t*>(m->memory.data()) + (i % 2) * 64;
        m->pages[16 + data / page] = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(ptr) - data);
        auto* alias_bias = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(ptr) - data - page);
        m->pages[(store ? 16 : 0) + data / page + 1] = alias ? alias_bias : nullptr;
      }
      const auto before = t.candidate.jit->GetRegisters();
      t.compare(7, alias ? HaltReason{} : HaltReason::MemoryAbort);
      const auto& m = t.candidate;
      assert(m.jit->GetRegister(0) == before[0] + 1 && m.jit->GetRegister(1) == before[1] + 1);
      assert(m.memory[(i % 2) * 8] == (before[store && alias ? 1 : 0] + 1));
      assert(m.jit->GetRegister(2) == (alias && !store ? before[0] + 1 : before[2]));
      assert(m.jit->GetRegister(3) == before[3] + alias);
      assert(m.jit->GetPC() == (alias ? a : b + 8) && m.fault == (alias ? 0 : data + page));
      if (!alias) {
        // Repair the second mapping and resume at the fault. Poison the
        // first store to detect replay of any pre-fault side effects.
        const size_t slot = (i % 2) * 8;
        for (auto* cpu : {&t.reference, &t.candidate}) {
          cpu->memory[slot] = 0xabcdef;
          const auto other = reinterpret_cast<uintptr_t>(cpu->memory.data() + 32);
          cpu->memory[32] = 0x987654;
          cpu->pages[(store ? 16 : 0) + data / page + 1] = reinterpret_cast<void*>(other - data - page);
        }
        t.compare(3);
        assert(m.ticks == 3 && m.jit->GetPC() == a && m.memory[slot] == 0xabcdef);
        assert(m.jit->GetRegister(1) == before[1] + 1 && m.jit->GetRegister(3) == before[3] + 1);
        assert(store ? m.memory[32] == before[1] + 1 : m.jit->GetRegister(2) == 0x987654);
      }
    }
  }
}

void check_guard() {
  Comparison t(true);
  if (!t.candidate.guarded) return;
  t.install(a, {add(0), branch(a + 4, b)});
  t.install(b, {add(1), branch(b + 4, a)});
  for (int i = 0; i < 3; ++i) {
    t.seed(a, 0);
    t.compare(4, HaltReason::UserDefined4);
    assert(t.candidate.ticks == 2 && t.candidate.jit->GetPC() == b);
    for (auto* m : {&t.reference, &t.candidate}) m->bypass = m->jit->GetRegister(2);
    t.compare(2);
    assert(t.candidate.bypass == 0 && t.candidate.jit->GetPC() == a);
  }
  std::printf("entry guard: %u comparisons\n", t.runs);
}

uint64_t now() {
  timespec t{};
  assert(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) == 0);
  return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

// Vary the starting alignment with previously translated, unrelated blocks.
// A scrambled compile order is the non-adjacent control for the same code.
enum class Work { branches, independent, dependent, loads };

void bench(const char* label, Work kind, bool scrambled = false) {
  constexpr size_t blocks = 64, loops = 4096;
  constexpr uint64_t start = 0x180000000;
  std::array<double, 16> layouts{};
  for (size_t pad = 0; pad < layouts.size(); ++pad) {
    Machine m(true);
    for (size_t i = 0; i < pad; ++i) {
      const auto pc = start - (i + 1) * page;
      m.install(pc, {branch(pc, pc)});  // self-link, never executed
      m.jit->Pretranslate(pc);
    }
    for (size_t i = 0; i < blocks; ++i) {
      const auto pc = start + i * page;
      const auto next = start + (i + 1) % blocks * page;
      const auto end = branch(pc + 4, next);
      switch (kind) {
        case Work::branches: m.install(pc, {branch(pc, next)}); break;
        case Work::independent: m.install(pc, {add(i % 8), end}); break;
        case Work::dependent: m.install(pc, {add(0), end}); break;
        case Work::loads: m.install(pc, {0xf9400129, end}); break;  // ldr x9,[x9]
      }
    }
    for (size_t i = 0; i < blocks; ++i) {
      const size_t index = scrambled ? (i * 17) % blocks : i;
      m.jit->Pretranslate(start + index * page);
    }
    m.reset(start, 0);
    for (size_t i = 0; i < m.memory.size(); ++i) m.memory[i] = data + ((i + 17) % m.memory.size()) * 8;
    m.pages[data / page] = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(m.memory.data()) - data);
    m.jit->SetRegister(9, data);
    const auto cost = blocks * (kind == Work::branches ? 1 : 2);
    assert(!m.run(128 * cost));
    std::array<double, 3> samples{};
    for (auto& sample : samples) {
      const auto x = m.jit->GetRegister(0);
      const auto begin = now();
      const auto stop = m.run(loops * cost);
      sample = double(now() - begin) / (loops * blocks);
      assert(!stop && m.ticks == loops * cost && m.jit->GetPC() == start);
      const auto added = kind == Work::independent ? loops * blocks / 8
                       : kind == Work::dependent ? loops * blocks : 0;
      assert(m.jit->GetRegister(0) == x + added);
      assert(m.jit->GetRegister(9) == data);
    }
    std::sort(samples.begin(), samples.end());
    layouts[pad] = samples[1];
  }
  std::sort(layouts.begin(), layouts.end());
  std::printf("%s %.4f ns/block [%.4f %.4f]\n", label, (layouts[7] + layouts[8]) / 2, layouts[0], layouts[15]);
}
}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--bench") {
    bench("branch", Work::branches);
    bench("independent", Work::independent);
    bench("dependent", Work::dependent);
    bench("load", Work::loads);
    bench("scrambled", Work::independent, true);
    return 0;
  }
  const bool baseline = argc == 2 && std::string_view(argv[1]) == "--baseline";
  assert(argc == 1 || baseline);
  check_link_shape(baseline);
  Comparison t;
  for (auto start : {a, (uint64_t{1} << 32) - page, (uint64_t{127} << 32) + 0x80000000,
                     (uint64_t{1} << 39) - page}) {
    check_boundaries(t, start);
  }
  check_replacement(t);
  check_faults(t);
  check_guard();
  std::printf("direct links: %u comparisons\n", t.runs);
}
