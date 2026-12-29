// SPDX-License-Identifier: GPL-3.0-or-later
// Differential A64/x64 test for single scalar and Q accesses. The reference has
// an empty, unsplit page table and must call back for every memory operation.
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <sys/mman.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#ifdef NDEBUG
#error "scalar_memory requires assertions (-UNDEBUG)"
#endif

namespace {
namespace a64 = Dynarmic::A64;
using Dynarmic::HaltReason;
using Block = std::vector<uint32_t>;
constexpr uint64_t pc = 0x10000, limit = 1ull << 39, page = 4096;
constexpr uint64_t base = limit - 2 * page, alias = 0x20000;
constexpr size_t slots = limit / page, table_bytes = 2 * slots * sizeof(void*);
enum class Mapping { Normal, ReadOnly, Missing, Replacement, Callback };

struct Access {
  uint64_t va;
  size_t width;
  bool store;
  bool operator==(const Access&) const = default;
};

struct Machine final : a64::UserCallbacks {
  Dynarmic::ExclusiveMonitor monitor{1};
  std::array<void*, 16> empty{};
  void** table = nullptr;
  uint64_t tls = 0x1122334455, tls_ro = 0x123456;
  std::unique_ptr<a64::Jit> jit;
  Block ops;
  std::array<std::array<uint8_t, page>, 3> data{};
  Mapping mode{};
  uint64_t ticks = 0, budget = 0;
  std::vector<Access> calls;
  std::optional<Access> fault;

  explicit Machine(bool split) {
    a64::UserConfig c{};
    c.callbacks = this;
    c.global_monitor = &monitor;
    c.tpidr_el0 = &tls;
    c.tpidrro_el0 = &tls_ro;
    c.enable_cycle_counting = true;
    c.check_halt_on_memory_access = true;
    c.code_cache_size = 32 << 20;
    c.page_table = empty.data();
    c.page_table_address_space_bits = 16;
    c.absolute_offset_page_table = true;
    c.silently_mirror_page_table = false;
    c.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    c.only_detect_misalignment_via_page_table_on_page_boundary = true;
    if (split) {
      table = static_cast<void**>(mmap(nullptr, table_bytes, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
      assert(table != MAP_FAILED);
      c.page_table = table;
      c.page_table_address_space_bits = 39;
      c.writable_page_table_offset = slots * sizeof(void*);
    }
    jit = std::make_unique<a64::Jit>(c);
  }

  ~Machine() override {
    jit.reset();
    if (table) munmap(table, table_bytes);
  }

  void install(const Block& block) {
    jit->InvalidateCacheRange(pc, page);
    ops = block;
    ops.push_back(0x14000000u | ((0u - uint32_t(block.size())) & 0x03ffffff));  // b pc
  }

  // The default backing separates the two consecutive guest pages.
  // Change the live entries without invalidating the translated block.
  void reset(uint64_t addr, Mapping mapping) {
    mode = mapping;
    for (size_t i = 0; i < data.size(); ++i)
      for (size_t j = 0; j < page; ++j) data[i][j] = uint8_t(73 * i + 17 * j + 3);
    if (table) {
      for (uint64_t va : {base, base + page, alias}) {
        const bool first = va != base + page;
        const auto host = data[first ? (mode == Mapping::Replacement ? 1 : 0) : 2].data();
        auto* bias = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(host) - va);
        if (first && (mode == Mapping::Missing || mode == Mapping::Callback)) bias = nullptr;
        table[va / page] = bias;
        table[slots + va / page] = first && mode == Mapping::ReadOnly ? nullptr : bias;
      }
    }
    jit->SetPC(pc);
    jit->SetSP(addr);
    jit->SetPstate(0xa0000000);
    jit->SetFpcr(0x400000);
    jit->SetFpsr(0x11);
    for (unsigned i = 0; i < 31; ++i) jit->SetRegister(i, 0x123456789abc0000ull + i);
    for (unsigned i = 0; i < 32; ++i) jit->SetVector(i, {0x12345678ull + i, 0xabcdull - i});
    jit->SetRegister(8, addr);
    jit->SetRegister(9, alias + 64);
    calls.clear();
    fault.reset();
    ticks = 0;
    budget = ops.size();
  }

  template<class T>
  T access(uint64_t va, bool store = false, T value = {}) {
    assert(!fault);
    calls.push_back({va, sizeof(T), store});
    std::array<uint8_t*, sizeof(T)> bytes{};
    for (size_t i = 0; i < bytes.size(); ++i) {
      const auto a = (va + i) & 0x00ffffffffffffffull;  // Model tagged callbacks.
      const auto start = a & ~(page - 1);
      if (start == base + page) {
        bytes[i] = &data[2][a % page];
      } else if ((start == base || start == alias) && mode != Mapping::Missing &&
                 !(store && mode == Mapping::ReadOnly)) {
        bytes[i] = &data[mode == Mapping::Replacement][a % page];
      } else {
        fault = calls.back();
        jit->HaltExecution(HaltReason::MemoryAbort);
        return {};
      }
    }
    auto* raw = reinterpret_cast<unsigned char*>(&value);
    for (size_t i = 0; i < bytes.size(); ++i) {
      if (store) *bytes[i] = raw[i];
      else raw[i] = *bytes[i];
    }
    return value;
  }

  std::optional<uint32_t> MemoryReadCode(uint64_t a) override { return ops.at((a - pc) / 4); }
  uint8_t MemoryRead8(uint64_t a) override { return access<uint8_t>(a); }
  uint16_t MemoryRead16(uint64_t a) override { return access<uint16_t>(a); }
  uint32_t MemoryRead32(uint64_t a) override { return access<uint32_t>(a); }
  uint64_t MemoryRead64(uint64_t a) override { return access<uint64_t>(a); }
  a64::Vector MemoryRead128(uint64_t a) override { return access<a64::Vector>(a); }
  void MemoryWrite8(uint64_t a, uint8_t v) override { access(a, true, v); }
  void MemoryWrite16(uint64_t a, uint16_t v) override { access(a, true, v); }
  void MemoryWrite32(uint64_t a, uint32_t v) override { access(a, true, v); }
  void MemoryWrite64(uint64_t a, uint64_t v) override { access(a, true, v); }
  void MemoryWrite128(uint64_t a, a64::Vector v) override { access(a, true, v); }
  void AddTicks(uint64_t n) override { ticks += n; }
  uint64_t GetTicksRemaining() override { return ticks < budget ? budget - ticks : 0; }
  uint64_t GetCNTPCT() override { return ticks; }
  void InterpreterFallback(uint64_t, size_t) override { std::abort(); }
  void CallSVC(uint32_t) override { std::abort(); }
  void ExceptionRaised(uint64_t, a64::Exception) override { std::abort(); }
};

struct Comparison {
  Machine ref{false}, fast{true};
  unsigned runs = 0, faults = 0;

  void install(const Block& ops) {
    ref.install(ops);
    fast.install(ops);
  }

  void run(uint64_t addr, Mapping mode = Mapping::Normal, bool step = false) {
    ref.reset(addr, mode);
    fast.reset(addr, mode);
    auto& a = *ref.jit;
    auto& b = *fast.jit;
    const size_t count = step ? ref.ops.size() : 1;
    for (size_t i = 0; i < count; ++i) {
      const auto expected = step ? a.Step() : a.Run();
      const auto actual = step ? b.Step() : b.Run();
      assert(bool(Dynarmic::Has(expected, HaltReason::MemoryAbort)) == ref.fault.has_value());
      assert(expected == actual && ref.fault == fast.fault && ref.ticks == fast.ticks);
      assert(a.GetPC() == b.GetPC() && a.GetSP() == b.GetSP());
      assert(a.GetRegisters() == b.GetRegisters() && a.GetVectors() == b.GetVectors());
      assert(a.GetPstate() == b.GetPstate() && a.GetFpcr() == b.GetFpcr() && a.GetFpsr() == b.GetFpsr());
      assert(ref.tls == fast.tls && ref.tls_ro == fast.tls_ro && ref.data == fast.data);
      ++runs;
      if (ref.fault) {
        ++faults;
        return;
      }
    }
    assert(a.GetPC() == pc && ref.ticks == ref.budget);
  }
};

// Optional timing mode. Link this same test against each emitter and
// alternate processes on a fixed CPU. The final B is included in the cost.
void bench(const char* name, const Block& block, unsigned shift = 0) {
  Machine m(true);
  m.install(block);
  m.reset(base + 256 + shift, Mapping::Normal);
  for (unsigned i = 0; i < 32; ++i) {
    const uint64_t next = base + 256 + shift + 64 * ((5 * i + 1) % 32);
    std::memcpy(&m.data[0][256 + shift + 64 * i], &next, sizeof(next));
  }
  m.budget = 64 * m.ops.size();
  assert(!m.jit->Run());
  const auto now = [] {
    timespec t{};
    assert(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) == 0);
    return t.tv_sec * 1'000'000'000ull + t.tv_nsec;
  };
  constexpr uint64_t count = 500000;
  std::array<double, 7> times{};
  for (auto& t : times) {
    m.ticks = 0;
    m.budget = count * m.ops.size();
    const auto start = now();
    const auto reason = m.jit->Run();
    t = double(now() - start) / count;
    assert(!reason && m.ticks == m.budget && m.jit->GetPC() == pc && m.calls.empty());
  }
  std::sort(times.begin(), times.end());
  std::printf("%s %.4f ns/block\n", name, times[3]);
}
}  // namespace

int main(int argc, char** argv) {
  constexpr uint32_t ldr = 0xf9400100, str = 0xf9000100;  // X0, [X8]
  constexpr uint32_t ldrq = 0x3dc00100, strq = 0x3d800100;  // Q0, [X8]
  constexpr uint32_t push = 0xf81f0fe0, pop = 0xf84107e1;  // [SP,#-16]! and [SP],#16
  if (argc == 2 && std::string_view(argv[1]) == "--bench") {
    bench("ldr64", {ldr});
    bench("str64", {str});
    bench("ldr32", {0xb9400100});
    bench("str32", {0xb9000100});
    bench("ldr16", {0x79400100});
    bench("str16", {0x79000100});
    bench("ldr-q", {ldrq});
    bench("str-q", {strq});
    bench("ldr-q-unaligned", {ldrq}, 1);
    bench("str-q-unaligned", {strq}, 1);
    bench("ldr-q-str-q", {ldrq, 0x3d800500});  // STR Q0,[X8,#16]
    // STR W0,[SP,#8] prevents the two stores from forming a memory group.
    bench("stack", {push, 0xb9000be0, pop});
    bench("unaligned", {ldr}, 1);
    bench("chain", Block(4, 0xf9400108));  // LDR X8,[X8] four times
    bench("unaligned-chain", Block(4, 0xf9400108), 1);
    return 0;
  }

  Comparison c;
  // Every in-page offset, including the last aligned slot and every
  // possible overhang. A straddle calls back once with the whole access.
  for (uint32_t op : {0x79400100u, 0x79000100u, 0xb9400100u, 0xb9000100u, ldr, str, ldrq, strq}) {
    c.install({op});
    const unsigned width = op == ldrq || op == strq ? 16 : 1u << (op >> 30);
    const bool store = !(op & (1u << 22));
    for (unsigned offset = 0; offset < page; ++offset) {
      c.run(base + offset);
      assert(!c.ref.fault && c.ref.calls.size() == 1);
      assert((c.ref.calls.front() == Access{base + offset, width, store}));
      if (offset + width > page) assert(c.fast.calls == c.ref.calls);
      else assert(c.fast.calls.empty());
    }
    // No high bit may be truncated into a valid index. Top-byte tags
    // succeed only through the callback, with all original bits intact.
    for (unsigned bit = 39; bit < 64; ++bit) {
      for (unsigned offset : {64, 65, 4095}) {
        c.run((base + offset) | (1ull << bit));
        assert(c.fast.calls == c.ref.calls && c.fast.fault.has_value() == (bit < 56));
      }
    }
    for (Mapping mode : {Mapping::ReadOnly, Mapping::Missing, Mapping::Replacement,
                         Mapping::Callback, Mapping::Normal}) {
      c.run(base + 37, mode);
      const bool slow = mode == Mapping::Callback || mode == Mapping::Missing ||
                        (store && mode == Mapping::ReadOnly);
      assert(c.fast.calls.size() == unsigned(slow));
      assert(!slow || c.fast.calls == c.ref.calls);
    }
    for (unsigned n = 0; n <= width; ++n) {
      c.run(limit - n);
      assert(c.fast.fault.has_value() == (n < width));
      if (n < width) assert(c.fast.calls == c.ref.calls);
    }
  }

  const std::vector<Block> cases{
      {0x927dcd0a, 0xf9400941},   // masked object pointer, LDR X1,[X10,#16]
      {0x927df10a, 0xf81ff140},   // mask then STUR X0,[X10,#-1]
      {0x79800102},               // LDRSH X2,[X8]
      {0xf940011f},               // LDR XZR,[X8] still faults
      {0xf9000108, 0xf9400108},   // address also used as store data and load result
      {0xf8408d00, 0xf8008500},   // pre-index load and post-index store
      {0xf1000463, ldrq, 0x9a811004},  // SUBS, LDR Q0, CSEL X4,X0,X1,NE
      {0xf1000463, strq, 0x9a811004},  // same flags across a Q store
      {0x3cc10500, 0x3c810500},   // LDR then STR Q0, each [X8],#16
      {push, pop},
      {0xf9000125, ldr},          // store through alias, load through original
      {0xf1000463, str, 0xca050042, 0xd53bd04c, 0xd53bd06d}};  // flags, live data, TLS
  for (const auto& ops : cases) {
    c.install(ops);
    for (const auto addr : {base + 64, base + page - 3, limit - 1, limit, uint64_t{0}}) {
      for (Mapping mode : {Mapping::Normal, Mapping::ReadOnly, Mapping::Missing, Mapping::Replacement}) {
        c.run(addr, mode);
        c.run(addr, mode, true);
      }
    }
  }

  // Only the first post-index Q store completes. The second straddles
  // the VA limit and must fault once, without another writeback.
  c.install({0x3c810500, 0x3c810501});  // STR Q0 then Q1, each [X8],#16
  c.run(limit - 24);
  assert((c.fast.calls == std::vector<Access>{{limit - 8, 16, true}}));
  assert(c.fast.fault == c.fast.calls.front());
  assert(c.fast.jit->GetPC() == pc + 4 && c.fast.jit->GetRegister(8) == limit - 8);
  const auto saved_q = c.fast.jit->GetVector(0);
  assert(!std::memcmp(&c.fast.data[2][page - 24], saved_q.data(), sizeof(saved_q)));

  // A tagged read must see a prior direct write through another VA.
  c.install({0xf9000125, 0xf9400108});  // STR X5,[X9]; LDR X8,[X8]
  c.run(base + 64);
  assert(c.fast.jit->GetRegister(8) == c.fast.jit->GetRegister(5) && c.fast.calls.empty());
  c.run((base + 64) | (0xabull << 56));
  assert(c.fast.jit->GetRegister(8) == c.fast.jit->GetRegister(5) && c.fast.calls.size() == 1);

  // A completed push survives the second instruction's fault. No writeback
  // or following instruction may occur on behalf of the faulting load.
  c.install({push, 0xf8408d00, pop});
  c.run(limit - 8);
  assert((c.fast.fault == Access{limit, 8, false}));
  assert(c.fast.jit->GetPC() == pc + 4 && c.fast.jit->GetSP() == limit - 24);
  assert(c.fast.jit->GetRegister(8) == limit - 8);
  uint64_t saved;
  std::memcpy(&saved, &c.fast.data[2][page - 24], sizeof(saved));
  assert(saved == c.fast.jit->GetRegister(0));

  std::printf("scalar memory: %u comparisons, %u faults\n", c.runs, c.faults);
}
