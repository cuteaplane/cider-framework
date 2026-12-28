// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <algorithm>
#include <random>

using namespace cider::unrosetta2;
using namespace fixture;

namespace cider::unrosetta2 {
uint64_t counter_ticks() { std::abort(); }  // No counter instruction in these loops.
}

namespace {

// Run() accounts at block boundaries. Use a separate single-step JIT as
// well, to check each possible intra-block stopping point exactly.
struct Stepper final : Dynarmic::A64::UserCallbacks {
  Guest& guest;
  Dynarmic::ExclusiveMonitor monitor{1};
  std::unique_ptr<Dynarmic::A64::Jit> jit;
  explicit Stepper(Guest& g) : guest(g) {
    Dynarmic::A64::UserConfig config{};
    config.callbacks = this;
    config.global_monitor = &monitor;
    config.code_cache_size = 32 * 1024 * 1024;
    jit = std::make_unique<Dynarmic::A64::Jit>(config);
  }
  template <typename T> T read(uint64_t a) {
    auto* p = guest.translate(a & 0x00ffffffffffffffULL, sizeof(T), Read);
    assert(p);
    T value;
    std::memcpy(&value, p, sizeof(T));
    return value;
  }
  template <typename T> void write(uint64_t a, T v) {
    auto* p = guest.translate(a & 0x00ffffffffffffffULL, sizeof(T), Write);
    assert(p);
    std::memcpy(p, &v, sizeof(T));
  }
  using Vector = Dynarmic::A64::Vector;
  uint8_t MemoryRead8(uint64_t a) override { return read<uint8_t>(a); }
  uint16_t MemoryRead16(uint64_t a) override { return read<uint16_t>(a); }
  uint32_t MemoryRead32(uint64_t a) override { return read<uint32_t>(a); }
  uint64_t MemoryRead64(uint64_t a) override { return read<uint64_t>(a); }
  Vector MemoryRead128(uint64_t a) override { return read<Vector>(a); }
  void MemoryWrite8(uint64_t a, uint8_t v) override { write(a, v); }
  void MemoryWrite16(uint64_t a, uint16_t v) override { write(a, v); }
  void MemoryWrite32(uint64_t a, uint32_t v) override { write(a, v); }
  void MemoryWrite64(uint64_t a, uint64_t v) override { write(a, v); }
  void MemoryWrite128(uint64_t a, Vector v) override { write(a, v); }
  void InterpreterFallback(uint64_t, size_t) override { std::abort(); }
  void CallSVC(uint32_t) override { std::abort(); }
  void ExceptionRaised(uint64_t, Dynarmic::A64::Exception) override { std::abort(); }
  void AddTicks(uint64_t) override {}
  uint64_t GetTicksRemaining() override { return 1; }
  uint64_t GetCNTPCT() override { std::abort(); }

  void run(thread::CpuContext& c, uint64_t n) {
    jit->SetRegisters(c.x);
    jit->SetVectors(c.q);
    jit->SetPC(c.pc);
    jit->SetSP(c.sp);
    jit->SetPstate(c.nzcv);
    jit->SetFpcr(c.fpcr);
    jit->SetFpsr(c.fpsr);
    for (uint64_t i = 0; i < n; ++i)
      assert(jit->Step() == Dynarmic::HaltReason::Step);
    c.x = jit->GetRegisters();
    c.q = jit->GetVectors();
    c.pc = jit->GetPC();
    c.sp = jit->GetSP();
    c.nzcv = jit->GetPstate();
    c.fpcr = jit->GetFpcr();
    c.fpsr = jit->GetFpsr();
  }
};

using Stop = cider::api::ExecutionStop;
struct Outcome {
  Stop stop;
  uint64_t pc;
  std::string error;
};

}  // namespace

int main(int argc, char**) {
  const LoopPolicy force{argc > 1 ? LoopPath::intel : LoopPath::libc, 0, 0, 0};
  NativeBridge bridge(image(force.path));
  // Keep independent caches. Reusing the baseline JIT would warm the
  // epilogue for just one side, which can change guest FPSR on a cold link.
  Guest g, baseline;
  ArmLoopRegistry registry, original;
  install(g, registry);
  install(baseline, original);
  auto* in = allocate(g, src, capacity);
  auto* out = allocate(g, dst, capacity);
  std::mt19937 rng(2026);
  auto* original_in = allocate(baseline, src, capacity);
  auto* expected = allocate(baseline, dst, capacity);
  std::vector<uint8_t> source(capacity), blank(capacity);
  for (auto& b : source) b = rng();
  for (auto& b : blank) b = rng();
  std::memcpy(in, source.data(), capacity);
  std::memcpy(original_in, source.data(), capacity);
  constexpr uint64_t ret = 0x100000000;
  constexpr uint32_t svc = 0xd4001001;
  for (Guest* machine : {&g, &baseline}) {
    std::memcpy(allocate(*machine, ret, kPageSize), &svc, sizeof(svc));
    assert(!machine->protect(ret, kPageSize, Read | Execute));
  }
  auto engine = create_engine(g);
  auto oracle = create_engine(baseline);
  Stepper step(g), oracle_step(baseline);
  unsigned cases = 0, accepted = 0, faults = 0, stepped = 0;
  auto compare = [&](thread::CpuContext initial, uint64_t budget, bool single,
                     size_t fault_bytes = 0, bool overlap = false) {
    initial.x[30] = ret;
    auto run = [&](thread::CpuContext& c, uint64_t ticks, bool reference) -> Outcome {
      if (single) {
        (reference ? oracle_step : step).run(c, ticks);
        return {Stop::Budget, c.pc, {}};
      }
      auto r = reference ? oracle->run(baseline, c, ticks) : engine->run(g, c, ticks);
      return {r.stop, r.pc, r.error ? r.error : ""};
    };
    std::memcpy(expected, blank.data(), capacity);
    auto reference = initial;
    auto a = run(reference, budget, true);
    assert(!std::memcmp(original_in, source.data(), capacity));
    std::memcpy(out, blank.data(), capacity);
    auto actual = initial;
    auto r = bridge.run_loop(registry, g, actual, budget, force);
    assert(r.ticks <= budget && r.status != Status::invalid_return);
    if (r.status == Status::declined) {
      assert(!r.bytes && !r.ticks && same(actual, initial));
      assert(!std::memcmp(out, blank.data(), capacity));
      assert(!std::memcmp(in, source.data(), capacity));
    } else {
      assert(r.bytes && r.ticks);
      ++accepted;
    }
    if (overlap) assert(r.skip == Skip::overlap);
    if (fault_bytes) {
      assert(r.skip == Skip::mapping && a.stop == Stop::Fault && !a.error.empty());
      // Check the oracle itself wrote the prefix and nothing beyond it.
      const size_t offset = initial.x[3] - dst;
      assert(!std::memcmp(expected, blank.data(), offset));
      const bool move = initial.pc == sites[0].pc || initial.pc == sites[1].pc;
      for (size_t i = 0; i < fault_bytes; ++i) {
        const uint8_t value = !move ? 0x5a : i < 32 ? source[64 + i]
            : source[initial.x[1] - src + i - 32];
        assert(expected[offset + i] == value);
      }
      const size_t end = offset + fault_bytes;
      assert(!std::memcmp(expected + end, blank.data() + end, capacity - end));
      ++faults;
    } else {
      assert(a.stop != Stop::Fault);
    }
    auto b = run(actual, budget - r.ticks, false);
    if (a.stop != b.stop || a.pc != b.pc || a.error != b.error || !same(actual, reference) ||
        std::memcmp(out, expected, capacity) || std::memcmp(in, source.data(), capacity)) {
      std::fprintf(stderr, "loop=%llx budget=%llu step=%d native=%llu ref=%llx actual=%llx\n",
                   (unsigned long long)initial.pc, (unsigned long long)budget, single,
                   (unsigned long long)r.ticks, (unsigned long long)reference.pc,
                   (unsigned long long)actual.pc);
      std::fprintf(stderr, "case=%u count=%llu nzcv=%x/%x fpsr=%x/%x x=%d q=%d mem=%d\n",
                   cases, (unsigned long long)initial.x[2], reference.nzcv, actual.nzcv,
                   reference.fpsr, actual.fpsr, reference.x == actual.x, reference.q == actual.q,
                   !std::memcmp(out, expected, capacity));
      std::abort();
    }
    ++cases;
    stepped += single;
  };

  for (auto s : sites) {
    const bool move = s.kind == LoopKind::move;
    auto c = context(s, in, 8192);
    const auto before = accepted;
    for (unsigned ticks = 0; ticks <= 8 * s.cost; ++ticks) {
      compare(c, ticks, true);
      compare(c, ticks, false);
    }
    assert(accepted - before == 2 * (7 * s.cost + 1));
    for (unsigned i = 0; i < 128; ++i) {
      c = context(s, in, 1 + rng() % (capacity - 128));
      if (i & 1) {
        c.x[0] |= 0xa100000000000000ULL;
        c.x[3] |= 0xa100000000000000ULL;
        if (move) c.x[1] |= 0xba00000000000000ULL;
      }
      if (move && (i & 2)) c.q[0][0] ^= 0x1234;  // stale memory vs live Q0
      compare(c, i % 3 ? rng() % 2048 : 100000, false);
    }
    // Second vector store faults after the first 16 bytes. Also test
    // failures after complete iterations, and inside the second STP.
    for (unsigned n : {16, 32, 48, 64, 80}) {
      c = context(s, in, 4096);
      c.x[3] = dst + capacity - n;
      c.x[0] = c.x[3] - 64;
      compare(c, 600, false, n);
    }
    if (move) {
      for (unsigned n : {0, 16, 32, 48, 64, 80}) {
        c = context(s, in, 4096);
        c.x[1] = src + capacity - n;
        compare(c, 600, false, (1 + n / 32) * 32);
      }
      c = context(s, in, 4096);
      c.x[1] = dst + 96 + 32;
      compare(c, 600, false, 0, true);
      assert(!g.protect(src, capacity, Read));
      assert(!baseline.protect(src, capacity, Read));
      compare(context(s, in, 16384), 1024, false);
      assert(!g.protect(src, capacity, Read | Write));
      assert(!baseline.protect(src, capacity, Read | Write));
    }
  }
  // Start from the actual ABI entry. Stop manually at a back edge, hand
  // whole iterations to the bridge, then run the original tail and RET.
  unsigned calls = 0;
  for (unsigned size : {12001, 48003}) {
    for (bool move : {false, true}) {
      for (unsigned alignment = 0; alignment < 64; ++alignment) {
        const auto site = sites[(move ? 0 : 2) + (size < 16384)];
        auto a = context(site, in, size);
        a.pc = text + (move ? 0x1d60 : 0x1a90);
        a.x[30] = ret;
        a.x[0] = dst + alignment;
        a.x[1] = move ? src + 63 - alignment : 0x15a;
        auto b = a;
        std::memcpy(out, blank.data(), capacity);
        std::memcpy(expected, blank.data(), capacity);
        for (int i = 0; i < 16 && a.pc != site.pc; ++i) {
          assert(oracle->run(baseline, a, 1).stop == Stop::Budget);
          assert(engine->run(g, b, 1).stop == Stop::Budget);
          assert(same(a, b));
        }
        assert(a.pc == site.pc);
        const auto r = bridge.run_loop(registry, g, b, 100000, force);
        assert(r.status == Status::completed && r.ticks > 0);
        assert(oracle->run(baseline, a, r.ticks).stop == Stop::Budget);
        assert(same(a, b) && !std::memcmp(out, expected, capacity));
        assert(oracle->run(baseline, a, 1000).stop == Stop::Syscall);
        assert(engine->run(g, b, 1000).stop == Stop::Syscall);
        assert(same(a, b) && b.pc == ret + 4 && b.x[0] == dst + alignment);
        assert(!std::memcmp(out, expected, capacity));
        assert(!std::memcmp(in, source.data(), capacity));
        if (move) assert(!std::memcmp(out + alignment, in + 63 - alignment, size));
        else assert(std::all_of(out + alignment, out + alignment + size,
                                [](uint8_t v) { return v == 0x5a; }));
        ++calls;
      }
    }
  }
  // Change page permissions between quanta. Never replay the two completed
  // native iterations. The original ARM stores before the abort must survive.
  unsigned resumed_faults = 0;
  for (auto s : sites) {
    const bool move = s.kind == LoopKind::move;
    const unsigned stride = move ? 32 : 64;
    for (bool read_fault : {true, false}) {
      if (read_fault && !move) continue;
      // Restoring permissions preserves the split in the VM ledger.
      // Start each scenario with fresh contiguous mappings.
      for (Guest* machine : {&g, &baseline}) {
        uint64_t addr;
        for (auto base : {src, dst})
          assert(!machine->map_anonymous_fixed_replace(base, capacity, Read | Write, &addr));
        std::memcpy(machine->translate(src, capacity, Write), source.data(), capacity);
      }
      in = g.translate(src, capacity, Read);
      out = g.translate(dst, capacity, Write);
      expected = baseline.translate(dst, capacity, Write);
      auto a = context(s, in, 4096);
      const auto guard = (read_fault ? src : dst) + kPageSize;
      if (read_fault) {
        a.x[1] = guard - 112;
        std::memcpy(a.q[0].data(), in + kPageSize - 144, 16);
        std::memcpy(a.q[1].data(), in + kPageSize - 128, 16);
      } else {
        a.x[3] = guard - 3 * stride - 16;
        a.x[0] = a.x[3] - 64;
      }
      auto b = a;
      const auto offset = a.x[3] - dst;
      std::memcpy(out, blank.data(), capacity);
      std::memcpy(expected, blank.data(), capacity);
      const auto r = bridge.run_loop(registry, g, b, 2 * s.cost, force);
      assert(r.status == Status::completed && r.bytes == 2 * stride);
      assert(oracle->run(baseline, a, 2 * s.cost).stop == Stop::Budget);
      assert(same(a, b) && !std::memcmp(out, expected, capacity));
      for (Guest* machine : {&g, &baseline})
        assert(!machine->protect(guard, kPageSize, read_fault ? 0u : unsigned(Read)));
      const auto declined = bridge.run_loop(registry, g, b, 600, force);
      assert(declined.status == Status::declined && declined.skip == Skip::mapping);
      assert(same(a, b) && !std::memcmp(out, expected, capacity));
      const auto ref = oracle->run(baseline, a, 600);
      const auto test = engine->run(g, b, 600);
      assert(ref.stop == Stop::Fault && test.stop == Stop::Fault && ref.pc == test.pc);
      assert(ref.error && test.error && !std::strcmp(ref.error, test.error));
      assert(same(a, b) && !std::memcmp(out, expected, capacity));
      for (Guest* machine : {&g, &baseline})
        assert(!machine->protect(guard, kPageSize, Read | Write));
      const size_t written = read_fault ? 128 : 3 * stride + 16;
      for (size_t i = 0; i < written; ++i)
        assert(out[offset + i] == (move ? in[(read_fault ? kPageSize - 144 : 64) + i] : 0x5a));
      const size_t end = offset + written;
      assert(!std::memcmp(out + end, blank.data() + end, capacity - end));
      ++resumed_faults;
    }
  }
  std::printf("%u loop cases, %u accepted, %u single-step budgets, %u faults, "
              "%u full calls, %u resumed faults\n", cases, accepted, stepped, faults, calls,
              resumed_faults);
}
