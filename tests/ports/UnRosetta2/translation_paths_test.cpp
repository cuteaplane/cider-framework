// SPDX-License-Identifier: GPL-3.0-or-later
#include "translation_fixture.h"
#include "arch/arm64/translation/counted_paths.h"

#include <string>

namespace {
constexpr uint32_t svc = 0xd4001001;
constexpr uint32_t cbz = 0xb4000063;  // cbz x3, .+12

void check_hints() {
  using cider::unrosetta2::translation::parse_paths;
  const auto paths = parse_paths("1000+2,18Ac04C58+12");
  assert(paths && paths->size() == 2 && paths->at(a) == a + 8 &&
         paths->at(0x18ac04c58) == 0x18ac04c88);
  for (const char* bad : {"", "1", "a+1", "1ffc+1", "1000+0", "1000+13", "1000+-1",
                          "1000+1,", ",1000+1", "1000+2,1000+1", "1000+1+1", "1000+2a",
                          "8000000000+2", "10000000000000000+1", "1000+4294967297"})
    assert(!parse_paths(bad));
  std::string full;
  for (unsigned i = 1; i <= 256; ++i)
    full += (i > 1 ? "," : "") + std::to_string(i) + "000+1";
  assert(parse_paths(full) && !parse_paths(full + ",257000+1"));
}

void check_indirect_invalidation() {
  Machine m(true);
  m.install(a, {0xd61f0260});  // br x19
  m.install(b, {add(0), svc});
  auto jump = [&](unsigned rounding, unsigned increment) {
    m.reset(a, rounding);
    m.jit->SetRegister(19, b);
    const auto x = m.jit->GetRegister(0);
    assert(m.run(8) == HaltReason::UserDefined1);
    assert(m.jit->GetRegister(0) == x + increment);
  };
  // Warm an indirect target with a nonzero FPCR. A stale dispatch hit
  // bypasses GetBlock even if the private block index was invalidated.
  for (unsigned i : {0, 1, 1}) jump(i, 1);
  m.code.at(b)[0] = add(0, 7);
  m.jit->InvalidateCacheRange(b, 4);
  for (unsigned i : {1, 0, 0}) jump(i, 7);
}

void check_idle_trim() {
  Comparison pair;
  auto& m = pair.candidate;
  auto& jit = *m.jit;
  // Make the private cache span whole host pages. Hold a reservation
  // across a stop and queue an unrelated invalidation before the trim.
  for (unsigned i = 0; i != 256; ++i) {
    const auto pc = 0x10000 + page * i;
    m.install(pc, {add(0), svc});
    jit.Pretranslate(pc);
  }
  // A syscall clears the reservation, so stop on a branch budget.
  pair.install(a, {0xc85f7eb4, branch(a + 4, b)});  // ldxr x20,[x21]
  pair.install(b, {0xc8167eb4, svc});               // stxr w22,x20,[x21]
  pair.seed(a, 1);
  for (auto* cpu : {&pair.reference, &m}) {
    const auto bias = reinterpret_cast<uintptr_t>(cpu->memory.data()) - data;
    cpu->slot(data, false) = cpu->slot(data, true) = reinterpret_cast<void*>(bias);
    cpu->jit->SetRegister(21, data);
    cpu->memory[0] = 41;
  }
  pair.compare(2);
  assert(jit.GetPC() == b && jit.GetRegister(20) == 41);
  jit.InvalidateCacheRange(0x10000, 4);
  assert(!jit.TrimPrivateCache(0, 4095));
  assert(jit.TrimPrivateCache(4096, 1U << 20) >= 4096);
  assert(!jit.TrimPrivateCache(4096, 1U << 20));
  for (auto* cpu : {&pair.reference, &m}) cpu->jit->SetRegister(20, 42);
  pair.compare(8, HaltReason::UserDefined1);
  assert(jit.GetRegister(22) == 0 && m.memory[0] == 42);
}

void check_shape() {
  // A short slice stops on the original boundary. A joined block has
  // already translated the second half but has not executed it.
  for (uint64_t next : {a, a + 8, a + 12}) {
    Machine m(true, 0, {.next = next == a ? 0 : next});
    m.install(a, {add(0), cbz, add(0, 7), branch(a + 12, a), svc});
    m.reset(a, 0);
    const auto x = m.jit->GetRegister(0);
    assert(!m.run(1));
    assert(m.last_fetch == a + (next == a + 8 ? 12 : 4));
    assert(m.jit->GetPC() == a + 8 && m.ticks == 2 && m.jit->GetRegister(0) == x + 1);
    // A write affecting only the second half must evict the merged entry.
    m.code.at(a)[2] = add(0, 5);
    m.jit->InvalidateCacheRange(a + 8, 4);
    m.jit->SetPC(a);
    assert(!m.run(4) && m.jit->GetRegister(0) == x + 7);
    m.jit->ClearCache();
    m.jit->SetPC(a);
    assert(!m.run(4) && m.jit->GetRegister(0) == x + 13);
  }
  // The branch is on the last word of a page. Submitting the next PC
  // for translation is forbidden until a slice actually reaches it.
  Machine edge(true, 0, {.next = b, .start = b - 4});
  edge.install(a, {add(1), cbz, add(1), branch(a + 12, a), svc});
  edge.install(b, {svc});
  edge.reset(b - 4, 0);
  edge.code.at(a).resize(page / 4);
  edge.code.at(a).back() = cbz;
  assert(!edge.run(1) && edge.jit->GetPC() == b && edge.last_fetch == b - 4);
  assert(edge.run(2) == HaltReason::UserDefined1);

  // With tick-derived counter reads the translator stops *before*
  // the MRS. Never produce a counted exit with an empty successor.
  for (auto mrs : {0xd53be020u, 0xd53be040u}) {
    Machine clock(false, 0, {.wall_clock = false});
    Machine hinted(true, 0, {.next = a + 8, .wall_clock = false});
    for (Machine* m : {&clock, &hinted}) {
      m->install(a, {add(0), cbz, mrs, branch(a + 12, a), svc});
      m->reset(a, 0);
      assert(!m->run(2) && m->jit->GetPC() == a + 8 && m->last_fetch == a + 4);
      assert(!m->run(2) && m->jit->GetPC() == a && m->ticks == 2);
    }
    assert(clock.jit->GetRegisters() == hinted.jit->GetRegisters());
  }
}

void check_writeback_shape() {
  // Before the first budget check this fixture can only store X0.
  // A faulting successor load must still see the prefix write.
  for (bool enabled : {false, true}) {
    assert(!setenv("CIDER_COUNTED_PATHS_WRITEBACK", enabled ? "1" : "0", 1));
    for (bool load : {false, true}) {
      Machine m(true, 0, {.next = a + 8});
      // ADD X0, X1, #1 keeps a distinct source. ADD X0, X0, #1 can
      // now update the state in place without a separate writeback.
      m.install(a, {0x91000420, cbz, load ? 0xf9400120u : add(0, 7), branch(a + 12, a), svc});
      m.jit->Pretranslate(a);
      const auto lines = m.jit->Disassemble();
      const auto budget = std::find_if(lines.begin(), lines.end(), [](const auto& line) {
        return line.find(" sub r12,") != std::string_view::npos;
      });
      assert(budget != lines.end());
      const bool stored = std::any_of(lines.begin(), budget, [](const auto& line) {
        return line.find(" mov [r15") != std::string_view::npos;
      });
      assert(stored == (!enabled || load));
    }
  }
}

void check_writeback(Comparison& t) {
  constexpr uint32_t add_w0 = 0x11000400;
  // Mix W/X views, carry a value used by the branch itself, and try
  // both exits before resuming on the independently translated suffix.
  for (auto first : {add(0), add_w0, 0x2a0103e0u}) {  // mov w0, w1
    for (auto cond : {cbz, 0x35000060u, 0x37000060u, 0x54000060u}) {
      for (auto second : {add(0, 7), add_w0}) {
        t.install(a, {first, cond, second, branch(a + 12, a), add(1), branch(a + 20, a)});
        for (unsigned seed = 0; seed < 8; ++seed) {
          const auto reset = [&] {
            t.seed(a, seed);
            for (auto* m : {&t.reference, &t.candidate}) {
              m->jit->SetRegister(0, UINT64_MAX - seed);
              m->jit->SetRegister(1, 0x1234567800000000ULL + seed);
              m->jit->SetRegister(3, seed & 1);
            }
          };
          for (unsigned ticks : {1, 2, 3, 4, 5, 63}) {
            reset();
            t.compare(ticks);
            t.compare(3);
          }
          reset();
          for (unsigned i = 0; i < 4; ++i) t.compare(1, HaltReason::Step, true);
        }
      }
    }
  }

  // A load into X0 can fault before replacing it. After a successful
  // integer overwrite, a later fault must expose the new value.
  for (bool overwrite : {false, true}) {
    t.install(a, {add(0), cbz, overwrite ? add(0, 7) : 0xf9400120u,
                  0xf9400121, branch(a + 16, a)});
    t.seed(a, 2);
    for (auto* m : {&t.reference, &t.candidate}) {
      m->jit->SetRegister(3, 1);
      m->jit->SetRegister(9, data);
      m->slot(data, false) = nullptr;
    }
    const auto before = t.candidate.jit->GetRegister(0);
    t.compare(5, HaltReason::MemoryAbort);
    assert(t.candidate.jit->GetRegister(0) == before + (overwrite ? 8 : 1));
    assert(t.candidate.jit->GetPC() == a + (overwrite ? 12 : 8));
    assert(t.candidate.ticks == 2 && t.candidate.fault == data);
  }
}

void check_branches(Comparison& t) {
  for (uint32_t cond : {cbz, 0xb5000063u, 0x34000063u, 0x35000063u,
                        0x36000063u, 0x37000063u, 0xb6f80063u, 0xb7f80063u,
                        0x54000060u, 0x54000061u, 0x54000062u, 0x54000063u,
                        0x54000064u, 0x54000065u, 0x54000066u, 0x54000067u,
                        0x54000068u, 0x54000069u, 0x5400006au, 0x5400006bu,
                        0x5400006cu, 0x5400006du}) {
    // subs x0,x0,#1; cond +12; adc x1,x0,x2; b again; add x2; b again
    t.install(a, {0xf1000400, cond, 0x9a020001, branch(a + 12, a), add(2), branch(a + 20, a)});
    for (auto seed : {0u, 1u, 2u, 3u, 5u, 12u}) {
      for (unsigned budget : {1, 2, 3, 4, 5, 7, 8, 9, 63, 256, 1025}) {
        t.seed(a, seed);
        for (auto* m : {&t.reference, &t.candidate}) {
          m->jit->SetRegister(0, seed);
          m->jit->SetRegister(3, seed & 1 ? seed : (seed ? 1ULL << 63 : 0));
        }
        t.compare(budget);
        // Resume the original path at any of the three legal PCs.
        t.compare(3);
      }
      t.seed(a, seed);
      for (int step = 0; step < 6; ++step) t.compare(1, HaltReason::Step, true);
    }
  }
}

void check_memory(Comparison& t) {
  for (bool store : {false, true}) {
    // The first store is observable even if the successor faults.
    t.install(a, {add(0), 0xf9000100, cbz, add(0, 5),
                  store ? 0xf9000120u : 0xf9400121u, add(1), branch(a + 24, a)});
    for (unsigned i = 0; i < 32; ++i) {
      t.seed(a, i);
      const bool first_fault = i % 4 == 0;
      const bool second_fault = i % 4 == 1;
      for (auto* m : {&t.reference, &t.candidate}) {
        m->memory.fill(0);
        m->jit->SetRegister(3, 1);
        m->jit->SetRegister(8, data);
        m->jit->SetRegister(9, data + page);
        const auto p = reinterpret_cast<uintptr_t>(m->memory.data());
        m->slot(data, true) = first_fault ? nullptr : reinterpret_cast<void*>(p - data);
        m->slot(data + page, store) =
            second_fault ? nullptr : reinterpret_cast<void*>(p - data - page);
      }
      const auto x = t.candidate.jit->GetRegister(0);
      t.compare(7, first_fault || second_fault ? HaltReason::MemoryAbort : HaltReason{});
      assert(t.candidate.memory[0] == (first_fault ? 0 : x + (store && !second_fault ? 6 : 1)));
      if (first_fault || second_fault) {
        assert(t.candidate.ticks == (first_fault ? 0 : 3));
        assert(t.candidate.jit->GetPC() == a + (first_fault ? 4 : 16));
      }
    }
  }
}

void check_recovery(Comparison& t) {
  // One prefix store, then three consecutive stores straddling a page.
  // Resume the faulting STR after remapping. Sentinels detect any replay.
  t.install(a, {add(0), 0xf9000100, cbz, 0xf9000121, 0xf9000522, 0xf9000924,
                branch(a + 24, a)});
  for (unsigned i = 0; i < 8; ++i) {
    t.seed(a, i);
    for (auto* m : {&t.reference, &t.candidate}) {
      m->memory.fill(0);
      m->jit->SetRegister(3, 1);
      m->jit->SetRegister(8, data + 8);
      m->jit->SetRegister(9, data + page - 16);
      m->slot(data, true) = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(m->memory.data()) - data);
      m->slot(data + page, true) = nullptr;
    }
    t.compare(7, HaltReason::MemoryAbort);
    for (auto* m : {&t.reference, &t.candidate}) {
      assert(m->fault == data + page && m->jit->GetPC() == a + 20 && m->ticks == 3);
      assert(m->memory[1] == m->jit->GetRegister(0));
      assert(m->memory[510] == m->jit->GetRegister(1) && m->memory[511] == m->jit->GetRegister(2));
      m->memory.fill(42);
      m->slot(data + page, true) =
          reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(m->memory.data()) - data - page);
    }
    t.compare(2);
    assert(t.candidate.jit->GetPC() == a && t.candidate.memory[0] == t.candidate.jit->GetRegister(4));
    assert(t.candidate.memory[1] == 42 && t.candidate.memory[510] == 42 && t.candidate.memory[511] == 42);
  }
}

void check_special(Comparison& t) {
  t.install(a, {add(0), cbz, add(1), svc, svc});
  for (unsigned i = 0; i < 8; ++i) {
    t.seed(a, i);
    for (auto* m : {&t.reference, &t.candidate}) m->jit->SetRegister(3, i & 1);
    t.compare(9, HaltReason::UserDefined1);
  }
  Comparison guarded(a + 8, a + 8);
  if (!guarded.candidate.guarded) return;
  guarded.install(a, {add(0), cbz, add(1), branch(a + 12, a), svc});
  guarded.seed(a, 0);
  guarded.compare(4, HaltReason::UserDefined4);
  assert(guarded.candidate.ticks == 2 && guarded.candidate.jit->GetPC() == a + 8);
  for (auto* m : {&guarded.reference, &guarded.candidate}) m->bypass = m->jit->GetRegister(2);
  guarded.compare(2);
  assert(guarded.candidate.jit->GetPC() == a);
}

void check_values(Comparison& t) {
  // Preserve the first write to a register on an early exit, even when
  // the next block overwrites the same register without reading it.
  for (Block body : {
           Block{0xd2800003, cbz, add(3), branch(a + 12, a), branch(a + 16, a)},  // mov x3, #0
           Block{0x52800023, cbz, 0x52800043, branch(a + 12, a), branch(a + 16, a)},
           Block{0x4ea11c20, cbz, 0x4ea21c40, branch(a + 12, a), branch(a + 16, a)},  // mov v0.16b, vn.16b
           Block{0x1e612000, 0x54000060, 0xf1000400, branch(a + 12, a), branch(a + 16, a)},  // fcmp
           Block{0xd10043ff, cbz, 0x910043ff, branch(a + 12, a), branch(a + 16, a)},  // sub/add sp
           // A second conditional stays a two-target terminal.
           Block{add(0), cbz, 0xf1000400, 0x54000040, branch(a + 16, a), branch(a + 20, a)},
           Block{add(0), cbz, add(0), 0xb5000041, branch(a + 16, a), branch(a + 20, a)},
           Block{add(0), cbz, 0xd61f0260, svc, branch(a + 16, a)},  // br x19
           Block{add(0), cbz, 0xd63f0260, add(1), branch(a + 16, a), 0xd65f03c0},  // blr x19 / ret
           Block{add(0), cbz, 0xd65f03c0, svc, branch(a + 16, a)},  // ret
       }) {
    t.install(a, body);
    for (unsigned seed = 0; seed < 8; ++seed) {
      for (unsigned n = 1; n <= 12; ++n) {
        t.seed(a, seed);
        for (auto* m : {&t.reference, &t.candidate}) {
          m->jit->SetRegister(3, seed & 1);
          m->jit->SetRegister(0, (seed >> 1) & 1);
          m->jit->SetRegister(1, (seed >> 1) & 1);
          m->jit->SetRegister(19, body[2] == 0xd63f0260 ? a + 20 : a);
          m->jit->SetRegister(30, a);
          m->jit->SetVector(0, {seed & 1 ? 0x7ff8000000000000ULL : 0, 0});
          m->jit->SetVector(1, {0, 0});
        }
        t.compare(n);
      }
    }
  }
}

double time_loop(bool paths, bool taken, unsigned pad) {
  Machine m(true, 0, {.next = paths ? a + 8 : 0});
  for (unsigned i = 0; i < pad; ++i) {
    const auto pc = c + page * i;
    m.install(pc, {add(0), branch(pc + 4, pc)});
    m.jit->Pretranslate(pc);
  }
  m.install(a, {add(0), cbz, add(0, 2), branch(a + 12, a), add(0, 3), branch(a + 20, a)});
  m.reset(a, 0);
  m.jit->SetRegister(3, taken ? 0 : 1);
  assert(!m.run(1024));
  const auto x = m.jit->GetRegister(0);
  constexpr uint64_t calls = 1 << 20;
  auto stamp = [] {
    timespec ts{};
    assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts));
    return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
  };
  const auto start = stamp();
  const auto stop = m.run(4 * calls);
  const double ns = double(stamp() - start) / calls;
  assert(!stop && m.ticks == 4 * calls && m.jit->GetPC() == a);
  assert(m.jit->GetRegister(0) == x + (taken ? 4 : 3) * calls);
  return ns;
}

void bench() {
  for (bool taken : {false, true}) {
    std::array<double, 16> off{}, on{};
    for (unsigned i = 0; i < off.size(); ++i) {
      for (bool paths : {bool(i & 1), !(i & 1)})
        (paths ? on : off)[i] = time_loop(paths, taken, i);
    }
    auto median = [](auto v) {
      std::sort(v.begin(), v.end());
      return (v[7] + v[8]) / 2;
    };
    std::printf("%s  %.4f -> %.4f ns/iteration\n", taken ? "taken" : "fallthrough", median(off), median(on));
  }
}
}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--bench") {
    bench();
    return 0;
  }
  assert(argc == 1);
  check_hints();
  check_indirect_invalidation();
  check_idle_trim();
  check_writeback_shape();
  assert(!setenv("CIDER_COUNTED_PATHS_WRITEBACK", "1", 1));
  check_shape();
  Comparison t(0, a + 8);
  check_writeback(t);
  check_branches(t);
  check_values(t);
  Comparison memory(0, a + 12);
  check_memory(memory);
  check_recovery(memory);
  check_special(t);
  std::printf("counted paths: %u differential runs\n", t.runs + memory.runs);
}
