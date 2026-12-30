// SPDX-License-Identifier: GPL-3.0-or-later
#include "translation_fixture.h"

#include <asm/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace {
constexpr uint32_t bl(uint64_t from, uint64_t to) { return branch(from, to) | 0x80000000; }
constexpr uint32_t ret = 0xd65f03c0, blr19 = 0xd63f0260, svc = 0xd4001001;

void shape(bool enabled) {
  assert(setenv("CIDER_COUNTED_CALLS", enabled ? "1" : "0", 1) == 0);
  Machine m(true);
  m.install(a, {bl(a, b), add(0), branch(a + 8, a)});
  m.install(b, {add(1), ret});
  m.reset(a, 0);
  assert(!m.run(100));
  assert(m.jit->GetPC() == a);
  const auto lines = m.jit->Disassemble();
  const bool found = std::any_of(lines.begin(), lines.end(), [](const auto& op) {
    return op.find(" ret") != std::string_view::npos;
  });
  assert(found == enabled);
}

void exercise(Comparison& t, uint64_t entry) {
  for (const bool indirect : {false, true}) {
    const auto mid = entry + page, end = mid + page;
    t.install(entry, {add(0), indirect ? blr19 : bl(entry + 4, mid), add(1), branch(entry + 12, entry)});
    t.install(mid, {0xaa1e03e6, bl(mid + 4, end), 0xaa0603fe, ret});  // save/restore LR via x6
    for (Block callee : {
        Block{add(3), ret},
        Block{0xd53bd044, 0xd51bd044, ret},  // read/write TLS
        Block{0xd51b4405, ret},            // msr fpcr, x5
        Block{0xd65f0280},                // ret x20, mismatching LR
        Block{0x54000040, add(7), ret},     // b.eq +8
        Block{0x36000047, add(7), ret}}) {  // tbz w7, #0, +8
      t.install(end, callee);
      for (unsigned seed = 0; seed < 4; ++seed) {
        auto init = [&] {
          t.seed(entry, seed);
          for (auto* m : {&t.reference, &t.candidate}) {
            m->jit->SetRegister(19, mid);
            m->jit->SetRegister(20, entry + 8);
            m->jit->SetRegister(5, ((seed + 1) % 4) << 22);
          }
        };
        for (unsigned ticks = 1; ticks <= 23; ++ticks) {
          init();
          t.compare(ticks);
          t.compare(19);
        }
        init();
        for (int j = 0; j < 12; ++j) t.compare(1, HaltReason::Step, true);
      }
    }
  }
}

// BLR X30 reads the old LR and publishes a different one before the
// budget check. A resumed RET starts with an empty prediction stack.
void alias_lr(Comparison& t) {
  constexpr uint64_t entry = (1ull << 32) + a, callee = entry + page;
  for (bool change_fpcr : {false, true}) {
    t.install(entry, {change_fpcr ? 0xd51b4405u : add(0), 0xd63f03c0, add(1), svc});
    t.install(callee, {add(2), ret});
    for (unsigned round = 0; round < 4; ++round) {
      t.seed(entry, round);
      for (auto* m : {&t.reference, &t.candidate}) {
        m->jit->SetRegister(30, callee);
        m->jit->SetRegister(5, 1u << 22);
      }
      if (round % 2 == 0) {
        t.compare(2);
        assert(t.candidate.jit->GetPC() == callee);
        assert(t.candidate.jit->GetRegister(30) == entry + 8);
        if (round == 2) {  // RET must dispatch with no pending call.
          t.compare(8, HaltReason::UserDefined1);
          continue;
        }
        t.compare(2);
      } else {
        t.compare(4);
      }
      assert(t.candidate.jit->GetPC() == entry + 8);
      t.compare(8, HaltReason::UserDefined1);
    }
  }
}

// Replace only the next page. Both the BL and the callee survive it.
void relink(Comparison& t) {
  const auto entry = b - 4;
  for (auto* m : {&t.reference, &t.candidate}) {
    m->install(a, {});
    m->code[a].resize(page / 4);
    m->code[a].back() = bl(entry, c);
  }
  t.install(c, {ret});
  for (unsigned change : {1u, 7u, 23u}) {
    t.install(b, {add(0, change), branch(b + 4, entry)});
    t.seed(entry, 0);
    const auto before = t.candidate.jit->GetRegister(0);
    t.compare(4 * 33);
    assert(t.candidate.jit->GetRegister(0) == before + change * 33);
    t.candidate.jit->ClearCache();
    t.compare(4 * 33);
  }
}

void counter() {
  // With a non-wall counter the callee reads cycles_to_run from the
  // fixed outer frame and updates R12 during the read.
  Machine ref(false, 0, {.wall_clock = false});
  Machine jit(true, 0, {.wall_clock = false});
  for (auto* m : {&ref, &jit}) {
    m->install(a, {bl(a, b), add(0), branch(a + 8, a)});
    m->install(b, {0xd53be021, ret});  // mrs x1, cntpct_el0
    m->reset(a, 0);
  }
  for (unsigned n = 1; n < 128; ++n) {
    assert(!ref.run(n) && !jit.run(n));
    assert(ref.ticks == jit.ticks && ref.jit->GetPC() == jit.jit->GetPC());
    assert(ref.jit->GetRegisters() == jit.jit->GetRegisters());
  }
}

void spill(Comparison& t) {
  t.install(a, {bl(a, b), add(1), branch(a + 8, a)});
  // The second half reads fifteen independent sums written by the first
  // half, exercising register pressure across a live host return address.
  for (auto* m : {&t.reference, &t.candidate}) {
    m->install(b, {});
    auto& ops = m->code[b];
    ops.clear();
    for (unsigned i = 0; i < 15; ++i)
      ops.push_back(0x8b000000u | ((15 + i) << 16) | (i << 5) | i);
    for (unsigned i = 0; i < 15; ++i)
      ops.push_back(0x8b000000u | (i << 16) | ((i + 15) << 5) | (15 + i));
    ops.push_back(ret);
  }
  for (unsigned i = 0; i < 4; ++i) {
    t.seed(a, i);
    t.compare(3400);
  }
}

void deep(Comparison& t) {
  // Actual recursion with guest LR save/restore in guest memory. Both
  // direct edges are warm before exceeding the host prediction limit.
  t.install(a, {bl(a, b), svc});
  t.install(b, {0xf800851e, 0xf1000400, 0x54000040, bl(b + 12, b),
               0xf85f8d1e, add(1), ret});  // str x30,[x8],#8 ... ldr x30,[x8,#-8]!
  for (uint64_t count : {1, 2, 3, 31, 127, 128, 129, 257, 503}) {
    t.seed(a, 0);
    for (auto* m : {&t.reference, &t.candidate}) {
      auto bias = reinterpret_cast<uintptr_t>(m->memory.data()) - data;
      m->slot(data, true) = m->slot(data, false) = reinterpret_cast<void*>(bias);
      m->jit->SetRegister(0, count);
      m->jit->SetRegister(1, 0);
      m->jit->SetRegister(8, data);
    }
    t.compare(10000, HaltReason::UserDefined1);
    assert(t.candidate.jit->GetRegister(1) == count);
    assert(t.candidate.jit->GetRegister(8) == data);
    assert(t.candidate.jit->GetPC() == a + 8);
  }
}

void faults(Comparison& t) {
  t.install(a, {bl(a, b), svc});
  t.install(b, {0xf9000100, add(1), 0xf9400122, add(3), ret});
  for (unsigned i = 0; i < 4; ++i) {
    t.seed(a, i);
    for (auto* m : {&t.reference, &t.candidate}) {
      m->jit->SetRegister(8, data);
      m->jit->SetRegister(9, data + page);
      m->slot(data, true) = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(m->memory.data()) - data);
      m->slot(data + page, false) = nullptr;
    }
    t.compare(17, HaltReason::MemoryAbort);
    assert(t.candidate.fault == data + page && t.candidate.jit->GetPC() == b + 8);
    assert(t.candidate.memory[0] == t.candidate.jit->GetRegister(0));
    for (auto* m : {&t.reference, &t.candidate}) {
      m->memory[0] = 0xabc;
      m->slot(data + page, false) = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(m->memory.data()) - data - page);
    }
    t.compare(17, HaltReason::UserDefined1);
    assert(t.candidate.jit->GetRegister(2) == 0xabc && t.candidate.memory[0] == 0xabc);
  }
}

void timing() {
  for (bool indirect : {false, true}) {
    std::array<std::vector<double>, 2> times;
    for (int iter = 0; iter < 32; ++iter) {
      const bool on = (iter ^ (iter / 2)) & 1;
      assert(setenv("CIDER_COUNTED_CALLS", on ? "1" : "0", 1) == 0);
      Machine m(true);
      m.install(a, {indirect ? blr19 : bl(a, b), add(0), branch(a + 8, a)});
      m.install(b, {add(1), ret});
      m.reset(a, 0);
      m.jit->SetRegister(19, b);
      assert(!m.run(500));
      constexpr uint64_t count = 1 << 20;
      auto ns = [] {
        timespec ts{};
        assert(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0);
        return ts.tv_sec * 1000000000ull + ts.tv_nsec;
      };
      auto start = ns();
      assert(!m.run(count * 5));
      times[on].push_back(double(ns() - start) / count);
      assert(m.ticks == count * 5 && m.jit->GetPC() == a);
    }
    for (auto& v : times) std::sort(v.begin(), v.end());
    std::printf("%s ns/call off %.3f on %.3f\n", indirect ? "BLR" : "BL",
                (times[0][7] + times[0][8]) / 2, (times[1][7] + times[1][8]) / 2);
  }
}
}  // namespace

int main(int argc, char** argv) {
#if defined(ARCH_SHSTK_STATUS) && defined(ARCH_SHSTK_SHSTK)
  unsigned long status{};
  if (syscall(SYS_arch_prctl, ARCH_SHSTK_STATUS, &status) != 0 || (status & ARCH_SHSTK_SHSTK)) return 77;
#else
  return 77;
#endif
  shape(false);
  shape(true);
  Comparison t;
  exercise(t, a);
  exercise(t, a + (1ull << 32));
  alias_lr(t);
  relink(t);
  counter();
  spill(t);
  deep(t);
  faults(t);
  std::printf("%u differential calls passed\n", t.runs);
  if (argc == 2 && std::string_view(argv[1]) == "--bench") timing();
}
