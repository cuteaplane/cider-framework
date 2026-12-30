// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/exec/link_sites.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef NDEBUG
#error "lean_cache requires assertions (-UNDEBUG)"
#endif

using namespace cider;
using namespace cider::unrosetta2;

namespace {
constexpr uint64_t page = arch::arm64::kPageSize;
constexpr uint32_t rx = Read | Execute;
constexpr uint32_t svc = 0xd4001001;
constexpr uint64_t base = 0x180000000;

// Interleave incoming chains. Decode already linked sites again after each
// optional column appears, including both orders of first use and pool reuse.
void site_storage() {
  constexpr uint64_t mib = 1ull << 20;
  constexpr uint64_t first = 0x7f123456789bull;
  struct Record {
    uint64_t address;
    uint8_t kind;
    int32_t stub;
    bool operator==(const Record&) const = default;
  };
  LinkSites<> sites;
  for (bool far_first : {false, true}) {
    std::array<uint32_t, 2> heads{};
    std::array<std::vector<Record>, 2> expected;
    auto check = [&] {
      for (size_t i = 0; i < heads.size(); ++i) {
        auto it = expected[i].rbegin();
        sites.for_each(heads[i], [&](uint64_t address, uint8_t kind, int32_t stub) {
          assert(it != expected[i].rend());
          assert((*it == Record{address, kind, stub}));
          ++it;
        });
        assert(it == expected[i].rend());
      }
    };
    auto add = [&](size_t i, uint64_t address, uint8_t kind, int32_t stub = 0) {
      heads[i] = sites.add(address, kind, heads[i], stub);
      expected[i].push_back({address, kind, stub});
    };
    check();
    add(0, first, 0);
    add(1, first - 64 * mib, 1);
    add(0, first + 448 * mib - 1, 2);
    check();
    if (!far_first) add(1, first + 1, 4, -17);
    add(1, first + 448 * mib, 3);
    check();
    add(0, first - 64 * mib - 1, 4, INT32_MIN);
    add(1, (1ull << 61) - 1, 4, INT32_MAX);
    add(0, 0, 0);
    add(0, first + 3, 3);
    check();
    // Join the next block, then reuse the slot on a different chain.
    // A stale high word or stub would redirect a later relink.
    heads[0] = sites.drop_last(heads[0]);
    expected[0].pop_back();
    check();
    add(1, first + 448 * mib + 9, 5, 47);
    check();
    sites.clear();
  }
  sites = {};
  assert(sites.memory_bytes() == 0);
}

// Multiple incoming sites per target, identical low PC words in both banks
// and four FPCR variants per PC. Grow the table before translating any of
// the targets, then replace just one bank while its callers remain linked.
void relink() {
  constexpr std::array<uint64_t, 2> banks{base, base + (uint64_t{73} << 32)};
  constexpr size_t sites = 1024, targets = 256;
  constexpr uint32_t frinti = 0x1e67c020;  // frinti d0,d1
  auto target_code = [](uint32_t bias) {
    std::array<uint32_t, 3 * targets> words{};
    for (size_t i = 0; i < targets; ++i) {
      words[3 * i] = 0x91000000 | ((bias + i) << 10);  // add x0,x0,#imm
      words[3 * i + 1] = frinti;
      words[3 * i + 2] = svc;
    }
    return words;
  };
  std::array<uint32_t, sites> branches{};
  for (size_t i = 0; i < sites; ++i)
    branches[i] = 0x14000000 | (page / 4 + 3 * (i % targets) - i);
  std::array<uint32_t, 2> bias{1, 513};
  const std::array bodies{target_code(bias[0]), target_code(bias[1])};
  Guest guest;
  guest.pc = base;
  std::vector<Segment> segments;
  for (size_t bank : {0, 1}) {
    segments.push_back({banks[bank], page, rx, std::as_bytes(std::span(branches)), -1, 0, rx});
    segments.push_back({banks[bank] + page, page, rx, std::as_bytes(std::span(bodies[bank])),
                        -1, 0, rx | Write});
  }
  std::string error;
  assert(guest.install(segments, error));
  auto engine = create_engine(guest);
  assert(engine);
  auto check = [&](size_t budget) {
    for (size_t i = 0; i < sites; ++i) {
      for (size_t bank : {0, 1}) {
        for (unsigned mode = 0; mode < 4; ++mode) {
          thread::CpuContext cpu{};
          cpu.pc = banks[bank] + 4 * i;
          cpu.sp = 0x420000;
          cpu.tpidr_el0 = 0x11000;
          cpu.tsd = cpu.tpidrro_el0 = 0x22000;
          cpu.nzcv = 0xa0000000;
          cpu.fpcr = mode << 22;
          cpu.fpsr = 1u << 27;
          for (size_t j = 0; j < cpu.x.size(); ++j) cpu.x[j] = 0x100000001ull * (j + 1);
          for (size_t j = 0; j < cpu.q.size(); ++j) cpu.q[j] = {i + j, ~uint64_t{j}};
          cpu.q[1][0] = 0x3ff4000000000000ull;  // 1.25
          auto expected = cpu;
          expected.pc = banks[bank] + page + 12 * (i % targets);
          if (budget == 4) {
            expected.x[0] += bias[bank] + i % targets;
            expected.q[0] = {mode == 1 ? 0x4000000000000000ull : 0x3ff0000000000000ull, 0};
            expected.pc += 12;
          }
          const auto run = engine->run(guest, cpu, budget);
          assert(run.stop == (budget == 1 ? api::ExecutionStop::Budget : api::ExecutionStop::Syscall));
          assert(!run.error && run.pc == expected.pc && cpu.pc == expected.pc);
          assert(cpu.x == expected.x && cpu.q == expected.q && cpu.sp == expected.sp);
          assert(cpu.nzcv == expected.nzcv && cpu.fpcr == expected.fpcr && cpu.fpsr == expected.fpsr);
          assert(cpu.tpidr_el0 == expected.tpidr_el0 && cpu.tpidrro_el0 == expected.tpidrro_el0);
          assert(cpu.tsd == expected.tsd);
        }
      }
    }
  };
  check(1);
  check(4);
  check(4);
  for (size_t bank : {1, 0}) {
    const uint64_t address = banks[bank] + page;
    bias[bank] += 1024;
    const auto replacement = target_code(bias[bank]);
    assert(guest.protect(address, page, Read | Write) == 0);
    auto* dest = guest.translate(address, sizeof(replacement), Write);
    assert(dest);
    std::memcpy(dest, replacement.data(), sizeof(replacement));
    assert(guest.protect(address, page, rx) == 0);
    check(1);
    check(4);
    check(4);
  }
}

// Optional Linux measurement. Run each binary in a fresh process. VMA
// names need kernel support and X86SIM_A64_VMANAME enabled (the default).
void report(const char* phase) {
  FILE* file = std::fopen("/proc/self/smaps", "r");
  assert(file);
  char line[1024];
  std::string name;
  size_t total = 0, jit = 0, links = 0, blocks = 0, code = 0, dispatch = 0, relocs = 0;
  while (std::fgets(line, sizeof(line), file)) {
    const auto prefix = std::strspn(line, "0123456789abcdef");
    if (prefix && line[prefix] == '-') {
      const auto* start = std::strstr(line, "[anon:");
      name = start ? std::string(start, std::strcspn(start, "\n")) : "";
      continue;
    }
    size_t kb = 0;
    if (std::sscanf(line, "Pss: %zu", &kb) != 1) continue;
    total += kb;
    if (name.starts_with("[anon:a64:")) jit += kb;
    if (name == "[anon:a64:meta:links]") links += kb;
    if (name == "[anon:a64:meta:blocks]") blocks += kb;
    if (name == "[anon:a64:codecache]") code += kb;
    if (name == "[anon:a64:fastdispatch]") dispatch += kb;
    if (name == "[anon:a64:meta:relocs]") relocs += kb;
  }
  assert(!std::ferror(file));
  std::fclose(file);
  std::printf("%s PSS KiB total=%zu named_jit=%zu links=%zu blocks=%zu code=%zu "
              "dispatch=%zu relocs=%zu\n", phase, total, jit, links, blocks, code, dispatch, relocs);
}

void measure() {
  constexpr size_t count = 131072;
  std::vector<uint32_t> ops;
  ops.reserve(4 * count);
  for (size_t i = 0; i < count; ++i) {
    ops.push_back(0x91000400);  // add x0,x0,#1
    ops.push_back(0x91004021);  // add x1,x1,#16
    ops.push_back(0xd503201f);  // nop
    ops.push_back(i % 8 == 7 ? 0xd61f0020 : 0x14000001);  // br x1 or b +4
  }
  ops.back() = svc;
  Guest guest;
  guest.cache_base = guest.pc = base;
  guest.cache_size = 16 * count;
  std::vector<Segment> segments{
      {base, guest.cache_size, rx, std::as_bytes(std::span(ops)), -1, 0, rx}};
  std::string error;
  assert(guest.install(segments, error));
  report("guest");
  auto engine = create_engine(guest);
  assert(engine);
  report("engine");
  for (const char* phase : {"cold", "warm"}) {
    thread::CpuContext cpu{};
    cpu.pc = cpu.x[1] = base;
    const auto run = engine->run(guest, cpu, 4 * count);
    assert(run.stop == api::ExecutionStop::Syscall && cpu.x[0] == count);
    assert(run.pc == base + 16 * count && cpu.pc == run.pc && cpu.x[1] == run.pc);
    report(phase);
  }
}
}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--pss") {
    measure();
  } else {
    assert(argc == 1);
    site_storage();
    relink();
  }
}
