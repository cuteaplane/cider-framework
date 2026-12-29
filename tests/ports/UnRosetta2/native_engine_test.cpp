// SPDX-License-Identifier: GPL-3.0-or-later
#include "native_arm_loop_fixture.h"
#include "arch/arm64/native_bridge/compare_loop.h"

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <ctime>

using namespace cider::unrosetta2;
using namespace fixture;
using Stop = cider::api::ExecutionStop;

namespace {
constexpr uint64_t base = 0x180000000, entry = text + kPageSize;
constexpr uint64_t stop = entry + 128;
constexpr uint32_t svc = 0xd4001001;
constexpr uint32_t br19 = 0xd61f0260;
constexpr uint64_t compare_page = base + CompareRule::page_offset;

void install_compare(Guest& guest) {
  std::ifstream file(input("CIDER_NATIVE_ARM_DSC_01"), std::ios::binary);
  auto* page = allocate(guest, compare_page, kPageSize);
  assert(file.seekg(0x5150000).read(reinterpret_cast<char*>(page), kPageSize));
  assert(!guest.protect(compare_page, kPageSize, Read | Execute));
}

struct Machine {
  Guest guest;
  uint8_t* in;
  uint8_t* out;
  std::unique_ptr<Engine> engine;

  explicit Machine(const char* mode, bool with_compare = false) {
    guest.cache_base = base;
    guest.cache_size = text + kPageSize - base;
    ArmLoopRegistry registry;
    install(guest, registry);
    if (with_compare) install_compare(guest);
    auto* h = allocate(guest, base, kPageSize);
    // Public main cache header fields, no additional OS input needed.
    std::memcpy(h, "dyld_v1  arm64e", 16);
    constexpr uint8_t id[]{0xc2,0x08,0xf2,0xeb,0x29,0xb0,0x3d,0x9e,
                           0xba,0x56,0x45,0xfd,0x90,0xe3,0x7b,0x16};
    std::memcpy(h + 88, id, sizeof(id));
    assert(!guest.protect(base, kPageSize, Read));
    assert(registry.bind_cache(guest));
    auto* code = allocate(guest, entry, kPageSize);
    for (unsigned i = 0; i < std::size(sites); ++i) {
      const auto offset = sites[i].pc - (entry + i * 4);
      const uint32_t branch = 0x14000000 | ((offset >> 2) & 0x3ffffff);
      std::memcpy(code + i * 4, &branch, 4);
    }
    std::memcpy(code + 32, &br19, 4);
    std::memcpy(code + stop - entry, &svc, 4);
    // Restore arguments, BLR x19, decrement x20 and branch back.
    constexpr uint32_t caller[]{
        0xaa1503e0, 0xaa1603e1, 0xaa1703e2, 0xd63f0260,
        0xf1000694, 0x54ffff61, svc};
    std::memcpy(code + 64, caller, sizeof(caller));
    assert(!guest.protect(entry, kPageSize, Read | Execute));
    in = allocate(guest, src, capacity);
    out = allocate(guest, dst, capacity);
    for (size_t i = 0; i < capacity; ++i) in[i] = uint8_t(i ^ (i >> 8));
    assert(!guest.protect(src, capacity, Read));
    assert(!setenv("CIDER_NATIVE_LOOPS", mode, 1));
    engine = create_engine(guest);
    assert(engine);
  }
};

// Require positive evidence of replacement in the actual engine, even if
// the interpreted and accelerated outputs would be identical.
class Capture {
  FILE* log = std::tmpfile();
  int saved = dup(STDERR_FILENO);
 public:
  Capture() {
    assert(log && saved >= 0 && dup2(fileno(log), STDERR_FILENO) >= 0);
  }
  std::string finish() {
    assert(!std::fflush(stderr));
    assert(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    std::rewind(log);
    std::string result;
    char line[1024];
    while (std::fgets(line, sizeof(line), log)) result += line;
    std::fclose(log);
    return result;
  }
};

RunResult run_pair(Machine& ref, Machine& fast, thread::CpuContext& b, uint64_t budget) {
  auto a = b;
  const auto pc = a.pc;
  const auto r = ref.engine->run(ref.guest, a, budget);
  const auto f = fast.engine->run(fast.guest, b, budget);
  assert(r.stop == f.stop && r.pc == f.pc);
  if (r.stop == Stop::Fault) assert(r.error && f.error && !std::strcmp(r.error, f.error));
  if (!same(a, b)) {
    std::fprintf(stderr, "pc=%lx ticks=%lu stop=%lx/%lx fpsr=%x/%x\n",
                 pc, budget, a.pc, b.pc, a.fpsr, b.fpsr);
    std::abort();
  }
  return r;
}

void compare(Machine& ref, Machine& fast, thread::CpuContext initial, uint64_t budget) {
  std::memset(ref.out, 0xa5, capacity);
  std::memset(fast.out, 0xa5, capacity);
  run_pair(ref, fast, initial, budget);
  assert(!std::memcmp(ref.out, fast.out, capacity));
}

uint64_t now() {
  timespec t{};
  assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
  return uint64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
}

// Exercise exactly one verified back edge per quantum. Compare equal work,
// including the guard, exit, context transfer and possible ARM resumption.
// Pair within each rotating round so a negative delta remains visible.
void bench_rules(Machine& off, Machine& libc, Machine& intel) {
  Machine* machines[]{&off, &libc, &intel};
  std::puts("CPU ns/quantum, median of 7, signed savings = paired off minus path");
  std::puts("rule       bytes       off      libc     intel    d_libc   d_intel");
  for (auto site : sites) {
    for (unsigned bytes : {1024, 16384}) {
      const auto initial = context(site, off.in, 48000);
      const auto budget = bytes / (site.kind == LoopKind::move ? 32 : 64) * site.cost;
      auto call = [&](Machine& m) {
        auto c = initial;
        const auto r = m.engine->run(m.guest, c, budget);
        assert(r.stop == Stop::Budget && c.pc == site.pc && c.x[2] == 48000 - bytes);
        return c;
      };
      for (auto* m : machines) {
        std::memset(m->out, 0xa5, capacity);
        call(*m);
      }
      const auto reference = call(off);
      double times[5][7]{};
      constexpr unsigned repeats = 512;
      for (int round = 0; round < 7; ++round) {
        for (int i = 0; i < 3; ++i) {
          const int index = (round + i) % 3;
          auto& m = *machines[index];
          const auto start = now();
          for (unsigned j = 0; j < repeats; ++j) call(m);
          times[index][round] = double(now() - start) / repeats;
          assert(same(reference, call(m)) && !std::memcmp(off.out, m.out, capacity));
        }
        times[3][round] = times[0][round] - times[1][round];
        times[4][round] = times[0][round] - times[2][round];
      }
      for (auto& row : times) std::sort(row, row + 7);
      std::printf("%-9s %6u %9.1f %9.1f %9.1f %+9.1f %+9.1f\n", site.rule, bytes,
                  times[0][3], times[1][3], times[2][3], times[3][3], times[4][3]);
    }
  }
}

void bench() {
  assert(!unsetenv("CIDER_NATIVE_LOOP_STATS"));
  Machine off("off"), libc("libc"), intel("intel");
  bench_rules(off, libc, intel);
  Machine* machines[]{&off, &libc, &intel};
  std::puts("CPU ns/call, 32 guest calls per SVC, median of 7, automatic interception");
  std::puts("kind    bytes       off      libc     intel");
  for (int mode = 0; mode < 3; ++mode) {
    const bool fill = mode == 2;
    if (mode == 1)
      for (auto* m : machines) assert(!m->guest.protect(src, capacity, Read | Write));
    for (unsigned n : {64, 1024, 2048, 4096, 8192, 12288, 16384, 24576, 32768, 65536}) {
      const int rounds = std::min(96u, 8 * 1024 * 1024 / (32 * n));
      auto call = [&](Machine& m) {
        thread::CpuContext c{};
        c.pc = entry + 64;
        c.sp = dst + capacity;
        c.x[19] = text + (fill ? 0x1a90 : 0x1d60);
        c.x[20] = 32;
        c.x[21] = dst;
        c.x[22] = fill ? 0x5a : src;
        c.x[23] = n;
        const auto result = m.engine->run(m.guest, c, kInstructionLimit);
        assert(result.stop == Stop::Syscall && c.pc == entry + 92 && !c.x[20]);
        return c;
      };
      double times[3][7]{};
      for (auto* m : machines) call(*m);
      const auto reference = call(off);
      for (int round = 0; round < 7; ++round) {
        for (int i = 0; i < 3; ++i) {
          const int index = (round + i) % 3;
          auto& m = *machines[index];
          std::memset(m.out, 0, capacity);
          const auto start = now();
          for (int j = 0; j < rounds; ++j) call(m);
          times[index][round] = double(now() - start) / (32 * rounds);
          assert(same(reference, call(m)));
          for (unsigned k = 0; k < capacity; ++k)
            assert(m.out[k] == (k >= n ? 0 : fill ? 0x5a : m.in[k]));
        }
      }
      for (auto& row : times) std::sort(row, row + 7);
      std::printf("%-5s %7u %9.1f %9.1f %9.1f\n", fill ? "fill" : mode ? "RW" : "RO",
                  n, times[0][3], times[1][3], times[2][3]);
    }
  }
}

std::string_view last_line(const std::string& log, const std::string& prefix) {
  const auto start = log.rfind(prefix);
  assert(start != std::string::npos);
  return std::string_view(log).substr(start, log.find('\n', start) - start);
}

uint64_t field(std::string_view line, const char* key) {
  const std::string tag = std::string(" ") + key + "=";
  const auto start = line.find(tag);
  assert(start != std::string_view::npos);
  uint64_t value = 0;
  const auto* end = line.data() + line.size();
  auto [p, ec] = std::from_chars(line.data() + start + tag.size(), end, value);
  assert(ec == std::errc{} && (p == end || *p == ' '));
  return value;
}

thread::CpuContext memcmp_call(Machine& m, unsigned n) {
  auto c = context(sites[0], m.in, n);
  c.pc = compare_page + 0x3170;
  c.x[0] = src + 3;
  c.x[1] = dst + 7;
  c.x[30] = stop;
  return c;
}

void memcmp_data(Machine& m, unsigned n, unsigned pos) {
  std::memcpy(m.out + 7, m.in + 3, n);
  if (pos < n) m.out[7 + pos] ^= 0xff;
}

// Time the unmodified 26B131 leaves. Keep the bound large even when the
// first byte ends the scan. No argument length can be inferred from a PC.
void bench_strings() {
  assert(!unsetenv("CIDER_NATIVE_LOOP_STATS"));
  Machine m("off", true);  // Verifies the bulk page including both Base variants.
  CompareLoop verify;
  assert(verify.bind(m.guest, compare_page, uuid));
  constexpr unsigned limit = 16385, calls = 32;
  static_assert(limit + 32 < capacity / 2);
  std::puts("Original ARM, thread CPU ns/call, median of 7, 32 calls/SVC");
  std::puts("left right    pos  bound   strlen  strnlen   strcmp  strncmp   memchr");
  for (unsigned left : {0u, 3u}) {
    const unsigned right = left ? 7 : 0;
    const uint64_t a = dst + left, b = dst + capacity / 2 + right;
    for (unsigned pos : {0u, 15u, 16u, 64u, 1024u, 16384u, limit, limit + 16}) {
      // First string ends at pos. The second differs there, including
      // cases where the bounded functions must stop before reaching it.
      std::memset(m.out, 0xf1, capacity);
      m.out[a - dst + pos] = 0;
      m.out[b - dst + pos] = 0xe1;
      m.out[b - dst + pos + 1] = 0;
      std::printf("%4u %5u %6u %6u", left, right, pos, limit);
      struct Call {
        uint64_t pc, x1, expected;
      };
      // strcmp returns the difference of the unsigned bytes in X0.
      constexpr uint64_t diff = uint64_t(-0xe1);
      const Call cases[]{
          {compare_page + 0x2b40, 0, pos},
          {compare_page + 0x2aa0, limit, std::min(pos, limit)},
          {text + 0x30f0, b, diff},
          {text + 0x3370, b, pos < limit ? diff : 0},
          {compare_page + 0x3060, 0, pos < limit ? a + pos : 0},
      };
      for (auto [pc, x1, expected] : cases) {
        thread::CpuContext start{};
        start.pc = entry + 64;
        start.sp = dst + capacity;
        start.x[19] = pc;
        start.x[20] = calls;
        start.x[21] = a;
        start.x[22] = x1;
        start.x[23] = limit;
        auto batch = [&] {
          auto c = start;
          const auto r = m.engine->run(m.guest, c, kInstructionLimit);
          assert(r.stop == Stop::Syscall && c.pc == entry + 92 && !c.x[20]);
          assert(c.x[0] == expected);
        };
        batch();
        const auto repeats = std::clamp(65536u / (pos + 1), 8u, 256u);
        std::array<double, 7> times;
        for (auto& t : times) {
          const auto begin = now();
          for (unsigned j = 0; j < repeats; ++j) batch();
          t = double(now() - begin) / (calls * repeats);
        }
        std::sort(times.begin(), times.end());
        std::printf(" %8.1f", times[times.size() / 2]);
      }
      std::puts("");
    }
  }
}

void bench_compare() {
  assert(!unsetenv("CIDER_NATIVE_LOOP_STATS"));
  assert(!unsetenv("CIDER_NATIVE_COMPARE"));
  Machine bulk("libc", true);
  assert(!setenv("CIDER_NATIVE_COMPARE", "1", 1));
  Machine fast("libc", true);
  Machine* machines[]{&bulk, &fast};
  std::puts("Thread CPU ns/call, 32 calls per SVC, median of 9 alternating pairs, pos == n means equal");
  std::puts("     n    pos      libc   +compare     saved");
  for (unsigned n : {64, 512, 1039, 1040, 4096, 16384, 32768}) {
    for (unsigned pos : {0u, 17u, n / 2, n}) {
      auto start = memcmp_call(bulk, n);
      start.x[19] = start.pc;
      start.pc = entry + 64;
      start.x[20] = 32;
      start.x[21] = start.x[0];
      start.x[22] = start.x[1];
      start.x[23] = n;
      auto call = [&](Machine& m) {
        auto c = start;
        const auto r = m.engine->run(m.guest, c, kInstructionLimit);
        assert(r.stop == Stop::Syscall && c.pc == entry + 92 && !c.x[20]);
        return c;
      };
      for (auto* m : machines) {
        memcmp_data(*m, n, pos);
        call(*m);
      }
      const auto reference = call(bulk);
      const unsigned repeats = std::clamp(65536u / (pos + 1), 8u, 256u);
      double times[3][9]{};
      for (int round = 0; round < 9; ++round) {
        for (int i = 0; i < 2; ++i) {
          const int index = (round + i) % 2;
          auto& m = *machines[index];
          const auto begin = now();
          for (unsigned j = 0; j < repeats; ++j) call(m);
          times[index][round] = double(now() - begin) / (32 * repeats);
          assert(same(reference, call(m)));
        }
        times[2][round] = times[0][round] - times[1][round];
      }
      for (auto& row : times) std::sort(row, row + 9);
      std::printf("%6u %6u %9.1f %9.1f %+9.1f\n", n, pos, times[0][4], times[1][4], times[2][4]);
    }
  }
}

std::string final_stats(Machine& m) {
  Capture capture;
  m.engine.reset();
  return capture.finish();
}

void check_compare_entry(const char* mode) {
  assert(!unsetenv("CIDER_NATIVE_COMPARE"));
  Machine ref("off", true), bulk(mode, true);
  assert(!setenv("CIDER_NATIVE_COMPARE", "1", 1));
  Machine fast(mode, true);
  constexpr unsigned n = 32768;
  auto data = [&](unsigned pos) {
    for (auto* m : {&ref, &fast}) memcmp_data(*m, n, pos);
  };
  data(n);
  memcmp_data(bulk, n, n);
  auto c = memcmp_call(ref, n);
  assert(run_pair(ref, bulk, c, kInstructionLimit).stop == Stop::Syscall);
  assert(final_stats(bulk).find("rule=memcmp") == std::string::npos);

  // The ABI entry spends 14 ticks through the first CBZ. Only a long
  // residual with at least 512 ticks left may leave the JIT.
  for (unsigned size : {0, 1, 15, 16, 17, 32, 128, 512, 1024, 1039}) {
    c = memcmp_call(ref, size);
    assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall);
  }
  for (unsigned pos : {0, 15}) {
    data(pos);
    c = memcmp_call(ref, n);
    assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall);
  }
  data(n);
  for (unsigned t = 0; t < 526; ++t) {
    c = memcmp_call(ref, n);
    assert(run_pair(ref, fast, c, t).stop == Stop::Budget);
  }
  // Starting a new quantum on the actual back edge must not probe.
  c = memcmp_call(ref, n);
  assert(run_pair(ref, fast, c, 16).stop == Stop::Budget);
  assert(c.pc == compare_page + CompareRule::offset);
  assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall);
  // A second-vector mismatch takes two ticks for the preceding SUBS/B.HI
  // and six for the comparison. No other case above may have requested it.
  data(17);
  c = memcmp_call(ref, n);
  assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall);
  const auto log = final_stats(fast);
  const auto rule = last_line(log, " rule=memcmp ");
  assert(field(rule, "requests") == 1 && field(rule, "hits") == 1);
  assert(field(rule, "ticks") == 8 && field(rule, "bytes") == 16);
  const auto total = last_line(log, "[native-loop]");
  assert(!field(total, "move") && !field(total, "fill"));
  assert(!unsetenv("CIDER_NATIVE_COMPARE"));
}

void check_compare_resume(const char* mode) {
  assert(!setenv("CIDER_NATIVE_COMPARE", "1", 1));
  Machine ref("off", true), fast(mode, true);
  constexpr unsigned n = 32768;
  constexpr auto loop = compare_page + CompareRule::offset;
  auto data = [&](unsigned size, unsigned pos) {
    for (auto* m : {&ref, &fast}) memcmp_data(*m, size, pos);
  };
  unsigned hits = 0;
  // Both sides of CBZ, SUBS and B.HI, including each partial budget
  // around the first eligible batch and around a late mismatch.
  for (unsigned size : {1040, 1041, 4095, 16384, 32768}) {
    for (unsigned pos : {16u, 31u, 1023u, 1024u, size - 1, size}) {
      data(size, pos);
      for (unsigned t = 526; t <= 545; ++t) {
        auto c = memcmp_call(ref, size);
        if (t & 1) c.x[0] |= 0xa100000000000000ULL;
        run_pair(ref, fast, c, t);
        ++hits;
      }
      auto c = memcmp_call(ref, size);
      assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall);
      ++hits;
      assert(!std::memcmp(ref.in, fast.in, capacity));
      assert(!std::memcmp(ref.out, fast.out, capacity));
    }
  }

  // A native mismatch retires the CBZ only. The ARM epilogue must still
  // perform its byte reads against the current mappings in the next slice.
  for (unsigned side : {0, 1}) {
    data(n, 1041);
    auto c = memcmp_call(ref, n);
    assert(run_pair(ref, fast, c, 534).stop == Stop::Budget);
    assert(c.pc == compare_page + CompareRule::mismatch_offset);
    ++hits;
    for (auto* m : {&ref, &fast}) assert(!m->guest.protect(side ? dst : src, capacity, 0));
    const auto r = run_pair(ref, fast, c, kInstructionLimit);
    assert(r.stop == Stop::Fault && r.pc == compare_page + 0x31ec + 4 * side);
    for (auto* m : {&ref, &fast})
      assert(!m->guest.protect(side ? dst : src, capacity, side ? Read | Write : Read));
  }

  // Change permissions after a partial native batch. Starting again at
  // the loop body must stay on ARM. A fresh entry with a protected page
  // must decline once, including when a mismatch avoids the fault.
  data(n, n);
  auto c = memcmp_call(ref, n);
  assert(run_pair(ref, fast, c, 528).stop == Stop::Budget && c.pc == loop);
  ++hits;
  for (auto* m : {&ref, &fast}) assert(!m->guest.protect(dst + kPageSize, kPageSize, 0));
  for (unsigned i = 0; i < 2; ++i) {
    const auto r = run_pair(ref, fast, c, kInstructionLimit);
    assert(r.stop == Stop::Fault && r.pc == loop + 4);
    c = memcmp_call(ref, n);
  }
  for (auto* m : {&ref, &fast}) m->out[7 + 80] ^= 1;
  assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall && c.x[0]);

  // Replacing data at the same VA must recheck the backing. A shared
  // mapping declines once even if all subsequent vectors compare equal.
  for (bool shared : {true, false}) {
    for (auto* m : {&ref, &fast}) {
      uint64_t addr;
      assert(!m->guest.map_anonymous_fixed_replace(dst, capacity, Read | Write, &addr, shared));
      m->out = m->guest.translate(dst, capacity, Write);
      assert(m->out);
    }
    data(n, n);
    c = memcmp_call(ref, n);
    assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall && !c.x[0]);
    if (!shared) ++hits;
  }

  // Modify SUBS under restored RX, then reload the original firmware
  // bytes at a different epoch.
  for (auto* m : {&ref, &fast}) {
    assert(!m->guest.protect(compare_page, kPageSize, Read | Write));
    constexpr uint32_t sub32 = 0xf1008042;  // SUBS X2, X2, #32
    std::memcpy(m->guest.translate(compare_page + CompareRule::subtract, 4, Write), &sub32, 4);
    assert(!m->guest.protect(compare_page, kPageSize, Read | Execute));
  }
  c = memcmp_call(ref, n);
  assert(run_pair(ref, fast, c, 528).stop == Stop::Budget && c.x[2] == n - 16 - 65 * 32);
  for (auto* m : {&ref, &fast}) {
    assert(!m->guest.deallocate(compare_page, kPageSize));
    install_compare(m->guest);
  }
  c = memcmp_call(ref, n);
  assert(run_pair(ref, fast, c, kInstructionLimit).stop == Stop::Syscall);
  const auto log = final_stats(fast);
  const auto rule = last_line(log, " rule=memcmp ");
  assert(field(rule, "requests") == hits + 5 && field(rule, "hits") == hits);
  assert(field(rule, "mapping") == 3 && field(rule, "pattern") == 1 && field(rule, "site") == 1);
  assert(!unsetenv("CIDER_NATIVE_COMPARE"));
}

void check_rule_stats(const char* mode) {
  Capture capture;
  // An unavailable comparison page must leave all four bulk guards intact.
  assert(!setenv("CIDER_NATIVE_COMPARE", "1", 1));
  Machine m(mode);
  assert(!unsetenv("CIDER_NATIVE_COMPARE"));
  for (auto site : sites) {
    const auto stride = site.kind == LoopKind::move ? 32 : 64;
    for (unsigned bytes : {1024, 16384}) {
      auto c = context(site, m.in, 48000);
      auto r = m.engine->run(m.guest, c, bytes / stride * site.cost);
      assert(r.stop == Stop::Budget && c.pc == site.pc && c.x[2] == 48000 - bytes);
    }
  }
  m.engine.reset();
  const auto log = capture.finish();
  const auto id = " host=" + std::to_string(getpid()) + " pid=" + std::to_string(m.guest.pid) +
                  " path=" + mode + " ";
  const auto total = last_line(log, "[native-loop]" + id);
  assert(field(total, "requests") == 8 && field(total, "threshold") == 4);
  assert(field(total, "move") == 2 && field(total, "fill") == 2);
  assert(field(total, "m2") == 4 && field(total, "f2") == 4);
  uint64_t ns = 0, ticks = 0;
  for (auto site : sites) {
    const auto line = last_line(log, "[native-rule]" + id + "rule=" + site.rule + " ");
    assert(field(line, "requests") == 2 && field(line, "hits") == 1);
    assert(field(line, "bytes") == 16384);
    assert(field(line, "ticks") == (site.kind == LoopKind::move ? 3072 : 1280));
    assert(field(line, "threshold") == 1 && field(line, "n2") == 2);
    assert(field(line, "invalid") == 0 && field(line, "invalid_ns") == 0);
    assert(field(line, "shared_moves") == 0 && field(line, "snapshot") == 8);
    ns += field(line, "hit_ns") + field(line, "decline_ns");
    ticks += field(line, "ticks");
  }
  assert(field(total, "bridge_ns") == ns && field(total, "ticks") == ticks);
  assert(field(total, "bytes") == 65536 && field(total, "hits") == 4);
}

}  // namespace

int main(int argc, char** argv) {
  input("CIDER_NATIVE_ARM_DSC_01");
  if (argc == 2 && !std::strcmp(argv[1], "--string-bench")) {
    bench_strings();
    return 0;
  }
  if (argc == 2 && !std::strcmp(argv[1], "--compare-bench")) {
    bench_compare();
    return 0;
  }
  if (argc > 1) input("CIDER_NATIVE_INTEL_DSC");
  if (argc > 1 && !std::strcmp(argv[1], "--bench")) {
    bench();
    return 0;
  }
  const char* mode = argc > 1 ? "intel" : "libc";
  // Timing probes need the effective backend and PID even in the off
  // case. They must not turn on per-call timing or counter reports.
  assert(!setenv("CIDER_NATIVE_LOOP_STATS", "identity", 1));
  for (const auto* selected : {"off", mode}) {
    Capture capture;
    Machine m(selected);
    auto x = context(sites[0], m.in, 48000);
    const auto r = m.engine->run(m.guest, x, 1536);
    assert(r.stop == Stop::Budget && x.x[2] == 48000 - 8192);
    m.engine.reset();
    const auto log = capture.finish();
    const auto identity = "[native-engine] host=" + std::to_string(getpid()) +
                          " pid=" + std::to_string(m.guest.pid) + " path=" + selected + "\n";
    assert(log.find(identity) != std::string::npos);
    assert(log.find("[native-loop]") == std::string::npos);
    assert(log.find("[native-rule]") == std::string::npos);
  }
  assert(!setenv("CIDER_NATIVE_LOOP_STATS", "1", 1));
  check_compare_entry(mode);
  check_compare_resume(mode);
  check_rule_stats(mode);
  Machine ref("off"), fast(mode);
  for (unsigned i = 0; i < std::size(sites); ++i) {
    const auto s = sites[i];
    auto c = context(s, ref.in, 48000);
    c.x[19] = s.pc;
    c.x[30] = stop;
    for (auto start : {entry + 4 * i, entry + 32, s.pc}) {
      c.pc = start;
      for (uint64_t t : {0, 1, 2, 3, 5, 6, 7, 1279, 1280, 1281, 4095, 4096, 4097, 100000})
        compare(ref, fast, c, t);
    }
    // Start on the real function entry, including its prologue and return.
    const bool move = s.kind == LoopKind::move;
    c.pc = text + (move ? 0x1d60 : 0x1a90);
    c.x[0] = dst + 17;
    c.x[1] = move ? src + 3 : 0x153;
    c.x[2] = (i % 2) ? (move ? 12003 : 24003) : 48003;
    compare(ref, fast, c, 100000);
  }

  auto c = context(sites[0], ref.in, 48000);
  c.x[30] = stop;
  c.x[1] = dst + 128;
  compare(ref, fast, c, 100000);  // overlap must execute the original loop
  c.x[1] = src + capacity - 16;
  compare(ref, fast, c, 100000);  // preload faults after a successful store
  assert(!std::memcmp(fast.out + 64, fast.in + 64, 32));

  // Decline at the entry, then keep taking the checked self-link. Compare
  // every budget remainder on both a cold and a previously linked block.
  // A fresh dispatch must check the entry again, even at the same X2.
  for (const auto& s : sites) {
    Machine plain("off"), declined(mode);
    auto x = context(s, plain.in, 48000);
    if (s.kind == LoopKind::move) x.x[1] = dst + 128;  // overlapping
    else x.q[0][1] ^= 1;  // not a repeated byte
    x.x[30] = stop;
    Capture capture;
    for (unsigned i = 0; i < 2 * s.cost; ++i)
      compare(plain, declined, x, 256 * s.cost + i % s.cost);
    declined.engine.reset();
    const auto log = capture.finish();
    assert(log.find("requests=" + std::to_string(2 * s.cost) + " hits=0 ") != std::string::npos);
    const auto reason = s.kind == LoopKind::move ? " overlap=" : " pattern=";
    assert(log.find(reason + std::to_string(2 * s.cost) + " ") != std::string::npos);
  }
  // An indirect call made after the previous call's tail is a fresh
  // entry, even though both calls run within the same scheduler quantum.
  {
    Machine plain("off"), repeated(mode);
    thread::CpuContext x{};
    x.pc = entry + 64;
    x.sp = dst + capacity;
    x.x[19] = text + 0x1d60;
    x.x[20] = 2;
    x.x[21] = dst;
    x.x[22] = src;
    x.x[23] = 16384;
    Capture capture;
    compare(plain, repeated, x, 100000);
    assert(capture.finish().find("requests=2 hits=2 ") != std::string::npos);
  }

  // Fork a warm engine, then replace it in the child as for a staged exec.
  const pid_t pid = fork();
  assert(pid >= 0);
  if (!pid) {
    fast.guest.pid = 211;
    c = context(sites[0], ref.in, 48000);
    c.x[30] = stop;
    compare(ref, fast, c, 100000);
    // Match cold caches on both sides: a cold tail compilation can
    // independently set FPSR.IXC in the underlying x64 dispatcher.
    Machine fresh("off"), replacement(mode);
    fresh.guest.pid = replacement.guest.pid = 211;
    compare(fresh, replacement, c, 100000);
    _exit(0);
  }
  int status;
  assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));

  // A cold B and a cached BR must both enter the guard on the first
  // iteration. Check the exact tick count to detect a one-iteration miss.
  for (uint64_t start : {entry, entry + 32}) {
    Machine cold(mode);
    auto x = context(sites[0], cold.in, 48000);
    x.pc = start;
    x.x[19] = sites[0].pc;
    Capture capture;
    for (int round = 0; round < 2; ++round) {
      auto cpu = x;
      auto r = cold.engine->run(cold.guest, cpu, 1537);
      assert(r.stop == Stop::Budget && cpu.x[2] == x.x[2] - 8192);
    }
    const auto log = capture.finish();
    assert(log.find("requests=2 hits=2 bytes=16384 ticks=3072") != std::string::npos);
    assert(log.find("m0=0 m1=0 m2=2 m3=0") != std::string::npos);
    assert(log.find(std::string("path=") + mode) != std::string::npos);
  }
  // A mismatched main cache must not activate the guards even when
  // libplatform itself matches. Recreate the engine as on exec.
  {
    Machine other(mode);
    other.engine.reset();
    assert(!other.guest.protect(base, kPageSize, Read | Write));
    *other.guest.translate(base + 88, 1, Write) ^= 1;
    assert(!other.guest.protect(base, kPageSize, Read));
    Capture capture;
    other.engine = create_engine(other.guest);
    auto x = context(sites[0], other.in, 48000);
    auto r = other.engine->run(other.guest, x, 1536);
    assert(r.stop == Stop::Budget && x.x[2] == 48000 - 8192);
    other.engine.reset();
    const auto log = capture.finish();
    assert(log.find(" path=off\n") != std::string::npos);
    assert(log.find("[native-loop]") == std::string::npos);
    assert(log.find("[native-rule]") == std::string::npos);
  }
  // Invalidate and replace the verified page at the same VA. An old
  // registration must never supersede the new code.
  uint64_t addr;
  assert(!fast.guest.map_anonymous_fixed_replace(text, kPageSize, Read | Write, &addr));
  std::memcpy(fast.guest.translate(sites[0].pc, 4, Write), &svc, 4);
  assert(!fast.guest.protect(text, kPageSize, Read | Execute));
  c = context(sites[0], fast.in, 48000);
  const auto result = fast.engine->run(fast.guest, c, 10000);
  assert(result.stop == Stop::Syscall && c.pc == sites[0].pc + 4 && c.x[2] == 48000);
}
