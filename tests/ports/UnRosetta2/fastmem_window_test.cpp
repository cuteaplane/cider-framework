// SPDX-License-Identifier: GPL-3.0-or-later
// Two private A64 JITs, two live Guest ledgers. No firmware or runner needed.
#include "arch/arm64/fastmem/coverage.h"
#ifdef CIDER_TEST_OBJC_WINDOW
#include "arch/arm64/objc/class_window.h"
#endif

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <numeric>
#include <optional>
#include <random>
#include <string_view>

#ifdef NDEBUG
#error "fastmem_window_test requires assertions (-UNDEBUG)"
#endif

// No host errno conversion is expected in this standalone VM test.
namespace idroid::darwin { int err(int) { std::abort(); } }

namespace {
using namespace cider::unrosetta2;
using fastmem::Window;
using Dynarmic::HaltReason;
namespace a64 = Dynarmic::A64;
constexpr uint64_t pc = 0x100004000, data = 0x7400000000, other = data + 0x1000000;
constexpr uint64_t page = kPageSize, tag = 0xab00000000000000, limit = 1ull << 39;
constexpr uint32_t rw = Read | Write, chase = 0xf9400108;  // ldr x8,[x8]
using Block = std::vector<uint32_t>;

void allocate(Guest& g, uint64_t base, uint64_t size, bool shared = false) {
  uint64_t out = 0;
  assert(!g.map_anonymous(base, size, rw, true, &out, shared) && out == base);
}

void put(Guest& g, uint64_t va, uint64_t value) {
  auto* p = g.translate(va, 8, Write);
  assert(p);
  std::memcpy(p, &value, sizeof(value));
}

struct Fault {
  uint64_t address;
  size_t width;
  bool write;
  bool operator==(const Fault&) const = default;
};

struct Machine final : a64::UserCallbacks, Window {
  Guest& guest;
  Dynarmic::ExclusiveMonitor monitor{1};
  uint64_t tls = 0x432100, tls_ro = 0xabcd00;
  std::unique_ptr<a64::Jit> jit;
  Block code;
  std::optional<Fault> fault;
  uint64_t calls = 0, budget = 0, ticks = 0;
  unsigned shift;

  Machine(Guest& g, std::vector<uint64_t> pcs, bool large_pages = false)
      : Window(g, std::move(pcs)), guest(g) {
    assert(table());
    a64::UserConfig c{};
    c.callbacks = this;
    c.global_monitor = &monitor;
    c.tpidr_el0 = &tls;
    c.tpidrro_el0 = &tls_ro;
    c.code_cache_size = 32 << 20;
    c.check_halt_on_memory_access = c.enable_cycle_counting = true;
    c.page_table = table();
    c.absolute_offset_page_table = true;
    c.page_table_16k = large_pages;
    shift = c.PageTableShift();
    c.writable_page_table_offset = (limit >> shift) * sizeof(void*);
    c.page_table_address_space_bits = 39;
    c.silently_mirror_page_table = false;
    c.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    c.only_detect_misalignment_via_page_table_on_page_boundary = true;
    jit = std::make_unique<a64::Jit>(c);
  }

  void install(const Block& ops) {
    jit->InvalidateCacheRange(pc, page);
    code = ops;
    code.push_back(0x14000000u | ((0u - uint32_t(ops.size())) & 0x03ffffff));  // b pc
  }

  void reset(uint64_t va) {
    calls = ticks = 0;
    budget = code.size();
    fault.reset();
    jit->SetPC(pc);
    jit->SetSP(data + page);
    jit->SetPstate(0xa0000000);
    jit->SetFpcr(0x400000);
    jit->SetFpsr(0x11);
    for (unsigned i = 0; i < 31; ++i) jit->SetRegister(i, 0x1234000056780000ull + i);
    for (unsigned i = 0; i < 32; ++i) jit->SetVector(i, {i, 0xfedc0000 + i});
    jit->SetRegister(8, va);
    jit->SetRegister(9, other);
  }

  // Populate only for stable mappings. With cold slots, counting callbacks
  // distinguishes a real direct hit from an accidentally inactive emitter.
  void populate(bool enabled = true) {
    for (const auto& m : guest.mappings) {
      auto* bias = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(m.host) - m.begin);
      for (auto va = m.begin; va < m.end; va += 1ull << shift) {
        table()[va >> shift] = enabled && (m.protection & Read) ? bias : nullptr;
        table()[(limit >> shift) + (va >> shift)] = enabled && m.protection == rw ? bias : nullptr;
      }
    }
  }

  template<class T>
  T access(uint64_t address, bool write = false, T value = {}) {
    assert(!fault);
    ++calls;
    // Independent byte-wise oracle, including non-contiguous backing.
    std::array<uint8_t*, sizeof(T)> bytes;
    const uint64_t va = address & 0x00ffffffffffffffull;
    for (size_t i = 0; i < bytes.size(); ++i) {
      bytes[i] = guest.translate(va + i, 1, write ? Write : Read);
      if (!bytes[i]) {
        fault = Fault{address, sizeof(T), write};
        jit->HaltExecution(HaltReason::MemoryAbort);
        return {};
      }
    }
    auto* raw = reinterpret_cast<uint8_t*>(&value);
    for (size_t i = 0; i < bytes.size(); ++i) {
      if (write) *bytes[i] = raw[i];
      else raw[i] = *bytes[i];
    }
    return value;
  }

  std::optional<uint32_t> MemoryReadCode(uint64_t a) override { return code.at((a - pc) / 4); }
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
  uint64_t GetTicksRemaining() override { return ticks >= budget ? 0 : budget - ticks; }
  uint64_t GetCNTPCT() override { return ticks; }
  void InterpreterFallback(uint64_t, size_t) override { std::abort(); }
  void CallSVC(uint32_t) override { std::abort(); }
  void ExceptionRaised(uint64_t, a64::Exception) override { std::abort(); }
};

struct Comparison {
  Guest left, right;
  Machine ref{left, {}}, fast{right, {pc, pc + 4, pc + 8}};
  uint64_t epoch = 0;
  unsigned runs = 0, faults = 0;

  template<class F>
  void both(F f) { f(left); f(right); }

  void install(const Block& ops) {
    ref.install(ops);
    fast.install(ops);
  }

  void run(uint64_t va, bool eligible, uint64_t hits, bool step = false) {
    ref.reset(va);
    fast.reset(va);
    auto& a = *ref.jit;
    auto& b = *fast.jit;
    auto reason = step ? a.Step() : a.Run();
    {
      Window::Lease lease(fast, {data, epoch});
      assert(lease.active() == eligible);
      const auto actual = step ? b.Step() : b.Run();
      assert(reason == actual);
    }
    assert(!right.observer && ref.calls == fast.calls + hits);
    assert(bool(Dynarmic::Has(reason, HaltReason::MemoryAbort)) == ref.fault.has_value());
    assert(ref.fault == fast.fault && ref.ticks == fast.ticks);
    assert(a.GetPC() == b.GetPC() && a.GetSP() == b.GetSP());
    assert(a.GetRegisters() == b.GetRegisters() && a.GetVectors() == b.GetVectors());
    assert(a.GetPstate() == b.GetPstate() && a.GetFpcr() == b.GetFpcr() && a.GetFpsr() == b.GetFpsr());
    assert(ref.tls == fast.tls && ref.tls_ro == fast.tls_ro);
    for (const auto& m : left.mappings) {
      if (!(m.protection & Read)) continue;
      auto* p = right.translate(m.begin, m.end - m.begin, Read);
      assert(p && !std::memcmp(m.host, p, m.end - m.begin));
    }
    ++runs;
    faults += ref.fault.has_value();
  }
};

void differential() {
  Comparison c;
  c.both([](Guest& g) {
    allocate(g, data, 2 * page);
    allocate(g, other, page);
    std::mt19937 rnd(31);
    auto* p = g.translate(data, 2 * page, Write);
    for (size_t i = 0; i < 2 * page; ++i) p[i] = uint8_t(rnd());
  });
  c.epoch = c.right.wait_identity(data, 8, Read);
  assert(c.epoch && !c.fast.selected(c.ref.table(), pc));
  c.install({chase});
  for (uint64_t end : {data, data + 4096, data + page, data + 2 * page}) {
    for (int i = -16; i <= 16; ++i) {
      const uint64_t va = end + i;
      c.run(va, true, va - data <= 2 * page - 8);
      c.run(tag | va, true, 0);
    }
  }
  for (auto va : {uint64_t{0}, limit | data, UINT64_MAX, data | (uint64_t{1} << 55)})
    c.run(va, true, 0);
  // Repeat with warm slots, including reads which would have taken the
  // original callback solely for crossing an internal 4 KiB boundary.
  c.ref.populate();
  c.fast.populate();
  for (uint64_t offset = 0; offset <= 2 * page; offset += 4096) {
    for (int i = -8; i <= 1; ++i)
      c.run(data + offset + i, true, offset && offset < 2 * page && i > -8 && i < 0);
  }
  c.run(other, true, 0);
  c.run(tag | data, true, 0);
  c.ref.populate(false);
  c.fast.populate(false);
  c.run(data, true, 0, true);
  c.run(data, true, 1);
  c.install({0xd503201f, 0xd503201f, 0xd503201f, chase});  // PC outside selection
  c.run(data, true, 0);
  c.install({0xc8dffd00});  // ldar x0,[x8]
  c.run(data, true, 0);
  c.install({0xb9400100});  // ldr w0,[x8]
  c.run(data, true, 0);
  c.install({0xa9400500});  // ldp x0,x1,[x8]
  c.run(data, true, 0);
  c.install({0xf9000100});  // str x0,[x8]
  c.run(data, true, 0);
  c.install({0xf9400100, 0xf9400501, 0xf9400902, 0xf9400d03});  // P6 LDR group
#ifdef CIDER_TEST_GROUP_MEMORY
  c.run(data, true, 0);
  c.run(data + 2 * page - 16, true, 0);
#else
  // With grouping disabled, the first three PCs are selected individually.
  // At the end of the mapping only two reads precede the original fault.
  c.run(data, true, 3);
  c.run(data + 2 * page - 16, true, 2);
#endif

  // Keep the same translated instruction through changes of protection,
  // allocation, bias and a private-to-alias transition.
  c.install({chase});
  c.both([](Guest& g) { assert(!g.protect(data + page, page, 0)); });
  c.run(data + page - 8, true, 1);
  c.ref.populate();
  c.fast.populate();
  c.run(data + page - 7, true, 0);
  c.ref.populate(false);
  c.fast.populate(false);
  assert(c.fast.fault && c.fast.fault->address == data + page - 7);
  c.both([](Guest& g) { assert(!g.protect(data + page, page, rw)); });
  c.run(data + page - 7, true, 0);  // same epoch, separate ledger records
  assert(!c.fast.fault);
  for (uint32_t protection : {uint32_t(Read), uint32_t(Write), uint32_t(0), rw}) {
    c.both([&](Guest& g) { assert(!g.protect(data, page, protection)); });
    c.run(data, protection == rw, protection == rw);
  }

  c.both([](Guest& g) {
    uint64_t out = 0;
    assert(!g.map_anonymous_fixed_replace(data, page, rw, &out) && out == data);
    put(g, data, 0xabcdef);
  });
  c.run(data, false, 0);
  assert(c.fast.jit->GetRegister(8) == 0xabcdef);
  c.epoch = c.right.wait_identity(data, 8, Read);
  c.run(data, true, 1);
  c.both([](Guest& g) {
    uint64_t dst = other + page;
    int cur = 0, max = 0;
    assert(!g.remap(&dst, page, 0, 0, data, false, &cur, &max));
    put(g, dst, 0xabc123);
  });
  assert(c.right.wait_identity(data, 8, Read) == c.epoch);
  c.run(data, false, 0);
  assert(c.fast.jit->GetRegister(8) == 0xabc123);
  c.run(other + page, false, 0);
  c.both([](Guest& g) { assert(!g.deallocate(data, page)); });
  c.run(data, false, 0);
  assert(c.fast.fault);

  // Earlier direct load and store survive a tagged fault. Never replay.
  c.both([](Guest& g) {
    allocate(g, data, page);
    assert(!g.protect(data + page, page, 0));
    put(g, data, tag | (data + page));
  });
  c.epoch = c.right.wait_identity(data, 8, Read);
  c.install({0xf9400100, 0xf9000120, 0xf9400002, 0xf9000123});
  c.run(data, true, 1);
  assert(c.fast.jit->GetPC() == pc + 8 && c.fast.fault &&
         c.fast.fault->address == (tag | (data + page)));
  assert(!std::memcmp(c.right.translate(data, 8, Read), c.right.translate(other, 8, Read), 8));
  std::printf("window: %u comparisons, %u faults\n", c.runs, c.faults);
}

struct Observer final : MemoryObserver {
  unsigned maps = 0, unmaps = 0, protects = 0;
  bool map(const Mapping&) override { return ++maps != 1; }  // reject first replacement
  bool protect(uint64_t, uint64_t, uint32_t) override { ++protects; return true; }
  bool unmap(uint64_t, uint64_t) override { ++unmaps; return true; }
};

void lifecycle() {
  Guest g;
  allocate(g, data, 2 * Window::capacity);
  allocate(g, other, page, true);
  Machine m(g, {pc});
  m.install({chase});
  const Window::Ticket t{data, g.wait_identity(data, 8, Read)};
  const auto check = [&](uint64_t va, uint64_t expected, bool hit) {
    m.reset(va);
    assert(!m.jit->Run() && !m.fault && m.calls == !hit);
    assert(m.jit->GetRegister(8) == expected);
  };
  put(g, data, 123);
  {
    Window::Lease lease(m, t);
    assert(lease.active());
    check(data, 123, true);
    check(data + Window::capacity - 8, 0, true);
    check(data + Window::capacity - 7, 0, false);
    check(other, 0, false);
  }
  check(data, 123, false);
  {
    Window::Lease lease(m, {data + 2 * Window::capacity - 8, t.epoch});
    assert(lease.active());
    check(data + 2 * Window::capacity - 8, 0, true);
    check(data, 123, false);
  }
  assert(!Window::Lease(m, {other, g.wait_identity(other, 8, Read)}).active());
  assert(!Window::Lease(m, {tag | data, t.epoch}).active());
  assert(!Window::Lease(m, {data, 0}).active());

  Observer observer;
  g.observer = &observer;
  {
    Window::Lease lease(m, t);
    uint64_t out = 0;
    assert(lease.active());
    assert(g.map_anonymous_fixed_replace(data, page, rw, &out) != 0);
    assert(!lease.active() && observer.unmaps == 1 && observer.maps == 2);
    assert(g.memory_consistent());
    check(data, 123, false);
  }
  assert(g.observer == &observer);
  {
    Window::Lease lease(m, t);
    assert(lease.active() && !g.protect(data, page, Read));
    assert(!lease.active() && observer.protects == 1);
    check(data, 123, false);
  }
  assert(g.observer == &observer);
  g.observer = nullptr;
  assert(!g.protect(data, page, rw));

  // Fork at a stopped boundary. Reuse compiled code, reopen in each
  // process and check that subsequent replacements stay private.
  const pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    put(g, data, 456);
    Window::Lease lease(m, t);
    check(data, 456, true);
    uint64_t out = 0;
    assert(!g.map_anonymous_fixed_replace(data, page, rw, &out));
    assert(!lease.active());
    check(data, 0, false);
    _exit(0);
  }
  int status = 0;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  {
    Window::Lease lease(m, t);
    check(data, 123, true);
  }
  Guest fresh;
  allocate(fresh, data, page);
  Window next(fresh, {pc});
  assert(!Window::Lease(next, t).active());

  Guest direct;
  const int fd = memfd_create("p11-data", MFD_CLOEXEC);
  assert(fd >= 0 && !ftruncate(fd, page));
  std::array<std::byte, page> bytes{};
  std::vector<Segment> segments{{data, page, rw, bytes, fd, 0, rw},
                                {other, page, Read | Execute, {}, -1, 0, Read | Execute}};
  std::string error;
  assert(direct.install(segments, error) && direct.mappings.front().external);
  assert(!close(fd));
  Window rejected(direct, {pc});
  for (const auto& mapping : direct.mappings)
    assert(!Window::Lease(rejected, {mapping.begin, mapping.epoch}).active());
#ifdef CIDER_TEST_OBJC_WINDOW
  // This independent read-only shortcut allows private RW file pages.
  assert(!setenv("CIDER_OBJC_CLASS_WINDOW", "0", 1));
  assert(!objc::ClassWindow{}.state());
  assert(!setenv("CIDER_OBJC_CLASS_WINDOW", "1", 1));
  objc::ClassWindow classes;
  auto* view = classes.state();
  assert(view);
  const auto probe = [&](Guest& guest, uint64_t va, bool accept) {
    view->hint = va;
    {
      objc::ClassWindow::Lease lease(classes, guest);
      assert(bool(view->starts) == accept);
      if (accept) {
        assert(va - view->begin < view->starts);
        assert(view->bias + va == reinterpret_cast<uintptr_t>(guest.translate(va, 8, Read)));
      }
    }
    assert(!view->begin && !view->bias && !view->starts && view->hint == va);
  };
  probe(direct, data + page - 8, true);
  probe(direct, data + page - 7, false);
  probe(direct, tag | data, false);
  probe(direct, other, false);
  assert(!direct.protect(data, page, Read));
  probe(direct, data, false);
  assert(!direct.protect(data, page, rw));
  probe(direct, data, true);
  probe(g, other, false);  // shared
  Guest local;
  allocate(local, data, page);
  probe(local, data, true);
  uint64_t alias = other;
  int cur = 0, max = 0;
  assert(!local.remap(&alias, page, 0, 0, data, false, &cur, &max));
  probe(local, data, false);
  probe(local, alias, false);
  probe(local, data + page, false);
#endif
  std::puts("window: lifecycle, rollback, fork, new guest, file/execute/shared rejection passed");
}

// Exhaustively try all page anchors as a slow independent oracle for
// the sliding window. Include unaligned loads and unrelated mappings.
void coverage() {
  using Event = fastmem::Survey::Event;
  Guest g;
  constexpr auto cap = Window::capacity;
  allocate(g, data, 3 * cap);
  allocate(g, other, 2 * page);
  allocate(g, other + 2 * page, page, true);
  assert(!g.protect(other + page, page, Read));
  const auto old = g.wait_identity(other, 8, Read);
  const Event samples[] = {
      {pc, data + 2 * cap - 7}, {pc, data + 2 * cap - 8}, {pc, data + cap},
      {pc + 4, other}, {pc + 4, other}, {pc + 4, other + page},
      {pc, tag | data}, {pc, other + 2 * page}, {pc, other + page - 7}};
  auto q = fastmem::measure(g, samples, {other, old}, {data, g.wait_identity(data, 8, Read)});
  assert(q.total.reads == 9 && q.total.eligible == 5 && q.total.best == 2);
  assert(!q.total.stack && q.total.reuse == 2 && q.total.first == 2 && q.total.locality == 5);
  assert(q.sites.at(pc).common == 2 && q.sites.at(pc + 4).common == 0);
  assert(q.sites.at(pc + 4).best == 2 && q.sites.at(pc + 4).locality == 3);
  uint64_t new_va = 0;
  assert(!g.map_anonymous_fixed_replace(other, page, rw, &new_va));
  assert(!fastmem::measure(g, samples, {other, old}).total.reuse);
  assert(!fastmem::measure(g, {}).total.reads);

  std::mt19937 rng(17);
  for (unsigned i = 0; i < 128; ++i) {
    std::array<Event, 64> reads;
    for (auto& e : reads) e = {pc + 4 * (rng() % 2), data + rng() % (3 * cap - 7)};
    q = fastmem::measure(g, reads);
    for (uint64_t site : {uint64_t{0}, pc, pc + 4}) {
      size_t best = 0;
      for (auto base = data; base < data + 3 * cap; base += page) {
        size_t hits = 0;
        for (auto e : reads)
          hits += (!site || e.pc == site) && e.va >= base && e.va + 8 <= base + cap;
        best = std::max(best, hits);
      }
      const auto& c = site ? q.sites.at(site) : q.total;
      assert(c.best == best && c.locality == best && c.best >= c.first);
      assert(c.ticket.epoch == g.wait_identity(c.ticket.address, 8, Read));
      assert(Window::range(*Window::eligible(g, c.ticket.address), c.ticket.address).begin ==
             c.optimal.begin);
    }
  }
}

// Test the actual emitted buffer stores, both saturated and disabled,
// without a Window selection. Cold and warm table paths must agree.
void survey(bool large_pages) {
  using fastmem::Survey;
  assert(!Survey::emitting);
  for (bool control : {false, true}) {
    auto sink = std::make_unique<Survey>();
    sink->control = control;
    Guest g;
    allocate(g, data, page);
    put(g, data, data + 16);
    put(g, data + 24, data + 32);
    put(g, data + 32, data);
    Machine m(g, {}, large_pages);
    m.install({chase, 0xf9400508, chase});  // x8 = *x8, *(x8+8), *x8
    for (bool warm : {false, true}) {
      m.populate(warm);
      for (int mode : {0, 1, 2}) {
        m.reset(data);
        sink->start(mode != 0);
        if (mode == 2) sink->remaining = sizeof(Survey::Event);
        {
          Survey::Bind during_compile(*sink);
          assert(!m.jit->Run() && !m.fault);
        }
        assert(!Survey::emitting && m.ticks == 4 && m.calls == (warm ? 0 : 3));
        assert(m.jit->GetRegister(8) == data && m.jit->GetPC() == pc);
        auto events = sink->stop();
        assert(!sink->remaining);
        if (!mode) assert(events.empty());
        else if (mode == 2) {
          assert(events.size() == Survey::capacity);
          assert(events[0].pc == pc + (control ? 0 : 4));
          assert(events[0].va == data + (control ? 0 : 24));
        } else if (control) {
          assert(events.size() == 1 && events[0].pc == pc && events[0].va == data);
        } else {
          assert(events.size() == 2 && events[0].pc == pc + 8 && events[0].va == data + 32);
          assert(events[1].pc == pc + 4 && events[1].va == data + 24);
        }
      }
    }
  }
  std::puts("survey: 128 oracle trials, dependent/control, cold/hot, disabled and full passed");
}

uint64_t now() {
  timespec t{};
  assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
  return t.tv_sec * 1000000000ull + t.tv_nsec;
}

// A random ring with an exact number of nodes inside the selected mapping.
// Both JITs have hot split tables, including for the second mapping. Timed
// work includes a fresh lease on every quantum, no callbacks or compilation.
void benchmark(unsigned nodes, unsigned quantum, unsigned unroll) {
  constexpr unsigned loads = 1 << 19;
  assert(quantum % unroll == 0 && loads % quantum == 0 && loads % nodes == 0);
  const unsigned runs = loads / quantum;
  std::printf("ring=%u loads/run=%u loads/block=%u\n", nodes, quantum, unroll);
  Guest a, b;
  std::vector<uint64_t> sites;
  for (unsigned i = 0; i < unroll; ++i) sites.push_back(pc + i * 4);
  Machine ref(a, {}), fast(b, sites);
  for (auto* m : {&ref, &fast}) {
    allocate(m->guest, data, nodes * 8);
    allocate(m->guest, other, nodes * 8);
    m->populate();
    m->install(Block(unroll, chase));
  }
  const Window::Ticket ticket{data, b.wait_identity(data, 8, Read)};
  std::vector<unsigned> order(nodes);
  std::iota(order.begin(), order.end(), 0);
  std::mt19937 rng(11);
  std::shuffle(order.begin(), order.end(), rng);
  for (unsigned count : {nodes, nodes * 99 / 100, nodes * 95 / 100, nodes * 90 / 100,
                         nodes * 3 / 4, nodes / 2, 0u}) {
    if (quantum < 4096 && count != nodes) continue;
    const auto addr = [&](unsigned i) {
      auto n = order[i % nodes];
      return (n < count ? data : other) + n * 8;
    };
    for (auto* m : {&ref, &fast}) {
      for (unsigned i = 0; i < nodes; ++i) put(m->guest, addr(i), addr(i + 1));
      m->reset(addr(0));
      m->budget = (quantum / unroll) * m->code.size();
    }
    const auto measure = [&](Machine& m) {
      const auto start = now();
      for (unsigned i = 0; i < runs; ++i) {
        m.ticks = 0;
        if (&m == &fast) {
          Window::Lease lease(m, ticket);
          assert(lease.active() && !m.jit->Run());
        } else {
          assert(!m.jit->Run());
        }
        assert(m.ticks == m.budget);
      }
      const auto elapsed = now() - start;
      assert(!m.calls && m.jit->GetPC() == pc && m.jit->GetRegister(8) == addr(0));
      return double(elapsed) / loads;
    };
    measure(ref);
    measure(fast);
    std::array<double, 15> off, on, change;
    for (unsigned i = 0; i < off.size(); ++i) {
      if (i & 1) on[i] = measure(fast);
      off[i] = measure(ref);
      if (!(i & 1)) on[i] = measure(fast);
      change[i] = (on[i] / off[i] - 1) * 100;
    }
    for (auto* samples : {&off, &on, &change}) std::sort(samples->begin(), samples->end());
    std::printf("%4u/%u  table %.4f  window %.4f ns/load  paired median %+.1f%%  [%+.1f,%+.1f]\n",
                count, nodes, off[7], on[7], change[7], change[3], change[11]);
  }
}
}  // namespace

int main(int argc, char** argv) {
  differential();
  lifecycle();
  coverage();
  survey(false);  // Independent 4 KiB window.
  survey(true);   // Runner's 16 KiB split tables.
  if (argc == 2 && std::string_view(argv[1]) == "--bench") {
    benchmark(4096, 4096, 8);
    benchmark(65536, 4096, 8);
    benchmark(4096, 16, 8);
    benchmark(4096, 1, 1);
  }
}
