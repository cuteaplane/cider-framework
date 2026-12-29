// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the private A64/x64 emitter directly. The reference JIT has an
// empty, unsplit page table, so every access takes its individual callback.
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <sys/mman.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#ifdef NDEBUG
#error "group_memory requires assertions (-UNDEBUG)"
#endif

namespace {
namespace a64 = Dynarmic::A64;
using Dynarmic::HaltReason;
constexpr uint64_t pc = 0x10000, page = 4096, limit = 1ull << 39;
constexpr size_t entries = limit / page;
constexpr uint64_t data = 0x7400000000ull, alias = 0x28000;
constexpr unsigned ro = 1, rw = 3;
using Block = std::vector<uint32_t>;

struct Access {
  uint64_t address;
  size_t width;
  bool write;
  bool operator==(const Access&) const = default;
};

struct Machine final : a64::UserCallbacks {
  Dynarmic::ExclusiveMonitor monitor{1};
  std::array<void*, 16> empty{};
  void** table = nullptr;
  uint64_t tls = 0x123456789, tls_ro = 0x987654321;
  std::unique_ptr<a64::Jit> jit;
  Block code;
  std::array<std::array<uint8_t, page>, 3> bytes{};
  std::array<unsigned, 2> rights{};
  unsigned backing = 0;
  std::vector<Access> calls;
  std::optional<Access> fault;
  uint64_t ticks = 0, budget = 0;

  explicit Machine(bool fast) {
    a64::UserConfig c{};
    c.callbacks = this;
    c.global_monitor = &monitor;
    c.tpidr_el0 = &tls;
    c.tpidrro_el0 = &tls_ro;
    c.enable_cycle_counting = true;
    c.check_halt_on_memory_access = true;
    c.code_cache_size = 32 * 1024 * 1024;
    c.page_table = empty.data();
    c.page_table_address_space_bits = 16;
    c.silently_mirror_page_table = false;
    c.absolute_offset_page_table = true;
    c.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    c.only_detect_misalignment_via_page_table_on_page_boundary = true;
    if (fast) {
      // Sparse, like the engine. Only the handful of touched slots allocate.
      table = static_cast<void**>(mmap(nullptr, entries * 2 * sizeof(void*), PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
      assert(table != MAP_FAILED);
      c.page_table = table;
      c.writable_page_table_offset = entries * sizeof(void*);
      c.page_table_address_space_bits = 39;
    }
    jit = std::make_unique<a64::Jit>(c);
  }

  ~Machine() override {
    jit.reset();
    if (table) munmap(table, entries * 2 * sizeof(void*));
  }

  void install(const Block& ops) {
    jit->InvalidateCacheRange(pc, page);
    code = ops;
    code.push_back(0x14000000u | ((0u - static_cast<uint32_t>(ops.size())) & 0x03ffffff));  // b pc
  }

  // Leave translated code live across remaps, including a second VA sharing
  // the same backing page. Replacement 1 gives adjacent slots equal biases.
  void setup(uint64_t addr, unsigned left, unsigned right, unsigned replacement) {
    rights = {left, right};
    backing = replacement;
    for (size_t i = 0; i < bytes.size(); ++i)
      for (size_t j = 0; j < page; ++j) bytes[i][j] = uint8_t(0x81 + i * 39 + j * 13);
    if (table) {
      auto map = [&](uint64_t va, unsigned host, unsigned prot) {
        auto* bias = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(bytes[host].data()) - va);
        table[va / page] = prot & ro ? bias : nullptr;
        table[entries + va / page] = prot == rw ? bias : nullptr;
      };
      map(0, backing, left);
      map(data, backing, left);
      map(alias, backing, left);
      map(data + page, 2, right);
      map(limit - page, backing, left);
    }
    jit->SetPC(pc);
    jit->SetSP(addr);
    jit->SetPstate(0xa0000000);
    jit->SetFpcr(0x400000);
    jit->SetFpsr(0x11);
    for (unsigned i = 0; i != 31; ++i) jit->SetRegister(i, 0x9000000000011111ull * (i + 1));
    for (unsigned i = 0; i != 32; ++i) jit->SetVector(i, {0xfedcba98ull + i, 0x87654321ull - i});
    jit->SetRegister(8, addr);
    jit->SetRegister(9, alias + addr % page);
    calls.clear();
    fault.reset();
    ticks = 0;
    budget = code.size();
  }

  uint8_t* translate(uint64_t address, bool write) {
    const auto va = address & 0x00ffffffffffffffull;
    const auto base = va & ~(page - 1);
    if (base && base != data && base != data + page && base != alias && base != limit - page) return nullptr;
    const bool second = base == data + page;
    if (!(rights[second] & (write ? 2 : 1))) return nullptr;
    return &bytes[second ? 2 : backing][va % page];
  }

  template <class T>
  T access(uint64_t address, bool write = false, T value = {}) {
    assert(!fault);
    calls.push_back({address, sizeof(T), write});
    std::array<uint8_t*, sizeof(T)> ptr{};
    for (size_t i = 0; i < ptr.size(); ++i) {
      ptr[i] = translate(address + i, write);
      if (!ptr[i]) {
        fault = calls.back();
        jit->HaltExecution(HaltReason::MemoryAbort);
        return {};
      }
    }
    auto* raw = reinterpret_cast<unsigned char*>(&value);
    for (size_t i = 0; i < ptr.size(); ++i) {
      if (write) *ptr[i] = raw[i];
      else raw[i] = *ptr[i];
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
  Machine ref{false}, fast{true};
  unsigned runs = 0, faults = 0;

  void install(const Block& ops) {
    ref.install(ops);
    fast.install(ops);
  }

  void compare(bool step) {
    auto& a = *ref.jit;
    auto& b = *fast.jit;
    const auto reason = step ? a.Step() : a.Run();
    const auto actual = step ? b.Step() : b.Run();
    assert(bool(Dynarmic::Has(reason, HaltReason::MemoryAbort)) == ref.fault.has_value());
    assert(reason == actual && ref.fault == fast.fault && ref.ticks == fast.ticks);
    assert(a.GetPC() == b.GetPC() && a.GetSP() == b.GetSP());
    assert(a.GetRegisters() == b.GetRegisters() && a.GetVectors() == b.GetVectors());
    assert(a.GetPstate() == b.GetPstate() && a.GetFpcr() == b.GetFpcr() && a.GetFpsr() == b.GetFpsr());
    assert(ref.tls == fast.tls && ref.tls_ro == fast.tls_ro && ref.bytes == fast.bytes);
    ++runs;
    faults += ref.fault.has_value();
  }

  void run(uint64_t addr, unsigned left = rw, unsigned right = rw, unsigned backing = 0, bool step = false) {
    ref.setup(addr, left, right, backing);
    fast.setup(addr, left, right, backing);
    if (step) {
      for (size_t i = 0; i < ref.code.size() && !ref.fault; ++i) compare(true);
    } else {
      compare(false);
    }
  }
};

// Optional microbenchmark. Link the same test against each emitter. Each
// sample covers warm direct self-links with one budget check per block.
void bench(const char* label, Block ops, bool sliding = false) {
  if (sliding) {
    ops.push_back(0x91004108);  // add x8,x8,#16 (also keeps each baseline LDP on one page)
    ops.push_back(0x8a0a0108);  // and x8,x8,x10
  }
  Machine m(true);
  m.install(ops);
  m.setup(data + 256, rw, rw, 1);
  m.jit->SetRegister(10, data | (page - 1));
  m.budget = 64 * m.code.size();
  assert(!m.jit->Run());
  constexpr uint64_t repeats = 750000;
  const auto now = [] {
    timespec t{};
    assert(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) == 0);
    return t.tv_sec * 1e9 + t.tv_nsec;
  };
  std::array<double, 7> samples{};
  for (double& ns : samples) {
    m.ticks = 0;
    m.budget = repeats * m.code.size();
    const auto start = now();
    const auto reason = m.jit->Run();
    ns = (now() - start) / repeats;
    assert(!reason && m.ticks == m.budget && m.jit->GetPC() == pc && m.calls.empty());
  }
  std::sort(samples.begin(), samples.end());
  std::printf("%s %.4f ns/block\n", label, samples[3]);
}
}  // namespace

int main(int argc, char** argv) {
  const Block load{0xf9400100, 0xf9400501, 0xf9400902, 0xf9400d03};  // LDR x0..3,[x8,#0..24]
  const Block frame{0xa9bc7bfd, 0xa90173fb, 0xa9026bf9, 0xa90363f7};  // STP [sp,#-64]!, [sp,#16..48]
  const Block restore{0xa94363f7, 0xa9426bf9, 0xa94173fb, 0xa8c47bfd};  // LDP descending, [sp],#64
  // STP d9,d8,[sp,#-64]! then x22,x21 / x20,x19 / x29,x30. The reverse
  // sequence ends with LDP d9,d8,[sp],#64. D pairs visit the low half first.
  const Block mixed_frame{0x6dbc23e9, 0xa90157f6, 0xa9024ff4, 0xa9037bfd};
  const Block mixed_restore{0xa9437bfd, 0xa9424ff4, 0xa94157f6, 0x6cc423e9};
  const Block load_d{0x6d400500}, store_d{0x6d000500};  // LDP/STP d0,d1,[x8]
  const Block vectors{0xad400500, 0xad410d02, 0xad000500, 0xad010d02};  // LDP/STP q0..3
  const Block store{0xf9000100, 0xf9000501, 0xf9000902, 0xf9000d03};  // STR x0..3
  const Block ldp{0xa9400500, 0xa9410d02, 0xa9421504, 0xa9431d06};  // LDP x0..7
  const Block stp{0xa9000500, 0xa9010d02, 0xa9021504, 0xa9031d06};  // STP x0..7
  Block roundtrip = frame;
  roundtrip.insert(roundtrip.end(), restore.begin(), restore.end());
  Block mixed = mixed_frame;
  mixed.insert(mixed.end(), mixed_restore.begin(), mixed_restore.end());
  if (argc == 2 && std::string_view(argv[1]) == "--bench") {
    bench("ldr4", load);
    bench("str4", store);
    bench("ldp4", ldp);
    bench("stp4", stp);
    bench("frame", roundtrip);
    bench("mixed-frame", mixed);
    for (const auto& ops : {mixed_frame, mixed_restore}) {
      Block half{0x9100011f};  // mov sp,x8 before each save or restore
      half.insert(half.end(), ops.begin(), ops.end());
      bench(ops == mixed_frame ? "mixed-save" : "mixed-restore", half);
    }
    bench("ldp-d", load_d);
    bench("stp-d", store_d);
    bench("qpairs", vectors);
    bench("slide-ldr4", load, true);
    bench("slide-ldp4", ldp, true);
    bench("single-ldp", {ldp.front()});
    return 0;
  }

  // Keep values live across the run to exercise allocator spill/reload.
  Block pressure;
  for (unsigned i = 10; i < 24; ++i) pressure.push_back(0x91000400 | i << 5 | i);
  pressure.insert(pressure.end(), ldp.begin(), ldp.end());
  for (unsigned i = 10; i < 24; ++i) pressure.push_back(0x8b1d001d | i << 5);

  Comparison c;
  const std::vector<Block> cases{
      load, store, frame, restore, vectors, roundtrip, pressure, stp,
      mixed_frame, mixed_restore, mixed, load_d, store_d,
      {0x6dbc3bef, 0x6d0133ed, 0x6d022beb, 0x6d0323e9,  // STP d15..8
       0x6d4323e9, 0x6d422beb, 0x6d4133ed, 0x6cc43bef},  // LDP d9,d8 ... d15,d14
      {0x3dc00100, 0x3dc00501, 0x3d800100, 0x3d800501},  // LDR/STR q0..1
      {0x29402d0a, 0x2941350c, 0x29423d0e, 0x29434510},  // LDP w10..17
      {0xb9400100, 0xb9400501, 0x29410d02, 0x29021504},  // W registers incl. pairs
      {0xb9000100, 0xb9000501, 0xb9000902, 0xb9000d03},
      {0xf9000100, 0xf9000508, 0xf900091f, 0xf9000d08},  // base and zero as data
      {0xf9400d00, 0xf9400901, 0xf9400502, 0xf9400103, 0x8b000044},  // descending, consume results
      {0xf85f8104, 0xf85f0105, 0xf85e8106},  // negative unscaled offsets
      {0xf940011e, 0xf9400508, 0xf9400901},  // overwrite x30, then overwrite the base
      {0xf9400100, 0xc8dffd09, 0xf9400501, 0xc89ffd03},  // LDAR/STLR split a run
      {0xf9000100, 0xf9000501, 0xf9400120, 0xf9400522},  // read via alias
      {0xf9000100, 0x91002105, 0xf9000d05},  // address-like add used as store data
      {0xa9400500, 0xa9410d02, 0xa9421504, 0xa9431d06, 0xd53bd04c, 0xd53bd06d}};  // LDP and TLS
  for (const auto& ops : cases) {
    c.install(ops);
    for (unsigned i = 0; i <= 80; ++i) {
      c.run(data + page - i);
      c.run(data + page - i, rw, 0);
      c.run(data + page - i, rw, ro);
      c.run(data + page - i, 0, rw);
      c.run(data + page - i, rw, rw, 1);
      c.run(data + page - i, rw, ro, 1);
      c.run(limit - i);
      c.run(i);  // Include addresses that wrap below zero.
    }
    c.run(data + 256, rw, rw, 1);
    c.run(data + 256, ro);
    c.run(data + 256, 0);
    c.run(data + 256);
    c.run(data + 256, rw, rw, 0, true);
    c.run(data + page - 16, rw, 0, 0, true);
    c.run((data + 256) | (1ull << 39));
    c.run((data + 256) | (0xabull << 56));
    assert(!c.fast.calls.empty() && c.fast.calls.front() == c.ref.calls.front());
  }
  // Prove grouping is active without depending on a particular host
  // register assignment. A rejected span takes callbacks from the very
  // first element. Equal adjacent biases allow naturally aligned groups.
  for (const auto& ops : {load, frame, restore, vectors, ldp, stp, mixed_restore, load_d, store_d}) {
    c.install(ops);
    c.run(data + 256);
    assert(c.fast.calls.empty());
    const auto split = ops == load_d || ops == store_d ? 8 : 16;
    const auto crossing = data + page - split + (ops == frame ? 64 : 0);
    c.run(crossing);
    assert(!c.fast.calls.empty() && c.fast.calls == c.ref.calls);
    c.run(crossing, rw, rw, 1);
    assert(c.fast.calls.empty());
    c.run(crossing + 1, rw, rw, 1);
    assert(c.fast.calls == c.ref.calls);
  }
  // The D store pair and the following X saves use independent lookups.
  // A page boundary between them needs no fallback, even with unequal biases.
  c.install(mixed_frame);
  c.run(data + page - 16 + 64);
  assert(c.fast.calls.empty());
  // Check exact progress independently of the reference. The second half
  // of pre-index STP faults before SP writeback. The next STP can instead
  // fail after the first pair and the writeback have both completed.
  for (const auto& ops : {frame, mixed_frame}) {
    c.install(ops);
    for (unsigned n : {8, 16, 24}) {
      const uint64_t sp = data + page - n + 64;
      c.run(sp, rw, ro, 1);
      assert((c.fast.fault == Access{data + page, 8, true}));
      assert(c.fast.jit->GetPC() == pc + (n >= 16 ? 4 : 0));
      assert(c.fast.jit->GetSP() == sp - (n >= 16 ? 64 : 0));
      const auto direct = ops == mixed_frame && n >= 16 ? 2 : 0;
      assert(c.fast.calls.size() == n / 8 + 1 - direct);
    }
  }
  // Earlier X pairs must be committed on a fault in the final D pair.
  // A fault on either D load leaves both Q registers and SP intact.
  c.install(mixed_restore);
  c.run(data + page - 16, 0, rw);
  assert(c.fast.calls == c.ref.calls && c.fast.calls.size() == 7);
  assert(c.fast.jit->GetPC() == pc + 12 && c.fast.jit->GetSP() == data + page - 16);
  c.install({mixed_restore.back()});
  c.run(data + page - 8, rw, 0);
  assert((c.fast.fault == Access{data + page, 8, false}));
  assert(c.fast.calls == c.ref.calls && c.fast.calls.size() == 2);
  assert(c.fast.jit->GetSP() == data + page - 8);
  for (unsigned i : {8, 9})
    assert((c.fast.jit->GetVector(i) == a64::Vector{0xfedcba98ull + i, 0x87654321ull - i}));

  c.install(mixed);
  for (size_t budget : {1u, 9u, 10u}) {
    c.ref.setup(data + 256, rw, rw, 1);
    c.fast.setup(data + 256, rw, rw, 1);
    c.fast.budget = c.ref.budget = budget;
    c.compare(false);
    const auto block = c.fast.code.size();
    assert(c.fast.ticks == ((budget + block - 1) / block) * block);
    assert(c.fast.calls.empty() && c.fast.jit->GetPC() == pc && c.fast.jit->GetSP() == data + 256);
    for (unsigned i : {8, 9}) assert((c.fast.jit->GetVector(i) == a64::Vector{0xfedcba98ull + i, 0}));
  }
  // An acquire or release must not join the preceding ordinary access.
  // Each address has an independent, valid bias.
  for (const Block& ops : {Block{0xf9400902, 0xc8dffd09}, Block{0xf9000902, 0xc89ffd03}}) {
    c.install(ops);
    c.run(data + page - 16);
    assert(c.fast.calls.empty());
  }
  c.install(load);
  c.run(data + 256);
  c.fast.ticks = c.ref.ticks = 0;
  c.fast.budget = c.ref.budget = 17 * c.ref.code.size();
  c.compare(false);
  assert(c.fast.ticks == c.fast.budget && c.fast.jit->GetPC() == pc);

  std::printf("group memory: %u comparisons, %u faults\n", c.runs, c.faults);
  return 0;
}
