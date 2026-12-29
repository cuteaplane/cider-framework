// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic programs only. The runtime keeps the private counted JIT.
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>

namespace {
using Dynarmic::A64::Jit;
using Dynarmic::A64::UserConfig;
using Dynarmic::A64::Vector;
using Halt = Dynarmic::HaltReason;
constexpr uint64_t base = 0x40000;
constexpr uint32_t svc = 0xd4001001, b = 0x14000002, bl = 0x94000002;
constexpr uint32_t add = 0x91000400, ret = 0xd65f03c0, br = 0xd61f0040, blr = 0xd63f0040;
constexpr unsigned entries[] = {0, 4, 8, 12, 16, 24, 28, 36, 40, 44, 48, 52};

struct Callbacks final : Dynarmic::A64::UserCallbacks {
  std::array<uint32_t, 64> code{};
  Jit* running = nullptr;
  unsigned fetches = 0;
  uint64_t budget = 0;
  struct Results {
    uint64_t charged = 0, calls = 0, writes = 0, value = 0, fault = 0, tick_calls = 0;
    bool operator==(const Results&) const = default;
  } result;

  Callbacks() {
    code.fill(svc);
    auto put = [this](size_t index, std::initializer_list<uint32_t> ops) {
      std::copy(ops.begin(), ops.end(), code.begin() + index);
    };
    put(0, {b, svc, add, ret});
    put(4, {bl, svc, add, ret});
    put(8, {br, svc, add, ret});
    put(12, {blr, svc, add, ret});
    put(16, {bl, svc, 0xaa1e03f3, 0x94000003, 0xaa1303fe, ret, add, ret});  // nested BL
    put(24, {0xf1000463, 0xb5ffffe3, svc});  // subs x3,x3,#1; cbnz x3,-4
    put(28, {bl, svc, 0xf9000081, 0xf94000a6, ret});  // STR then faulting LDR
    put(36, {bl, svc, 0xd53be021, ret});  // mrs x1,cntpct_el0
    put(40, {bl, svc, 0xd53bd040, ret});  // mrs x0,tpidr_el0
    put(44, {bl, svc, 0x1e621820, ret});  // fdiv d0,d1,d2
    put(48, {bl, svc, 0xd65f0040, svc});  // ret x2
    put(52, {0x14000001, 0x97ffffff});  // b +4; bl -4
  }
  uint32_t MemoryRead32(uint64_t p) override {
    assert(p >= base && (p - base) % 4 == 0);
    ++fetches;
    return code.at((p - base) / 4);
  }
  uint64_t MemoryRead64(uint64_t p) override {
    assert(running && p == 0x90000);
    result.fault = p;
    running->HaltExecution(Halt::MemoryAbort);
    return 0;
  }
  void MemoryWrite64(uint64_t p, uint64_t x) override {
    assert(running && p == 0x80000);
    ++result.writes;
    result.value = x;
  }
  void CallSVC(uint32_t i) override {
    assert(running && i == 0x80);
    ++result.calls;
    running->HaltExecution(Halt::UserDefined1);
  }
  uint64_t GetTicksRemaining() override { return budget - std::min(budget, result.charged); }
  void AddTicks(uint64_t n) override {
    result.charged += n;
    ++result.tick_calls;
  }
  uint64_t GetCNTPCT() override { return result.charged; }
  uint8_t MemoryRead8(uint64_t) override { std::abort(); }
  uint16_t MemoryRead16(uint64_t) override { std::abort(); }
  Vector MemoryRead128(uint64_t) override { std::abort(); }
  void MemoryWrite8(uint64_t, uint8_t) override { std::abort(); }
  void MemoryWrite16(uint64_t, uint16_t) override { std::abort(); }
  void MemoryWrite32(uint64_t, uint32_t) override { std::abort(); }
  void MemoryWrite128(uint64_t, Vector) override { std::abort(); }
  void InterpreterFallback(uint64_t, size_t) override { std::abort(); }
  void ExceptionRaised(uint64_t, Dynarmic::A64::Exception) override { std::abort(); }
};

struct Engine {
  Callbacks cb;
  uint64_t tls = 0x1234, ro = 0x5678;
  Dynarmic::ExclusiveMonitor monitor{2};
  std::array<void*, 512> pages{};
  UserConfig config{};
  std::shared_ptr<Jit::SharedCode> cache;
  std::unique_ptr<Jit> jit;

  explicit Engine(bool shared, bool wall_clock = true, bool count = true) {
    config.callbacks = &cb;
    config.global_monitor = &monitor;
    config.shared_translations = shared;
    config.enable_cycle_counting = count;
    config.tpidr_el0 = &tls;
    config.tpidrro_el0 = &ro;
    config.wall_clock_cntpct = wall_clock;
    config.check_halt_on_memory_access = true;
    config.define_unpredictable_behaviour = true;
    config.code_cache_size = 32U << 20;
    config.page_table = pages.data();
    config.page_table_address_space_bits = 20;
    config.writable_page_table_offset = sizeof(pages) / 2;
    config.absolute_offset_page_table = true;
    config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    config.only_detect_misalignment_via_page_table_on_page_boundary = true;
    if (shared) cache = Jit::MakeSharedCode(config);
    jit = std::make_unique<Jit>(config, cache);
  }
  void seed(unsigned i) {
    const auto pc = base + 4 * i;
    jit->SetPC(pc);
    jit->SetSP(0x7f000);
    jit->SetPstate(0xa0000000);
    jit->SetFpcr(0);
    jit->SetFpsr(1u << 27);
    for (unsigned k = 0; k < 31; ++k) jit->SetRegister(k, k + 100);
    for (unsigned k = 0; k < 32; ++k) jit->SetVector(k, {k, ~uint64_t{k}});
    jit->SetVector(1, {0x3ff0000000000000, 0});
    jit->SetVector(2, {0x4008000000000000, 0});
    jit->SetRegister(0, 0);
    jit->SetRegister(2, pc + (i == 48 ? 12 : 8));
    jit->SetRegister(3, 3);
    jit->SetRegister(4, 0x80000);
    jit->SetRegister(5, 0x90000);
    if (i == 0 || i == 8) jit->SetRegister(30, pc + 4);
  }
  Halt run(uint64_t n, bool step = false) {
    cb.budget = n;
    cb.result = {};
    cb.running = jit.get();
    const auto reason = step ? jit->Step() : jit->Run();
    cb.running = nullptr;
    return reason;
  }
  void match(const Engine& other) const {
    assert(jit->GetPC() == other.jit->GetPC() && jit->GetSP() == other.jit->GetSP());
    assert(jit->GetRegisters() == other.jit->GetRegisters() && jit->GetVectors() == other.jit->GetVectors());
    assert(jit->GetPstate() == other.jit->GetPstate() && jit->GetFpsr() == other.jit->GetFpsr());
    assert(jit->GetFpcr() == other.jit->GetFpcr() && cb.result == other.cb.result);
    assert(tls == other.tls && ro == other.ro);
  }
};

void compare() {
  Engine ref(false), shared(true);
  unsigned pairs = 0;
  auto both = [&](unsigned n, bool step = false) {
    const auto h = ref.run(n, step);
    assert(shared.run(n, step) == h);
    ref.match(shared);
    ++pairs;
    return h;
  };
  const auto& r = shared.cb.result;
  for (bool pre : {false, true}) {
    if (pre) {
      shared.jit->ClearCache();
      ref.jit->ClearCache();
      // Consume deferred private invalidations before pretranslation.
      shared.seed(1);
      ref.seed(1);
      assert(both(1) == Halt::UserDefined1);
      for (unsigned i : entries) {
        for (auto j : {i, i + 1, i + 2}) {
          shared.jit->Pretranslate(base + 4 * j);
          ref.jit->Pretranslate(base + 4 * j);
        }
      }
    }
    for (unsigned i : entries) {
      for (unsigned n = 1; n <= 8; ++n) {
        ref.seed(i);
        shared.seed(i);
        auto h = both(n);
        if (i == 0 && (n == 1 || n == 3 || n == 4)) {
          assert(r.charged == n && r.calls == (n == 4));
          assert(shared.jit->GetPC() == base + (n == 3 ? 4 : 8));
        }
        if (i == 4 && n <= 4) {
          assert(shared.jit->GetRegister(30) == base + 20 && r.charged == (n == 2 ? 3 : n));
        }
        if (i == 28 && n > 1) {
          assert(h == Halt::MemoryAbort && r.writes == 1 && r.value == 101 && r.fault == 0x90000);
        }
      }
    }
  }
  for (unsigned i : {4, 12, 16}) {
    shared.seed(i);
    ref.seed(i);
    for (int k = 0; k < (i == 16 ? 7 : 3); ++k) assert(both(1, true) == Halt::Step && r.charged == 1);
  }
  ref.seed(4);
  shared.seed(4);
  shared.jit->HaltExecution(Halt::UserDefined2);
  ref.jit->HaltExecution(Halt::UserDefined2);
  assert(both(4) == Halt::UserDefined2 && !r.charged);
  assert(!both(1) && shared.jit->GetPC() == base + 24);
  assert(!both(2) && shared.jit->GetPC() == base + 20 && shared.jit->GetRegister(0) == 1);
  assert(both(1) == Halt::UserDefined1);
  assert(pairs == 210);
  std::printf("shared and private JIT comparisons: %u\n", pairs);
}

void check_result(Engine& e, unsigned i, uint64_t expected) {
  e.seed(i);
  assert(e.run(4) == Halt::UserDefined1 && e.cb.result.charged == 4);
  assert(e.jit->GetRegister(0) == expected);
}

void isolation() {
  uint64_t tls2 = 0xabbacafe;
  Engine e(true);
  check_result(e, 4, 1);
  check_result(e, 40, e.tls);
  const auto warm = e.cb.fetches;
  auto config = e.config;
  config.processor_id = 1;
  config.tpidr_el0 = &tls2;
  auto second = std::make_unique<Jit>(config, e.cache);
  std::swap(e.jit, second);
  check_result(e, 40, tls2);
  check_result(e, 4, 1);
  assert(e.cb.fetches == warm);

  // Run only while the other JIT is stopped. Invalidation on either one
  // must also discard the changed callee for its peer.
  e.cb.code[6] = 0x91000800;  // add x0,x0,#2
  second->InvalidateCacheRange(base + 24, 4);
  check_result(e, 4, 2);
  std::swap(e.jit, second);
  check_result(e, 40, e.tls);
  check_result(e, 4, 2);
}

void round_trip() {
  // Never accept a user-provided image or reuse a file from an earlier run.
  // Test the backend's relocation contract in one invocation of this binary.
  auto directory = (std::filesystem::temp_directory_path() / "cider-aot-XXXXXX").string();
  assert(mkdtemp(directory.data()));
  const auto file = directory + "/synthetic";
  const uint8_t uuid[16]{0x43, 0x49, 0x44, 0x45, 0x52};
  const uint8_t other[16]{0};
  const uint64_t id = Jit::HostFeatures();
  Engine source(true);
  // Pure calls, arithmetic and TLS only. Exclude SVC and any host calls.
  for (unsigned i : {4, 6, 40, 42}) source.jit->Pretranslate(base + 4 * i);
  assert(Jit::SavePersistentCache(*source.cache, file, uuid, id, base, base + 256));

  // Keep source alive so that both the code slab and TLS differ.
  Engine loaded(true);
  loaded.tls = 0x9898;
  auto restore = [&](const uint8_t* identity, uint64_t build) {
    return Jit::LoadPersistentCache(*loaded.cache, file, identity, build, base, base + 256);
  };
  assert(!restore(other, id));
  assert(!restore(uuid, id ^ 1));
  const auto blocks = restore(uuid, id);
  assert(unlink(file.c_str()) == 0 && rmdir(directory.c_str()) == 0);
  assert(blocks == 4);
  for (unsigned i : {4, 40}) {
    loaded.seed(i);
    assert(!loaded.run(3));
    assert(loaded.cb.result.charged == 3 && loaded.jit->GetPC() == base + 4 * (i + 1));
    assert(loaded.jit->GetRegister(0) == (i == 4 ? 1 : loaded.tls));
    assert(loaded.cb.fetches == 0);
  }
}

void inherited() {
  // Only fork this single-threaded test with the JIT quiescent. Its
  // anonymous mappings retain identical virtual addresses, with COW.
  Engine e(true);
  for (unsigned i : {4, 5, 6, 40, 41, 42}) e.jit->Pretranslate(base + 4 * i);
  const unsigned warm = e.cb.fetches;
  assert(warm);
  Jit::LockShared(*e.cache);
  const auto pid = fork();
  if (pid == 0) {
    Jit::ResetSharedLockInChild(*e.cache);
    e.tls = 0xbeef;
    check_result(e, 40, e.tls);
    check_result(e, 4, 1);
    assert(e.cb.fetches == warm);
    e.cb.code[6] = 0x91000800;
    e.jit->InvalidateCacheRange(base + 24, 4);
    check_result(e, 4, 2);
    assert(e.cb.fetches > warm);
    _exit(0);
  }
  Jit::UnlockShared(*e.cache);
  int status = 0;
  assert(pid > 0 && waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  check_result(e, 40, 0x1234);
  check_result(e, 4, 1);
  assert(e.cb.fetches == warm);
}
}  // namespace

int main() {
  compare();
  isolation();
  inherited();
  round_trip();

  Engine ref(false, false), shared(true, false);
  ref.seed(36);
  shared.seed(36);
  assert(ref.run(4) == Halt::UserDefined1 && shared.run(4) == Halt::UserDefined1);
  ref.match(shared);
  assert(shared.cb.result.charged == 4 && shared.cb.result.tick_calls == 2 && shared.jit->GetRegister(1) == 1);

  Engine uncounted(true, true, false);
  uncounted.seed(4);
  assert(uncounted.run(0) == Halt::UserDefined1 && uncounted.jit->GetRegister(0) == 1);
  assert(!uncounted.cb.result.tick_calls);
}
