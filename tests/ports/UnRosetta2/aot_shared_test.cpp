// SPDX-License-Identifier: GPL-3.0-or-later
// Test-owned images only. The runtime keeps the private counted JIT.
#ifdef NDEBUG
#error "This test requires assertions (-UNDEBUG)"
#endif
#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

#include <fcntl.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef CIDER_AOT_TEST_DSC
#include <openssl/sha.h>
#endif

#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace {
using Dynarmic::A64::Jit;
using Dynarmic::A64::UserConfig;
using Dynarmic::A64::Vector;
using Halt = Dynarmic::HaltReason;
constexpr uint64_t base = 0x40000;
constexpr uint32_t svc = 0xd4001001, b = 0x14000002, bl = 0x94000002;
constexpr uint32_t add = 0x91000400, ret = 0xd65f03c0, br = 0xd61f0040, blr = 0xd63f0040;
constexpr unsigned entries[] = {0, 4, 8, 12, 16, 24, 28, 36, 40, 44, 48, 52};
constexpr uint64_t text = 0x180600000, dispatch = 0x188000000, batch_base = 0x50000;
using Page = std::array<uint32_t, 4096>;

struct Callbacks final : Dynarmic::A64::UserCallbacks {
  std::array<uint32_t, 64> code{};
  const Page* page = nullptr;
  uint64_t page_base = 0;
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
    if (page) return page->at((p - page_base) / 4);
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

// Exercise the first table miss in a fresh consumer before any local
// translation can populate its process-private fallback slots.
void cold_table_round_trip() {
  auto dir = (std::filesystem::temp_directory_path() / "cider-cold-XXXXXX").string();
  assert(mkdtemp(dir.data()));
  const auto file = dir + "/synthetic";
  const uint8_t uuid[16]{0x43, 0x4f, 0x4c, 0x44};
  const auto id = Jit::HostFeatures();
  constexpr unsigned index = 30;  // STR X1,[X4]; LDR X6,[X5]; RET
  Engine source(true), loaded(true);
  source.jit->Pretranslate(base + 4 * index);
  assert(Jit::SavePersistentCache(*source.cache, file, uuid, id, base, base + 256));
  const auto restore = [&] {
    return Jit::LoadPersistentCache(*loaded.cache, file, uuid, id, base, base + 256);
  };
  // A legacy slab has no way to reconstruct this process's lazy slots.
  const int fd = open(file.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
  assert(fd >= 0);
  assert(pwrite(fd, "A64JC06", 8, 0) == 8 && !restore());
  assert(pwrite(fd, "A64JCT1", 8, 0) == 8 && !close(fd));
  const auto blocks = restore();
  assert(unlink(file.c_str()) == 0 && rmdir(dir.c_str()) == 0);
  assert(blocks == 1);
  loaded.seed(index);
  assert(loaded.run(3) == Halt::MemoryAbort);
  assert(loaded.cb.fetches == 0 && loaded.jit->GetPC() == base + 4 * (index + 1));
  const auto& r = loaded.cb.result;
  assert(r.writes == 1 && r.value == 101 && r.fault == 0x90000);
  assert(loaded.jit->GetRegister(6) == 106);
  Engine ref(false);
  ref.seed(index);
  assert(ref.run(3) == Halt::MemoryAbort);
  ref.match(loaded);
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

// This experiment deliberately supports only the address-independent subset
// of Dynarmic A64JCT1. No embedded host calls, fixups, fastmem sites or links.
struct Fixture {
  Page page{};
  std::array<uint8_t, 16> uuid{0x43, 0x49, 0x44, 0x45, 0x52};
  uint64_t lo = base, hi = base + 256;
  std::vector<uint64_t> pcs{base + 16, base + 24, base + 160, base + 168};

  const char* name() const {
    return lo == dispatch ? "26B131-objc" : lo == text ? "26B131" : lo == base ? "synthetic" : "batch";
  }
  void make_batch() {
    // Distinct descriptors and immediates, two guest instructions per block.
    uuid[5] = 1;
    lo = batch_base;
    hi = lo + sizeof(Page);
    pcs.clear();
    for (unsigned i = 0; i < 256; ++i) {
      page[2 * i] = add + (i << 10);  // add x0,x0,#(i+1)
      page[2 * i + 1] = ret;
      pcs.push_back(lo + 8 * i);
    }
  }
  void install(Engine& e) const {
    if (lo != base) {
      e.cb.page = &page;
      e.cb.page_base = lo;
    }
  }
  void translate(Engine& e) const {
    for (auto pc : pcs) e.jit->Pretranslate(pc);
    assert(e.cb.fetches == (lo == dispatch ? 36 : lo == text ? 38 : lo == base ? 6 : 512));
  }
  // Exercise the first object load in a restored dispatch page before
  // any private translation can materialize its process-local trampoline.
  static void dispatch_miss(Engine& engine) {
    engine.seed(0);
    engine.jit->SetPC(dispatch + 0x808);
    engine.jit->SetRegister(0, 0x90000);
    assert(engine.run(15) == Halt::MemoryAbort);
    assert(engine.cb.result.fault == 0x90000 && engine.jit->GetPC() == dispatch + 0x808);
  }
  void check_dispatch(Engine& e, Engine& ref) const {
    dispatch_miss(e);
    dispatch_miss(ref);
    assert(!e.cb.fetches);
    e.match(ref);

    // One block per run. The 26B131 loads use a private synthetic object,
    // class and bucket, never a pointer or an IMP from the recording.
    constexpr uint64_t va = 0x20000;
    alignas(16) std::array<uint64_t, 512> data{};
    data[0] = va + 32;
    data[6] = va + 64;
    data[8] = base + 4;
    for (bool hit : {false, true}) {
      data[9] = hit ? 7 : 0;
      auto block = [&](unsigned offset, unsigned ticks, uint64_t next) {
        for (auto* engine : {&e, &ref}) {
          engine->pages[va >> 12] = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(data.data()) - va);
          engine->seed(0);
          auto& jit = *engine->jit;
          jit.SetPC(dispatch + offset);
          jit.SetRegister(0, !hit && offset == 0x800 ? 0 : va);
          jit.SetRegister(1, 7);
          jit.SetRegister(9, data[9]);
          jit.SetRegister(10, va + 64);
          jit.SetRegister(13, !hit && offset == 0x854 ? va : va + 64);
          jit.SetRegister(16, va + 32);
          jit.SetRegister(17, base + 4);
          assert(!engine->run(ticks) && engine->cb.result.charged == ticks);
          assert(jit.GetPC() == next);
          engine->pages[va >> 12] = nullptr;
        }
        assert(!e.cb.fetches);
        e.match(ref);
      };
      block(0x800, 2, dispatch + (hit ? 0x808 : 0x880));
      block(0x808, 15, dispatch + (hit ? 0x844 : 0x850));
      block(0x81c, 10, dispatch + (hit ? 0x844 : 0x850));
      block(0x838, 3, dispatch + (hit ? 0x844 : 0x850));
      block(0x844, 3, base + 4);
      block(0x850, 1, dispatch + (hit ? 0x854 : 0xb40));
      block(0x854, 2, dispatch + (hit ? 0x838 : 0x85c));
    }
  }
  void check(Engine& e, Engine& ref) const {
    if (lo == dispatch) return check_dispatch(e, ref);
    auto run = [&](unsigned ticks) {
      assert(!e.run(ticks) && !ref.run(ticks));
      assert(e.cb.result.charged == ticks && !e.cb.fetches);
      e.match(ref);
    };
    if (lo == base) {
      for (unsigned i : {4, 40}) {
        e.seed(i);
        ref.seed(i);
        run(3);
        assert(e.jit->GetPC() == base + 4 * (i + 1));
        assert(e.jit->GetRegister(0) == (i == 4 ? 1 : e.tls));
      }
      return;
    }
    if (lo == batch_base) {
      for (size_t i = 0; i < pcs.size(); ++i) {
        e.seed(0);
        ref.seed(0);
        e.jit->SetPC(pcs[i]);
        ref.jit->SetPC(pcs[i]);
        run(2);
        assert(e.jit->GetPC() == base + 4 && e.jit->GetRegister(0) == i + 1);
      }
      return;
    }
    // Three straight-line integer leaves in 26B131 libsystem_c. Stop at
    // RET, before fetching the caller. Exercise different select outcomes.
    for (auto pc : pcs) {
      for (uint32_t x : {0u, 1u, 0xffffu, 0xaabbccddu, 0xffffffffu}) {
        for (auto* engine : {&e, &ref}) {
          engine->seed(0);
          engine->jit->SetPC(pc);
          engine->jit->SetRegister(0, x);
          engine->jit->SetRegister(1, ~x);
        }
        run(pc == text + 0x2150 ? 16 : 11);
        assert(e.jit->GetPC() == base + 4);
      }
    }
  }
};

#ifdef CIDER_AOT_TEST_DSC
bool firmware(Fixture& f, uint64_t page = text) {
  const char* path = std::getenv("CIDER_AOT_ARM_DSC");
  if (!path || !*path) return false;
  auto read_at = [](const std::string& file, off_t offset, void* buf, size_t size) {
    int fd = open(file.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && pread(fd, buf, size, offset) == ssize_t(size);
    close(fd);
    return ok;
  };
  f.uuid = {0xc2, 0x08, 0xf2, 0xeb, 0x29, 0xb0, 0x3d, 0x9e,
            0xba, 0x56, 0x45, 0xfd, 0x90, 0xe3, 0x7b, 0x16};
  std::array<uint8_t, 16> uuid{};
  if ((page != text && page != dispatch) ||
      !read_at(path, 88, uuid.data(), uuid.size()) || uuid != f.uuid ||
      !read_at(std::string(path) + ".01", page - 0x180400000, f.page.data(), sizeof(Page))) return false;
  constexpr std::array<uint8_t, 32> expected{
      0x7c, 0x87, 0x9f, 0x1c, 0x47, 0x09, 0xfe, 0x1a, 0xb5, 0x34, 0xe4, 0x90, 0x1d, 0x9e, 0x03, 0x18,
      0x8d, 0x7e, 0x86, 0x2b, 0xdd, 0x10, 0x9f, 0x48, 0x93, 0x88, 0xa5, 0x22, 0xf8, 0xfb, 0xf6, 0xeb};
  constexpr std::array<uint8_t, 32> dispatch_hash{
      0xcf, 0x76, 0x93, 0xad, 0x0a, 0x83, 0xaf, 0xcb, 0x0d, 0x43, 0x3e, 0xf7, 0x5b, 0x05, 0xf8, 0xb1,
      0xb1, 0x4f, 0xdf, 0xba, 0x5b, 0x2f, 0x88, 0x20, 0xd2, 0xe5, 0x9d, 0xcb, 0x30, 0xf8, 0xec, 0xb3};
  std::array<uint8_t, 32> hash{};
  if (!SHA256(reinterpret_cast<const uint8_t*>(f.page.data()), sizeof(Page), hash.data()) ||
      hash != (page == dispatch ? dispatch_hash : expected)) return false;
  f.lo = page;
  f.hi = page + sizeof(Page);
  if (page == dispatch) {
    f.pcs = {page + 0x800, page + 0x808, page + 0x81c, page + 0x838,
             page + 0x844, page + 0x850, page + 0x854};
  } else {
    f.pcs = {text + 0x2124, text + 0x2150, text + 0x2e8c};
  }
  return true;
}
#endif

using Bytes = std::vector<uint8_t>;
struct Header {
  char magic[8];
  uint8_t uuid[16];
  uint64_t build, bytes, blocks, prelude, relocs, fastmem, bases[9], pool, links;
  uint64_t distance, write_offset, address_bits, shift, mirror, slots[168];
};
struct Entry {
  uint64_t pc, offset, size;
};
static_assert(sizeof(Header) == 1544 && sizeof(Entry) == 24);

constexpr size_t host_page = 4096;
size_t round_page(size_t n) { return (n + host_page - 1) & ~(host_page - 1); }

// The allocation ends on a host page boundary. Leave the last page of
// the private prelude alone, including its process-local dispatcher.
size_t prefix(Engine& e) { return Jit::CodeCapacity(*e.cache) % host_page; }

// Find the first page through the local reverse map. A producer address
// must never select a mapping in another process.
uintptr_t first_page(Engine& e, const Fixture& f) {
  const auto start = round_page(reinterpret_cast<uintptr_t>(e.jit->ForceReturnAddress()));
  const auto prelude = e.config.code_cache_size - Jit::CodeCapacity(*e.cache);
  for (auto p = start; p - start <= prelude; p += host_page) {
    if (e.jit->GuestBlockAtHostAddress(p) == f.pcs.front()) {
      assert(!e.jit->GuestBlockAtHostAddress(p - 1));
      return p;
    }
  }
  std::abort();
}

uintptr_t checked_entry(Engine& e, const Entry& entry, uintptr_t address, size_t pad, size_t bytes) {
  assert(entry.offset >= pad && entry.offset < bytes && entry.size && entry.size <= bytes - entry.offset);
  const auto rip = address + entry.offset - pad;
  assert(e.jit->GuestBlockAtHostAddress(rip) == entry.pc);
  assert(e.jit->GuestBlockAtHostAddress(rip + entry.size - 1) == entry.pc);
  return rip;
}

enum class Image { copied, shared_rx };

Bytes snapshot(Engine& e, const Fixture& f, Image kind = Image::copied) {
  // The writer requires O_CREAT|O_EXCL. Never reopen a name in a shared
  // directory. Only the anonymous sealed copy survives until fork.
  auto dir = (std::filesystem::temp_directory_path() / "cider-aot-XXXXXX").string();
  assert(mkdtemp(dir.data()));
  const auto path = dir + "/blocks";
  const auto size = Jit::SavePersistentCache(*e.cache, path, f.uuid.data(), Jit::HostFeatures(), f.lo, f.hi);
  Header h{};
  assert(size > sizeof(h) && size < 65536);
  int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  assert(fd >= 0 && !unlink(path.c_str()) && !rmdir(dir.c_str()));
  Bytes image(size);
  assert(read(fd, image.data(), size) == ssize_t(size));
  close(fd);
  std::memcpy(&h, image.data(), sizeof(h));
  assert(!std::memcmp(h.magic, "A64JCT1", 8) && h.blocks == f.pcs.size());
  assert(!h.relocs && !h.fastmem && !h.links && !h.pool && size == sizeof(h) + h.blocks * sizeof(Entry) + h.bytes);
  assert(!std::memcmp(h.uuid, f.uuid.data(), sizeof(h.uuid)) && h.build == Jit::HostFeatures());
  if (kind == Image::shared_rx) {
    // Use the normal loader for its descriptor/range registration only.
    // Give it INT3 placeholders, reserving the entire final page so later
    // private emissions cannot append into it. The sole executable copy
    // in the file follows this index, at a page-aligned file offset.
    const auto pad = prefix(e);
    const auto address = first_page(e, f);
    assert(address == h.bases[0] + pad);
    const auto index = sizeof(h) + h.blocks * sizeof(Entry);
    assert(h.bytes == Jit::ChunkCodeEnd(*e.cache) && h.bytes > pad);
    const auto span = round_page(h.bytes - pad);
    const auto offset = round_page(index + pad + span);
    Bytes packed(offset + span, 0xcc);
    std::copy_n(image.begin(), index, packed.begin());
    auto missing = f.pcs;
    for (size_t i = 0; i < h.blocks; ++i) {
      Entry entry;
      std::memcpy(&entry, image.data() + sizeof(h) + i * sizeof(entry), sizeof(entry));
      assert(std::erase(missing, entry.pc) == 1);
      assert((entry.pc == f.pcs.front()) == (entry.offset == pad));
      const auto rip = checked_entry(e, entry, address, pad, h.bytes);
      const auto* live = reinterpret_cast<const uint8_t*>(rip);
      assert(!std::memcmp(live, image.data() + index + entry.offset, entry.size));
      std::copy_n(live, entry.size, packed.data() + offset + entry.offset - pad);
    }
    assert(missing.empty());
    h.bytes = pad + span;
    image.swap(packed);
  }
  // With zero relocation records the loader only compares nullness.
  // Never forward producer addresses, even in non-executable metadata.
  for (auto& addr : h.bases) addr = addr != 0;
  std::memcpy(image.data(), &h, sizeof(h));
  return image;
}

constexpr int image_fd = 3, request_fd = 4, response_fd = 5;
constexpr int seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;

bool sealed(int fd) {
  struct stat st{};
  int flags = fcntl(fd, F_GET_SEALS);
  return flags >= 0 && (flags & seals) == seals && !fstat(fd, &st) && S_ISREG(st.st_mode) &&
         st.st_uid == geteuid() && !st.st_nlink && st.st_size > 0 && st.st_size < 65536;
}

int seal_image(const Bytes& image, Image kind) {
  const bool rx = kind == Image::shared_rx;
  unsigned flags = MFD_CLOEXEC | MFD_ALLOW_SEALING;
#ifdef MFD_EXEC
  if (rx) flags |= MFD_EXEC;
#endif
  int fd = memfd_create(rx ? "cider-aot-rx" : "cider-aot-test", flags);
#ifdef MFD_EXEC
  if (rx && fd < 0 && errno == EINVAL)  // older kernels
    fd = memfd_create("cider-aot-rx", MFD_CLOEXEC | MFD_ALLOW_SEALING);
#endif
  assert(fd >= 0 && write(fd, image.data(), image.size()) == ssize_t(image.size()));
  assert(!sealed(fd) && !fcntl(fd, F_ADD_SEALS, seals) && sealed(fd));
  assert(pwrite(fd, image.data(), 1, 0) == -1 && errno == EPERM);
  return fd;
}

// A UUID, seals or a command-line marker alone cannot establish provenance.
// Require a live parent running this exact executable. After exec challenge
// it to take a process-owned POSIX record lock at a fresh random offset on
// this very inode. A lock held before exec or on another inode is insufficient.
bool same_parent(pid_t pid) {
  struct stat self{}, parent{};
  auto path = "/proc/" + std::to_string(pid) + "/exe";
  return pid > 0 && getppid() == pid && !stat("/proc/self/exe", &self) && !stat(path.c_str(), &parent) &&
         self.st_dev == parent.st_dev && self.st_ino == parent.st_ino;
}

struct flock challenge(off_t offset) {
  struct flock lock{};
  lock.l_type = F_WRLCK;
  lock.l_whence = SEEK_SET;
  lock.l_start = offset;
  lock.l_len = 1;
  return lock;
}

struct Origin {
  // Observations sent separately over the pipe. Never dereferenced.
  uintptr_t vdso, dispatcher, tls;
  uint64_t guest_base, bench;
  uintptr_t rx = 0;
};

bool authenticate(Origin& source) {
  auto pid = getppid();
  if (!same_parent(pid) || !sealed(image_fd)) return false;
  for (int fd : {request_fd, response_fd}) {
    struct stat st{};
    if (fstat(fd, &st) || !S_ISFIFO(st.st_mode)) return false;
  }
  uint64_t nonce;
  if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce)) return false;
  off_t offset = (nonce >> 2) + 65536;
  auto lock = challenge(offset);
  if (fcntl(image_fd, F_GETLK, &lock) || lock.l_type != F_UNLCK ||
      write(request_fd, &offset, sizeof(offset)) != sizeof(offset) ||
      read(response_fd, &source, sizeof(source)) != sizeof(source)) return false;
  lock = challenge(offset);
  return !fcntl(image_fd, F_GETLK, &lock) && lock.l_type == F_WRLCK && lock.l_pid == pid &&
         lock.l_start == offset && lock.l_len == 1 && same_parent(pid);
}

uint64_t cpu_ns() {
  timespec t{};
  assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
  return uint64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
}

void compare_image(const Bytes& expected, int fd = image_fd) {
  Bytes actual(expected.size());
  assert(lseek(fd, 0, SEEK_END) == off_t(actual.size()));
  assert(pread(fd, actual.data(), actual.size(), 0) == ssize_t(actual.size()) && actual == expected);
}

void consume(const Fixture& f, Origin source) {
  const auto path = "/proc/self/fd/" + std::to_string(image_fd);
  const auto id = Jit::HostFeatures();
  std::vector<uint64_t> loads, compiles;
  for (int i = 0; i < (source.bench ? 15 : 1); ++i) {
    Engine loaded(true), fresh(true);
    f.install(loaded);
    f.install(fresh);
    loaded.tls = fresh.tls = 0x9898;
    assert(reinterpret_cast<uintptr_t>(loaded.jit->ForceReturnAddress()) != source.dispatcher);
    assert(reinterpret_cast<uintptr_t>(&loaded.tls) != source.tls);
    auto load = [&] {
      auto start = cpu_ns();
      auto n = Jit::LoadPersistentCache(*loaded.cache, path, f.uuid.data(), id, f.lo, f.hi);
      loads.push_back(cpu_ns() - start);
      assert(n == f.pcs.size() && !loaded.cb.fetches);
    };
    auto compile = [&] {
      auto start = cpu_ns();
      f.translate(fresh);
      compiles.push_back(cpu_ns() - start);
    };
    if (!i) {
      // First execution in this process must come from the sealed cache,
      // before even the reference JIT has read an ARM instruction.
      load();
      if (f.lo == base) {
        loaded.seed(40);
        assert(!loaded.run(3) && loaded.jit->GetRegister(0) == loaded.tls);
      } else if (f.lo == dispatch) {
        f.dispatch_miss(loaded);
      } else {
        loaded.seed(0);
        loaded.jit->SetPC(f.pcs.front());
        assert(!loaded.run(f.lo == text ? 11 : 2) && loaded.jit->GetPC() == base + 4);
      }
      assert(!loaded.cb.fetches && !fresh.cb.fetches);
      compile();
      // An unrecorded absolute address in the emitted code would differ.
      compare_image(snapshot(fresh, f));
    } else if (i % 2) {
      compile();
      load();
    } else {
      load();
      compile();
    }
    f.check(loaded, fresh);
  }
  Engine reject(true);
  auto wrong = f.uuid;
  wrong[0] ^= 1;
  assert(!Jit::LoadPersistentCache(*reject.cache, path, wrong.data(), id, f.lo, f.hi));
  assert(!Jit::LoadPersistentCache(*reject.cache, path, f.uuid.data(), id ^ 1, f.lo, f.hi));
  auto median = [](auto v) {
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
  };
  std::printf("exec %s blocks=%zu ASLR=distinct normalized=identical fetches=0 pairs=%zu "
              "load_cpu_ns=%lu translate_cpu_ns=%lu first_load_cpu_ns=%lu first_translate_cpu_ns=%lu\n",
              f.name(), f.pcs.size(), loads.size(),
              median(loads), median(compiles), loads.front(), compiles.front());
}

// Only constructed in the publishing process or after authenticate().
// One quiescent, freshly created JIT owns the entire destination slab.
struct RxPages {
  uintptr_t address;
  size_t span, offset;
  struct stat file{};

  RxPages(Engine& e, const Fixture& f, int fd) {
    assert(sealed(fd) && !fstat(fd, &file) && sysconf(_SC_PAGESIZE) == long(host_page));
    assert(!Jit::ChunkCodeEnd(*e.cache));
    const auto pad = prefix(e);
    Header h{};
    assert(pread(fd, &h, sizeof(h), 0) == sizeof(h));
    assert(h.blocks == f.pcs.size() && !h.relocs && !h.fastmem && !h.pool && !h.links);
    assert(h.prelude + Jit::CodeCapacity(*e.cache) == e.config.code_cache_size);
    assert(h.bytes > pad && h.bytes < 65536 && h.bytes < Jit::CodeCapacity(*e.cache));
    span = h.bytes - pad;
    offset = round_page(sizeof(h) + h.blocks * sizeof(Entry) + h.bytes);
    assert(!(span % host_page) && offset + span == size_t(file.st_size));
    const auto path = "/proc/self/fd/" + std::to_string(fd);
    assert(Jit::LoadPersistentCache(*e.cache, path, f.uuid.data(), Jit::HostFeatures(), f.lo, f.hi) == h.blocks);
    assert(Jit::ChunkCodeEnd(*e.cache) == h.bytes);

    // Check every registered extent before replacing only the reserved
    // INT3 pages. Neither the prelude nor the next emission is in range.
    address = first_page(e, f);
    for (size_t i = 0; i < h.blocks; ++i) {
      Entry entry;
      assert(pread(fd, &entry, sizeof(entry), sizeof(h) + i * sizeof(entry)) == sizeof(entry));
      checked_entry(e, entry, address, pad, h.bytes);
    }
    void* slot = reinterpret_cast<void*>(address);
    assert(mmap(slot, span, PROT_READ | PROT_EXEC, MAP_SHARED | MAP_FIXED, fd, offset) == slot);
    verify(0);  // No data reads or prefaults. Run() must fault the code in.
    // Engine destruction unmaps the whole slab, including this range.
  }

  size_t verify(unsigned owners) const {
    FILE* in = std::fopen("/proc/self/smaps", "r");
    assert(in);
    char line[512], perms[5];
    bool found = false;
    size_t rss = 0, pss = 0, clean = 0, dirty = 0;
    while (std::fgets(line, sizeof(line), in)) {
      uintptr_t lo, hi, off, ino;
      unsigned maj, min;
      if (std::sscanf(line, "%lx-%lx %4s %lx %x:%x %lu", &lo, &hi, perms, &off, &maj, &min, &ino) == 7) {
        if (found) break;
        if (lo != address) continue;
        assert(hi - lo == span && !std::strcmp(perms, "r-xs") && off == offset);
        assert(ino == file.st_ino && makedev(maj, min) == file.st_dev);
        found = true;
      } else if (found) {
        std::sscanf(line, "Rss: %zu kB", &rss);
        std::sscanf(line, "Pss: %zu kB", &pss);
        std::sscanf(line, "Shared_Clean: %zu kB", &clean);
        std::sscanf(line, "Shared_Dirty: %zu kB", &dirty);
      }
    }
    std::fclose(in);
    assert(found && rss * 1024 == (owners ? span : 0) && pss == (owners ? rss / owners : 0));
    assert(clean + dirty == (owners == 2 ? rss : 0));
    return pss;
  }
};

Bytes aligned_image(const Fixture& f) {
  Engine producer(true);
  f.install(producer);
  Jit::BeginChunk(*producer.cache, prefix(producer));
  f.translate(producer);
  return snapshot(producer, f, Image::shared_rx);
}

void rx_child(const Fixture& f, Origin source) {
  Engine loaded(true), ref(false);
  f.install(loaded);
  f.install(ref);
  loaded.tls = ref.tls = 0xbeef;
  RxPages rx(loaded, f, image_fd);
  const auto dispatcher = reinterpret_cast<uintptr_t>(loaded.jit->ForceReturnAddress());
  assert(rx.address != source.rx && dispatcher != source.dispatcher);
  assert(rx.address - dispatcher == source.rx - source.dispatcher);
  assert(reinterpret_cast<uintptr_t>(&loaded.tls) != source.tls);
  f.check(loaded, ref);
  assert(!loaded.cb.fetches);
  rx.verify(2);
  // Independently reproduce the aligned instructions only after both
  // processes executed them. No producer addresses may survive in RX.
  compare_image(aligned_image(f));
  if (f.lo == base) {
    for (unsigned ticks : {1, 2, 3, 4}) {
      loaded.seed(4);
      ref.seed(4);
      assert(loaded.run(ticks) == ref.run(ticks));
      loaded.match(ref);
      assert(loaded.cb.result.charged == (ticks == 2 ? 3 : ticks));
      assert(loaded.cb.result.calls == (ticks == 4));
      assert(loaded.cb.fetches == (ticks == 4));  // SVC is a local exit
    }
    // Change just the second instruction of the leaf to RET X2. The
    // original return would land at +20. Only this process must fetch
    // and append the replacement off RX, then reuse it on the next run.
    const auto before = Jit::ChunkCodeEnd(*loaded.cache);
    loaded.cb.code[7] = 0xd65f0040;
    loaded.jit->InvalidateCacheRange(base + 28, 4);
    for (int pass = 0; pass < 2; ++pass) {
      loaded.seed(4);
      loaded.jit->SetRegister(2, base + 4);
      assert(!loaded.run(3) && loaded.cb.result.charged == 3 && !loaded.cb.result.calls);
      assert(loaded.jit->GetPC() == base + 4 && loaded.jit->GetRegister(0) == 1);
      assert(loaded.cb.fetches == 4);  // SVC, BL and two leaf instructions
    }
    assert(Jit::ChunkCodeEnd(*loaded.cache) > before);
    // BlockRangeInformation invalidates by 4 KiB guest page. The TLS
    // pair on the same page must now be fetched exactly once as well.
    for (int pass = 0; pass < 2; ++pass) {
      loaded.seed(40);
      assert(!loaded.run(3) && loaded.jit->GetRegister(0) == loaded.tls && loaded.cb.fetches == 7);
    }
    loaded.jit->ClearCache();
    loaded.cb.code[7] = ret;
    check_result(loaded, 4, 1);
    assert(loaded.cb.fetches == 11);
  }
  // Hold both mappings until each process has sampled its own smaps.
  const size_t pss = rx.verify(2);
  assert(write(request_fd, &pss, sizeof(pss)) == sizeof(pss));
  char ack;
  assert(read(response_fd, &ack, 1) == 1 && ack == 'y');
}

void spawn_consumer(int fd, const Origin& source, bool authorize, const RxPages* rx = nullptr) {
  int request[2], response[2];
  assert(!pipe2(request, O_CLOEXEC) && !pipe2(response, O_CLOEXEC));
  auto pid = fork();
  if (!pid) {
    // Duplicate upwards first so the three fixed slots can never alias a
    // descriptor still needed for a subsequent dup2.
    int slots[]{fd, request[1], response[0]};
    for (int& slot : slots) {
      slot = fcntl(slot, F_DUPFD_CLOEXEC, response_fd + 1);
      if (slot < 0) _exit(126);
    }
    for (int i = 0; i < 3; ++i)
      if (dup2(slots[i], image_fd + i) < 0) _exit(126);
    execl("/proc/self/exe", "unrosetta2_aot_shared", "--exec-child", nullptr);
    _exit(127);
  }
  assert(pid > 0);
  close(request[1]);
  close(response[0]);
  off_t offset;
  assert(read(request[0], &offset, sizeof(offset)) == sizeof(offset));
  auto lock = challenge(offset);
  if (authorize) assert(!fcntl(fd, F_SETLK, &lock));
  assert(write(response[1], &source, sizeof(source)) == sizeof(source));
  size_t child_pss = 0, parent_pss = 0;
  if (rx && authorize && read(request[0], &child_pss, sizeof(child_pss)) == sizeof(child_pss)) {
    parent_pss = rx->verify(2);
    assert(parent_pss == child_pss && write(response[1], "y", 1) == 1);
  }
  close(request[0]);
  close(response[1]);
  int status;
  assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
  if (authorize && WEXITSTATUS(status) == 77) {
    std::fprintf(stderr, "Skipping cross-exec comparison without distinct vDSO addresses\n");
    return;
  }
  assert(WEXITSTATUS(status) == (authorize ? 0 : 1));
  if (rx && authorize) {
    assert(parent_pss && rx->verify(1) == parent_pss + child_pss);
    std::printf("shared-rx guest=%#lx pids=%d,%d inode=%lu offset=%zu r-xs shared_kB=%zu "
                "parent_pss_kB=%zu child_pss_kB=%zu distinct_va=1 initial_rss_kB=0 shared_fetches=0\n",
                source.guest_base, getpid(), pid, rx->file.st_ino, rx->offset, rx->span / 1024,
                parent_pss, child_pss);
  }
}

void rx_round_trip(const Fixture& f, bool local = false) {
  // Destroy the builder before either process executes a shared block.
  const int fd = seal_image(aligned_image(f), Image::shared_rx);
  Engine loaded(true), ref(false);
  f.install(loaded);
  f.install(ref);
  RxPages rx(loaded, f, fd);
  f.check(loaded, ref);
  rx.verify(1);
  if (local) {
    size_t pss;
    {
      Engine second(true);
      f.install(second);
      RxPages alias(second, f, fd);
      assert(alias.address != rx.address);
      f.check(second, ref);
      pss = alias.verify(2);
      assert(pss == rx.verify(2));
      compare_image(aligned_image(f), fd);
    }
    f.check(loaded, ref);
    std::printf("local-rx guest=%#lx blocks=%zu aliases=2 alias_pss_kB=%zu restored_pss_kB=%zu "
                "normalized=identical shared_fetches=0\n", f.lo, f.pcs.size(), pss, rx.verify(1));
    close(fd);
    return;
  }
  const Origin source{getauxval(AT_SYSINFO_EHDR), reinterpret_cast<uintptr_t>(loaded.jit->ForceReturnAddress()),
                      reinterpret_cast<uintptr_t>(&loaded.tls), f.lo, false, rx.address};
  if (f.lo == base) spawn_consumer(fd, source, false, &rx);
  spawn_consumer(fd, source, true, &rx);
  f.check(loaded, ref);  // Child invalidation must not affect this JIT.
  close(fd);
}

void exec_round_trip(const Fixture& f, bool bench) {
  Engine producer(true);
  f.install(producer);
  f.translate(producer);
  const int fd = seal_image(snapshot(producer, f), Image::copied);
  const Origin source{getauxval(AT_SYSINFO_EHDR), reinterpret_cast<uintptr_t>(producer.jit->ForceReturnAddress()),
                      reinterpret_cast<uintptr_t>(&producer.tls), f.lo, bench};
  // Even the correct image, sealed and inherited from this test, must
  // fail if the live producer does not answer the child's challenge.
  if (f.lo == base) spawn_consumer(fd, source, false);
  spawn_consumer(fd, source, true);
  close(fd);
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

int main(int argc, char** argv) {
  if (argc == 2 && !std::strcmp(argv[1], "--exec-child")) {
    Origin source{};
    if (!authenticate(source)) return 1;
    // Different stack frames alone do not establish independent ASLR.
    const auto vdso = getauxval(AT_SYSINFO_EHDR);
    if (!vdso || !source.vdso || vdso == source.vdso) return 77;
    Fixture f;
    if (source.guest_base == batch_base) f.make_batch();
#ifdef CIDER_AOT_TEST_DSC
    if ((source.guest_base == text || source.guest_base == dispatch) &&
        !firmware(f, source.guest_base)) return 2;
#endif
    assert(f.lo == source.guest_base);
    if (source.rx) rx_child(f, source);
    else consume(f, source);
    return 0;
  }
#ifdef CIDER_AOT_TEST_DSC
  if (argc == 2 && !std::strcmp(argv[1], "--local-rx")) {
    Fixture f;
    if (!firmware(f, dispatch)) {
      std::fprintf(stderr, "Expected the verified 26B131 dispatch page in .01\n");
      return 2;
    }
    rx_round_trip(f, true);
    return 0;
  }
#endif
  const bool bench = argc == 2 && !std::strcmp(argv[1], "--bench");
  if (argc > 1 && !bench) return 2;
  compare();
  isolation();
  inherited();
  cold_table_round_trip();
  round_trip();
  exec_round_trip(Fixture{}, bench);
  Fixture batch;
  batch.make_batch();
  exec_round_trip(batch, bench);
  rx_round_trip(Fixture{});
  rx_round_trip(batch);
  if (const char* path = std::getenv("CIDER_AOT_ARM_DSC"); path && *path) {
#ifdef CIDER_AOT_TEST_DSC
    Fixture f;
    if (!firmware(f)) {
      std::fprintf(stderr, "Expected the 26B131 arm64e DSC and verified libsystem_c page in .01\n");
      return 2;
    }
    exec_round_trip(f, bench);
    rx_round_trip(f);
    if (!firmware(f, dispatch)) {
      std::fprintf(stderr, "Expected the verified 26B131 dispatch page in .01\n");
      return 2;
    }
    exec_round_trip(f, bench);
    rx_round_trip(f);
#else
    std::fprintf(stderr, "CIDER_AOT_ARM_DSC requires CIDER_AOT_TEST_DSC and OpenSSL::Crypto\n");
    return 2;
#endif
  }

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
