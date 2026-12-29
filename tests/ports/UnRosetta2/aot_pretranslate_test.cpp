// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/aot/pretranslate.h"
#include "arch/arm64/exec/backend.h"
#include "arch/arm64/image/cache.h"

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>
#include <openssl/sha.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <xmmintrin.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace cider::unrosetta2;
namespace a64 = Dynarmic::A64;
namespace {
constexpr uint32_t rx = Read | Execute;
constexpr uint64_t base = 0x10000, sub = 0x14000, image = 0x18000, pc = 0x18400;
using aot::Status;

struct Callbacks final : a64::UserCallbacks {
  Guest guest;
  uint64_t fetches = 0, ticks = 0, charges = 0, svc = 0;
  uint64_t word = 0, stores = 0, fault = 0;
  bool fail = false, slow = false;
  a64::Jit* executing = nullptr;

  std::optional<uint32_t> MemoryReadCode(uint64_t addr) override {
    if (fail) throw 1;
    if (slow) {
      slow = false;
      usleep(5000);
    }
    auto p = guest.translate(addr, 4, Execute);
    assert(p);
    uint32_t insn;
    std::memcpy(&insn, p, sizeof insn);
    ++fetches;
    return insn;
  }
  uint8_t MemoryRead8(uint64_t) override { std::abort(); }
  uint16_t MemoryRead16(uint64_t) override { std::abort(); }
  uint32_t MemoryRead32(uint64_t) override { std::abort(); }
  uint64_t MemoryRead64(uint64_t addr) override {
    assert(executing);
    fault = addr;
    executing->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
    return 0;
  }
  a64::Vector MemoryRead128(uint64_t) override { std::abort(); }
  void MemoryWrite8(uint64_t, uint8_t) override { std::abort(); }
  void MemoryWrite16(uint64_t, uint16_t) override { std::abort(); }
  void MemoryWrite32(uint64_t, uint32_t) override { std::abort(); }
  void MemoryWrite64(uint64_t addr, uint64_t value) override {
    assert(executing && addr == 0x80000);
    ++stores;
    word = value;
  }
  void MemoryWrite128(uint64_t, a64::Vector) override { std::abort(); }
  void InterpreterFallback(uint64_t, size_t) override { std::abort(); }
  void ExceptionRaised(uint64_t, a64::Exception) override { std::abort(); }
  uint64_t GetCNTPCT() override { std::abort(); }
  uint64_t GetTicksRemaining() override { assert(executing); return ticks; }
  void AddTicks(uint64_t n) override {
    assert(executing);
    charges += n;
    ticks -= std::min(ticks, n);
  }
  void CallSVC(uint32_t imm) override {
    assert(executing && imm == 0x80);
    ++svc;
    executing->HaltExecution(Dynarmic::HaltReason::UserDefined1);
  }
};

struct Machine {
  Callbacks cb;
  uint64_t tls = 0xaa, ro = 0xbb;
  std::array<void*, 512> table{};
  Dynarmic::ExclusiveMonitor monitor{1};
  a64::UserConfig config{};
  std::unique_ptr<a64::Jit> jit;

  Machine() {
    config.callbacks = &cb;
    config.tpidr_el0 = &tls;
    config.tpidrro_el0 = &ro;
    config.global_monitor = &monitor;
    config.code_cache_size = 32u << 20;
    config.enable_cycle_counting = config.check_halt_on_memory_access = true;
    config.wall_clock_cntpct = config.define_unpredictable_behaviour = true;
    config.ptrauth_address_keys_disabled = true;
    config.ptrauth_address_layout = a64::PAuthAddressLayout{47, false, true};
    config.ptrauth_generic_key = std::array<uint64_t, 2>{1, 2};
    config.page_table = table.data();
    config.page_table_address_space_bits = 20;
    config.writable_page_table_offset = sizeof table / 2;
    config.absolute_offset_page_table = true;
    jit = std::make_unique<a64::Jit>(config);
  }

  aot::Result warm() { return aot::pretranslate_from_env(cb.guest, jit, config); }

  void seed(uint32_t fpcr) {
    jit->SetPC(pc);
    jit->SetSP(0xbeef000);
    jit->SetPstate(0xa0000000);
    jit->SetFpcr(fpcr);
    jit->SetFpsr(1 << 27);
    for (unsigned i = 0; i < 31; ++i) jit->SetRegister(i, i);
    for (unsigned i = 0; i < 32; ++i) jit->SetVector(i, {i, ~uint64_t(i)});
    jit->SetVector(1, {0x3ff0000000000000, 0});  // 1.0
    jit->SetVector(2, {0x4008000000000000, 0});  // 3.0
  }

  auto run(uint64_t budget) {
    cb.ticks = budget;
    cb.executing = jit.get();
    auto reason = jit->Run();
    cb.executing = nullptr;
    return reason;
  }

  void compare(const Machine& other) const {
    auto& b = other.jit;
    assert(jit->GetRegisters() == b->GetRegisters() && jit->GetVectors() == b->GetVectors());
    assert(jit->GetPC() == b->GetPC() && jit->GetSP() == b->GetSP());
    assert(jit->GetPstate() == b->GetPstate() && jit->GetFpcr() == b->GetFpcr());
    assert(jit->GetFpsr() == b->GetFpsr() && tls == other.tls && ro == other.ro);
    assert(cb.ticks == other.cb.ticks && cb.charges == other.cb.charges && cb.svc == other.cb.svc);
    assert(cb.stores == other.cb.stores && cb.word == other.cb.word && cb.fault == other.cb.fault);
  }
};

using Buffer = std::vector<std::byte>;
void word(Buffer& data, size_t pos, uint32_t value) {
  std::memcpy(data.data() + pos, &value, 4);
}

int backing(const Buffer& data) {
  const int fd = memfd_create("aot-test", MFD_CLOEXEC);
  assert(fd >= 0 && write(fd, data.data(), data.size()) == ssize_t(data.size()));
  return fd;
}

// Both files go through Guest::install's real MAP_PRIVATE path.
std::string install(Guest& guest, bool overlap = false) {
  Buffer main(kPageSize), text(2 * kPageSize);
  for (auto* file : {&main, &text}) {
    std::memcpy(file->data(), "dyld_v1  arm64e", 16);
    word(*file, 0x138, 0x270);
    word(*file, 0x13c, 1);
    word(*file, 0x270, file == &main ? base : sub);
    word(*file, 0x278, file->size());
    word(*file, 0x270 + 48, rx);
    word(*file, 0x270 + 52, rx);
  }
  word(main, 0x10, 0x238);
  word(main, 0xe0, base);
  word(main, 0xe8, 3 * kPageSize);
  word(main, 0x188, 0x300);
  word(main, 0x18c, 1);
  word(main, 0x310, sub - base);
  word(main, 0x1c0, 0x400);
  word(main, 0x1c4, 1);
  word(main, 0x400, image);
  std::memset(main.data() + 88, 0x11, 16);
  std::memset(main.data() + 0x300, 0x22, 16);
  std::memset(text.data() + 88, 0x22, 16);
  constexpr size_t h = image - sub, seg = h + 32, section = seg + 72;
  word(text, h, 0xfeedfacf);
  word(text, h + 4, 0x100000c);
  word(text, h + 8, 0x80000002);
  word(text, h + 12, 6);
  word(text, h + 16, 2);
  const uint32_t length = overlap ? 232 : 152;
  word(text, h + 20, length + 24);
  word(text, seg, 0x19);
  word(text, seg + 4, length);
  std::memcpy(text.data() + seg + 8, "__TEXT", 7);
  word(text, seg + 24, image);
  word(text, seg + 32, kPageSize);
  word(text, seg + 64, overlap ? 2 : 1);
  std::memcpy(text.data() + section, "__text", 7);
  std::memcpy(text.data() + section + 16, "__TEXT", 7);
  word(text, section + 32, pc);
  word(text, section + 40, kPageSize - (pc - image));
  word(text, section + 64, 0x80000400);
  if (overlap) {
    // Only the second PC is in both sections. Its shorter section ends
    // just before the B, so this entry must remain unbounded.
    std::memcpy(text.data() + section + 80, text.data() + section, 80);
    word(text, section + 80 + 32, pc + 4);
    word(text, section + 80 + 40, 4);
  }
  word(text, seg + length, 0x1b);
  word(text, seg + length + 4, 24);
  std::memset(text.data() + seg + length + 8, 0x33, 16);
  constexpr uint32_t ops[]{
      0x1e621820, 0x91000400, 0x14000001,  // fdiv d0,d1,d2; add x0,x0,#1; b +4
      0xf1000463, 0xb5ffff83, 0xd4001001,  // subs x3,x3,#1; cbnz x3,-16; svc #0x80
      0xf9000081, 0xf94000a6, 0xd4001001,  // str x1,[x4]; ldr x6,[x5]; svc #0x80
  };
  std::memcpy(text.data() + pc - sub, ops, sizeof ops);
  word(text, text.size() - 4, 0xd503201f);  // NOP before unmapped page
  std::vector<Segment> segments{{base, main.size(), rx, main, backing(main)},
                                {sub, text.size(), rx, text, backing(text)}};
  std::string error;
  assert(guest.install(segments, error));
  for (const auto& s : segments) close(s.fd);
  guest.cache_base = base;
  guest.cache_size = 3 * kPageSize;
  std::array<unsigned char, SHA256_DIGEST_LENGTH> digest;
  assert(SHA256(guest.translate(image, kPageSize, rx), kPageSize, digest.data()));
  std::string suffix = " " + std::string(32, '3') + " ";
  for (auto byte : digest) {
    suffix += "0123456789abcdef"[byte >> 4];
    suffix += "0123456789abcdef"[byte & 15];
  }
  return suffix + "\n";
}

struct File {
  std::string path;
  File() {
    const char* dir = std::getenv("TMPDIR");
    path = std::string(dir ? dir : "/tmp") + "/ur2-aot-XXXXXX";
    int fd = mkstemp(path.data());
    assert(fd >= 0);
    close(fd);
    setenv("CIDER_AOT_HOTLIST", path.c_str(), 1);
  }
  void put(const std::string& contents) {
    int fd = open(path.c_str(), O_WRONLY | O_TRUNC);
    assert(fd >= 0 && write(fd, contents.data(), contents.size()) == ssize_t(contents.size()));
    close(fd);
  }
  ~File() { unlink(path.c_str()); }
};

template <typename Config>
void guards(Machine& m, Config& cfg) {
  if constexpr (requires { cfg.bulk_loops; }) {
    uint64_t bypass = 37;
    cfg.bulk_loops[0] = {pc + 12, &bypass, 32};
    assert(m.warm().guarded == 1 && bypass == 37);
    cfg.bulk_loops[0] = {};
  }
}

void batch(File& file, const std::string& header, const std::string& suffix,
           const std::string& bad_digest) {
  Machine m;
  assert(install(m.cb.guest) == suffix);
  const auto row = "18400 0 0 400" + suffix;
  const auto mixed = header + "9\n18400 400000 0 400" + bad_digest + row +
                     "18404 0 0 404" + std::string(suffix).replace(1, 1, "4") +
                     "18408 0 0 404" + suffix + "1840c 0 1 40c" + suffix +
                     "183fc 0 0 3fc" + suffix + "18410 0 0 410" + bad_digest +
                     "1bffc 0 0 3ffc" + suffix + "18414 0 0 414" + suffix;
  file.put(mixed);
  auto r = m.warm();
  assert(r.status == Status::complete && r.requested == 2 && r.rejected == 6 &&
         r.unbounded == 1 && m.cb.fetches == 4);
  // A successful batch cannot vouch for a later writable mapping.
  m.cb.guest.mappings.back().maximum |= Write;
  assert(m.warm().rejected == 9 && m.cb.fetches == 4);
  m.cb.guest.mappings.back().maximum = rx;

  // Exercise collisions at capacity, including a nonadjacent duplicate
  // and malformed final nibbles beyond the request cap. Parse all or none.
  std::string full = header + "256\n1840c 0 0 40c" + suffix;
  for (unsigned i = 0; i < 254; ++i) {
    char entry[64];
    const unsigned offset = 0x800 + 4 * i;
    std::snprintf(entry, sizeof entry, "%x 0 0 %x", unsigned(image) + offset, offset);
    full += entry + bad_digest;
  }
  setenv("CIDER_AOT_MAX_BLOCKS", "1", 1);
  for (const auto& tail : {std::string("1840c 0 0 40c") + suffix,
                           std::string(row).replace(row.size() - 2, 1, "g"),
                           std::string(row).replace(row.size() - 3, 1, "\xff")}) {
    file.put(full + tail);
    r = m.warm();
    assert(r.status == Status::malformed && !r.requested && m.cb.fetches == 4);
  }
  unsetenv("CIDER_AOT_MAX_BLOCKS");
  file.put(full + row);
  r = m.warm();
  assert(r.status == Status::complete && r.requested == 2 && r.rejected == 254 &&
         m.cb.fetches == 6);

  Machine multi;
  const auto other = install(multi.cb.guest, true);
  file.put(header + "2\n18400 0 0 400" + other + "18404 0 0 404" + other);
  r = multi.warm();
  assert(r.status == Status::complete && r.requested == 1 && r.unbounded == 1 &&
         multi.cb.fetches == 3);
}

void synthetic() {
  Machine ref, warm;
  auto& guest = warm.cb.guest;
  const auto suffix = install(guest);
  assert(install(ref.cb.guest) == suffix);
  unsetenv("CIDER_AOT_HOTLIST");
  assert(warm.warm().status == Status::disabled);
  File file;
  const auto header = "ur2-aot-v1 " + std::string(32, '1') + " 10000 ";
  const auto row = "18400 0 0 400" + suffix;
  const auto one = header + "1\n" + row;
  for (const auto& contents : {one + "junk", one.substr(0, one.size() - 1),
                               header + "2\n" + row + row, header + "257\n" + row,
                               header + "2\n" + row + "18404 1 0 404" + suffix,
                               header + "1\n18401 0 0 401" + suffix,
                               header + "1\nff00000000018400 0 0 400" + suffix}) {
    file.put(contents);
    assert(warm.warm().status == Status::malformed);
  }
  file.put(std::string(65537, '0'));
  assert(warm.warm().status == Status::unreadable);
  file.put(std::string(one).replace(11, 1, "0"));
  assert(warm.warm().status == Status::mismatch);
  auto bad_digest = suffix;
  bad_digest[bad_digest.size() - 2] = suffix[suffix.size() - 2] == '0' ? '1' : '0';
  for (const auto& contents : {header + "1\n18400 0 0 400" + bad_digest,
                               header + "1\n18400 0 0 401" + suffix,
                               header + "1\n18400 0 1 400" + suffix,
                               header + "1\n18000 0 0 0" + suffix,
                               header + "1\n1c000 0 0 4000" + suffix,
                               header + "1\n18400 0 0 400" + std::string(suffix).replace(2, 1, "4")}) {
    file.put(contents);
    assert(warm.warm().rejected == 1);
  }
  file.put(header + "1\n1bffc 0 0 3ffc" + suffix);
  assert(warm.warm().unbounded == 1);
  file.put(one);
  for (auto name : {"CIDER_AOT_MAX_BLOCKS", "CIDER_AOT_BUDGET_US"}) {
    setenv(name, "0", 1);
    assert(warm.warm().status == Status::malformed);
    unsetenv(name);
  }
  setenv("CIDER_AOT_BUDGET_US", "50000", 1);
  batch(file, header, suffix, bad_digest);
  file.put(one);
  setenv("CIDER_AOT_GUEST_PID", "123", 1);
  assert(warm.warm().status == Status::incompatible);
  unsetenv("CIDER_AOT_GUEST_PID");
  setenv("UNROSETTA2_PROFILE", "Finder", 1);
  assert(warm.warm().status == Status::incompatible);
  unsetenv("UNROSETTA2_PROFILE");
  warm.config.shared_translations = true;
  assert(warm.warm().status == Status::incompatible);
  warm.config.shared_translations = false;
  warm.config.max_side_exits = 1;
  assert(warm.warm().status == Status::incompatible);
  warm.config.max_side_exits = 0;
  guards(warm, warm.config);
  auto& m = guest.mappings.back();
  m.shared = true;
  assert(warm.warm().rejected == 1);
  m.shared = false;
  m.maximum |= Write;
  assert(warm.warm().rejected == 1);
  m.maximum = rx;
  m.external = false;
  assert(warm.warm().rejected == 1);
  m.external = true;
  assert(!warm.cb.fetches);
  warm.cb.fail = true;
  assert(warm.warm().status == Status::rebuilt);
  warm.cb.fail = false;

  std::string list = header + "6\n";
  for (const std::string fp : {"0", "400000"}) {
    list += "18400 " + fp + " 0 400" + suffix;
    list += "1840c " + fp + " 0 40c" + suffix;
    list += "18414 " + fp + " 0 414" + suffix;
  }
  file.put(list);
  warm.seed(0x800000);
  ref.seed(0x800000);
  setenv("CIDER_AOT_MAX_BLOCKS", "1", 1);
  const unsigned csr = _mm_getcsr();
  _mm_setcsr(0x5fa1);
  errno = ERANGE;
  auto r = warm.warm();
  assert(errno == ERANGE && _mm_getcsr() == 0x5fa1);
  _mm_setcsr(csr);
  assert(r.status == Status::limited && r.requested == 1 && warm.cb.fetches == 3);
  warm.compare(ref);
  unsetenv("CIDER_AOT_MAX_BLOCKS");
  r = warm.warm();
  assert(r.requested == 6 && warm.cb.fetches == 12);
  warm.compare(ref);
  file.put(header + "2\n" + row + "1840c 0 0 40c" + bad_digest);
  r = warm.warm();
  assert(r.rejected == 1 && r.requested == 1);
  file.put(list);
  for (uint32_t fp : {0u, 0x400000u}) {
    for (uint64_t n = 1; n <= 17; ++n) {
      ref.seed(fp);
      warm.seed(fp);
      assert(ref.run(n) == warm.run(n));
      warm.compare(ref);
    }
  }
  assert(warm.cb.fetches == 12 && ref.cb.fetches == 12 && warm.cb.svc);

  file.put(header + "1\n18418 0 0 418" + suffix);
  assert(warm.warm().requested == 1 && warm.cb.fetches == 15);
  assert(!warm.cb.stores && !warm.cb.fault);
  for (auto* m : {&ref, &warm}) {
    m->seed(0);
    m->jit->SetPC(pc + 24);
    m->jit->SetRegister(4, 0x80000);
    m->jit->SetRegister(5, 0x90000);
    assert(m->run(10) == Dynarmic::HaltReason::MemoryAbort);
    assert(m->cb.stores == 1 && m->cb.word == 1 && m->cb.fault == 0x90000);
    assert(m->jit->GetPC() == pc + 28 && m->jit->GetRegister(6) == 6);
  }
  warm.compare(ref);
  assert(warm.cb.fetches == 15);

  file.put(list);
  warm.jit->InvalidateCacheRange(pc, 4);
  warm.seed(0);
  warm.run(3);
  assert(warm.cb.fetches > 15);
  assert(guest.protect(image, kPageSize, Read) == 0);
  assert(warm.warm().rejected == 6);
  assert(guest.protect(image, kPageSize, rx) == 0);
  assert(warm.warm().rejected == 6);  // split file, cannot prove origin

  // A slow compiler may overrun the soft deadline. Never start a second
  // block or cache a partial first translation to make up for the delay.
  Machine timed;
  assert(install(timed.cb.guest) == suffix);
  timed.cb.slow = true;
  setenv("CIDER_AOT_BUDGET_US", "2000", 1);
  r = timed.warm();
  assert(r.status == Status::limited && r.requested <= 1 && timed.cb.fetches == 3 * r.requested);
}

uint64_t thread_ns() {
  timespec ts{};
  assert(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0);
  return uint64_t(ts.tv_sec) * 1'000'000'000 + ts.tv_nsec;
}

void real(const char* root, const char* list, bool bench = false) {
  int fd = open(root, O_DIRECTORY | O_CLOEXEC | O_RDONLY);
  assert(fd >= 0);
  Cache cache;
  std::vector<Segment> segments;
  std::string error;
  assert(load_cache(fd, cache, segments, error) && cache.base);
  close(fd);
  std::erase_if(segments, [](const Segment& s) { return s.protection != rx; });
  Machine m;
  assert(m.cb.guest.install(segments, error));
  m.cb.guest.cache_base = cache.base;
  m.cb.guest.cache_size = cache.size;
  setenv("CIDER_AOT_HOTLIST", list, 1);
  setenv("CIDER_AOT_MAX_BLOCKS", "256", 1);
  if (!bench) setenv("CIDER_AOT_STATS", "1", 1);
  const auto start = thread_ns();
  auto result = m.warm();
  const auto first = thread_ns() - start;
  const auto reads = m.cb.fetches;
  assert(result.status == Status::complete && result.requested && reads);
  std::array<uint64_t, 15> repeats;
  for (auto& ns : repeats) {
    const auto before = thread_ns();
    const auto again = m.warm();
    ns = thread_ns() - before;
    assert(again.status == Status::complete && again.requested == result.requested &&
           again.rejected == result.rejected && again.guarded == result.guarded &&
           again.unbounded == result.unbounded && reads == m.cb.fetches);
    if (!bench) break;
  }
  if (bench) {
    std::sort(repeats.begin(), repeats.end());
    std::printf("requested=%u rejected=%u first_cpu_ns=%" PRIu64 " repeat_cpu_ns=%" PRIu64 "\n",
                result.requested, result.rejected, first, repeats[repeats.size() / 2]);
  }
  assert(!m.cb.svc && !m.cb.charges && !m.jit->GetPC());
  std::printf("DSC %s, %" PRIu64 " initial code fetches, zero additional fetches\n",
              cache.uuid.c_str(), reads);
}
}  // namespace

int main(int argc, char** argv) {
  unsetenv("UNROSETTA2_PROFILE");
  unsetenv("CIDER_AOT_STATS");
  unsetenv("CIDER_AOT_MAX_BLOCKS");
  unsetenv("CIDER_AOT_GUEST_PID");
  setenv("CIDER_AOT_BUDGET_US", "50000", 1);
  if (argc == 4 && !std::strcmp(argv[1], "--bench")) real(argv[2], argv[3], true);
  else if (argc == 3) real(argv[1], argv[2]);
  else synthetic();
}
