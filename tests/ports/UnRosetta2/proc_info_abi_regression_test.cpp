// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone ABI regression tests for the guest proc_info implementation in
// GuestService. Synthetic guest memory only: no host process table, real guest
// execution, or system files are used. Exercises real GuestService and
// GuestBsdContext dispatch through proc_info and proc_info_extended_id.
#include "upstream/bsd/guest_service.h"
#include "api/vm.h"
#include "darwin.h"
#include "gen/trap_names.inc"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <limits>
#include <string>
#include <vector>

namespace a = cider::api;
namespace b = cider::upstream::bsd;
namespace d = idroid::darwin;
using idroid::gen::B_proc_info;
using P = a::MemoryProtection;

namespace {

constexpr uint64_t kBase = 0x400000;
constexpr size_t kRegion = 1024;
constexpr size_t kRegions = 8;
constexpr uint8_t kPoison = 0xA5;
constexpr int32_t kGuestPid = 4242;
constexpr uint64_t kMicros = 1000000;

constexpr int32_t kCallPidInfo = 2;
constexpr uint32_t kFlavorTaskAll = 2;   // PROC_PIDTASKALLINFO
constexpr uint32_t kFlavorBsdInfo = 3;   // PROC_PIDTBSDINFO
constexpr uint32_t kFlavorTaskInfo = 4;  // PROC_PIDTASKINFO
constexpr uint32_t kFlavorShortBsd = 13; // PROC_PIDT_SHORTBSDINFO
constexpr uint32_t kFlavorUniqId = 17;   // PROC_PIDUNIQIDENTIFIERINFO
constexpr uint32_t kFlavorCoalition = 20; // PROC_PIDCOALITIONINFO
constexpr uint32_t kFlavorPlatform = 30;  // PROC_PIDPLATFORMINFO

constexpr size_t kBsdSize = 136;
constexpr size_t kTaskSize = 96;
constexpr size_t kTaskAllSize = kBsdSize + kTaskSize;
constexpr size_t kShortSize = 64;
constexpr size_t kUniqSize = 56;
constexpr size_t kCoalitionSize = 40;
constexpr size_t kPlatformSize = 4;
constexpr uint32_t kProcFlagLp64 = 0x10;
constexpr uint32_t kSrun = 2;
static_assert(kTaskAllSize == 232);

unsigned g_checks = 0;
#define CHECK(expr)                                                  \
  do {                                                               \
    ++g_checks;                                                      \
    if (!(expr)) {                                                   \
      std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
      std::abort();                                                  \
    }                                                                \
  } while (false)

struct Memory {
  struct Region {
    uint64_t begin;
    uint8_t* bytes;
    size_t n;
    P prot;
  };
  std::array<std::array<uint8_t, kRegion>, kRegions> blocks{};
  std::array<Region, kRegions> regions{};

  Memory() {
    for (size_t i = 0; i < kRegions; ++i) {
      regions[i] = {kBase + i * kRegion, blocks[i].data(), blocks[i].size(),
                    P::read | P::write};
    }
    poison();
  }
  void poison() {
    for (auto& block : blocks) block.fill(kPoison);
  }
  void set_region_prot(size_t index, P prot) {
    CHECK(index < kRegions);
    regions[index].prot = prot;
  }
  static a::GuestSpan resolve(const void* opaque, uint64_t addr, size_t n, P access) {
    const auto& self = *static_cast<const Memory*>(opaque);
    for (const auto& r : self.regions) {
      if (addr < r.begin || addr - r.begin >= r.n) continue;
      if (!a::has_protection(r.prot, access)) return {};
      const auto off = static_cast<size_t>(addr - r.begin);
      return {r.bytes + off, std::min(n, r.n - off)};
    }
    return {};
  }
  a::GuestMemoryView view() const { return {this, resolve}; }
  uint8_t read(uint64_t addr) const {
    CHECK(addr >= kBase && addr - kBase < kRegion * kRegions);
    const size_t off = static_cast<size_t>(addr - kBase);
    return blocks[off / kRegion][off % kRegion];
  }
  uint32_t u32(uint64_t addr) const {
    uint32_t v = 0;
    for (size_t i = 0; i < 4; ++i) v |= uint32_t{read(addr + i)} << (8 * i);
    return v;
  }
  uint64_t u64(uint64_t addr) const {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) v |= uint64_t{read(addr + i)} << (8 * i);
    return v;
  }
  std::vector<uint8_t> bytes(uint64_t addr, size_t n) const {
    std::vector<uint8_t> out(n);
    for (size_t i = 0; i < n; ++i) out[i] = read(addr + i);
    return out;
  }
  bool all_poison() const {
    for (const auto& block : blocks)
      for (uint8_t value : block)
        if (value != kPoison) return false;
    return true;
  }
  bool poison_except(uint64_t begin, size_t n) const {
    for (size_t r = 0; r < kRegions; ++r) {
      for (size_t i = 0; i < kRegion; ++i) {
        const uint64_t addr = regions[r].begin + i;
        const bool inside = addr >= begin && (addr - begin) < n;
        if (!inside && blocks[r][i] != kPoison) return false;
      }
    }
    return true;
  }
};

struct Harness {
  Memory memory;
  b::GuestService service;
  b::GuestBsdContext context;

  explicit Harness(int32_t guest_pid) {
    std::string error;
    CHECK(service.init(AT_FDCWD, guest_pid, error));
    CHECK(error.empty());
    context = b::GuestBsdContext{memory.view(), nullptr, nullptr, nullptr};
  }

  b::Result call(int32_t call, int32_t req_pid, uint32_t flavor, uint64_t arg,
                 uint64_t buf, uint64_t cap) {
    const std::array<uint64_t, 8> args{
        static_cast<uint64_t>(static_cast<int64_t>(call)),
        static_cast<uint64_t>(static_cast<int64_t>(req_pid)),
        static_cast<uint64_t>(flavor), arg, buf, cap, 0, 0};
    return service.dispatch(context, B_proc_info, args.data());
  }
  b::Result pidinfo(int32_t req_pid, uint32_t flavor, uint64_t buf, uint64_t cap,
                    uint64_t arg = 0) {
    return call(kCallPidInfo, req_pid, flavor, arg, buf, cap);
  }
  b::Result extended(int32_t req_pid, uint32_t flavor, uint32_t flags, uint64_t id,
                     uint64_t buf, uint64_t cap) {
    const uint64_t args[] = {kCallPidInfo, static_cast<uint64_t>(req_pid), flavor,
                             flags, id, 0, buf, cap};
    return service.dispatch(context, idroid::gen::B_proc_info_extended_id, args);
  }
};

void expect_ok(const b::Result& r, size_t n) {
  CHECK(r.err == 0);
  CHECK(r.v0 == static_cast<uint64_t>(n));
  CHECK(r.v1 == 0);
}
void expect_err(const b::Result& r, int err) {
  CHECK(r.err == err);
  CHECK(r.v0 == 0);
  CHECK(r.v1 == 0);
}
void expect_zero_bytes(const Memory& m, uint64_t addr, size_t n) {
  for (size_t i = 0; i < n; ++i) CHECK(m.read(addr + i) == 0);
}
void expect_zero_u32(const Memory& m, uint64_t addr, size_t count) {
  for (size_t i = 0; i < count; ++i) CHECK(m.u32(addr + i * 4) == 0);
}

struct FlavorCase {
  uint32_t flavor;
  size_t size;
  uint64_t buf;
};

constexpr std::array<FlavorCase, 7> kFlavors{{
    {kFlavorTaskAll, kTaskAllSize, kBase + 4 * kRegion + 21},
    {kFlavorBsdInfo, kBsdSize, kBase + 2 * kRegion + 77},
    {kFlavorTaskInfo, kTaskSize, kBase + 3 * kRegion - 48},
    {kFlavorShortBsd, kShortSize, kBase + 5 * kRegion - 13},
    {kFlavorUniqId, kUniqSize, kBase + 6 * kRegion + 700},
    {kFlavorCoalition, kCoalitionSize, kBase + 1 * kRegion + 300},
    {kFlavorPlatform, kPlatformSize, kBase + 7 * kRegion + 500},
}};

void flavor_sizes_and_errors(Harness& h) {
  for (const FlavorCase& c : kFlavors) {
    // Exact capacity, self-selected by pid 0. Everything outside the returned
    // payload, including all other guest memory, stays untouched.
    h.memory.poison();
    expect_ok(h.pidinfo(0, c.flavor, c.buf, c.size), c.size);
    CHECK(h.memory.poison_except(c.buf, c.size));
    const auto expected = h.memory.bytes(c.buf, c.size);

    // Explicit self PID is identical, and spare capacity writes nothing extra.
    h.memory.poison();
    expect_ok(h.pidinfo(kGuestPid, c.flavor, c.buf, c.size + 64), c.size);
    CHECK(h.memory.poison_except(c.buf, c.size));
    CHECK(h.memory.bytes(c.buf, c.size) == expected);

    // Repeated calls are deterministic for the service's fixed start identity.
    h.memory.poison();
    expect_ok(h.pidinfo(kGuestPid, c.flavor, c.buf, c.size), c.size);
    CHECK(h.memory.poison_except(c.buf, c.size));
    CHECK(h.memory.bytes(c.buf, c.size) == expected);

    // Short, zero, and out-of-int32 capacities return ENOMEM without writes.
    const std::array<uint64_t, 4> bad_caps{
        static_cast<uint64_t>(c.size - 1), 0,
        static_cast<uint64_t>(std::numeric_limits<int32_t>::max()) + 1,
        std::numeric_limits<uint64_t>::max()};
    for (uint64_t cap : bad_caps) {
      h.memory.poison();
      expect_err(h.pidinfo(0, c.flavor, c.buf, cap), d::ENOMEM_);
      CHECK(h.memory.all_poison());
    }

    // A PID other than self (or 0) is ESRCH and never touches guest memory.
    h.memory.poison();
    expect_err(h.pidinfo(kGuestPid + 1, c.flavor, c.buf, c.size), d::ESRCH_);
    expect_err(h.pidinfo(-1, c.flavor, c.buf, c.size), d::ESRCH_);
    CHECK(h.memory.all_poison());
  }

  // Largest accepted int32 capacity still copies only the exact payload.
  const FlavorCase& bsd = kFlavors[1];
  h.memory.poison();
  expect_ok(h.pidinfo(0, bsd.flavor, bsd.buf,
                      static_cast<uint64_t>(std::numeric_limits<int32_t>::max())),
            bsd.size);
  CHECK(h.memory.poison_except(bsd.buf, bsd.size));
}

void bsd_info_fields(Harness& h) {
  constexpr uint64_t buf = kBase + 2 * kRegion + 77;
  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorBsdInfo, buf, kBsdSize + 40), kBsdSize);
  CHECK(h.memory.poison_except(buf, kBsdSize));

  CHECK(h.memory.u32(buf + 0) == kProcFlagLp64);
  CHECK((h.memory.u32(buf + 0) & kProcFlagLp64) != 0);
  CHECK(h.memory.u32(buf + 4) == kSrun);
  CHECK(h.memory.u32(buf + 8) == 0);
  CHECK(h.memory.u32(buf + 12) == static_cast<uint32_t>(kGuestPid));
  CHECK(h.memory.u32(buf + 16) == 0);
  expect_zero_u32(h.memory, buf + 20, 7);  // uid..svgid, rfu_1
  expect_zero_bytes(h.memory, buf + 48, 48);  // pbi_comm (16) + pbi_name (32)
  CHECK(h.memory.u32(buf + 96) == 0);       // pbi_nfiles
  CHECK(h.memory.u32(buf + 100) == static_cast<uint32_t>(kGuestPid));  // pbi_pgid
  expect_zero_u32(h.memory, buf + 104, 4);  // pjobc, e_tdev, e_tpgid, nice
  CHECK(h.memory.u64(buf + 120) <=
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max()));
  CHECK(h.memory.u64(buf + 128) < kMicros);
}

void task_info_fields(Harness& h) {
  constexpr uint64_t buf = kBase + 3 * kRegion - 48;  // crosses a region boundary
  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorTaskInfo, buf, kTaskSize + 24), kTaskSize);
  CHECK(h.memory.poison_except(buf, kTaskSize));

  CHECK(h.memory.u64(buf + 0) == (uint64_t{1} << 32));   // pti_virtual_size
  CHECK(h.memory.u64(buf + 8) == (uint64_t{64} << 20));  // pti_resident_size
  expect_zero_u32(h.memory, buf + 16, 2);
  expect_zero_u32(h.memory, buf + 24, 2);
  expect_zero_u32(h.memory, buf + 32, 2);
  expect_zero_u32(h.memory, buf + 40, 2);
  expect_zero_u32(h.memory, buf + 48, 9);  // policy..pti_csw
  CHECK(h.memory.u32(buf + 84) == 1);      // pti_threadnum
  CHECK(h.memory.u32(buf + 88) == 1);      // pti_numrunning
  CHECK(h.memory.u32(buf + 92) == 0);      // pti_priority
}

void task_all_fields(Harness& h) {
  constexpr uint64_t all_buf = kBase + 4 * kRegion + 21;
  constexpr uint64_t bsd_buf = kBase + 1 * kRegion + 37;
  constexpr uint64_t task_buf = kBase + 6 * kRegion + 19;

  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorTaskAll, all_buf, kTaskAllSize + 40),
            kTaskAllSize);
  CHECK(h.memory.poison_except(all_buf, kTaskAllSize));
  const auto all = h.memory.bytes(all_buf, kTaskAllSize);
  CHECK(h.memory.u32(all_buf + 0) == kProcFlagLp64);
  CHECK(h.memory.u32(all_buf + 4) == kSrun);
  CHECK(h.memory.u32(all_buf + 12) == static_cast<uint32_t>(kGuestPid));
  CHECK(h.memory.u32(all_buf + 100) == static_cast<uint32_t>(kGuestPid));
  CHECK(h.memory.u64(all_buf + kBsdSize + 0) == (uint64_t{1} << 32));
  CHECK(h.memory.u64(all_buf + kBsdSize + 8) == (uint64_t{64} << 20));
  CHECK(h.memory.u32(all_buf + kBsdSize + 84) == 1);
  CHECK(h.memory.u32(all_buf + kBsdSize + 88) == 1);

  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorBsdInfo, bsd_buf, kBsdSize), kBsdSize);
  const auto bsd = h.memory.bytes(bsd_buf, kBsdSize);
  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorTaskInfo, task_buf, kTaskSize), kTaskSize);
  const auto task = h.memory.bytes(task_buf, kTaskSize);

  // PIDTASKALLINFO is precisely proc_bsdinfo followed by proc_taskinfo.
  CHECK(std::equal(bsd.begin(), bsd.end(), all.begin()));
  CHECK(std::equal(task.begin(), task.end(), all.begin() + kBsdSize));
}

void short_bsd_fields(Harness& h) {
  constexpr uint64_t buf = kBase + 5 * kRegion - 13;  // crosses a region boundary
  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorShortBsd, buf, kShortSize + 8), kShortSize);
  CHECK(h.memory.poison_except(buf, kShortSize));

  CHECK(h.memory.u32(buf + 0) == static_cast<uint32_t>(kGuestPid));  // pbsi_pid
  CHECK(h.memory.u32(buf + 4) == 0);                                 // pbsi_ppid
  CHECK(h.memory.u32(buf + 8) == static_cast<uint32_t>(kGuestPid));  // pbsi_pgid
  CHECK(h.memory.u32(buf + 12) == kSrun);                            // pbsi_status
  expect_zero_bytes(h.memory, buf + 16, 16);  // pbsi_comm: no executable name
  CHECK(h.memory.u32(buf + 32) == kProcFlagLp64);  // pbsi_flags
  expect_zero_u32(h.memory, buf + 36, 7);          // uid..svgid, pad
}

void uniq_fields(Harness& h) {
  constexpr uint64_t buf = kBase + 6 * kRegion + 700;
  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorUniqId, buf, kUniqSize + 12), kUniqSize);
  CHECK(h.memory.poison_except(buf, kUniqSize));

  expect_zero_bytes(h.memory, buf + 0, 16);  // p_uuid
  CHECK(h.memory.u64(buf + 16) == static_cast<uint64_t>(static_cast<uint32_t>(kGuestPid)));
  CHECK(h.memory.u64(buf + 24) == 0);  // p_puniqueid: no parent process
  CHECK(h.memory.u32(buf + 32) == 1);  // p_idversion
  CHECK(h.memory.u32(buf + 36) == 0);  // p_reserve2
  CHECK(h.memory.u64(buf + 40) == 0);
  CHECK(h.memory.u64(buf + 48) == 0);
}

void coalition_fields(Harness& h) {
  constexpr uint64_t buf = kBase + 1 * kRegion + 300;
  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorCoalition, buf, kCoalitionSize + 16),
            kCoalitionSize);
  CHECK(h.memory.poison_except(buf, kCoalitionSize));

  CHECK(h.memory.u64(buf + 0) == 1);   // resource coalition id
  CHECK(h.memory.u64(buf + 8) == 2);   // jetsam coalition id
  CHECK(h.memory.u64(buf + 16) == 0);
  CHECK(h.memory.u64(buf + 24) == 0);
  CHECK(h.memory.u64(buf + 32) == 0);
}

void platform_fields(Harness& h) {
  constexpr uint64_t buf = kBase + 7 * kRegion + 500;
  h.memory.poison();
  expect_ok(h.pidinfo(kGuestPid, kFlavorPlatform, buf, kPlatformSize + 32),
            kPlatformSize);
  CHECK(h.memory.poison_except(buf, kPlatformSize));
  CHECK(h.memory.u32(buf + 0) == 1);  // PLATFORM_MACOS

  // The 4-byte payload may end exactly at the end of mapped guest memory.
  constexpr uint64_t tail = kBase + kRegions * kRegion - kPlatformSize;
  h.memory.poison();
  expect_ok(h.pidinfo(0, kFlavorPlatform, tail, kPlatformSize), kPlatformSize);
  CHECK(h.memory.u32(tail) == 1);
  CHECK(h.memory.poison_except(tail, kPlatformSize));
}

void unknown_requests(Harness& h) {
  constexpr uint64_t buf = kBase + 0 * kRegion + 10;
  const std::array<int32_t, 8> bad_calls{
      std::numeric_limits<int32_t>::min(), -1, 0, 1, 3, 4, 9,
      std::numeric_limits<int32_t>::max()};
  for (int32_t call : bad_calls) {
    h.memory.poison();
    expect_err(h.call(call, 0, kFlavorBsdInfo, 0, buf, 512), d::ENOTSUP_);
    expect_err(h.call(call, kGuestPid + 1, kFlavorBsdInfo, 0, buf, 512), d::ENOTSUP_);
    CHECK(h.memory.all_poison());
  }

  const std::array<uint32_t, 4> bad_flavors{
      0, 5, 999, std::numeric_limits<uint32_t>::max()};
  for (uint32_t flavor : bad_flavors) {
    h.memory.poison();
    expect_err(h.pidinfo(0, flavor, buf, 512), d::ENOTSUP_);
    expect_err(h.pidinfo(kGuestPid, flavor, buf, 512), d::ENOTSUP_);
    expect_err(h.pidinfo(kGuestPid + 1, flavor, buf, 512), d::ESRCH_);
    CHECK(h.memory.all_poison());
  }

  // A null argument block is refused by the service before proc_info runs.
  CHECK(h.service.dispatch(h.context, B_proc_info, nullptr).err == d::EFAULT_);
  CHECK(h.memory.all_poison());
}

void buffer_boundaries_and_faults(Harness& h) {
  constexpr uint64_t end = kBase + kRegions * kRegion;

  // An exact-size write ending at the end of mapped memory succeeds, with the
  // preceding guard byte untouched.
  h.memory.poison();
  constexpr uint64_t exact_tail = end - kBsdSize;
  expect_ok(h.pidinfo(0, kFlavorBsdInfo, exact_tail, kBsdSize), kBsdSize);
  CHECK(h.memory.poison_except(exact_tail, kBsdSize));
  CHECK(h.memory.read(exact_tail - 1) == kPoison);

  // A range crossing the end of mapped guest memory fails with no partial write.
  h.memory.poison();
  expect_err(h.pidinfo(0, kFlavorBsdInfo, end - 4, kBsdSize), d::EFAULT_);
  CHECK(h.memory.all_poison());

  // Unmapped addresses and an address+size overflow fail cleanly.
  const std::array<uint64_t, 3> bad_addrs{
      0, end, std::numeric_limits<uint64_t>::max() - 4};
  for (uint64_t bad : bad_addrs) {
    h.memory.poison();
    expect_err(h.pidinfo(0, kFlavorBsdInfo, bad, kBsdSize), d::EFAULT_);
    CHECK(h.memory.all_poison());
  }

  // Writable prefix followed by a read-only region: full-range validation must
  // reject before copying the writable prefix.
  h.memory.poison();
  h.memory.set_region_prot(1, P::read);
  expect_err(h.pidinfo(0, kFlavorBsdInfo, kBase + kRegion - 64, kBsdSize),
             d::EFAULT_);
  CHECK(h.memory.all_poison());
  h.memory.set_region_prot(1, P::read | P::write);

  // A fully read-only buffer fails as EFAULT without changing any byte.
  h.memory.poison();
  h.memory.set_region_prot(2, P::read);
  expect_err(h.pidinfo(0, kFlavorBsdInfo, kBase + 2 * kRegion + 16, kBsdSize),
             d::EFAULT_);
  CHECK(h.memory.all_poison());
  h.memory.set_region_prot(2, P::read | P::write);

  // A 136-byte write beginning one byte before a region boundary succeeds and
  // leaves both regions' guard bytes intact (unaligned multi-range copy).
  h.memory.poison();
  constexpr uint64_t straddle = kBase + 7 * kRegion - 1;
  expect_ok(h.pidinfo(0, kFlavorBsdInfo, straddle, kBsdSize + 16), kBsdSize);
  CHECK(h.memory.poison_except(straddle, kBsdSize));
  CHECK(h.memory.u32(straddle + 0) == kProcFlagLp64);
  CHECK(h.memory.u32(straddle + 12) == static_cast<uint32_t>(kGuestPid));
  CHECK(h.memory.read(straddle - 1) == kPoison);
  CHECK(h.memory.read(straddle + kBsdSize) == kPoison);
}

void executable_path(Harness& h) {
  constexpr uint64_t buf = kBase + kRegion - 5;
  constexpr uint32_t flavor = 11;
  h.memory.poison();
  expect_err(h.pidinfo(kGuestPid, flavor, buf, 1024), d::ESRCH_);
  h.service.set_main_executable("/sbin/launchd");
  expect_err(h.pidinfo(kGuestPid, flavor, buf, 1023), d::ENOMEM_);
  expect_err(h.pidinfo(kGuestPid, flavor, buf, 4097), d::EOVERFLOW_);
  CHECK(h.memory.all_poison());
  for (const char* path : {"/sbin/launchd", "/Library/Example.bundle/Contents/MacOS/tool"}) {
    h.service.set_main_executable(path);
    h.memory.poison();
    expect_ok(h.pidinfo(kGuestPid, flavor, buf, 4096), 0);
    const std::string expected(path);
    CHECK(h.memory.bytes(buf, expected.size()) ==
          std::vector<uint8_t>(expected.begin(), expected.end()));
    expect_zero_bytes(h.memory, buf + expected.size(), 4096 - expected.size());
    CHECK(h.memory.poison_except(buf, 4096));
    const auto plain = h.memory.bytes(buf, 4096);
    h.memory.poison();
    expect_ok(h.extended(0, flavor, 2, kGuestPid, buf, 4096), 0);
    CHECK(h.memory.bytes(buf, 4096) == plain);
    CHECK(h.memory.poison_except(buf, 4096));
    h.memory.poison();
    expect_ok(h.extended(kGuestPid, flavor, 1, 1, buf, 1024), 0);
    CHECK(h.memory.bytes(buf, 1024) == std::vector<uint8_t>(plain.begin(), plain.begin() + 1024));
    CHECK(h.memory.poison_except(buf, 1024));
  }
}

struct ProcessTable {
  struct Entry {
    int32_t pid;
    b::GuestProcessInfo info;
  };
  std::vector<Entry> entries;

  Entry& add(int32_t pid, const char* path) {
    b::GuestProcessInfo info{};
    info.executable[0] = '\0';
    std::snprintf(info.executable, sizeof info.executable, "%s", path);
    entries.push_back({pid, info});
    return entries.back();
  }
  const Entry* find(int32_t pid) const {
    for (const auto& entry : entries)
      if (entry.pid == pid) return &entry;
    return nullptr;
  }
  static bool lookup(const void* opaque, int32_t pid, b::GuestProcessInfo& out) {
    const auto& self = *static_cast<const ProcessTable*>(opaque);
    const Entry* entry = self.find(pid);
    if (!entry) return false;
    out = entry->info;
    return true;
  }
};

void cross_pid_proc_info(Harness& h) {
  constexpr int32_t kTargetPid = 5151;
  constexpr const char* kTargetPath =
      "/System/Library/PrivateFrameworks/AmbientDisplay.framework/Versions/A/XPCServices/"
      "com.apple.AmbientDisplayAgent.xpc/Contents/MacOS/com.apple.AmbientDisplayAgent";
  constexpr uint64_t buf = kBase + kRegion;  // two contiguous regions
  constexpr uint32_t kPathSize = 2048;       // secinitd's PIDPATHINFO probe capacity
  constexpr uint32_t kProcInfoCallPidPath = 11;

  // Without a host-owned lookup, an isolated profile still reports ESRCH.
  h.memory.poison();
  expect_err(h.pidinfo(kTargetPid, kFlavorPlatform, buf, kPlatformSize), d::ESRCH_);
  expect_err(h.pidinfo(kTargetPid, kProcInfoCallPidPath, buf, kPathSize), d::ESRCH_);
  expect_err(h.extended(kTargetPid, kProcInfoCallPidPath, 1, 1, buf, 4096), d::ESRCH_);
  CHECK(h.memory.all_poison());

  ProcessTable table;
  table.entries.reserve(4);
  auto& caller = table.add(kGuestPid, "/usr/libexec/secinitd");
  caller.info.euid = 0;
  caller.info.ruid = 0;
  auto& target = table.add(kTargetPid, kTargetPath);
  target.info.ppid = 77;
  target.info.start_sec = 1700000000;
  target.info.start_usec = 123456;
  target.info.ruid = 501;
  target.info.euid = 501;
  target.info.svuid = 501;
  target.info.rgid = 20;
  target.info.egid = 20;
  target.info.svgid = 20;
  target.info.coalition_resource = 9;
  target.info.coalition_jetsam = 11;
  h.context.process_context = &table;
  h.context.lookup_process = &ProcessTable::lookup;

  // secinitd's two failing cross-PID probes: platform info and executable path.
  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorPlatform, buf, kPlatformSize), kPlatformSize);
  CHECK(h.memory.poison_except(buf, kPlatformSize));
  CHECK(h.memory.u32(buf) == 1);  // PLATFORM_MACOS

  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kProcInfoCallPidPath, buf, kPathSize), 0);
  CHECK(h.memory.poison_except(buf, kPathSize));
  const std::string expected_path(kTargetPath);
  CHECK(h.memory.bytes(buf, expected_path.size()) ==
        std::vector<uint8_t>(expected_path.begin(), expected_path.end()));
  expect_zero_bytes(h.memory, buf + expected_path.size(),
                    kPathSize - expected_path.size());

  // proc_pidpath_audittoken supplies token[7] as the idversion. Both forms
  // of identity comparison must resolve to the same guest path and raw zero.
  for (uint32_t flags : {1u, 2u}) {
    h.memory.poison();
    const uint64_t id = flags == 1 ? 1 : kTargetPid;
    expect_ok(h.extended(kTargetPid, kProcInfoCallPidPath, flags, id, buf, 4096), 0);
    CHECK(h.memory.bytes(buf, expected_path.size()) ==
          std::vector<uint8_t>(expected_path.begin(), expected_path.end()));
    expect_zero_bytes(h.memory, buf + expected_path.size(), 4096 - expected_path.size());
    CHECK(h.memory.poison_except(buf, 4096));
  }
  h.memory.poison();
  auto path = [&](uint32_t flags, uint64_t id, uint64_t dst, uint64_t cap) {
    return h.extended(kTargetPid, kProcInfoCallPidPath, flags, id, dst, cap);
  };
  expect_err(path(1, 0x100000001ULL, buf, 4096), d::ESRCH_);
  expect_err(path(2, kGuestPid, buf, 4096), d::ESRCH_);
  expect_err(path(3, 0, buf, 4096), d::EINVAL_);
  expect_err(path(1, 1, buf, 1023), d::ENOMEM_);
  expect_err(path(1, 1, buf, 4097), d::EOVERFLOW_);
  expect_err(path(1, 1, 0, 4096), d::EFAULT_);
  h.memory.set_region_prot(4, P::read);
  expect_err(path(1, 1, buf, 4096), d::EFAULT_);
  h.memory.set_region_prot(4, P::read | P::write);
  CHECK(h.memory.all_poison());

  // Capacity failures leave guest memory untouched, as for self PIDPATHINFO.
  h.memory.poison();
  expect_err(h.pidinfo(kTargetPid, kProcInfoCallPidPath, buf, 1023), d::ENOMEM_);
  expect_err(h.pidinfo(kTargetPid, kProcInfoCallPidPath, buf, 4097), d::EOVERFLOW_);
  CHECK(h.memory.all_poison());

  // Cross-PID bsdinfo reports the target's parent, credentials and start time.
  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorBsdInfo, buf, kBsdSize + 16), kBsdSize);
  CHECK(h.memory.poison_except(buf, kBsdSize));
  CHECK(h.memory.u32(buf + 0) == kProcFlagLp64);
  CHECK(h.memory.u32(buf + 4) == kSrun);
  CHECK(h.memory.u32(buf + 12) == static_cast<uint32_t>(kTargetPid));
  CHECK(h.memory.u32(buf + 16) == 77);
  CHECK(h.memory.u32(buf + 20) == 501);  // pbi_uid
  CHECK(h.memory.u32(buf + 24) == 20);   // pbi_gid
  CHECK(h.memory.u32(buf + 28) == 501);  // pbi_ruid
  CHECK(h.memory.u32(buf + 32) == 20);   // pbi_rgid
  CHECK(h.memory.u32(buf + 36) == 501);  // pbi_svuid
  CHECK(h.memory.u32(buf + 40) == 20);   // pbi_svgid
  CHECK(h.memory.u32(buf + 100) == static_cast<uint32_t>(kTargetPid));
  CHECK(h.memory.u64(buf + 120) == 1700000000);
  CHECK(h.memory.u64(buf + 128) == 123456);

  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorShortBsd, buf, kShortSize), kShortSize);
  CHECK(h.memory.u32(buf + 0) == static_cast<uint32_t>(kTargetPid));
  CHECK(h.memory.u32(buf + 4) == 77);
  CHECK(h.memory.u32(buf + 8) == static_cast<uint32_t>(kTargetPid));
  CHECK(h.memory.u32(buf + 12) == kSrun);

  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorUniqId, buf, kUniqSize), kUniqSize);
  CHECK(h.memory.u64(buf + 16) == static_cast<uint64_t>(kTargetPid));
  CHECK(h.memory.u64(buf + 24) == 77);  // p_puniqueid
  CHECK(h.memory.u32(buf + 32) == 1);

  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorCoalition, buf, kCoalitionSize),
            kCoalitionSize);
  CHECK(h.memory.u64(buf + 0) == 9);
  CHECK(h.memory.u64(buf + 8) == 11);

  // Root callers may inspect task info; same-uid callers may as well, others EPERM.
  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorTaskAll, buf, kTaskAllSize), kTaskAllSize);
  CHECK(h.memory.u32(buf + 12) == static_cast<uint32_t>(kTargetPid));
  CHECK(h.memory.u32(buf + 16) == 77);
  CHECK(h.memory.u64(buf + kBsdSize + 0) == (uint64_t{1} << 32));

  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorTaskInfo, buf, kTaskSize), kTaskSize);
  CHECK(h.memory.u64(buf + 0) == (uint64_t{1} << 32));

  caller.info.euid = 501;
  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorTaskAll, buf, kTaskAllSize), kTaskAllSize);
  h.memory.poison();
  expect_ok(h.pidinfo(kTargetPid, kFlavorTaskInfo, buf, kTaskSize), kTaskSize);

  target.info.euid = 502;
  h.memory.poison();
  expect_err(h.pidinfo(kTargetPid, kFlavorTaskAll, buf, kTaskAllSize), d::EPERM_);
  expect_err(h.pidinfo(kTargetPid, kFlavorTaskInfo, buf, kTaskSize), d::EPERM_);
  expect_err(h.extended(kTargetPid, kFlavorTaskInfo, 1, 1, buf, kTaskSize), d::EPERM_);
  CHECK(h.memory.all_poison());

  // A lookup that finds no such PID is ESRCH for every flavor and writes nothing.
  const std::array<uint32_t, 5> flavors{
      kFlavorTaskAll, kFlavorBsdInfo, kFlavorUniqId, kFlavorCoalition,
      kFlavorPlatform};
  for (uint32_t flavor : flavors) {
    h.memory.poison();
    expect_err(h.pidinfo(kTargetPid + 1000, flavor, buf, 512), d::ESRCH_);
    CHECK(h.memory.all_poison());
  }

  h.context.lookup_process = nullptr;
  h.context.process_context = nullptr;

  // Self PIDUNIQIDENTIFIERINFO reports the guest parent's unique id too.
  h.context.parent_pid = 77;
  h.memory.poison();
  expect_ok(h.pidinfo(0, kFlavorUniqId, buf, kUniqSize), kUniqSize);
  CHECK(h.memory.u64(buf + 16) == static_cast<uint64_t>(kGuestPid));
  CHECK(h.memory.u64(buf + 24) == 77);
  h.context.parent_pid = 0;
}

void pid_update(Harness& h) {
  constexpr uint64_t buf = kBase + 3 * kRegion + 16;
  h.memory.poison();
  expect_ok(h.pidinfo(0, kFlavorBsdInfo, buf, kBsdSize), kBsdSize);
  CHECK(h.memory.u32(buf + 12) == static_cast<uint32_t>(kGuestPid));
  CHECK(h.memory.u32(buf + 100) == static_cast<uint32_t>(kGuestPid));

  h.service.set_pid(81);
  h.memory.poison();
  expect_ok(h.pidinfo(0, kFlavorBsdInfo, buf, kBsdSize), kBsdSize);
  CHECK(h.memory.poison_except(buf, kBsdSize));
  CHECK(h.memory.u32(buf + 12) == 81);
  CHECK(h.memory.u32(buf + 100) == 81);

  // The replaced PID is now ESRCH; the new PID is visible in short BSD info.
  h.memory.poison();
  expect_err(h.pidinfo(kGuestPid, kFlavorBsdInfo, buf, kBsdSize), d::ESRCH_);
  expect_ok(h.pidinfo(81, kFlavorShortBsd, buf, kShortSize), kShortSize);
  CHECK(h.memory.u32(buf + 0) == 81);
  CHECK(h.memory.u32(buf + 8) == 81);
  h.service.set_pid(kGuestPid);
}

}  // namespace

int main() {
  Harness h(kGuestPid);
  flavor_sizes_and_errors(h);
  bsd_info_fields(h);
  task_info_fields(h);
  task_all_fields(h);
  short_bsd_fields(h);
  uniq_fields(h);
  coalition_fields(h);
  platform_fields(h);
  unknown_requests(h);
  buffer_boundaries_and_faults(h);
  pid_update(h);
  executable_path(h);
  cross_pid_proc_info(h);
  std::printf("proc_info_abi_regression: %u synthetic assertions passed\n", g_checks);
  return 0;
}
