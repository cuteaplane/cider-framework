// SPDX-License-Identifier: GPL-3.0-or-later
// Standalone ABI regression tests for the guest proc_info implementation in
// GuestService. Synthetic guest memory only: no host process table, real guest
// execution, or system files are used. Exercises real GuestService and
// GuestBsdContext dispatch through B_proc_info.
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
  std::printf("proc_info_abi_regression: %u synthetic assertions passed\n", g_checks);
  return 0;
}
