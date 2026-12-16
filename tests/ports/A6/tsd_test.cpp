// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A A6: CPU feature probe + x86_64 %gs TSD tests.
//
// Verifies:
//   1. CPUID-derived host capabilities (FSGSBASE, invariant TSC, RDTSCP) and
//      the live FSGSBASE instruction probe.
//   2. Both %gs switching backends: FSGSBASE instructions and the
//      arch_prctl(ARCH_SET_GS/ARCH_GET_GS) fallback.
//   3. Two concurrent threads interleaving %gs segment reads/writes against
//      independent guest TSD storage (FSGSBASE vs arch_prctl simultaneously).
//   4. Host %fs TLS isolation: __thread variables and errno across failing
//      host syscalls stay intact while guest %gs points at guest TSD.
//   5. Original %gs (and %fs) base restoration on leave/unbind and clean
//      rejection paths (unusable backend, invalid state/contract).

#include <cpuid.h>
#include <fcntl.h>
#include <sched.h>
#include <unistd.h>

#include <barrier>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>

#include "api/cpu.h"
#include "api/exec.h"

// ---- Interfaces implemented in ports/arch/x86_64/tsd/{features,gs}.cpp ----
namespace cider::arch::x86_64 {

cider::api::CpuCapability probe_host_capabilities() noexcept;
bool fsgsbase_instruction_usable() noexcept;
bool invariant_tsc_supported() noexcept;

}  // namespace cider::arch::x86_64

namespace cider::arch::x86_64::tsd {

enum class GsBackend : uint8_t {
  auto_select = 0,
  fsgsbase = 1,
  arch_prctl = 2,
};

struct GsSupport {
  bool fsgsbase_usable = false;
  bool arch_prctl_ok = false;
  GsBackend preferred = GsBackend::auto_select;
};

struct GsBinding {
  uint64_t saved_gs_base = 0;
  uint64_t guest_gs_base = 0;
  uint64_t saved_fs_base = 0;
  GsBackend backend = GsBackend::auto_select;
  bool active = false;
};

const char* backend_name(GsBackend backend) noexcept;
GsSupport probe_gs_support() noexcept;
bool read_gs_base(uint64_t& out, int* host_errno = nullptr,
                  GsBackend requested = GsBackend::auto_select) noexcept;
bool write_gs_base(uint64_t base, int* host_errno = nullptr,
                   GsBackend requested = GsBackend::auto_select) noexcept;
bool read_fs_base(uint64_t& out, int* host_errno = nullptr) noexcept;

cider::api::ExecStatus bind_guest_tsd(
    GsBinding& binding, uint64_t guest_tsd_base, cider::api::ExecError& error,
    GsBackend requested = GsBackend::auto_select) noexcept;
cider::api::ExecStatus unbind_guest_tsd(GsBinding& binding,
                                        cider::api::ExecError& error) noexcept;
cider::api::ExecStatus set_tsd(cider::api::GuestContext& context,
                               uint64_t tsd_base, cider::api::ExecError& error,
                               GsBackend requested = GsBackend::auto_select) noexcept;

}  // namespace cider::arch::x86_64::tsd

namespace {

using cider::api::ArchSlice;
using cider::api::CpuCapability;
using cider::api::ExecError;
using cider::api::ExecStatus;
using cider::api::GuestContext;
using cider::api::GuestStateFlags;
using cider::arch::x86_64::tsd::GsBackend;

constexpr uint64_t kStride = 0x9E3779B97F4A7C15ULL;

struct alignas(64) GuestTsd {
  uint64_t slot0 = 0;
  uint64_t slot8 = 0;
  uint64_t slot16 = 0;
  uint64_t guards[5] = {};
};

// Per-thread host TLS (glibc uses %fs, never %gs).
__thread uint64_t g_host_tls_magic = 0;
__thread uint64_t g_host_tls_magic2 = 0;
__thread char g_host_tls_str[64] = "host-fs-tls-unset";

uint64_t as_u64(const void* pointer) noexcept {
  return static_cast<uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

// Guest-side %gs segment accesses. These emit real `%gs:...` instructions and
// cannot be satisfied from host %fs TLS.
static inline uint64_t gs_read_0() noexcept {
  uint64_t value = 0;
  __asm__ __volatile__("movq %%gs:0, %0" : "=r"(value) :: "memory");
  return value;
}

static inline uint64_t gs_read_8() noexcept {
  uint64_t value = 0;
  __asm__ __volatile__("movq %%gs:8, %0" : "=r"(value) :: "memory");
  return value;
}

static inline uint64_t gs_read_16() noexcept {
  uint64_t value = 0;
  __asm__ __volatile__("movq %%gs:16, %0" : "=r"(value) :: "memory");
  return value;
}

static inline void gs_write_16(uint64_t value) noexcept {
  __asm__ __volatile__("movq %0, %%gs:16" : : "r"(value) : "memory");
}

struct WorkerConfig {
  uint32_t phase = 0;
  uint32_t worker_id = 0;
  GsBackend backend = GsBackend::auto_select;
};

struct WorkerResult {
  uint32_t worker_id = 0;
  GsBackend requested = GsBackend::auto_select;
  GsBackend resolved = GsBackend::auto_select;
  uint32_t rounds_done = 0;
  uint32_t failures = 0;
  uint64_t original_gs = 0;
  uint64_t restored_gs = 0;
  uint64_t original_fs = 0;
  uint64_t final_slot0 = 0;
  uint64_t final_slot8 = 0;
  uint64_t final_slot16 = 0;
  bool fsgsbase_usable = false;
  char first_failure[192] = {};

  void fail(const char* stage, uint64_t a = 0, uint64_t b = 0) noexcept {
    if (failures == 0) {
      std::snprintf(first_failure, sizeof(first_failure),
                    "%s (a=0x%016llx b=0x%016llx)", stage,
                    static_cast<unsigned long long>(a),
                    static_cast<unsigned long long>(b));
    }
    ++failures;
  }
};

void verify_gs_base_paths(uint64_t expected, bool fsgsbase_usable, const char* stage,
                          WorkerResult& res) noexcept {
  uint64_t value = 0;
  int err = 0;
  if (!cider::arch::x86_64::tsd::read_gs_base(
          value, &err, GsBackend::arch_prctl) ||
      value != expected) {
    res.fail(stage, value, expected);
    return;
  }
  if (!cider::arch::x86_64::tsd::read_gs_base(
          value, &err, GsBackend::auto_select) ||
      value != expected) {
    res.fail(stage, value, expected);
    return;
  }
  if (fsgsbase_usable) {
    if (!cider::arch::x86_64::tsd::read_gs_base(
            value, &err, GsBackend::fsgsbase) ||
        value != expected) {
      res.fail(stage, value, expected);
    }
  }
}

bool check_worker_tls(const char* stage, uint64_t expected_magic,
                      uint64_t expected_magic2, const char* expected_str,
                      WorkerResult& res) noexcept {
  if (g_host_tls_magic != expected_magic) {
    res.fail(stage, g_host_tls_magic, expected_magic);
    return false;
  }
  if (g_host_tls_magic2 != expected_magic2) {
    res.fail(stage, g_host_tls_magic2, expected_magic2);
    return false;
  }
  if (std::strcmp(g_host_tls_str, expected_str) != 0) {
    res.fail(stage, static_cast<uint64_t>(g_host_tls_str[0]),
             static_cast<uint64_t>(expected_str[0]));
    return false;
  }
  return true;
}

void check_worker_errno(const char* stage, WorkerResult& res) noexcept {
  errno = 424242;
  const int fd = ::open("/definitely/nonexistent/cider-a6-tsd", O_RDONLY);
  const int observed = errno;
  if (fd != -1) {
    ::close(fd);
    res.fail(stage, 1, 0);
    return;
  }
  if (observed != ENOENT) {
    res.fail(stage, static_cast<uint64_t>(observed),
             static_cast<uint64_t>(ENOENT));
    return;
  }
  errno = 0;
  if (::sched_yield() != 0 || ::getpid() <= 0 || errno != 0) {
    res.fail(stage, static_cast<uint64_t>(errno), 0);
  }
}

void run_worker(const WorkerConfig& cfg, std::barrier<>& sync, uint32_t rounds,
                WorkerResult& res) {
  namespace tsd_ns = cider::arch::x86_64::tsd;
  res.worker_id = cfg.worker_id;
  res.requested = cfg.backend;
  res.fsgsbase_usable = cider::arch::x86_64::fsgsbase_instruction_usable();

  const uint64_t seed =
      (static_cast<uint64_t>(cfg.phase) << 32) | static_cast<uint64_t>(cfg.worker_id);
  const uint64_t magic0 = 0xCAFEBABEDEADBEEFULL ^ (seed * kStride);
  const uint64_t magic8 = 0x0102030405060708ULL ^ (seed * 0xBF58476D1CE4E5B9ULL);
  const uint64_t guard_base = 0x600DC0DE00000000ULL ^ (seed << 20);

  const uint64_t expected_tls_magic = 0x1122334455667788ULL ^ (seed * kStride);
  const uint64_t expected_tls_magic2 = 0xAABBCCDDEEFF0011ULL + (seed * 3ULL);
  char expected_tls_str[64] = {};
  std::snprintf(expected_tls_str, sizeof(expected_tls_str),
                "host-fs-tls-seed-%u-%u", cfg.phase, cfg.worker_id);
  g_host_tls_magic = expected_tls_magic;
  g_host_tls_magic2 = expected_tls_magic2;
  std::snprintf(g_host_tls_str, sizeof(g_host_tls_str), "%s", expected_tls_str);

  int err = 0;
  uint64_t true_orig_gs = 0;
  uint64_t orig_gs = 0;
  uint64_t orig_fs = 0;
  if (!tsd_ns::read_gs_base(true_orig_gs, &err, GsBackend::arch_prctl)) {
    res.fail("baseline read_gs_base(arch_prctl)", static_cast<uint64_t>(err));
  }
  if (!tsd_ns::read_fs_base(orig_fs, &err)) {
    res.fail("baseline read_fs_base", static_cast<uint64_t>(err));
  }

  // Pre-install a nonzero per-thread host %gs sentinel so unbind restoration
  // is verified against a non-default base.
  GuestTsd sentinel{};
  sentinel.slot0 = 0x5E4714E100000000ULL ^ (seed * kStride);
  sentinel.slot8 = 0x5E4714E200000000ULL ^ (seed * 0xBF58476D1CE4E5B9ULL);
  sentinel.slot16 = 0x5E4714E300000000ULL ^ seed;
  const uint64_t sentinel_addr = as_u64(&sentinel);
  if (!tsd_ns::write_gs_base(sentinel_addr, &err, GsBackend::arch_prctl)) {
    res.fail("install host %%gs sentinel", static_cast<uint64_t>(err));
  }
  orig_gs = sentinel_addr;
  verify_gs_base_paths(sentinel_addr, res.fsgsbase_usable,
                       "host %%gs sentinel readback", res);
  if (gs_read_0() != sentinel.slot0 || gs_read_8() != sentinel.slot8 ||
      gs_read_16() != sentinel.slot16) {
    res.fail("host %%gs sentinel segment reads", gs_read_0(), sentinel.slot0);
  }
  res.original_gs = orig_gs;
  res.original_fs = orig_fs;

  GuestTsd tsd{};
  tsd.slot0 = magic0;
  tsd.slot8 = magic8;
  tsd.slot16 = 0x55AA55AA55AA55AAULL ^ seed;
  for (uint32_t i = 0; i < 5; ++i) {
    tsd.guards[i] = guard_base + i;
  }
  const uint64_t tsd_addr = as_u64(&tsd);

  // Negative check for the forced FSGSBASE backend when the CPU/kernel has it
  // disabled: must fail cleanly without changing %gs.
  if (cfg.backend == GsBackend::fsgsbase && !res.fsgsbase_usable) {
    tsd_ns::GsBinding rejected{};
    ExecError rejected_error{};
    const ExecStatus status =
        tsd_ns::bind_guest_tsd(rejected, tsd_addr, rejected_error, GsBackend::fsgsbase);
    const bool ok = status == ExecStatus::unsupported_arch &&
                    !rejected.active && rejected_error.status == ExecStatus::unsupported_arch &&
                    rejected_error.host_errno == ENOTSUP;
    if (!ok) {
      res.fail("forced FSGSBASE unavailable rejection",
               static_cast<uint64_t>(status),
               static_cast<uint64_t>(rejected_error.host_errno));
    }
    uint64_t gs_now = 0;
    if (!tsd_ns::read_gs_base(gs_now, nullptr, GsBackend::arch_prctl) || gs_now != orig_gs) {
      res.fail("gs unchanged after rejected bind", gs_now, orig_gs);
    }
    res.restored_gs = gs_now;
    tsd_ns::write_gs_base(true_orig_gs, nullptr, GsBackend::arch_prctl);
    uint64_t final_gs = 0;
    if (!tsd_ns::read_gs_base(final_gs, nullptr, GsBackend::arch_prctl) ||
        final_gs != true_orig_gs) {
      res.fail("restore thread baseline gs", final_gs, true_orig_gs);
    }
    return;
  }

  tsd_ns::GsBinding binding{};
  ExecError exec_error{};
  ExecStatus status = tsd_ns::bind_guest_tsd(binding, tsd_addr, exec_error, cfg.backend);
  bool bound = false;
  if (status != ExecStatus::ok) {
    res.fail("bind_guest_tsd", static_cast<uint64_t>(status),
             static_cast<uint64_t>(exec_error.host_errno));
  } else {
    bound = true;
    res.resolved = binding.backend;
    const bool fields_ok =
        binding.active && binding.saved_gs_base == orig_gs &&
        binding.guest_gs_base == tsd_addr && binding.saved_fs_base == orig_fs &&
        (binding.backend == GsBackend::fsgsbase ||
         binding.backend == GsBackend::arch_prctl) &&
        (cfg.backend == GsBackend::auto_select || binding.backend == cfg.backend);
    if (!fields_ok) {
      res.fail("binding state fields", binding.guest_gs_base, tsd_addr);
    }
  }

  if (bound) {
    verify_gs_base_paths(tsd_addr, res.fsgsbase_usable, "active gs base paths", res);
    if (gs_read_0() != magic0 || gs_read_8() != magic8 ||
        gs_read_16() != tsd.slot16) {
      res.fail("initial %%gs reads", gs_read_0(), magic0);
    }
    uint64_t fs_now = 0;
    if (!tsd_ns::read_fs_base(fs_now, &err) || fs_now != orig_fs) {
      res.fail("host fs base after bind", fs_now, orig_fs);
    }
    check_worker_tls("host TLS after bind", expected_tls_magic, expected_tls_magic2,
                     expected_tls_str, res);
    check_worker_errno("errno isolation after bind", res);
  }

  for (uint32_t round = 0; round < rounds; ++round) {
    sync.arrive_and_wait();
    if (bound) {
      const uint64_t value =
          0x1000000000000000ULL ^ (seed << 24) ^ (static_cast<uint64_t>(round) * kStride);
      gs_write_16(value);
      const uint64_t read0 = gs_read_0();
      const uint64_t read8 = gs_read_8();
      const uint64_t read16 = gs_read_16();
      if (read0 != magic0 || read8 != magic8 || read16 != value ||
          tsd.slot16 != value) {
        res.fail("interleaved %%gs write/read", read16, value);
      }
      // Host-side direct write must be immediately visible through %gs.
      tsd.slot16 = value ^ 0xAAAAAAAAAAAAAAAAULL;
      if (gs_read_16() != tsd.slot16) {
        res.fail("direct host write via %%gs", gs_read_16(), tsd.slot16);
      }
      if ((round % 128u) == 0u && ::sched_yield() != 0) {
        res.fail("sched_yield under guest %%gs", static_cast<uint64_t>(errno), 0);
      }
      if ((round % 256u) == 0u) {
        uint64_t fs_during = 0;
        if (!tsd_ns::read_fs_base(fs_during, &err) || fs_during != orig_fs) {
          res.fail("host fs base in loop", fs_during, orig_fs);
        }
        verify_gs_base_paths(tsd_addr, res.fsgsbase_usable,
                             "gs base paths in loop", res);
        check_worker_tls("host TLS in loop", expected_tls_magic,
                         expected_tls_magic2, expected_tls_str, res);
        for (uint32_t i = 0; i < 5; ++i) {
          if (tsd.guards[i] != guard_base + i) {
            res.fail("guest TSD guard slot", i, tsd.guards[i]);
          }
        }
      }
      if ((round % 1024u) == 0u) {
        check_worker_errno("errno isolation in loop", res);
      }
      res.rounds_done = round + 1;
    }
    sync.arrive_and_wait();
    if (bound) {
      const uint64_t read0 = gs_read_0();
      const uint64_t read8 = gs_read_8();
      const uint64_t read16 = gs_read_16();
      if (read0 != magic0 || read8 != magic8 || read16 != tsd.slot16) {
        res.fail("post-barrier %%gs values", read16, tsd.slot16);
      }
    }
  }

  if (!bound) {
    tsd_ns::write_gs_base(true_orig_gs, nullptr, GsBackend::arch_prctl);
    return;
  }

  // Exercise the ExecBackend-compatible set_tsd() on a second TSD block.
  {
    GuestTsd tsd2{};
    tsd2.slot0 = magic0 ^ 0x2222222222222222ULL;
    tsd2.slot8 = magic8 ^ 0x3333333333333333ULL;
    tsd2.slot16 = 0x6666666666666666ULL ^ seed;
    const uint64_t tsd2_addr = as_u64(&tsd2);

    GuestContext context{};
    context.contract_version = cider::api::kExecContractVersion;
    context.arch_slice = ArchSlice::x86_64;
    context.tsd_base = 0;
    ExecError error{};
    status = tsd_ns::set_tsd(context, tsd2_addr, error, binding.backend);
    if (status != ExecStatus::ok || context.tsd_base != tsd2_addr ||
        !cider::api::has_state_flag(context.state_flags, GuestStateFlags::tsd_valid)) {
      res.fail("set_tsd secondary TSD", static_cast<uint64_t>(status), context.tsd_base);
    }
    verify_gs_base_paths(tsd2_addr, res.fsgsbase_usable, "set_tsd gs base", res);
    if (gs_read_0() != tsd2.slot0 || gs_read_8() != tsd2.slot8 ||
        gs_read_16() != tsd2.slot16) {
      res.fail("set_tsd %%gs reads", gs_read_0(), tsd2.slot0);
    }
    gs_write_16(0x7777777777777777ULL ^ seed);
    if (tsd2.slot16 != (0x7777777777777777ULL ^ seed)) {
      res.fail("set_tsd %%gs write", tsd2.slot16, 0x7777777777777777ULL ^ seed);
    }
    check_worker_tls("host TLS during set_tsd", expected_tls_magic,
                     expected_tls_magic2, expected_tls_str, res);

    // Point guest TSD back at the primary block.
    status = tsd_ns::set_tsd(context, tsd_addr, error, binding.backend);
    if (status != ExecStatus::ok || context.tsd_base != tsd_addr ||
        gs_read_0() != magic0 || gs_read_16() != tsd.slot16) {
      res.fail("set_tsd back to primary", static_cast<uint64_t>(status), context.tsd_base);
    }

    // Wrong contract version must be rejected before touching %gs.
    GuestContext bad{};
    bad.contract_version = 0xFFFFFFFFu;
    bad.tsd_base = 0x12345678ULL;
    status = tsd_ns::set_tsd(bad, tsd2_addr, error, binding.backend);
    if (status != ExecStatus::invalid_argument || bad.tsd_base != 0x12345678ULL ||
        gs_read_0() != magic0) {
      res.fail("set_tsd invalid contract", static_cast<uint64_t>(status), bad.tsd_base);
    }
  }

  // Double bind must be rejected without disturbing the active binding.
  {
    ExecError dup_error{};
    const ExecStatus dup =
        tsd_ns::bind_guest_tsd(binding, tsd_addr, dup_error, binding.backend);
    if (dup != ExecStatus::invalid_state || !binding.active ||
        dup_error.status != ExecStatus::invalid_state) {
      res.fail("double bind rejection", static_cast<uint64_t>(dup), 0);
    }
    if (gs_read_0() != magic0 || gs_read_16() != tsd.slot16) {
      res.fail("gs after duplicate bind", gs_read_0(), magic0);
    }
  }

  // Leave guest scope and require exact original %gs and %fs restoration.
  status = tsd_ns::unbind_guest_tsd(binding, exec_error);
  if (status != ExecStatus::ok || binding.active) {
    res.fail("unbind_guest_tsd", static_cast<uint64_t>(status),
             static_cast<uint64_t>(exec_error.host_errno));
  }
  uint64_t restored_gs = 0;
  if (!tsd_ns::read_gs_base(restored_gs, nullptr, GsBackend::arch_prctl)) {
    res.fail("read_gs_base after unbind");
  }
  res.restored_gs = restored_gs;
  if (restored_gs != orig_gs) {
    res.fail("restored gs != original gs", restored_gs, orig_gs);
  }
  verify_gs_base_paths(orig_gs, res.fsgsbase_usable, "restored gs base paths", res);
  if (gs_read_0() != sentinel.slot0 || gs_read_8() != sentinel.slot8 ||
      gs_read_16() != sentinel.slot16) {
    res.fail("restored host %%gs sentinel segment reads", gs_read_0(), sentinel.slot0);
  }
  uint64_t fs_final = 0;
  if (!tsd_ns::read_fs_base(fs_final, &err) || fs_final != orig_fs) {
    res.fail("host fs base after unbind", fs_final, orig_fs);
  }
  check_worker_tls("host TLS after unbind", expected_tls_magic, expected_tls_magic2,
                   expected_tls_str, res);
  check_worker_errno("errno isolation after unbind", res);

  // Sequential switch to the other backend in the same thread.
  GsBackend alternate = (binding.backend == GsBackend::fsgsbase)
                            ? GsBackend::arch_prctl
                            : (res.fsgsbase_usable ? GsBackend::fsgsbase
                                                   : GsBackend::arch_prctl);
  tsd_ns::GsBinding alt_binding{};
  status = tsd_ns::bind_guest_tsd(alt_binding, tsd_addr, exec_error, alternate);
  if (status != ExecStatus::ok || alt_binding.backend != alternate) {
    res.fail("sequential alternate bind", static_cast<uint64_t>(status),
             static_cast<uint64_t>(alternate));
  } else {
    verify_gs_base_paths(tsd_addr, res.fsgsbase_usable, "alternate backend gs base", res);
    if (gs_read_0() != magic0 || gs_read_8() != magic8 ||
        gs_read_16() != tsd.slot16) {
      res.fail("alternate backend gs reads", gs_read_0(), magic0);
    }
    check_worker_tls("host TLS under alternate backend", expected_tls_magic,
                     expected_tls_magic2, expected_tls_str, res);
    status = tsd_ns::unbind_guest_tsd(alt_binding, exec_error);
    if (status != ExecStatus::ok || alt_binding.active) {
      res.fail("alternate unbind", static_cast<uint64_t>(status), 0);
    }
    uint64_t alt_restored = 0;
    if (!tsd_ns::read_gs_base(alt_restored, nullptr, GsBackend::arch_prctl) ||
        alt_restored != orig_gs) {
      res.fail("alternate restored gs", alt_restored, orig_gs);
    } else if (gs_read_0() != sentinel.slot0) {
      res.fail("alternate restored gs sentinel read", gs_read_0(), sentinel.slot0);
    }
  }
  res.final_slot0 = tsd.slot0;
  res.final_slot8 = tsd.slot8;
  res.final_slot16 = tsd.slot16;

  // Return the thread to its true host baseline before exit.
  if (!tsd_ns::write_gs_base(true_orig_gs, &err, GsBackend::arch_prctl)) {
    res.fail("restore thread baseline gs write", static_cast<uint64_t>(err), 0);
  }
  uint64_t exit_gs = 0;
  if (!tsd_ns::read_gs_base(exit_gs, nullptr, GsBackend::arch_prctl) ||
      exit_gs != true_orig_gs) {
    res.fail("thread exit baseline gs", exit_gs, true_orig_gs);
  }
}

void print_capabilities(const char* label, CpuCapability capabilities) {
  struct Entry {
    CpuCapability bit;
    const char* name;
  };
  const Entry table[] = {
      {CpuCapability::sse2, "sse2"},
      {CpuCapability::sse3, "sse3"},
      {CpuCapability::ssse3, "ssse3"},
      {CpuCapability::sse4_1, "sse4_1"},
      {CpuCapability::sse4_2, "sse4_2"},
      {CpuCapability::avx, "avx"},
      {CpuCapability::avx2, "avx2"},
      {CpuCapability::aes, "aes"},
      {CpuCapability::pclmul, "pclmul"},
      {CpuCapability::fma, "fma"},
      {CpuCapability::fsgsbase, "fsgsbase"},
      {CpuCapability::rdtscp, "rdtscp"},
      {CpuCapability::invariant_tsc, "invariant_tsc"},
      {CpuCapability::la57, "la57"},
      {CpuCapability::xsave, "xsave"},
      {CpuCapability::osxsave, "osxsave"},
      {CpuCapability::avx512f, "avx512f"},
  };
  std::printf("%s (0x%016llx):", label,
              static_cast<unsigned long long>(cider::api::capability_bits(capabilities)));
  for (const Entry& entry : table) {
    if (cider::api::has_capability(capabilities, entry.bit)) {
      std::printf(" %s", entry.name);
    }
  }
  std::printf("\n");
}

void check_main_tls(const char* label, int& failures, uint64_t expected_magic,
                    uint64_t expected_magic2, const char* expected_str) {
  const bool ok = g_host_tls_magic == expected_magic &&
                  g_host_tls_magic2 == expected_magic2 &&
                  std::strcmp(g_host_tls_str, expected_str) == 0;
  std::printf("%s %s\n", ok ? "PASS:" : "FAIL:", label);
  if (!ok) {
    ++failures;
  }
}

void check_main_errno(const char* label, int& failures) {
  errno = 424242;
  const int fd = ::open("/definitely/nonexistent/cider-a6-tsd-main", O_RDONLY);
  const int observed = errno;
  bool ok = (fd == -1) && (observed == ENOENT);
  if (fd != -1) {
    ::close(fd);
  }
  errno = 0;
  if (::sched_yield() != 0 || ::getpid() <= 0 || errno != 0) {
    ok = false;
  }
  std::printf("%s %s\n", ok ? "PASS:" : "FAIL:", label);
  if (!ok) {
    ++failures;
  }
}

}  // namespace

int main() {
  std::setvbuf(stdout, nullptr, _IOLBF, 0);
  std::printf("=== Cider A6: x86_64 CPU features + %%gs TSD dual-path verification ===\n");
  int failures = 0;
  auto check = [&](bool condition, const char* label) {
    std::printf("%s %s\n", condition ? "PASS:" : "FAIL:", label);
    if (!condition) {
      ++failures;
    }
  };

  // ---------------- 1. CPUID feature probe cross-check ----------------
  const CpuCapability capabilities =
      cider::arch::x86_64::probe_host_capabilities();
  print_capabilities("Effective host capabilities", capabilities);

  unsigned int eax = 0;
  unsigned int ebx = 0;
  unsigned int ecx = 0;
  unsigned int edx = 0;
  const bool cpuid_ok_1 = __get_cpuid_count(1, 0, &eax, &ebx, &ecx, &edx) != 0;
  const bool cpuid_sse2 = cpuid_ok_1 && (edx & (1u << 26)) != 0;

  eax = ebx = ecx = edx = 0;
  const bool cpuid_ok_7 = __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) != 0;
  // CPUID.(EAX=07H,ECX=0):EBX.FSGSBASE[bit 0].
  const bool cpuid_fsgsbase = cpuid_ok_7 && (ebx & (1u << 0)) != 0;

  eax = ebx = ecx = edx = 0;
  const bool cpuid_ok_ext1 =
      __get_cpuid_count(0x80000001u, 0, &eax, &ebx, &ecx, &edx) != 0;
  const bool cpuid_rdtscp = cpuid_ok_ext1 && (edx & (1u << 27)) != 0;

  eax = ebx = ecx = edx = 0;
  const bool cpuid_ok_ext7 =
      __get_cpuid_count(0x80000007u, 0, &eax, &ebx, &ecx, &edx) != 0;
  const bool cpuid_invariant_tsc = cpuid_ok_ext7 && (edx & (1u << 8)) != 0;

  const bool fsgsbase_usable =
      cider::arch::x86_64::fsgsbase_instruction_usable();
  std::printf(
      "Independent CPUID: fsgsbase=%d sse2=%d rdtscp=%d invariant_tsc=%d; "
      "runtime rdgsbase usable=%d\n",
      cpuid_fsgsbase ? 1 : 0, cpuid_sse2 ? 1 : 0, cpuid_rdtscp ? 1 : 0,
      cpuid_invariant_tsc ? 1 : 0, fsgsbase_usable ? 1 : 0);

  check(cpuid_sse2 && cider::api::has_capability(capabilities, CpuCapability::sse2),
        "x86_64 baseline SSE2 reported by CPUID and probe");
  check(cider::api::has_capability(capabilities, CpuCapability::fsgsbase) ==
            (cpuid_fsgsbase && fsgsbase_usable),
        "effective fsgsbase capability == CPUID bit && live rdgsbase probe");
  check(!fsgsbase_usable || cpuid_fsgsbase,
        "runtime FSGSBASE usability implies CPUID FSGSBASE bit");
  check(cider::api::has_capability(capabilities, CpuCapability::invariant_tsc) ==
            cpuid_invariant_tsc,
        "invariant_tsc capability matches CPUID.80000007:EDX[8]");
  check(cider::arch::x86_64::invariant_tsc_supported() == cpuid_invariant_tsc,
        "invariant_tsc_supported() matches CPUID");
  check(cider::api::has_capability(capabilities, CpuCapability::rdtscp) ==
            cpuid_rdtscp,
        "rdtscp capability matches CPUID.80000001:EDX[27]");

  // ---------------- 2. GS backend probing ----------------
  const cider::arch::x86_64::tsd::GsSupport support =
      cider::arch::x86_64::tsd::probe_gs_support();
  std::printf(
      "GS support: fsgsbase_usable=%d arch_prctl_ok=%d preferred=%s\n",
      support.fsgsbase_usable ? 1 : 0, support.arch_prctl_ok ? 1 : 0,
      cider::arch::x86_64::tsd::backend_name(support.preferred));
  check(support.fsgsbase_usable == fsgsbase_usable,
        "probe_gs_support() agrees with runtime FSGSBASE probe");
  check(support.arch_prctl_ok, "arch_prctl(ARCH_GET_GS) supported by host kernel");
  check(support.preferred ==
            (fsgsbase_usable ? GsBackend::fsgsbase : GsBackend::arch_prctl),
        "preferred backend selection matches runtime capabilities");
  if (!fsgsbase_usable) {
    std::printf("NOTE: FSGSBASE instructions unavailable; fallback coverage only\n");
  }
  if (!support.arch_prctl_ok) {
    std::printf("FATAL: arch_prctl GS backend unavailable; cannot run TSD tests\n");
    return 1;
  }

  // ---------------- 3. Main thread setup / baseline ----------------
  const uint64_t main_seed = 0x00A6A6A6ULL;
  const uint64_t main_magic0 = 0xCAFEBABEDEADBEEFULL ^ (main_seed * kStride);
  const uint64_t main_magic8 =
      0x0102030405060708ULL ^ (main_seed * 0xBF58476D1CE4E5B9ULL);
  const uint64_t main_tls_magic = 0x1122334455667788ULL ^ (main_seed * kStride);
  const uint64_t main_tls_magic2 = 0xAABBCCDDEEFF0011ULL + (main_seed * 3ULL);
  char main_tls_str[64] = {};
  std::snprintf(main_tls_str, sizeof(main_tls_str), "host-fs-tls-main-%llu",
                static_cast<unsigned long long>(main_seed));
  g_host_tls_magic = main_tls_magic;
  g_host_tls_magic2 = main_tls_magic2;
  std::snprintf(g_host_tls_str, sizeof(g_host_tls_str), "%s", main_tls_str);

  uint64_t main_orig_gs = 0;
  uint64_t main_orig_fs = 0;
  int err = 0;
  const bool main_gs_ok = cider::arch::x86_64::tsd::read_gs_base(
      main_orig_gs, &err, GsBackend::arch_prctl);
  const bool main_fs_ok = cider::arch::x86_64::tsd::read_fs_base(main_orig_fs, &err);
  std::printf("Main baseline: gs_base=0x%016llx fs_base=0x%016llx\n",
              static_cast<unsigned long long>(main_orig_gs),
              static_cast<unsigned long long>(main_orig_fs));
  check(main_gs_ok, "main baseline ARCH_GET_GS succeeds");
  check(main_fs_ok, "main baseline FS base read succeeds");
  {
    uint64_t gs_auto = 0;
    const bool ok =
        cider::arch::x86_64::tsd::read_gs_base(gs_auto, &err, GsBackend::auto_select) &&
        gs_auto == main_orig_gs;
    check(ok, "auto read_gs_base agrees with ARCH_GET_GS baseline");
    if (fsgsbase_usable) {
      uint64_t gs_fs = 0;
      const bool ok_fs =
          cider::arch::x86_64::tsd::read_gs_base(gs_fs, &err, GsBackend::fsgsbase) &&
          gs_fs == main_orig_gs;
      check(ok_fs, "FSGSBASE read_gs_base agrees with ARCH_GET_GS baseline");
    }
  }

  GuestTsd main_tsd{};
  main_tsd.slot0 = main_magic0;
  main_tsd.slot8 = main_magic8;
  main_tsd.slot16 = 0x1111222233334444ULL;
  const uint64_t main_tsd_addr = as_u64(&main_tsd);

  // ---------------- 4. Negative / state-validation paths ----------------
  {
    cider::arch::x86_64::tsd::GsBinding inactive{};
    ExecError error{};
    const ExecStatus status =
        cider::arch::x86_64::tsd::unbind_guest_tsd(inactive, error);
    uint64_t gs_now = 0;
    cider::arch::x86_64::tsd::read_gs_base(gs_now, nullptr, GsBackend::arch_prctl);
    check(status == ExecStatus::invalid_state &&
              error.status == ExecStatus::invalid_state &&
              error.contract_version == cider::api::kExecContractVersion &&
              !inactive.active && gs_now == main_orig_gs,
          "unbind on inactive binding rejected with invalid_state");
  }
  {
    GuestContext bad{};
    bad.contract_version = 12345;
    bad.tsd_base = 0x12345678ULL;
    ExecError error{};
    uint64_t before = 0;
    uint64_t after = 0;
    cider::arch::x86_64::tsd::read_gs_base(before, nullptr, GsBackend::arch_prctl);
    const ExecStatus status = cider::arch::x86_64::tsd::set_tsd(
        bad, main_tsd_addr, error, GsBackend::arch_prctl);
    cider::arch::x86_64::tsd::read_gs_base(after, nullptr, GsBackend::arch_prctl);
    check(status == ExecStatus::invalid_argument &&
              error.status == ExecStatus::invalid_argument &&
              bad.tsd_base == 0x12345678ULL && before == after &&
              before == main_orig_gs,
          "set_tsd invalid contract_version rejected without touching %gs");
  }
  if (!fsgsbase_usable) {
    cider::arch::x86_64::tsd::GsBinding rejected{};
    ExecError error{};
    const ExecStatus status = cider::arch::x86_64::tsd::bind_guest_tsd(
        rejected, main_tsd_addr, error, GsBackend::fsgsbase);
    uint64_t gs_now = 0;
    cider::arch::x86_64::tsd::read_gs_base(gs_now, nullptr, GsBackend::arch_prctl);
    check(status == ExecStatus::unsupported_arch && !rejected.active &&
              error.host_errno == ENOTSUP && gs_now == main_orig_gs,
          "forced FSGSBASE cleanly rejected with unsupported_arch when unusable");
  } else {
    std::printf(
        "SKIP: forced-FSGSBASE-unavailable negative path (FSGSBASE usable on host)\n");
  }

  // ---------------- 5. Main thread explicit backend cycles ----------------
  auto run_main_cycle = [&](GsBackend backend, const char* label) {
    if (backend == GsBackend::fsgsbase && !fsgsbase_usable) {
      std::printf("SKIP: %s (FSGSBASE unusable)\n", label);
      return;
    }
    main_tsd.slot0 = main_magic0;
    main_tsd.slot8 = main_magic8;
    main_tsd.slot16 = 0x2222333344445555ULL;
    cider::arch::x86_64::tsd::GsBinding binding{};
    ExecError error{};
    ExecStatus status = cider::arch::x86_64::tsd::bind_guest_tsd(
        binding, main_tsd_addr, error, backend);
    bool ok = status == ExecStatus::ok && binding.active &&
              (backend == GsBackend::auto_select || binding.backend == backend) &&
              binding.saved_gs_base == main_orig_gs &&
              binding.saved_fs_base == main_orig_fs;

    // Double bind while active must be rejected and leave %gs intact.
    if (ok) {
      ExecError dup_error{};
      const ExecStatus dup = cider::arch::x86_64::tsd::bind_guest_tsd(
          binding, main_tsd_addr, dup_error, backend);
      if (dup != ExecStatus::invalid_state || !binding.active ||
          dup_error.status != ExecStatus::invalid_state ||
          gs_read_0() != main_magic0 || gs_read_8() != main_magic8 ||
          gs_read_16() != main_tsd.slot16) {
        ok = false;
      }
    }
    if (ok) {
      const uint64_t written = 0x99990000AAAA0000ULL ^ static_cast<uint64_t>(backend);
      gs_write_16(written);
      ok = gs_read_0() == main_magic0 && gs_read_8() == main_magic8 &&
           gs_read_16() == written && main_tsd.slot16 == written;
      main_tsd.slot16 = written ^ 0xFFFFFFFF00000000ULL;
      ok = ok && gs_read_16() == main_tsd.slot16;
    }
    if (ok) {
      uint64_t gs_now = 0;
      ok = cider::arch::x86_64::tsd::read_gs_base(gs_now, nullptr, GsBackend::arch_prctl) &&
           gs_now == main_tsd_addr;
      if (ok && fsgsbase_usable) {
        ok = cider::arch::x86_64::tsd::read_gs_base(
                 gs_now, nullptr, GsBackend::fsgsbase) &&
             gs_now == main_tsd_addr;
      }
    }
    if (ok) {
      uint64_t fs_now = 0;
      ok = cider::arch::x86_64::tsd::read_fs_base(fs_now, nullptr) &&
           fs_now == main_orig_fs;
    }
    if (ok) {
      errno = 424242;
      const int fd = ::open("/definitely/nonexistent/cider-a6-tsd-cycle", O_RDONLY);
      const int observed = errno;
      if (fd != -1) {
        ::close(fd);
      }
      ok = fd == -1 && observed == ENOENT && gs_read_16() == main_tsd.slot16;
    }
    if (ok) {
      ok = g_host_tls_magic == main_tls_magic &&
           g_host_tls_magic2 == main_tls_magic2 &&
           std::strcmp(g_host_tls_str, main_tls_str) == 0;
    }
    std::printf("%s %s (bind + double-bind + %%gs I/O + %s)\n",
                ok ? "PASS:" : "FAIL:", label,
                cider::arch::x86_64::tsd::backend_name(backend));
    if (!ok) {
      ++failures;
    }

    if (status == ExecStatus::ok) {
      status = cider::arch::x86_64::tsd::unbind_guest_tsd(binding, error);
    }
    const bool unbound = status == ExecStatus::ok && !binding.active;
    uint64_t gs_after = 0;
    uint64_t fs_after = 0;
    cider::arch::x86_64::tsd::read_gs_base(gs_after, nullptr, GsBackend::arch_prctl);
    cider::arch::x86_64::tsd::read_fs_base(fs_after, nullptr);
    const bool restored = unbound && gs_after == main_orig_gs &&
                          fs_after == main_orig_fs;
    std::printf("%s %s (unbind restores %%gs and %%fs)\n",
                restored ? "PASS:" : "FAIL:", label);
    if (!restored) {
      ++failures;
    }
    check_main_tls(label, failures, main_tls_magic, main_tls_magic2, main_tls_str);
  };

  run_main_cycle(GsBackend::fsgsbase, "main explicit FSGSBASE cycle");
  run_main_cycle(GsBackend::arch_prctl, "main explicit arch_prctl cycle");
  run_main_cycle(GsBackend::auto_select, "main auto-select cycle");
  check_main_errno("main host errno isolation across cycles", failures);

  // Nonzero original %gs base restoration across both backends on main thread.
  {
    GuestTsd sentinel{};
    sentinel.slot0 = 0x0F0F0F0FDEADBEEFULL;
    sentinel.slot8 = 0x0F0F0F0F01020304ULL;
    sentinel.slot16 = 0x0F0F0F0F55556666ULL;
    const uint64_t sentinel_addr = as_u64(&sentinel);
    int serr = 0;
    bool ok = cider::arch::x86_64::tsd::write_gs_base(
        sentinel_addr, &serr, GsBackend::arch_prctl);
    uint64_t gs_now = 0;
    ok = ok && cider::arch::x86_64::tsd::read_gs_base(
                   gs_now, &serr, GsBackend::arch_prctl) &&
               gs_now == sentinel_addr;
    ok = ok && gs_read_0() == sentinel.slot0 &&
         gs_read_8() == sentinel.slot8 && gs_read_16() == sentinel.slot16;

    const GsBackend backends[2] = {GsBackend::arch_prctl, GsBackend::fsgsbase};
    for (GsBackend be : backends) {
      if (be == GsBackend::fsgsbase && !fsgsbase_usable) {
        continue;
      }
      main_tsd.slot0 = main_magic0;
      main_tsd.slot8 = main_magic8;
      main_tsd.slot16 = 0x3333444455556666ULL;
      cider::arch::x86_64::tsd::GsBinding binding{};
      ExecError error{};
      ExecStatus status = cider::arch::x86_64::tsd::bind_guest_tsd(
          binding, main_tsd_addr, error, be);
      ok = ok && status == ExecStatus::ok && binding.active &&
           binding.saved_gs_base == sentinel_addr;
      if (status == ExecStatus::ok) {
        ok = ok && gs_read_0() == main_magic0 &&
             gs_read_8() == main_magic8;
        status = cider::arch::x86_64::tsd::unbind_guest_tsd(binding, error);
        uint64_t restored = 0;
        const bool read_ok = cider::arch::x86_64::tsd::read_gs_base(
            restored, &serr, GsBackend::arch_prctl);
        ok = ok && status == ExecStatus::ok && !binding.active && read_ok &&
             restored == sentinel_addr;
        if (read_ok && restored == sentinel_addr) {
          ok = ok && gs_read_0() == sentinel.slot0 &&
               gs_read_8() == sentinel.slot8 &&
               gs_read_16() == sentinel.slot16;
        } else {
          ok = false;
        }
      }
    }
    ok = ok && cider::arch::x86_64::tsd::write_gs_base(
                   main_orig_gs, &serr, GsBackend::arch_prctl);
    gs_now = 0;
    ok = ok && cider::arch::x86_64::tsd::read_gs_base(
                   gs_now, nullptr, GsBackend::arch_prctl) &&
               gs_now == main_orig_gs;
    check(ok, "nonzero host %gs sentinel restored after bind/unbind on both backends");
    check_main_tls("main TLS after nonzero %gs sentinel test", failures,
                   main_tls_magic, main_tls_magic2, main_tls_str);
  }

  // Main-thread set_tsd sanity with auto backend.
  {
    main_tsd.slot0 = main_magic0;
    main_tsd.slot8 = main_magic8;
    main_tsd.slot16 = 0x777788889999AAAAULL;
    cider::arch::x86_64::tsd::GsBinding binding{};
    ExecError error{};
    ExecStatus status = cider::arch::x86_64::tsd::bind_guest_tsd(
        binding, main_tsd_addr, error, GsBackend::auto_select);
    std::printf("Main auto-selected backend: %s\n",
                cider::arch::x86_64::tsd::backend_name(binding.backend));
    bool ok = status == ExecStatus::ok && binding.active;
    if (ok) {
      GuestContext context{};
      context.contract_version = cider::api::kExecContractVersion;
      context.arch_slice = ArchSlice::x86_64;
      status = cider::arch::x86_64::tsd::set_tsd(
          context, main_tsd_addr, error, GsBackend::auto_select);
      ok = status == ExecStatus::ok && context.tsd_base == main_tsd_addr &&
           cider::api::has_state_flag(context.state_flags,
                                      GuestStateFlags::tsd_valid);
    }
    if (ok) {
      gs_write_16(0xABCDABCD12341234ULL);
      ok = main_tsd.slot16 == 0xABCDABCD12341234ULL &&
           gs_read_0() == main_magic0 && gs_read_8() == main_magic8;
    }
    if (ok) {
      status = cider::arch::x86_64::tsd::unbind_guest_tsd(binding, error);
      ok = status == ExecStatus::ok && !binding.active;
    }
    uint64_t gs_after = 0;
    uint64_t fs_after = 0;
    cider::arch::x86_64::tsd::read_gs_base(gs_after, nullptr, GsBackend::arch_prctl);
    cider::arch::x86_64::tsd::read_fs_base(fs_after, nullptr);
    ok = ok && gs_after == main_orig_gs && fs_after == main_orig_fs;
    check(ok, "main set_tsd auto backend cycle restores original %gs/%fs");
    check_main_tls("main TLS after set_tsd cycle", failures, main_tls_magic,
                   main_tls_magic2, main_tls_str);
  }

  // ---------------- 6. Concurrent dual-thread interleaving phases ----------------
  struct PhasePlan {
    GsBackend worker0;
    GsBackend worker1;
    const char* label;
  };
  PhasePlan plans[3] = {};
  size_t plan_count = 0;
  if (fsgsbase_usable) {
    plans[plan_count++] = {GsBackend::fsgsbase, GsBackend::arch_prctl,
                           "phase 1: T0=FSGSBASE, T1=arch_prctl"};
    plans[plan_count++] = {GsBackend::arch_prctl, GsBackend::fsgsbase,
                           "phase 2: T0=arch_prctl, T1=FSGSBASE"};
    plans[plan_count++] = {GsBackend::auto_select, GsBackend::auto_select,
                           "phase 3: T0=auto, T1=auto"};
  } else {
    plans[plan_count++] = {GsBackend::arch_prctl, GsBackend::arch_prctl,
                           "phase 1: T0=arch_prctl, T1=arch_prctl"};
    plans[plan_count++] = {GsBackend::auto_select, GsBackend::auto_select,
                           "phase 2: T0=auto, T1=auto"};
  }

  constexpr uint32_t kRoundsPerPhase = 10000;
  uint64_t total_interleaved_rounds = 0;

  for (size_t phase = 0; phase < plan_count; ++phase) {
    const PhasePlan& plan = plans[phase];
    std::printf("\n--- %s (2 threads x %u interleaved rounds) ---\n", plan.label,
                kRoundsPerPhase);

    std::barrier<> sync(2);
    WorkerResult results[2];
    const WorkerConfig c0{static_cast<uint32_t>(phase), 0, plan.worker0};
    const WorkerConfig c1{static_cast<uint32_t>(phase), 1, plan.worker1};

    std::thread worker0([&] {
      run_worker(c0, sync, kRoundsPerPhase, results[0]);
    });
    std::thread worker1([&] {
      run_worker(c1, sync, kRoundsPerPhase, results[1]);
    });
    worker0.join();
    worker1.join();

    for (const WorkerResult& result : results) {
      const bool resolved_ok =
          result.requested == GsBackend::auto_select
              ? (result.resolved == GsBackend::fsgsbase ||
                 result.resolved == GsBackend::arch_prctl)
              : result.requested == result.resolved;
      const bool worker_ok =
          result.failures == 0 && result.rounds_done == kRoundsPerPhase &&
          result.restored_gs == result.original_gs && resolved_ok;
      std::printf(
          "T%u requested=%s resolved=%s rounds=%u failures=%u "
          "gs_orig=0x%016llx gs_restored=0x%016llx final_tsd={0x%016llx,0x%016llx,0x%016llx}\n",
          result.worker_id,
          cider::arch::x86_64::tsd::backend_name(result.requested),
          cider::arch::x86_64::tsd::backend_name(result.resolved),
          result.rounds_done, result.failures,
          static_cast<unsigned long long>(result.original_gs),
          static_cast<unsigned long long>(result.restored_gs),
          static_cast<unsigned long long>(result.final_slot0),
          static_cast<unsigned long long>(result.final_slot8),
          static_cast<unsigned long long>(result.final_slot16));
      if (result.failures != 0) {
        std::printf("  first failure: %s\n", result.first_failure);
      }
      const char* worker_label = worker_ok ? "PASS:" : "FAIL:";
      std::printf("%s phase %zu worker %u completed with restored %%gs and zero errors\n",
                  worker_label, phase, result.worker_id);
      if (!worker_ok) {
        ++failures;
      }
      total_interleaved_rounds += result.rounds_done;
    }

    const bool unique_tsds =
        results[0].final_slot0 != results[1].final_slot0 &&
        results[0].final_slot8 != results[1].final_slot8 &&
        results[0].final_slot16 != results[1].final_slot16;
    std::printf("%s phase %zu workers used distinct guest TSD storage\n",
                unique_tsds ? "PASS:" : "FAIL:", phase);
    if (!unique_tsds) {
      ++failures;
    }

    uint64_t main_gs_after = 0;
    uint64_t main_fs_after = 0;
    cider::arch::x86_64::tsd::read_gs_base(main_gs_after, nullptr,
                                           GsBackend::arch_prctl);
    cider::arch::x86_64::tsd::read_fs_base(main_fs_after, nullptr);
    const bool main_unaffected = main_gs_after == main_orig_gs &&
                                 main_fs_after == main_orig_fs;
    std::printf("%s phase %zu left main thread %%gs/%%fs untouched\n",
                main_unaffected ? "PASS:" : "FAIL:", phase);
    if (!main_unaffected) {
      ++failures;
    }
    check_main_tls("main TLS after concurrent phase", failures, main_tls_magic,
                   main_tls_magic2, main_tls_str);
  }

  // ---------------- 7. Summary ----------------
  std::printf("\nInterleaved guest TSD rounds completed (both threads): %llu\n",
              static_cast<unsigned long long>(total_interleaved_rounds));
  std::printf("A6 TSD/CPU verification: %s (%d failure%s)\n",
              failures == 0 ? "ALL PASS" : "FAILED", failures,
              failures == 1 ? "" : "s");
  return failures == 0 ? 0 : 1;
}
