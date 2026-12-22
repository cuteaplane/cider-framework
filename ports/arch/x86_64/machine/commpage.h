// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: x86_64 Darwin Commpage, machine snapshot and clock.
//
// The Commpage virtual address, field offsets and capability-bit layout follow
// the public XNU osfmk/i386/cpu_capabilities.h ABI (commpage version 14).  No
// XNU implementation code is included here; only the published ABI layout is
// documented and populated from a clean-room Linux/x86_64 host probe.

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "api/cpu.h"

namespace cider::arch::x86_64::machine {

inline constexpr uint64_t kCommpageBase = 0x00007FFFFFE00000ULL;
inline constexpr uint64_t kCommpageSize = 4096;
inline constexpr uint16_t kCommpageVersion = 14;
inline constexpr uint32_t kCommpageSignatureLength = 16;
inline constexpr uint8_t kCommpagePageShift = 12;
inline constexpr uint32_t kCommpagePageSize = 1u << kCommpagePageShift;

// Guest-visible mach timebase frequency.  XNU on x86_64 publishes a 1 GHz
// timebase (numer/denom 1:1, one tick per nanosecond); hw.tbfrequency,
// mach_timebase_info and the Commpage timebase fields all agree on this value.
inline constexpr uint64_t kGuestTimebaseFrequencyHz = 1000000000ULL;

// _COMM_PAGE_NEWTIMEOFDAY_DATA (0xD0): a wall-clock snapshot that lets
// __commpage_gettimeofday compute seconds:fraction = stamp + scale*(now - tick)
// without a syscall.  A tick is one nanosecond, so Ticks_scale is 2^64 / 1e9.
inline constexpr uint64_t kNewTimeOfDayScale = 18446744073ull;  // 2^64 / 1e9
// Validity window in ticks (1 tick == 1 ns).  Deliberately FINITE (one second),
// not ~0: a bounded stamp falls back to the real syscall after a second so a
// later host clock correction is not masked forever by a stale snapshot.
inline constexpr uint64_t kNewTimeOfDayValidTicks = 1000000000ull;

// Offsets from the start of the 64-bit Commpage.
enum CommpageOffset : uint32_t {
  kOffsetSignature = 0x000,
  kOffsetCpuCapabilities64 = 0x010,
  kOffsetVersion = 0x01E,
  kOffsetCpuCapabilities = 0x020,
  kOffsetNCpus = 0x022,
  kOffsetCacheLineSize = 0x026,
  kOffsetMemoryPressure = 0x02C,
  kOffsetActiveCpus = 0x034,
  kOffsetPhysicalCpus = 0x035,
  kOffsetLogicalCpus = 0x036,
  kOffsetCpuClusters = 0x037,
  kOffsetMemorySize = 0x038,
  kOffsetCpuFamily = 0x040,
  kOffsetKDebugEnable = 0x044,
  kOffsetAtmDiagnosticConfig = 0x048,
  kOffsetDtraceDofEnabled = 0x04C,
  kOffsetKernelPageShift = 0x04D,
  kOffsetUserPageShift64 = 0x04E,
  kOffsetTimeDataStart = 0x050,
  kOffsetNtTscBase = 0x050,
  kOffsetNtScale = 0x058,
  kOffsetNtShift = 0x05C,
  kOffsetNtNsBase = 0x060,
  kOffsetNtGeneration = 0x068,
  kOffsetGtodGeneration = 0x06C,
  kOffsetGtodNsBase = 0x070,
  kOffsetGtodSecBase = 0x078,
  kOffsetApproxTime = 0x080,
  kOffsetApproxTimeSupported = 0x088,
  kOffsetContTimebase = 0x0C0,
  kOffsetBoottimeUsec = 0x0C8,
  kOffsetNewTimeOfDayData = 0x0D0,
  kOffsetNewTimeOfDayTick = 0x0D0,   // TimeStamp_tick: absolute time of the stamp
  kOffsetNewTimeOfDaySec = 0x0D8,    // TimeStamp_sec: whole seconds
  kOffsetNewTimeOfDayFrac = 0x0E0,   // TimeStamp_frac: fraction of a second (2^64)
  kOffsetNewTimeOfDayScale = 0x0E8,  // Ticks_scale: (fraction of a second)/tick
  kOffsetNewTimeOfDayValid = 0x0F0,  // Ticks_per_sec: stamp validity window (ticks)
  kOffsetDyldFlags = 0x100,
  kOffsetCpuToCluster = 0x108,
};

// Capability bits exported at kOffsetCpuCapabilities64.
inline constexpr uint64_t kCommCapHasMMX = 0x00000001ULL;
inline constexpr uint64_t kCommCapHasSSE = 0x00000002ULL;
inline constexpr uint64_t kCommCapHasSSE2 = 0x00000004ULL;
inline constexpr uint64_t kCommCapHasSSE3 = 0x00000008ULL;
inline constexpr uint64_t kCommCapCache32 = 0x00000010ULL;
inline constexpr uint64_t kCommCapCache64 = 0x00000020ULL;
inline constexpr uint64_t kCommCapCache128 = 0x00000040ULL;
inline constexpr uint64_t kCommCapFastThreadLocalStorage = 0x00000080ULL;
inline constexpr uint64_t kCommCapHasSupplementalSSE3 = 0x00000100ULL;
inline constexpr uint64_t kCommCap64Bit = 0x00000200ULL;
inline constexpr uint64_t kCommCapHasSSE4_1 = 0x00000400ULL;
inline constexpr uint64_t kCommCapHasSSE4_2 = 0x00000800ULL;
inline constexpr uint64_t kCommCapHasAES = 0x00001000ULL;
inline constexpr uint64_t kCommCapInOrderPipeline = 0x00002000ULL;
inline constexpr uint64_t kCommCapSlow = 0x00004000ULL;
inline constexpr uint64_t kCommCapUP = 0x00008000ULL;
inline constexpr uint64_t kCommCapNumCpus = 0x00FF0000ULL;
inline constexpr uint32_t kCommCapNumCpusShift = 16;
inline constexpr uint64_t kCommCapHasAVX1_0 = 0x01000000ULL;
inline constexpr uint64_t kCommCapHasRDRAND = 0x02000000ULL;
inline constexpr uint64_t kCommCapHasF16C = 0x04000000ULL;
inline constexpr uint64_t kCommCapHasENFSTRG = 0x08000000ULL;
inline constexpr uint64_t kCommCapHasFMA = 0x10000000ULL;
inline constexpr uint64_t kCommCapHasAVX2_0 = 0x20000000ULL;
inline constexpr uint64_t kCommCapHasBMI1 = 0x40000000ULL;
inline constexpr uint64_t kCommCapHasBMI2 = 0x80000000ULL;
inline constexpr uint64_t kCommCapHasRTM = 0x0000000100000000ULL;
inline constexpr uint64_t kCommCapHasHLE = 0x0000000200000000ULL;
inline constexpr uint64_t kCommCapHasADX = 0x0000000400000000ULL;
inline constexpr uint64_t kCommCapHasRDSEED = 0x0000000800000000ULL;
inline constexpr uint64_t kCommCapHasMPX = 0x0000001000000000ULL;
inline constexpr uint64_t kCommCapHasSGX = 0x0000002000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512F = 0x0000004000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512CD = 0x0000008000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512DQ = 0x0000010000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512BW = 0x0000020000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512IFMA = 0x0000040000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512VBMI = 0x0000080000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512VL = 0x0000100000000000ULL;
inline constexpr uint64_t kCommCapHasVAES = 0x0000200000000000ULL;
inline constexpr uint64_t kCommCapHasVPCLMULQDQ = 0x0000400000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512VNNI = 0x0000800000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512BITALG = 0x0001000000000000ULL;
inline constexpr uint64_t kCommCapHasAVX512VPOPCNTDQ = 0x0002000000000000ULL;
inline constexpr uint64_t kCommCapIsTranslated = 0x4000000000000000ULL;

// CPUID-derived boolean features shared by Commpage capability bits and the
// sysctl hw.optional.* table.
struct CpuFeatureFlags {
  bool floatingpoint = false;
  bool mmx = false;
  bool sse = false;
  bool sse2 = false;
  bool sse3 = false;
  bool ssse3 = false;
  bool sse4_1 = false;
  bool sse4_2 = false;
  bool aes = false;
  bool pclmul = false;
  bool avx = false;
  bool avx2 = false;
  bool fma = false;
  bool f16c = false;
  bool rdrand = false;
  bool fsgsbase_cpuid = false;
  bool fsgsbase = false;
  bool rdtscp = false;
  bool invariant_tsc = false;
  bool long_mode = false;
  bool la57 = false;
  bool xsave = false;
  bool osxsave = false;
  bool avx512f = false;
  bool avx512cd = false;
  bool avx512dq = false;
  bool avx512bw = false;
  bool avx512ifma = false;
  bool avx512vbmi = false;
  bool avx512vl = false;
  bool vaes = false;
  bool vpclmulqdq = false;
  bool avx512vnni = false;
  bool avx512bitalg = false;
  bool avx512vpopcntdq = false;
  bool bmi1 = false;
  bool bmi2 = false;
  bool erms = false;
  bool rtm = false;
  bool hle = false;
  bool rdseed = false;
  bool adx = false;
  bool mpx = false;
  bool sgx = false;
};

// Raw CPUID leaves plus the host OS's own feature-enable state.  Kept as plain
// data so the feature-translation rules can be exercised with restricted
// masks without executing any of the instructions being probed.
struct CpuIdLeaves {
  bool leaf1_valid = false;
  uint32_t leaf1_eax = 0;
  uint32_t leaf1_ecx = 0;
  uint32_t leaf1_edx = 0;
  bool leaf7_valid = false;
  uint32_t leaf7_ebx = 0;
  uint32_t leaf7_ecx = 0;
  bool ext1_valid = false;
  uint32_t ext1_edx = 0;
  bool ext7_valid = false;
  uint32_t ext7_edx = 0;
  bool osxsave_enabled = false;  // CPUID.1:ECX.OSXSAVE (CR4.OSXSAVE)
  uint64_t xcr0 = 0;             // XCR0 when OSXSAVE is enabled, else 0
  bool fsgsbase_usable = false;  // CPUID FSGSBASE AND a successful rdgsbase probe
};

struct CpuFeatureDerivation {
  CpuFeatureFlags features{};
  api::CpuCapability cpuid_capabilities = api::CpuCapability::none;
  api::CpuCapability capabilities = api::CpuCapability::none;
};

// Translates raw CPUID leaves and OS state into effective, executable feature
// flags following the XNU x86_64 capability ABI:
//   - MMX/SSE/SSE2/SSE3/SSSE3/SSE4.1/SSE4.2/AVX form XNU's vector_unit chain
//     (a higher unit implies the lower ones);
//   - AVX, AVX2, FMA and F16C require OSXSAVE plus XCR0 XMM/YMM state;
//   - BMI1/BMI2 (VEX encoded) require OSXSAVE plus XCR0 XMM state;
//   - AVX-512 features require AVX/AVX2 plus XCR0 opmask/ZMM state, and the
//     AVX-512 subfeatures require AVX-512F;
//   - MPX/SGX are never advertised (XNU's kernel does not support them);
//   - FSGSBASE requires both the CPUID bit and the live execution probe.
CpuFeatureDerivation derive_cpu_features(const CpuIdLeaves& leaves) noexcept;

// Derives the 64-bit Commpage capability word from effective feature flags,
// cache line size, configured CPU count and TSC slowness.  Single source for
// the Commpage and the sysctl hw.optional.* values.
uint64_t derive_commpage_capabilities(const CpuFeatureFlags& features,
                                      uint16_t cache_line_size,
                                      uint32_t logical_cpus,
                                      bool tsc_slow) noexcept;

// Maps an Intel CPUID family/model pair to the public XNU CPUFAMILY_INTEL_*
// constant.  Unknown families return CPUFAMILY_UNKNOWN (0); newer Intel
// family-6 models without a distinct public constant map to the latest public
// Intel family constant (Comet Lake).
uint32_t derive_intel_cpufamily(uint32_t family, uint32_t model) noexcept;

enum class ClockSource : uint8_t {
  kMonotonicRaw = 0,
  kTsc = 1,
};

// Timebase parameters exported in the Commpage time data block and used by
// MonotonicClock.
//
// Two independent decisions are represented here:
//   - Host clock-read policy (`tsc_reliable` / `source`): whether this process's
//     own MonotonicClock may read the TSC directly. This still requires a real
//     invariant-TSC capability bit.
//   - Guest-publishable timebase (`guest_timebase_valid` plus the nt_* fields):
//     whether a coherent tsc_base / nt_scale / nt_shift / nt_ns_base / non-zero
//     nt_generation snapshot may be published in the Commpage for the guest's
//     __commpage_gettimeofday. It can be valid even when the host keeps using
//     CLOCK_MONOTONIC_RAW (no invariant bit), so a guest never spins on a zero
//     generation while a stable guest-visible TSC timebase exists.
struct ClockCalibration {
  bool tsc_reliable = false;
  bool guest_timebase_valid = false;  // publishable NT timebase snapshot is valid
  ClockSource source = ClockSource::kMonotonicRaw;
  uint64_t tsc_hz = 0;         // calibrated TSC frequency, 0 in fallback mode
  uint64_t tsc_base = 0;       // _COMM_PAGE_NT_TSC_BASE
  uint32_t nt_scale = 0;       // _COMM_PAGE_NT_SCALE (fixed point, 2^32 scale)
  uint32_t nt_shift = 0;       // _COMM_PAGE_NT_SHIFT
  uint64_t nt_ns_base = 0;     // _COMM_PAGE_NT_NS_BASE
  uint32_t nt_generation = 0;  // _COMM_PAGE_NT_GENERATION (0 when invalid)
  uint32_t gtod_generation = 0;
  uint64_t gtod_ns_base = 0;
  uint64_t gtod_sec_base = 0;
};

// One calibration sample window: over that window the guest-visible TSC
// advanced `tsc_delta` ticks while CLOCK_MONOTONIC_RAW advanced `ns_delta`
// nanoseconds. Injecting these lets tests exercise the frequency/outlier/
// multiply-shift checks without depending on the host CPU's TSC.
struct TimebaseSampleGroup {
  uint64_t tsc_delta = 0;
  uint64_t ns_delta = 0;
};

// Pure, host-independent derivation of the published Commpage timebase from a
// set of measured sample windows plus a single same-instant publish point
// (tsc_base, ns_base). Tolerant of one scheduling outlier on each side when
// there are five or more samples. `host_invariant_tsc` selects ONLY the host
// clock-read policy (tsc_reliable / source); the guest timebase is published
// whenever the samples are stable, even without the invariant-TSC bit.
//
// Returns make_fallback_calibration() (nt_generation == 0, nt_scale == 0) when
// the samples are unstable, out of range or would overflow the ABI; it never
// returns nt_generation != 0 together with an unusable scale.
ClockCalibration derive_timebase_from_samples(
    const TimebaseSampleGroup* groups, size_t group_count, uint64_t tsc_base,
    uint64_t ns_base, bool host_invariant_tsc) noexcept;

// Immutable per-process machine snapshot. Both the Commpage and sysctl read
// this structure, so every shared field is single-source by construction.
struct MachineInfo {
  uint32_t max_basic_leaf = 0;
  uint32_t max_extended_leaf = 0;
  uint32_t family = 0;
  uint32_t model = 0;
  uint32_t stepping = 0;
  char vendor[16] = {};
  char brand[64] = {};
  char hostname[256] = {};
  uint32_t cpufamily = 0;
  uint32_t cputype = 0x01000007u;  // CPU_TYPE_X86_64
  uint32_t cpusubtype = 3u;        // CPU_SUBTYPE_X86_64_ALL
  uint32_t logical_cpus = 1;           // configured/max logical CPUs (hw.ncpu)
  uint32_t physical_cpus = 1;          // configured/max physical cores
  uint32_t active_cpus = 1;            // online logical CPUs (hw.activecpu)
  uint32_t online_physical_cpus = 1;   // online physical cores (hw.physicalcpu)
  uint32_t cpu_clusters = 1;
  uint32_t packages = 1;
  uint32_t l1_shared_cpus = 1;  // logical CPUs sharing an L1 cache
  uint32_t l2_shared_cpus = 1;  // logical CPUs sharing an L2 cache
  uint32_t l3_shared_cpus = 1;  // logical CPUs sharing an L3 cache
  uint64_t memory_size = 0;
  uint16_t cache_line_size = 64;
  uint64_t l1i_cache_size = 0;
  uint64_t l1d_cache_size = 0;
  uint64_t l2_cache_size = 0;
  uint64_t l3_cache_size = 0;
  api::CpuCapability capabilities = api::CpuCapability::none;
  api::CpuCapability cpuid_capabilities = api::CpuCapability::none;
  CpuFeatureFlags features{};
  uint64_t commpage_capabilities = 0;
  ClockCalibration clock{};
};

// Returns the once-initialized machine snapshot.
const MachineInfo& machine_info() noexcept;

enum class CommpageStatus : int32_t {
  ok = 0,
  address_conflict = 1,
  map_failed = 2,
  protect_failed = 3,
  unmap_failed = 4,
  host_error = 5,
};

struct CommpageError {
  CommpageStatus status = CommpageStatus::ok;
  int host_errno = 0;
};

// Maps a fresh 4 KiB page at kCommpageBase with MAP_FIXED_NOREPLACE, fills the
// Darwin Commpage fields and makes the page read-only. Idempotent when already
// mapped by this process. On failure any partial mapping is released.
CommpageStatus install_commpage(CommpageError* error = nullptr) noexcept;

// Releases the Commpage mapping. Idempotent when not mapped.
CommpageStatus unmap_commpage(CommpageError* error = nullptr) noexcept;

bool commpage_mapped() noexcept;

// Returns the mapped Commpage base or nullptr when unmapped. Callers must
// synchronize with unmap_commpage() before dereferencing.
const uint8_t* commpage_base() noexcept;

// Reads the serialized host timestamp counter.
uint64_t rdtsc_ordered() noexcept;

// CLOCK_MONOTONIC_RAW in nanoseconds (CLOCK_MONOTONIC fallback if needed).
uint64_t monotonic_raw_now_ns() noexcept;

// Returns the process clock calibration. The TSC is calibrated once against
// CLOCK_MONOTONIC_RAW. The host clock-read policy (tsc_reliable/source) requires
// an invariant TSC; independently, a stable guest-visible TSC timebase is
// published (guest_timebase_valid) even without the invariant bit so the guest
// never spins on a zero generation. Unstable samples fall back to
// CLOCK_MONOTONIC_RAW with no published timebase.
ClockCalibration calibrate_clock() noexcept;

ClockCalibration make_fallback_calibration() noexcept;

// Converts a raw TSC sample using the Commpage timebase formula:
//   ns = nt_ns_base + (((tsc - tsc_base) << nt_shift) * nt_scale) >> 32
uint64_t convert_tsc_to_ns(const ClockCalibration& calibration,
                           uint64_t tsc) noexcept;

// Strictly monotonic clock. Every successful now_ns() call returns a value
// greater than all previously returned values from this object, even when
// invoked concurrently by multiple threads.
class MonotonicClock {
 public:
  explicit MonotonicClock(const ClockCalibration& calibration) noexcept;

  MonotonicClock(const MonotonicClock&) = delete;
  MonotonicClock& operator=(const MonotonicClock&) = delete;

  uint64_t now_ns() noexcept;
  ClockSource source() const noexcept { return source_; }
  const ClockCalibration& calibration() const noexcept { return calibration_; }

 private:
  ClockCalibration calibration_{};
  ClockSource source_ = ClockSource::kMonotonicRaw;
  std::atomic<uint64_t> last_ns_{0};
};

const ClockCalibration& clock_calibration() noexcept;
MonotonicClock& system_clock() noexcept;
uint64_t clock_now_ns() noexcept;
bool tsc_clock_reliable() noexcept;

}  // namespace cider::arch::x86_64::machine
