// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: runtime x86_64 host CPU feature probing.
//
// The probe keeps CPUID facts (vendor/family/model/stepping and raw feature
// bits) separate from the effective host capability mask:
//   - AVX/AVX2/FMA require OSXSAVE + XCR0 YMM state;
//   - AVX-512F additionally requires XCR0 opmask/ZMM state;
//   - FSGSBASE requires CPUID.(EAX=07H,ECX=0):EBX[0] AND a live rdgsbase
//     execution probe, so kernels that leave CR4.FSGSBASE clear are reported
//     as unusable.
//
// Interface (declared here because the Phase 1A A6 file whitelist has no
// header), in namespace cider::arch::x86_64:
//
//   struct HostFeatures {
//     cider::api::CpuCapability capabilities;        // effective host mask
//     cider::api::CpuCapability cpuid_capabilities;  // raw CPUID mask
//     uint32_t max_basic_leaf;
//     uint32_t max_extended_leaf;
//     uint32_t family;
//     uint32_t model;
//     uint32_t stepping;
//     uint16_t vendor_id;       // deterministic opaque 16-bit tag
//     bool fsgsbase_cpuid;
//     bool fsgsbase_usable;
//     bool invariant_tsc;
//     bool rdtscp;
//     bool osxsave_enabled;
//     uint64_t xcr0;
//   };
//   HostFeatures probe_host_features() noexcept;
//   const HostFeatures& host_features() noexcept;
//   cider::api::CpuCapability probe_host_capabilities() noexcept;
//   bool fsgsbase_instruction_usable() noexcept;
//   bool invariant_tsc_supported() noexcept;

#include <cpuid.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdint>

#include "api/cpu.h"

namespace cider::arch::x86_64 {

struct HostFeatures {
  api::CpuCapability capabilities = api::CpuCapability::none;
  api::CpuCapability cpuid_capabilities = api::CpuCapability::none;
  uint32_t max_basic_leaf = 0;
  uint32_t max_extended_leaf = 0;
  uint32_t family = 0;
  uint32_t model = 0;
  uint32_t stepping = 0;
  uint16_t vendor_id = 0;
  bool fsgsbase_cpuid = false;
  bool fsgsbase_usable = false;
  bool invariant_tsc = false;
  bool rdtscp = false;
  bool osxsave_enabled = false;
  uint64_t xcr0 = 0;
};

namespace {

struct CpuidRegs {
  uint32_t eax = 0;
  uint32_t ebx = 0;
  uint32_t ecx = 0;
  uint32_t edx = 0;
};

bool cpuid_leaf(uint32_t leaf, uint32_t subleaf, CpuidRegs& out) noexcept {
  unsigned int eax = 0;
  unsigned int ebx = 0;
  unsigned int ecx = 0;
  unsigned int edx = 0;
  if (__get_cpuid_count(leaf, subleaf, &eax, &ebx, &ecx, &edx) == 0) {
    return false;
  }
  out.eax = static_cast<uint32_t>(eax);
  out.ebx = static_cast<uint32_t>(ebx);
  out.ecx = static_cast<uint32_t>(ecx);
  out.edx = static_cast<uint32_t>(edx);
  return true;
}

uint64_t read_xcr0() noexcept {
  uint32_t lo = 0;
  uint32_t hi = 0;
  __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0) : "memory");
  return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

uint16_t vendor_tag(uint32_t ebx, uint32_t edx, uint32_t ecx) noexcept {
  // CPUID vendor string order: EBX, EDX, ECX (12 bytes, little endian).
  uint32_t hash = 2166136261u;  // FNV-1a
  const uint32_t words[3] = {ebx, edx, ecx};
  for (uint32_t word : words) {
    for (int i = 0; i < 4; ++i) {
      const uint8_t byte = static_cast<uint8_t>((word >> (i * 8)) & 0xFFu);
      hash ^= byte;
      hash *= 16777619u;
    }
  }
  uint16_t folded = static_cast<uint16_t>((hash ^ (hash >> 16)) & 0xFFFFu);
  return folded == 0 ? 1 : folded;
}

api::CpuCapability bit_or(api::CpuCapability lhs, api::CpuCapability rhs) noexcept {
  return lhs | rhs;
}

api::CpuCapability clear_bit(api::CpuCapability mask, api::CpuCapability bit) noexcept {
  return api::capabilities_from_bits(api::capability_bits(mask) & ~api::capability_bits(bit));
}

// Signal-protected execution probe for FSGSBASE. Installing the temporary
// handlers is process-wide; callers use the cached host_features() /
// fsgsbase_instruction_usable() accessors (C++ thread-safe static init).
sigjmp_buf g_fsgsbase_probe_jmp;
volatile sig_atomic_t g_fsgsbase_probe_fault = 0;

void fsgsbase_probe_handler(int sig) {
  (void)sig;
  g_fsgsbase_probe_fault = 1;
  siglongjmp(g_fsgsbase_probe_jmp, 1);
}

// Kernel rt_sigaction record (x86_64): handler, flags, restorer, mask. The
// probe saves/restores the full record through raw syscalls so a previously
// installed custom sa_restorer (cider_sud_sigreturn_restorer) survives;
// glibc's sigaction() wrapper always replaces it with __restore_rt.
struct KernelSigaction {
  void (*handler)(int);
  unsigned long flags;
  void (*restorer)();
  uint64_t mask;
};
static_assert(sizeof(KernelSigaction) == 32, "kernel sigaction layout is 32 bytes");

bool raw_get_sigaction(int sig, KernelSigaction& out) noexcept {
  return ::syscall(SYS_rt_sigaction, sig, nullptr, &out, 8) == 0;
}

bool raw_set_sigaction(int sig, const KernelSigaction& in) noexcept {
  return ::syscall(SYS_rt_sigaction, sig, &in, nullptr, 8) == 0;
}

bool probe_cpuid_fsgsbase_bit() noexcept {
  CpuidRegs leaf0{};
  CpuidRegs leaf7{};
  if (!cpuid_leaf(0, 0, leaf0) || leaf0.eax < 7) {
    return false;
  }
  if (!cpuid_leaf(7, 0, leaf7)) {
    return false;
  }
  // CPUID.(EAX=07H,ECX=0):EBX.FSGSBASE[bit 0].
  return (leaf7.ebx & 1u) != 0;
}

bool run_fsgsbase_execution_probe(bool cpuid_fsgsbase) noexcept {
  if (!cpuid_fsgsbase) {
    return false;
  }

  KernelSigaction old_ill {};
  KernelSigaction old_segv {};
  if (!raw_get_sigaction(SIGILL, old_ill)) {
    return false;
  }
  if (!raw_get_sigaction(SIGSEGV, old_segv)) {
    return false;
  }

  struct sigaction sa_ill {};
  struct sigaction sa_segv {};
  sa_ill.sa_handler = fsgsbase_probe_handler;
  sigemptyset(&sa_ill.sa_mask);
  sa_ill.sa_flags = 0;
  sa_segv = sa_ill;

  if (sigaction(SIGILL, &sa_ill, nullptr) != 0) {
    return false;
  }
  if (sigaction(SIGSEGV, &sa_segv, nullptr) != 0) {
    raw_set_sigaction(SIGILL, old_ill);
    return false;
  }

  g_fsgsbase_probe_fault = 0;
  volatile bool usable = false;
  if (sigsetjmp(g_fsgsbase_probe_jmp, 1) == 0) {
    uint64_t current = 0;
    // rdgsbase is side-effect free; #UD (SIGILL) means the CPU lacks
    // FSGSBASE or the kernel has CR4.FSGSBASE clear.
    __asm__ __volatile__("rdgsbase %0" : "=r"(current) :: "memory");
    usable = g_fsgsbase_probe_fault == 0;
  }

  raw_set_sigaction(SIGILL, old_ill);
  raw_set_sigaction(SIGSEGV, old_segv);
  return usable;
}

}  // namespace

bool fsgsbase_instruction_usable() noexcept {
  static const bool usable = run_fsgsbase_execution_probe(probe_cpuid_fsgsbase_bit());
  return usable;
}

HostFeatures probe_host_features() noexcept {
  HostFeatures out{};

  CpuidRegs leaf0{};
  if (!cpuid_leaf(0, 0, leaf0)) {
    return out;
  }
  out.max_basic_leaf = leaf0.eax;
  out.vendor_id = vendor_tag(leaf0.ebx, leaf0.edx, leaf0.ecx);

  api::CpuCapability raw = api::CpuCapability::none;
  api::CpuCapability effective = api::CpuCapability::none;

  CpuidRegs leaf1{};
  bool have_leaf1 = out.max_basic_leaf >= 1 && cpuid_leaf(1, 0, leaf1);
  if (have_leaf1) {

    out.stepping = leaf1.eax & 0xFu;
    const uint32_t base_model = (leaf1.eax >> 4) & 0xFu;
    const uint32_t base_family = (leaf1.eax >> 8) & 0xFu;
    const uint32_t ext_model = (leaf1.eax >> 16) & 0xFu;
    const uint32_t ext_family = (leaf1.eax >> 20) & 0xFFu;
    out.family = base_family == 0xFu ? base_family + ext_family : base_family;
    out.model = (out.family == 0x6u || out.family == 0xFu)
                    ? ((ext_model << 4) | base_model)
                    : base_model;

    out.osxsave_enabled = (leaf1.ecx & (1u << 27)) != 0;
    if (out.osxsave_enabled) {
      out.xcr0 = read_xcr0();
    }

    if ((leaf1.edx & (1u << 26)) != 0) raw = bit_or(raw, api::CpuCapability::sse2);
    if ((leaf1.ecx & (1u << 0)) != 0) raw = bit_or(raw, api::CpuCapability::sse3);
    if ((leaf1.ecx & (1u << 9)) != 0) raw = bit_or(raw, api::CpuCapability::ssse3);
    if ((leaf1.ecx & (1u << 19)) != 0) raw = bit_or(raw, api::CpuCapability::sse4_1);
    if ((leaf1.ecx & (1u << 20)) != 0) raw = bit_or(raw, api::CpuCapability::sse4_2);
    if ((leaf1.ecx & (1u << 25)) != 0) raw = bit_or(raw, api::CpuCapability::aes);
    if ((leaf1.ecx & (1u << 1)) != 0) raw = bit_or(raw, api::CpuCapability::pclmul);
    if ((leaf1.ecx & (1u << 12)) != 0) raw = bit_or(raw, api::CpuCapability::fma);
    if ((leaf1.ecx & (1u << 26)) != 0) raw = bit_or(raw, api::CpuCapability::xsave);
    if ((leaf1.ecx & (1u << 27)) != 0) raw = bit_or(raw, api::CpuCapability::osxsave);
    if ((leaf1.ecx & (1u << 28)) != 0) raw = bit_or(raw, api::CpuCapability::avx);
  }

  CpuidRegs leaf7{};
  if (out.max_basic_leaf >= 7 && cpuid_leaf(7, 0, leaf7)) {
    if ((leaf7.ebx & (1u << 0)) != 0) {
      raw = bit_or(raw, api::CpuCapability::fsgsbase);
      out.fsgsbase_cpuid = true;
    }
    if ((leaf7.ebx & (1u << 5)) != 0) raw = bit_or(raw, api::CpuCapability::avx2);
    if ((leaf7.ebx & (1u << 16)) != 0) raw = bit_or(raw, api::CpuCapability::avx512f);
    if ((leaf7.ecx & (1u << 16)) != 0) raw = bit_or(raw, api::CpuCapability::la57);
  }

  CpuidRegs ext0{};
  if (cpuid_leaf(0x80000000u, 0, ext0)) {
    out.max_extended_leaf = ext0.eax;
    CpuidRegs ext1{};
    if (out.max_extended_leaf >= 0x80000001u && cpuid_leaf(0x80000001u, 0, ext1)) {
      if ((ext1.edx & (1u << 27)) != 0) {
        raw = bit_or(raw, api::CpuCapability::rdtscp);
        out.rdtscp = true;
      }
    }
    CpuidRegs ext7{};
    if (out.max_extended_leaf >= 0x80000007u && cpuid_leaf(0x80000007u, 0, ext7)) {
      if ((ext7.edx & (1u << 8)) != 0) {
        raw = bit_or(raw, api::CpuCapability::invariant_tsc);
        out.invariant_tsc = true;
      }
    }
  }

  out.cpuid_capabilities = raw;
  effective = raw;

  // Gate instructions whose register state must be enabled by the OS.
  const bool ymm_state_ok = out.osxsave_enabled && (out.xcr0 & 0x6u) == 0x6u;
  const bool zmm_state_ok = ymm_state_ok && (out.xcr0 & 0xE0u) == 0xE0u;
  if (!ymm_state_ok) {
    effective = clear_bit(effective, api::CpuCapability::avx);
    effective = clear_bit(effective, api::CpuCapability::avx2);
    effective = clear_bit(effective, api::CpuCapability::fma);
    effective = clear_bit(effective, api::CpuCapability::avx512f);
  }
  if (!zmm_state_ok) {
    effective = clear_bit(effective, api::CpuCapability::avx512f);
  }

  out.fsgsbase_usable = fsgsbase_instruction_usable();
  if (!out.fsgsbase_usable) {
    effective = clear_bit(effective, api::CpuCapability::fsgsbase);
  }

  out.capabilities = effective;
  return out;
}

const HostFeatures& host_features() noexcept {
  static const HostFeatures features = probe_host_features();
  return features;
}

api::CpuCapability probe_host_capabilities() noexcept {
  return probe_host_features().capabilities;
}

bool invariant_tsc_supported() noexcept {
  return api::has_capability(host_features().capabilities, api::CpuCapability::invariant_tsc);
}

}  // namespace cider::arch::x86_64
