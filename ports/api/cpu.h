// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A contract: CpuProfile.
//
// Versioned public contract. Fixed-width fields only; no host headers, no
// architecture-private registers, and no objects with hidden ownership.

#pragma once

#include <cstdint>

namespace cider::api {

inline constexpr uint32_t kCpuContractVersion = 1;
inline constexpr uint64_t kGuestPageSize = 4096;

// Architecture slices known to the framework. Route A uses x86_64 / x86_64h.
// Arm slices are reserved so unsupported-slice rejection has named values.
enum class ArchSlice : uint8_t {
  unknown = 0,
  x86_64 = 1,
  x86_64h = 2,
  arm64 = 3,
  arm64e = 4,
};

// Capability bits shared by slice selection, Commpage and sysctl reporting.
// Bit assignments are part of the contract and must stay fixed across builds.
enum class CpuCapability : uint64_t {
  none = 0,
  sse2 = 1ull << 0,
  sse3 = 1ull << 1,
  ssse3 = 1ull << 2,
  sse4_1 = 1ull << 3,
  sse4_2 = 1ull << 4,
  avx = 1ull << 5,
  avx2 = 1ull << 6,
  aes = 1ull << 7,
  pclmul = 1ull << 8,
  fma = 1ull << 9,
  fsgsbase = 1ull << 10,
  rdtscp = 1ull << 11,
  invariant_tsc = 1ull << 12,
  la57 = 1ull << 13,
  xsave = 1ull << 14,
  osxsave = 1ull << 15,
  avx512f = 1ull << 16,
};

inline constexpr CpuCapability operator|(CpuCapability lhs, CpuCapability rhs) noexcept {
  return static_cast<CpuCapability>(static_cast<uint64_t>(lhs) | static_cast<uint64_t>(rhs));
}

inline constexpr CpuCapability operator&(CpuCapability lhs, CpuCapability rhs) noexcept {
  return static_cast<CpuCapability>(static_cast<uint64_t>(lhs) & static_cast<uint64_t>(rhs));
}

inline constexpr bool has_capability(CpuCapability mask, CpuCapability bit) noexcept {
  return (static_cast<uint64_t>(mask) & static_cast<uint64_t>(bit)) == static_cast<uint64_t>(bit);
}

inline constexpr uint64_t capability_bits(CpuCapability mask) noexcept {
  return static_cast<uint64_t>(mask);
}

inline constexpr CpuCapability capabilities_from_bits(uint64_t bits) noexcept {
  return static_cast<CpuCapability>(bits);
}

// Describes the selected guest CPU slice and host-backed machine parameters.
// Ownership: plain value type; owns no resources.
struct CpuProfile {
  static constexpr uint32_t kContractVersion = kCpuContractVersion;
  static constexpr uint32_t kPageSize = static_cast<uint32_t>(kGuestPageSize);  // always 4096 in Phase 1A

  uint32_t contract_version = kCpuContractVersion;
  ArchSlice arch_slice = ArchSlice::unknown;
  uint8_t reserved0 = 0;
  uint16_t vendor_id = 0;      // opaque vendor tag, 0 if unknown
  uint32_t family = 0;         // CPUID family
  uint32_t model = 0;          // CPUID model
  uint32_t stepping = 0;       // CPUID stepping
  uint32_t page_size = static_cast<uint32_t>(kGuestPageSize);  // guest page size: 4096 bytes
  uint32_t reserved1 = 0;
  uint64_t commpage_base = 0;       // primary window [base, base + size)
  uint64_t commpage_size = 0;
  uint64_t commpage_data_base = 0;  // secondary/read-only window, if any
  uint64_t commpage_data_size = 0;
  CpuCapability capabilities = CpuCapability::none;       // guest-visible mask
  CpuCapability host_capabilities = CpuCapability::none;  // probed host mask
  uint64_t tsc_hz = 0;  // calibrated frequency, or 0 when unavailable/untrusted
  uint64_t reserved2 = 0;
};

static_assert(sizeof(ArchSlice) == 1, "ArchSlice must stay uint8_t");
static_assert(sizeof(CpuCapability) == 8, "CpuCapability must stay uint64_t");
static_assert(CpuProfile::kPageSize == 4096, "Phase 1A guest page size is 4096");
static_assert(kGuestPageSize == 4096, "Phase 1A guest page size is 4096");
static_assert(sizeof(CpuProfile) == 96, "CpuProfile layout changed without version bump");

}  // namespace cider::api
