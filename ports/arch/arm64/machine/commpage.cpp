// SPDX-License-Identifier: GPL-3.0-or-later

#include "commpage.h"

#include "arch/arm64/exec/backend.h"
#include "host/linux/platform_clock.h"

#include <cstring>

namespace cider::unrosetta2 {
namespace {

void put16(std::span<std::byte> page, size_t off, uint16_t value) {
  std::memcpy(page.data() + off, &value, sizeof value);
}

void put32(std::span<std::byte> page, size_t off, uint32_t value) {
  std::memcpy(page.data() + off, &value, sizeof value);
}

void put64(std::span<std::byte> page, size_t off, uint64_t value) {
  std::memcpy(page.data() + off, &value, sizeof value);
}

}  // namespace

std::array<std::byte, kPageSize> build_commpage() {
  std::array<std::byte, kPageSize> page{};
  std::span<std::byte> out(page);
  // XNU osfmk/arm/cpu_capabilities.h, ARM64 commpage version 3.
  static constexpr char kSignature[] = "commpage 64-bit";
  std::memcpy(page.data(), kSignature, sizeof kSignature);

  constexpr uint64_t caps =
      (uint64_t{1} << 5) |   // kCache64
      (uint64_t{1} << 7) |   // kFastThreadLocalStorage
      (uint64_t{1} << 8) |   // kHasAdvSIMD
      (uint64_t{1} << 9) |   // kHasAdvSIMD_HPFPCvt
      (uint64_t{1} << 10) |  // kHasVfp
      (uint64_t{1} << 13) |  // kHasFMA
      (uint64_t{1} << 15) |  // kUP
      (uint64_t{1} << 16) |  // one CPU / NCPUS
      (uint64_t{1} << 24) |  // kHasARMv8Crypto
      (uint64_t{1} << 25) |  // kHasFeatLSE
      (uint64_t{1} << 26) |  // kHasARMv8Crc32
      (uint64_t{1} << 48) |  // kHasFeatLRCPC
      (uint64_t{1} << 50);   // kHasFeatJSCVT
  put64(out, 0x010, caps);
  put16(out, 0x01E, 3);
  put32(out, 0x020, static_cast<uint32_t>(caps));
  auto byte = [](uint8_t v) { return static_cast<std::byte>(v); };
  page[0x024] = byte(14);  // 16 KiB user page shift
  page[0x025] = byte(14);
  put16(out, 0x026, 64);  // cache line bytes
  page[0x02F] = byte(1);  // CPU clusters
  page[0x034] = byte(1);  // active CPUs
  page[0x035] = byte(1);  // physical CPUs
  page[0x036] = byte(1);  // logical CPUs
  page[0x037] = byte(14); // kernel page shift
  put64(out, 0x038, uint64_t{8} * 1024 * 1024 * 1024);
  put32(out, 0x080, 0x1B58'8BB3U);  // CPUFAMILY_ARM_FIRESTORM_ICESTORM
  put64(out, 0x088, 0);             // timebase offset
  static_assert(kCounterHz == api::kArm64Clock.frequency_hz);
  page[0x090] = byte(1);  // emulated user counter follows the 24 MHz profile
  page[0x091] = byte(0);  // MONOTONIC excludes suspend; not a continuous HW clock
  uint64_t boot_us = 0;
  if (host::linux_clock::boot_epoch_usec(boot_us)) put64(out, 0x0A0, boot_us);
  // A static snapshot cannot provide a running approximate time. Keep the
  // feature disabled until the runtime publishes updates.
  put64(out, 0x0C0, 0);
  page[0x0C8] = byte(0);
  put64(out, 0x180, 1);                // CPU quiescent counter
  return page;
}

}  // namespace cider::unrosetta2
