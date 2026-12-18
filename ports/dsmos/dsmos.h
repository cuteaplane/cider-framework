// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: open-source DSMOS (DontStealMacOSX) page transform.
//
// Reimplements the logic of Intel macOS's `DontStealMacOSX.kext` (version
// 7.0.0, com.apple.Dont_Steal_Mac_OS_X) from its observed behaviour:
//
//   - read OSK0/OSK1 (32 bytes each) from the AppleSMC and check
//     SHA-256(OSK0 || OSK1);
//   - expand a Blowfish key schedule from OSK0 || OSK1 (64 bytes);
//   - expand two AES-256 decrypt contexts, one from OSK0 and one from OSK1
//     (the legacy `ops == 0xc2286295` path);
//   - transform a protected 4 KiB page in place or out of place:
//       ops 0x2e69cf40  Blowfish-CBC, zero IV, one page (the current XNU
//                       `crypt_info.crypt_ops` value);
//       ops 0           AES-CBC, first 2 KiB with OSK0, second 2 KiB with
//                       OSK1, zero IV (old kernels);
//       ops 0xc2286295  the same AES branch without the old-kernel warning;
//       anything else   plain copy.
//
// This is a clean-room implementation: no Apple binary or disassembly is
// included. SHA-256, Blowfish-CBC and AES-256-CBC come from OpenSSL
// (libcrypto, Apache-2.0, GPL-3.0-compatible). It decrypts
// `SG_PROTECTED_VERSION_1` Mach-O segments only; it has no FairPlay/App Store
// DRM support.

#pragma once

#include <cstddef>
#include <cstdint>

namespace cider::dsmos {

// XNU's APPLE_UNPROTECTED_HEADER_SIZE: the first three pages of a protected
// Mach-O slice are plaintext, everything after them is transformed.
inline constexpr uint32_t kPageBytes = 4096;
inline constexpr uint32_t kUnprotectedHeaderBytes = 3 * kPageBytes;  // 0x3000
inline constexpr uint32_t kSegmentFlagProtectedVersion1 = 0x8;       // SG_PROTECTED_VERSION_1

inline constexpr uint32_t kOskBytes = 32;
inline constexpr uint32_t kOskTotalBytes = 64;  // OSK0 || OSK1

// The `crypt_ops` values passed by XNU to dsmos_page_transform().
inline constexpr uint32_t kOpsBlowfish = 0x2e69cf40u;
inline constexpr uint32_t kOpsAes = 0xc2286295u;
inline constexpr uint32_t kOpsLegacy = 0u;

// SHA-256 of the universal AppleSMC OSK0 || OSK1 key, as embedded in
// DontStealMacOSX.kext (__DATA.__const at the kext's 0x1fe0f90).
inline constexpr uint8_t kAppleOskDigest[32] = {
    0x5c, 0x0c, 0xaa, 0xd0, 0x97, 0x4d, 0xb5, 0x85,
    0x0b, 0xfc, 0xff, 0x8f, 0x1c, 0xe4, 0x83, 0x92,
    0x16, 0xca, 0xc6, 0x3e, 0xea, 0x42, 0xe3, 0x3f,
    0x0b, 0x33, 0x2b, 0xbf, 0x26, 0xf9, 0xc4, 0x43};

enum class Status : int32_t {
  ok = 0,
  not_initialized = 1,
  bad_key = 2,
  invalid_argument = 3,
  crypto_error = 4,
};

// SHA-256 (OpenSSL).
void sha256(const void* data, size_t len, uint8_t out[32]) noexcept;

// Checks SHA-256(OSK0 || OSK1) == kAppleOskDigest.
bool verify_osk(const uint8_t osk0[kOskBytes], const uint8_t osk1[kOskBytes]) noexcept;

// The universal SMC OSK0/OSK1 values ("ourhardworkbythesewordsguarded...").
// Like the SMC keys every Intel Mac shipped with, these are the keys the kext
// checks against kAppleOskDigest; they are the same on all Macs.
void universal_osk(uint8_t osk0[kOskBytes], uint8_t osk1[kOskBytes]) noexcept;

// Thin OpenSSL wrappers for the kext's two block modes. The key is OSK0||OSK1
// (64 bytes) for Blowfish-CBC; AES-256-CBC takes the 32-byte OSK0 or OSK1.
// In-place (in == out) is supported.
bool blowfish_cbc_encrypt(const uint8_t* key, size_t key_len, const uint8_t iv[8],
                          const uint8_t* in, uint8_t* out, size_t len) noexcept;
bool blowfish_cbc_decrypt(const uint8_t* key, size_t key_len, const uint8_t iv[8],
                          const uint8_t* in, uint8_t* out, size_t len) noexcept;
bool aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t* in,
                        uint8_t* out, size_t len) noexcept;
bool aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t* in,
                        uint8_t* out, size_t len) noexcept;

// The initialized DSMOS transform (the kext's global state at 0x1fe2aa0).
class Transform {
 public:
  static constexpr uint32_t kPageSize = kPageBytes;

  // Initializes with an explicit OSK0 || OSK1 key (64 bytes). When
  // verify_digest is true the SHA-256 check must match kAppleOskDigest.
  Status init(const uint8_t key[kOskTotalBytes], bool verify_digest = false) noexcept;
  Status init_osk(const uint8_t osk0[kOskBytes], const uint8_t osk1[kOskBytes],
                  bool verify_digest = true) noexcept;
  // Initializes from the universal AppleSMC keys and verifies the digest.
  Status init_apple_smc() noexcept;

  bool initialized() const noexcept { return initialized_; }
  // Number of ops == 0 calls ("DSMOS++: WARNING -- Old Kernel").
  uint64_t legacy_warning_count() const noexcept { return legacy_warnings_; }

  // Mirrors `ret = dsmos_page_transform(from, to, src_offset, ops)`:
  // returns false without touching `to` when not initialized (the kext
  // returns 0xffffffff); otherwise transforms the 4 KiB page and returns true.
  bool transform(const void* from, void* to, uint64_t src_offset, uint32_t ops) noexcept;
  bool transform_page(void* page, uint64_t file_offset = 0,
                      uint32_t ops = kOpsBlowfish) noexcept;

 private:
  bool initialized_ = false;
  uint64_t legacy_warnings_ = 0;
  uint8_t key_[kOskTotalBytes] = {};
};

}  // namespace cider::dsmos
