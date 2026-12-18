// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework: open-source DSMOS (DontStealMacOSX) implementation.
// Uses OpenSSL libcrypto for SHA-256, Blowfish-CBC and AES-256-CBC. See
// dsmos.h for the reproduced kext contract and README.md for the
// reverse-engineering notes.

#include "dsmos.h"

#include <climits>
#include <cstring>

#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/sha.h>

namespace cider::dsmos {

namespace {

// Blowfish lives in OpenSSL 3's "legacy" provider; AES-256 is in "default".
// Keep both loaded for the process lifetime.
bool ensure_providers() noexcept {
  static const bool ok = [] {
    static OSSL_PROVIDER* const def = OSSL_PROVIDER_load(nullptr, "default");
    static OSSL_PROVIDER* const legacy = OSSL_PROVIDER_load(nullptr, "legacy");
    return def != nullptr && legacy != nullptr;
  }();
  return ok;
}

bool cbc_crypt(const EVP_CIPHER* cipher, int encrypt, const uint8_t* key, int key_len,
               const uint8_t* iv, const uint8_t* in, uint8_t* out, size_t len) noexcept {
  if (cipher == nullptr || key == nullptr || iv == nullptr || in == nullptr ||
      out == nullptr || len == 0 || len > static_cast<size_t>(INT_MAX)) {
    return false;
  }
  const int block = EVP_CIPHER_get_block_size(cipher);
  if (block <= 0 || (len % static_cast<size_t>(block)) != 0) return false;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr) return false;
  bool ok = EVP_CipherInit_ex(ctx, cipher, nullptr, nullptr, nullptr, encrypt) == 1;
  if (ok && key_len > 0) ok = EVP_CIPHER_CTX_set_key_length(ctx, key_len) == 1;
  if (ok) ok = EVP_CIPHER_CTX_set_padding(ctx, 0) == 1;
  if (ok) ok = EVP_CipherInit_ex(ctx, nullptr, nullptr, key, iv, encrypt) == 1;
  int outl = 0;
  int fin = 0;
  if (ok) ok = EVP_CipherUpdate(ctx, out, &outl, in, static_cast<int>(len)) == 1;
  if (ok) ok = EVP_CipherFinal_ex(ctx, out + outl, &fin) == 1;
  if (ok) ok = static_cast<size_t>(outl + fin) == len;
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

const EVP_CIPHER* blowfish_cipher() noexcept {
  if (!ensure_providers()) return nullptr;
  return EVP_bf_cbc();
}

const EVP_CIPHER* aes256_cipher() noexcept {
  return EVP_aes_256_cbc();
}

}  // namespace

void sha256(const void* data, size_t len, uint8_t out[32]) noexcept {
  SHA256(static_cast<const unsigned char*>(data), len, out);
}

void universal_osk(uint8_t osk0[kOskBytes], uint8_t osk1[kOskBytes]) noexcept {
  static constexpr char kOsk[] =
      "ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc";
  static_assert(sizeof(kOsk) - 1 == kOskTotalBytes, "OSK length");
  std::memcpy(osk0, kOsk, kOskBytes);
  std::memcpy(osk1, kOsk + kOskBytes, kOskBytes);
}

bool verify_osk(const uint8_t osk0[kOskBytes], const uint8_t osk1[kOskBytes]) noexcept {
  uint8_t key[kOskTotalBytes];
  std::memcpy(key, osk0, kOskBytes);
  std::memcpy(key + kOskBytes, osk1, kOskBytes);
  uint8_t digest[32];
  sha256(key, sizeof key, digest);
  uint8_t diff = 0;
  for (int i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(digest[i] ^ kAppleOskDigest[i]);
  return diff == 0;
}

bool blowfish_cbc_encrypt(const uint8_t* key, size_t key_len, const uint8_t iv[8],
                          const uint8_t* in, uint8_t* out, size_t len) noexcept {
  const EVP_CIPHER* cipher = blowfish_cipher();
  if (cipher == nullptr || key_len == 0 || key_len > static_cast<size_t>(INT_MAX)) {
    return false;
  }
  return cbc_crypt(cipher, /*encrypt=*/1, key, static_cast<int>(key_len), iv, in, out, len);
}

bool blowfish_cbc_decrypt(const uint8_t* key, size_t key_len, const uint8_t iv[8],
                          const uint8_t* in, uint8_t* out, size_t len) noexcept {
  const EVP_CIPHER* cipher = blowfish_cipher();
  if (cipher == nullptr || key_len == 0 || key_len > static_cast<size_t>(INT_MAX)) {
    return false;
  }
  return cbc_crypt(cipher, /*encrypt=*/0, key, static_cast<int>(key_len), iv, in, out, len);
}

bool aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t* in,
                        uint8_t* out, size_t len) noexcept {
  return cbc_crypt(aes256_cipher(), /*encrypt=*/1, key, 32, iv, in, out, len);
}

bool aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t* in,
                        uint8_t* out, size_t len) noexcept {
  return cbc_crypt(aes256_cipher(), /*encrypt=*/0, key, 32, iv, in, out, len);
}

Status Transform::init(const uint8_t key[kOskTotalBytes], bool verify_digest) noexcept {
  if (key == nullptr) return Status::invalid_argument;
  if (!ensure_providers()) return Status::crypto_error;
  if (verify_digest && !verify_osk(key, key + kOskBytes)) {
    initialized_ = false;
    return Status::bad_key;
  }
  std::memcpy(key_, key, kOskTotalBytes);
  initialized_ = true;
  legacy_warnings_ = 0;
  return Status::ok;
}

Status Transform::init_osk(const uint8_t osk0[kOskBytes], const uint8_t osk1[kOskBytes],
                           bool verify_digest) noexcept {
  if (osk0 == nullptr || osk1 == nullptr) return Status::invalid_argument;
  uint8_t key[kOskTotalBytes];
  std::memcpy(key, osk0, kOskBytes);
  std::memcpy(key + kOskBytes, osk1, kOskBytes);
  return init(key, verify_digest);
}

Status Transform::init_apple_smc() noexcept {
  uint8_t osk0[kOskBytes], osk1[kOskBytes];
  universal_osk(osk0, osk1);
  return init_osk(osk0, osk1, /*verify_digest=*/true);
}

bool Transform::transform(const void* from, void* to, uint64_t src_offset,
                          uint32_t ops) noexcept {
  if (!initialized_) return false;
  const uint8_t* in = static_cast<const uint8_t*>(from);
  uint8_t* out = static_cast<uint8_t*>(to);
  if (in == nullptr || out == nullptr) return false;
  (void)src_offset;  // unused by the kext hook, kept for signature fidelity

  static constexpr uint8_t kZero8[8] = {};
  static constexpr uint8_t kZero16[16] = {};
  if (ops == kOpsBlowfish) {
    return blowfish_cbc_decrypt(key_, sizeof key_, kZero8, in, out, kPageBytes);
  }
  if (ops == kOpsAes || ops == kOpsLegacy) {
    if (ops == kOpsLegacy) ++legacy_warnings_;
    // First 2 KiB with OSK0, second 2 KiB with OSK1; each is a separate CBC
    // stream starting from a zero IV.
    return aes256_cbc_decrypt(key_, kZero16, in, out, kPageBytes / 2) &&
           aes256_cbc_decrypt(key_ + kOskBytes, kZero16, in + kPageBytes / 2,
                              out + kPageBytes / 2, kPageBytes / 2);
  }
  std::memmove(out, in, kPageBytes);
  return true;
}

bool Transform::transform_page(void* page, uint64_t file_offset, uint32_t ops) noexcept {
  return transform(page, page, file_offset, ops);
}

}  // namespace cider::dsmos
