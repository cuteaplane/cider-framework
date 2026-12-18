// SPDX-License-Identifier: GPL-3.0-or-later
//
// Unit tests for the open-source DSMOS implementation: the OpenSSL-backed
// SHA-256 / Blowfish-CBC / AES-256-CBC wrappers, the AppleSMC key digest
// check, and the kext's page-transform ops semantics (Blowfish-CBC, legacy
// AES-CBC, old-kernel ops == 0 and the plain-copy fallback).

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "dsmos/dsmos.h"

namespace {

using cider::dsmos::Transform;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                            \
  do {                                                                         \
    ++g_checks;                                                                \
    if (!(cond)) {                                                             \
      ++g_failures;                                                            \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
    }                                                                          \
  } while (0)

std::string to_hex(const uint8_t* data, size_t len) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(digits[data[i] >> 4]);
    out.push_back(digits[data[i] & 0xf]);
  }
  return out;
}

std::vector<uint8_t> from_hex(const char* hex) {
  std::vector<uint8_t> out;
  const size_t n = std::strlen(hex);
  for (size_t i = 0; i + 1 < n; i += 2) {
    auto nib = [](char c) -> uint8_t {
      if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
      if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
      if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
      return 0;
    };
    out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
  }
  return out;
}

void test_sha256() {
  uint8_t out[32];
  cider::dsmos::sha256("abc", 3, out);
  CHECK(to_hex(out, 32) ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  cider::dsmos::sha256("", 0, out);
  CHECK(to_hex(out, 32) ==
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  const char* s = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  cider::dsmos::sha256(s, std::strlen(s), out);
  CHECK(to_hex(out, 32) ==
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

void test_blowfish_vectors() {
  // Official Blowfish ECB vectors, expressed as one CBC block with a zero IV.
  struct Vec {
    const char* key;
    const char* pt;
    const char* ct;
  };
  const Vec vecs[] = {
      {"0000000000000000", "0000000000000000", "4ef997456198dd78"},
      {"ffffffffffffffff", "ffffffffffffffff", "51866fd5b85ecb8a"},
      {"3000000000000000", "1000000000000001", "7d856f9a613063f2"},
      {"0123456789abcdef", "1111111111111111", "61f9c3802281b096"},
  };
  const uint8_t zero8[8] = {};
  for (const Vec& v : vecs) {
    const auto key = from_hex(v.key);
    const auto pt = from_hex(v.pt);
    const auto want = from_hex(v.ct);
    uint8_t out[8];
    CHECK(cider::dsmos::blowfish_cbc_encrypt(key.data(), key.size(), zero8, pt.data(), out,
                                             8));
    CHECK(std::memcmp(out, want.data(), 8) == 0);
    uint8_t back[8];
    CHECK(cider::dsmos::blowfish_cbc_decrypt(key.data(), key.size(), zero8, out, back, 8));
    CHECK(std::memcmp(back, pt.data(), 8) == 0);
  }
  // 64-byte key (OSK0 || OSK1): block 0001020304050607 encrypts to
  // 0ebce18ced0995f8 under the universal key.
  {
    uint8_t osk0[32], osk1[32], key[64];
    cider::dsmos::universal_osk(osk0, osk1);
    std::memcpy(key, osk0, 32);
    std::memcpy(key + 32, osk1, 32);
    const uint8_t pt[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    uint8_t out[8];
    CHECK(cider::dsmos::blowfish_cbc_encrypt(key, 64, zero8, pt, out, 8));
    CHECK(to_hex(out, 8) == "0ebce18ced0995f8");
  }
  // Blowfish-CBC round-trip and in-place symmetry, non-zero IV.
  {
    const uint8_t key[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                             0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
    const uint8_t iv[8] = {0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe};
    std::vector<uint8_t> pt(4096), ct(4096), back(4096);
    for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<uint8_t>(i * 37 + 11);
    CHECK(cider::dsmos::blowfish_cbc_encrypt(key, sizeof key, iv, pt.data(), ct.data(),
                                             pt.size()));
    CHECK(cider::dsmos::blowfish_cbc_decrypt(key, sizeof key, iv, ct.data(), back.data(),
                                             ct.size()));
    CHECK(back == pt);
    std::vector<uint8_t> inplace = ct;
    CHECK(cider::dsmos::blowfish_cbc_decrypt(key, sizeof key, iv, inplace.data(),
                                             inplace.data(), inplace.size()));
    CHECK(inplace == pt);
  }
}

void test_aes_vectors() {
  // FIPS-197 C.3 AES-256 vector (single block with zero IV).
  const auto key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  const auto pt = from_hex("00112233445566778899aabbccddeeff");
  const auto want = from_hex("8ea2b7ca516745bfeafc49904b496089");
  const uint8_t zero16[16] = {};
  uint8_t block[16];
  CHECK(cider::dsmos::aes256_cbc_encrypt(key.data(), zero16, pt.data(), block, 16));
  CHECK(std::memcmp(block, want.data(), 16) == 0);
  uint8_t back[16];
  CHECK(cider::dsmos::aes256_cbc_decrypt(key.data(), zero16, block, back, 16));
  CHECK(std::memcmp(back, pt.data(), 16) == 0);

  // NIST SP 800-38A F.2.5 CBC-AES256.Encrypt (4 blocks).
  const auto key2 = from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
  const auto iv2 = from_hex("000102030405060708090a0b0c0d0e0f");
  const auto pt2 = from_hex(
      "6bc1bee22e409f96e93d7e117393172a"
      "ae2d8a571e03ac9c9eb76fac45af8e51"
      "30c81c46a35ce411e5fbc1191a0a52ef"
      "f69f2445df4f9b17ad2b417be66c3710");
  const auto ct2 = from_hex(
      "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
      "9cfc4e967edb808d679f777bc6702c7d"
      "39f23369a9d9bacfa530e26304231461"
      "b2eb05e2c39be9fcda6c19078c6a9d1b");
  std::vector<uint8_t> c(64), p(64);
  CHECK(cider::dsmos::aes256_cbc_encrypt(key2.data(), iv2.data(), pt2.data(), c.data(), 64));
  CHECK(c == ct2);
  CHECK(cider::dsmos::aes256_cbc_decrypt(key2.data(), iv2.data(), c.data(), p.data(), 64));
  CHECK(p == pt2);

  // In-place round-trip over 4 KiB.
  std::vector<uint8_t> big(4096), bigct(4096);
  for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i * 13 + 5);
  CHECK(cider::dsmos::aes256_cbc_encrypt(key.data(), iv2.data(), big.data(), bigct.data(),
                                         big.size()));
  CHECK(cider::dsmos::aes256_cbc_decrypt(key.data(), iv2.data(), bigct.data(), bigct.data(),
                                         bigct.size()));
  CHECK(bigct == big);
}

void test_osk() {
  uint8_t osk0[32], osk1[32];
  cider::dsmos::universal_osk(osk0, osk1);
  CHECK(std::memcmp(osk0, "ourhardworkbythesewordsguardedpl", 32) == 0);
  CHECK(std::memcmp(osk1, "easedontsteal(c)AppleComputerInc", 32) == 0);
  CHECK(cider::dsmos::verify_osk(osk0, osk1));
  osk1[31] ^= 1;
  CHECK(!cider::dsmos::verify_osk(osk0, osk1));
}

void test_transform_semantics() {
  uint8_t osk0[32], osk1[32];
  cider::dsmos::universal_osk(osk0, osk1);
  uint8_t key[64];
  std::memcpy(key, osk0, 32);
  std::memcpy(key + 32, osk1, 32);

  Transform dsmos;
  CHECK(!dsmos.initialized());
  // Before initialization the kext returns 0xffffffff and writes nothing.
  {
    std::vector<uint8_t> in(4096, 0xaa), out(4096, 0x55);
    CHECK(!dsmos.transform(in.data(), out.data(), 0, cider::dsmos::kOpsBlowfish));
    CHECK(out[0] == 0x55 && out[4095] == 0x55);
  }
  {
    uint8_t bad[64];
    std::memcpy(bad, key, 64);
    bad[0] ^= 1;
    CHECK(dsmos.init(bad, /*verify_digest=*/true) == cider::dsmos::Status::bad_key);
    CHECK(!dsmos.initialized());
  }
  CHECK(dsmos.init_apple_smc() == cider::dsmos::Status::ok);
  CHECK(dsmos.initialized());

  std::vector<uint8_t> plain(4096);
  for (size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<uint8_t>(i * 29 + 7);
  const uint8_t zero8[8] = {};
  const uint8_t zero16[16] = {};

  // Blowfish-CBC page: CBC over the page with zero IV.
  {
    std::vector<uint8_t> cipher(4096), out(4096, 0);
    CHECK(cider::dsmos::blowfish_cbc_encrypt(key, sizeof key, zero8, plain.data(),
                                             cipher.data(), 4096));
    CHECK(dsmos.transform(cipher.data(), out.data(), 0x13000, cider::dsmos::kOpsBlowfish));
    CHECK(out == plain);
    // src_offset is not used: the same page at another offset transforms the
    // same way.
    std::fill(out.begin(), out.end(), 0);
    CHECK(dsmos.transform(cipher.data(), out.data(), 0x12000, cider::dsmos::kOpsBlowfish));
    CHECK(out == plain);
    // In-place.
    std::vector<uint8_t> inplace = cipher;
    CHECK(dsmos.transform_page(inplace.data(), 0x13000, cider::dsmos::kOpsBlowfish));
    CHECK(inplace == plain);
  }

  // Legacy AES-CBC page: first 2 KiB with OSK0, second 2 KiB with OSK1, each
  // with zero IV.
  {
    std::vector<uint8_t> cipher(4096), out(4096, 0);
    CHECK(cider::dsmos::aes256_cbc_encrypt(osk0, zero16, plain.data(), cipher.data(), 2048));
    CHECK(cider::dsmos::aes256_cbc_encrypt(osk1, zero16, plain.data() + 2048,
                                           cipher.data() + 2048, 2048));
    CHECK(dsmos.transform(cipher.data(), out.data(), 0, cider::dsmos::kOpsAes));
    CHECK(out == plain);
    const uint64_t before = dsmos.legacy_warning_count();
    std::fill(out.begin(), out.end(), 0);
    CHECK(dsmos.transform(cipher.data(), out.data(), 0, cider::dsmos::kOpsLegacy));
    CHECK(out == plain);
    CHECK(dsmos.legacy_warning_count() >= before + 1);
  }

  // Unknown ops: plain copy, still reported as handled.
  {
    std::vector<uint8_t> in(4096), out(4096, 0xcc);
    for (size_t i = 0; i < in.size(); ++i) in[i] = static_cast<uint8_t>(i * 3 + 1);
    CHECK(dsmos.transform(in.data(), out.data(), 0, 0x12345678u));
    CHECK(out == in);
  }
}

}  // namespace

int main() {
  test_sha256();
  test_blowfish_vectors();
  test_aes_vectors();
  test_osk();
  test_transform_semantics();
  if (g_failures != 0) {
    std::fprintf(stderr, "dsmos_test: %d/%d checks failed\n", g_failures, g_checks);
    return 1;
  }
  std::printf("dsmos_test: %d checks passed\n", g_checks);
  return 0;
}
