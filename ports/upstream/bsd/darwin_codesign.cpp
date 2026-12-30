// SPDX-License-Identifier: GPL-3.0-or-later
#include "darwin_codesign.h"

#include "darwin.h"
#include "../../../guest/installer/adhoc_sign.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace cider::upstream::bsd::codesign {
namespace {
namespace d = idroid::darwin;

// Darwin value; not present in kernel/darwin.h's Linux errno mapping table.
constexpr int kDarwinEBADEXEC = 85;
constexpr uint64_t kMaxSignatureBlob = 40ULL * 1024ULL * 1024ULL;

constexpr uint32_t kMachoMagic64 = 0xfeedfacf;
constexpr uint32_t kCsMagicCodeDirectory = 0xfade0c02;
constexpr uint32_t kCsMagicEmbeddedSignature = 0xfade0cc0;
constexpr uint32_t kCsMagicEmbeddedEntitlements = 0xfade7171;
constexpr uint32_t kCsMagicEmbeddedDerEntitlements = 0xfade7172;
constexpr uint32_t kCsMagicEmbeddedLaunchConstraint = 0xfade8181;
constexpr uint32_t kCsSlotCodeDirectory = 0;
constexpr uint32_t kCsSlotAlternateFirst = 0x1000;
constexpr uint32_t kCsSlotAlternateLimit = 0x1005;
constexpr uint32_t kCsSlotRequirements = 2;
constexpr uint32_t kCsSlotEntitlements = 5;
constexpr uint32_t kCsSlotDerEntitlements = 7;
constexpr uint32_t kCsSlotLaunchConstraintSelf = 8;
constexpr uint32_t kCsSlotLaunchConstraintParent = 9;
constexpr uint32_t kCsSlotLaunchConstraintResponsible = 10;
constexpr uint32_t kCsSlotLibraryConstraint = 11;
constexpr uint32_t kCsSlotSignature = 0x10000;
constexpr uint32_t kCsVersionSupportsScatter = 0x20100;
constexpr uint32_t kCsVersionSupportsTeamId = 0x20200;
constexpr uint32_t kCsVersionSupportsCodeLimit64 = 0x20300;
constexpr uint32_t kCsVersionSupportsExecSeg = 0x20400;
constexpr uint32_t kCsVersionSupportsRuntime = 0x20500;
constexpr uint32_t kCsVersionSupportsLinkage = 0x20600;

inline uint32_t be32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
         (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t be64(const uint8_t* p) {
  return (uint64_t(be32(p)) << 32) | be32(p + 4);
}
inline uint32_t rotl32(uint32_t x, unsigned n) {
  return (x << n) | (x >> (32 - n));
}
inline uint32_t rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32 - n));
}
inline uint64_t rotr64(uint64_t x, unsigned n) {
  return (x >> n) | (x << (64 - n));
}

void sha1(const uint8_t* data, size_t len, uint8_t out[48]) {
  uint32_t h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe,
           h3 = 0x10325476, h4 = 0xc3d2e1f0;
  auto compress = [&](const uint8_t* blk) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = be32(blk + i * 4);
    for (int i = 16; i < 80; ++i)
      w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h0, b = h1, c = h2, d0 = h3, e = h4;
    for (int i = 0; i < 80; ++i) {
      uint32_t f, k;
      if (i < 20) {
        f = (b & c) | ((~b) & d0);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d0;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d0) | (c & d0);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d0;
        k = 0xca62c1d6;
      }
      const uint32_t t = rotl32(a, 5) + f + e + k + w[i];
      e = d0;
      d0 = c;
      c = rotl32(b, 30);
      b = a;
      a = t;
    }
    h0 += a;
    h1 += b;
    h2 += c;
    h3 += d0;
    h4 += e;
  };
  size_t off = 0;
  for (; off + 64 <= len; off += 64) compress(data + off);
  uint8_t tail[128]{};
  const size_t rem = len - off;
  if (rem) std::memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  const size_t total = rem < 56 ? 64 : 128;
  const uint64_t bits = uint64_t(len) * 8;
  for (int i = 0; i < 8; ++i)
    tail[total - 1 - i] = static_cast<uint8_t>(bits >> (i * 8));
  compress(tail);
  if (total == 128) compress(tail + 64);
  const uint32_t h[5] = {h0, h1, h2, h3, h4};
  for (int i = 0; i < 5; ++i) {
    out[i * 4 + 0] = static_cast<uint8_t>(h[i] >> 24);
    out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
    out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
    out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
  }
}

void sha256(const uint8_t* data, size_t len, uint8_t out[48]) {
  static constexpr uint32_t kK[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  };
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  auto compress = [&](const uint8_t* blk) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = be32(blk + i * 4);
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d0 = h[3],
             e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t t1 = hh + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = s0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d0 + t1;
      d0 = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d0;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  };
  size_t off = 0;
  for (; off + 64 <= len; off += 64) compress(data + off);
  uint8_t tail[128]{};
  const size_t rem = len - off;
  if (rem) std::memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  const size_t total = rem < 56 ? 64 : 128;
  const uint64_t bits = uint64_t(len) * 8;
  for (int i = 0; i < 8; ++i)
    tail[total - 1 - i] = static_cast<uint8_t>(bits >> (i * 8));
  compress(tail);
  if (total == 128) compress(tail + 64);
  for (int i = 0; i < 8; ++i) {
    out[i * 4 + 0] = static_cast<uint8_t>(h[i] >> 24);
    out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
    out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
    out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
  }
}

void sha384(const uint8_t* data, size_t len, uint8_t out[48]) {
  static constexpr uint64_t kK[80] = {
      0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
      0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
      0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
      0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
      0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
      0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
      0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
      0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
      0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
      0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
      0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
      0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
      0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
      0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
      0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
      0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
      0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
      0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
      0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
      0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
  };
  uint64_t h[8] = {
      0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
      0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
  auto compress = [&](const uint8_t* blk) {
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = be64(blk + i * 8);
    for (int i = 16; i < 80; ++i) {
      const uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
      const uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h[0], b = h[1], c = h[2], d0 = h[3],
             e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; ++i) {
      const uint64_t s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      const uint64_t ch = (e & f) ^ ((~e) & g);
      const uint64_t t1 = hh + s1 + ch + kK[i] + w[i];
      const uint64_t s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint64_t t2 = s0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d0 + t1;
      d0 = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d0;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  };
  size_t off = 0;
  for (; off + 128 <= len; off += 128) compress(data + off);
  uint8_t tail[256]{};
  const size_t rem = len - off;
  if (rem) std::memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  const size_t total = rem < 112 ? 128 : 256;
  const uint64_t bits = uint64_t(len) * 8;
  for (int i = 0; i < 8; ++i)
    tail[total - 1 - i] = static_cast<uint8_t>(bits >> (i * 8));
  compress(tail);
  if (total == 256) compress(tail + 128);
  for (int i = 0; i < 6; ++i) {
    for (int j = 0; j < 8; ++j)
      out[i * 8 + j] = static_cast<uint8_t>(h[i] >> (56 - j * 8));
  }
}

struct HashInfo {
  uint8_t effective_size = 0;
  uint8_t rank = 0;
};

HashInfo hash_info(uint8_t type) {
  switch (type) {
    case 1: return {20, 1};  // SHA1
    case 2: return {32, 3};  // SHA256
    case 3: return {20, 2};  // SHA256 truncated
    case 4: return {48, 4};  // SHA384
    default: return {};
  }
}

void compute_hash(uint8_t type, const uint8_t* data, size_t len, uint8_t out[48]) {
  // Caller checked hash_info(); keep the switch total for -Wswitch safety.
  if (type == 1) sha1(data, len, out);
  else if (type == 3) sha256(data, len, out);
  else if (type == 2) sha256(data, len, out);
  else if (type == 4) sha384(data, len, out);
}

struct ParsedCodeDirectory {
  const uint8_t* bytes = nullptr;
  uint32_t length = 0;
  uint32_t version = 0;
  uint32_t flags = 0;
  uint32_t hash_offset = 0;
  uint32_t ident_offset = 0;
  uint32_t special_slots = 0;
  uint32_t code_slots = 0;
  uint32_t code_limit = 0;
  uint32_t scatter_offset = 0;
  uint32_t team_offset = 0;
  uint8_t hash_size = 0;
  uint8_t hash_type = 0;
  uint8_t platform = 0;
  uint8_t page_shift = 0;
  uint8_t effective_hash_size = 0;
  uint8_t hash_rank = 0;
};

bool parse_code_directory(const uint8_t* p, size_t length, ParsedCodeDirectory& out) {
  if (length < 44 || be32(p) != kCsMagicCodeDirectory) return false;
  ParsedCodeDirectory cd;
  cd.bytes = p;
  cd.length = be32(p + 4);
  if (cd.length < 44 || cd.length > length) return false;
  cd.version = be32(p + 8);
  cd.flags = be32(p + 12);
  cd.hash_offset = be32(p + 16);
  cd.ident_offset = be32(p + 20);
  cd.special_slots = be32(p + 24);
  cd.code_slots = be32(p + 28);
  cd.code_limit = be32(p + 32);
  cd.hash_size = p[36];
  cd.hash_type = p[37];
  cd.platform = p[38];
  cd.page_shift = p[39];

  size_t min_length = 44;
  if (cd.version >= kCsVersionSupportsScatter) min_length = 48;
  if (cd.version >= kCsVersionSupportsTeamId) min_length = 52;
  if (cd.version >= kCsVersionSupportsCodeLimit64) min_length = 64;
  if (cd.version >= kCsVersionSupportsExecSeg) min_length = 88;
  if (cd.version >= kCsVersionSupportsRuntime) min_length = 96;
  if (cd.version >= kCsVersionSupportsLinkage) min_length = 108;
  if (cd.length < min_length) return false;

  if (cd.page_shift != 12 && cd.page_shift != 14) return false;
  const HashInfo hi = hash_info(cd.hash_type);
  if (!hi.rank || cd.hash_size != hi.effective_size) return false;
  cd.effective_hash_size = hi.effective_size;
  cd.hash_rank = hi.rank;

  if (cd.hash_offset > cd.length) return false;
  if (cd.special_slots > cd.hash_offset / cd.hash_size) return false;
  if (cd.code_slots > (cd.length - cd.hash_offset) / cd.hash_size) return false;

  if (cd.version >= kCsVersionSupportsScatter) cd.scatter_offset = be32(p + 44);
  if (cd.version >= kCsVersionSupportsTeamId) cd.team_offset = be32(p + 48);

  if (cd.scatter_offset) {
    if (cd.scatter_offset > cd.length) return false;
    size_t pos = cd.scatter_offset;
    uint32_t prev_base = 0;
    bool first = true;
    uint64_t pages = 0;
    while (true) {
      if (pos + 24 > cd.length) return false;
      const uint32_t count = be32(p + pos);
      const uint32_t base = be32(p + pos + 4);
      if (count == 0) break;
      if (!first && base <= prev_base) return false;
      first = false;
      prev_base = base;
      pages += count;
      if (pages > cd.code_slots) return false;
      pos += 24;
    }
  }

  if (cd.ident_offset > cd.length) return false;
  if (cd.ident_offset &&
      std::memchr(p + cd.ident_offset, 0, cd.length - cd.ident_offset) == nullptr)
    return false;
  if (cd.version >= kCsVersionSupportsTeamId && cd.team_offset) {
    if (cd.team_offset > cd.length ||
        std::memchr(p + cd.team_offset, 0, cd.length - cd.team_offset) == nullptr)
      return false;
  }
  // The runtime header ends at byte 96. Before linkage was introduced,
  // the signing identifier can start there (including on macOS 27).
  if (cd.version >= kCsVersionSupportsLinkage) {
    const uint8_t linkage_type = p[96];
    if (linkage_type) {
      const uint32_t linkage_offset = be32(p + 100);
      const uint32_t linkage_size = be32(p + 104);
      if (linkage_offset > cd.length || linkage_size > cd.length - linkage_offset)
        return false;
    }
  }
  // XNU treats a zero-length covered range as invalid when adding a blob.
  if (cd.code_limit == 0) return false;
  out = cd;
  return true;
}

bool pread_exact(int fd, uint64_t offset, void* dst, size_t length) {
  if (length == 0) return true;
  if (offset > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) ||
      length > static_cast<size_t>(std::numeric_limits<int64_t>::max() - static_cast<int64_t>(offset))) {
    errno = EINVAL;
    return false;
  }
  auto* out = static_cast<uint8_t*>(dst);
  size_t done = 0;
  while (done < length) {
    const ssize_t got = ::pread(fd, out + done, length - done,
                                static_cast<off_t>(offset + done));
    if (got < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (got == 0) {
      errno = EIO;
      return false;
    }
    done += static_cast<size_t>(got);
  }
  return true;
}

namespace {
constexpr char kDisableLibraryValidationEntitlement[] =
    "com.apple.security.cs.disable-library-validation";

using Plist = std::unique_ptr<AdhocPlistVal, decltype(&adhoc_plist_free)>;

struct BinaryPlistValue {
  enum class Kind : uint8_t { Other, Bool, String, Dictionary } kind = Kind::Other;
  bool bool_value = false;
  bool is_disable_library_validation = false;
};

class BinaryPlistReader {
 public:
  BinaryPlistReader(const uint8_t* data, size_t length)
      : data_(data), length_(length) {}

  bool parse(bool& enabled) {
    enabled = false;
    if (!data_ || length_ < 40 || std::memcmp(data_, "bplist00", 8) != 0) return false;
    const uint8_t* trailer = data_ + length_ - 32;
    const uint8_t offset_size = trailer[6];
    const uint8_t ref_size = trailer[7];
    const uint64_t object_count = be64(trailer + 8);
    const uint64_t top_object = be64(trailer + 16);
    const uint64_t offset_table = be64(trailer + 24);
    if ((offset_size != 1 && offset_size != 2 && offset_size != 4 && offset_size != 8) ||
        (ref_size != 1 && ref_size != 2 && ref_size != 4 && ref_size != 8) ||
        object_count == 0 || object_count > kMaxObjects || top_object >= object_count ||
        offset_table < 8 || offset_table > length_ - 32 ||
        object_count > (length_ - 32 - static_cast<size_t>(offset_table)) / offset_size)
      return false;
    object_count_ = static_cast<size_t>(object_count);
    ref_size_ = ref_size;
    offset_table_ = static_cast<size_t>(offset_table);
    offsets_.resize(object_count_);
    state_.assign(object_count_, 0);
    values_.resize(object_count_);
    for (size_t i = 0; i < object_count_; ++i) {
      uint64_t offset = 0;
      if (!read_uint(offset_table_ + i * offset_size, offset_size, offset) ||
          offset < 8 || offset >= offset_table_ || (i && offset <= offsets_[i - 1]))
        return false;
      offsets_[i] = static_cast<size_t>(offset);
    }
    BinaryPlistValue root;
    if (!parse_object(static_cast<size_t>(top_object), 0, root) ||
        root.kind != BinaryPlistValue::Kind::Dictionary)
      return false;
    enabled = root.is_disable_library_validation;
    return true;
  }

 private:
  static constexpr size_t kMaxObjects = 262144;
  static constexpr unsigned kMaxDepth = 32;

  bool read_uint(size_t position, size_t width, uint64_t& value) const {
    if (width == 0 || width > 8 || position > length_ || width > length_ - position) return false;
    value = 0;
    for (size_t i = 0; i < width; ++i) value = (value << 8) | data_[position + i];
    return true;
  }

  bool object_bounds(size_t index, size_t& begin, size_t& end) const {
    if (index >= object_count_) return false;
    begin = offsets_[index];
    end = index + 1 < object_count_ ? offsets_[index + 1] : offset_table_;
    return begin < end && end <= length_ - 32;
  }

  bool read_count(uint8_t info, size_t& position, size_t end, size_t& count) const {
    if (info < 0x0f) {
      count = info;
      return true;
    }
    if (position >= end || (data_[position] >> 4) != 0x1) return false;
    const uint8_t int_info = data_[position++] & 0x0f;
    if (int_info > 3) return false;
    const size_t width = size_t{1} << int_info;
    uint64_t value = 0;
    if (position > end || width > end - position || !read_uint(position, width, value)) return false;
    position += width;
    if (value > kMaxObjects) return false;
    count = static_cast<size_t>(value);
    return true;
  }

  bool read_ref(size_t& position, size_t end, size_t& index) const {
    uint64_t value = 0;
    if (position > end || ref_size_ > end - position || !read_uint(position, ref_size_, value) ||
        value >= object_count_)
      return false;
    position += ref_size_;
    index = static_cast<size_t>(value);
    return true;
  }

  bool parse_utf16_string(size_t begin, size_t units, size_t end, bool& target) const {
    if (units > (end - begin) / 2 || begin + units * 2 != end) return false;
    target = units == std::strlen(kDisableLibraryValidationEntitlement);
    for (size_t i = 0; i < units; ++i) {
      const uint16_t unit = uint16_t(data_[begin + i * 2]) << 8 | data_[begin + i * 2 + 1];
      if (unit >= 0xd800 && unit <= 0xdbff) {
        if (i + 1 >= units) return false;
        const uint16_t next = uint16_t(data_[begin + (i + 1) * 2]) << 8 |
                              data_[begin + (i + 1) * 2 + 1];
        if (next < 0xdc00 || next > 0xdfff) return false;
        ++i;
        target = false;
      } else if (unit >= 0xdc00 && unit <= 0xdfff) {
        return false;
      } else if (target && (unit > 0x7f ||
                           unit != static_cast<uint16_t>(kDisableLibraryValidationEntitlement[i]))) {
        target = false;
      }
    }
    return true;
  }

  bool parse_object(size_t index, unsigned depth, BinaryPlistValue& out) {
    if (depth > kMaxDepth || index >= object_count_) return false;
    if (state_[index] == 1) return false;
    if (state_[index] == 2) {
      out = values_[index];
      return true;
    }
    size_t begin = 0, end = 0;
    if (!object_bounds(index, begin, end) || begin >= end) return false;
    state_[index] = 1;
    BinaryPlistValue value;
    const uint8_t type = data_[begin] >> 4;
    const uint8_t info = data_[begin] & 0x0f;
    size_t position = begin + 1;
    auto fail = [&]() {
      state_[index] = 0;
      return false;
    };
    if (type == 0x0) {
      if (info == 0x8 || info == 0x9) {
        if (position != end) return fail();
        value.kind = BinaryPlistValue::Kind::Bool;
        value.bool_value = info == 0x9;
      } else if (info == 0x0 && position == end) {
        value.kind = BinaryPlistValue::Kind::Other;
      } else {
        return fail();
      }
    } else if (type == 0x1) {
      if (info > 3) return fail();
      const size_t width = size_t{1} << info;
      if (width > end - position || position + width != end) return fail();
      value.kind = BinaryPlistValue::Kind::Other;
    } else if (type == 0x2) {
      if (info != 2 && info != 3) return fail();
      const size_t width = size_t{1} << info;
      if (width > end - position || position + width != end) return fail();
    } else if (type == 0x3) {
      if (info != 3 || position + 8 != end) return fail();
    } else if (type == 0x4 || type == 0x5 || type == 0x6) {
      size_t count = 0;
      if (!read_count(info, position, end, count)) return fail();
      if (type == 0x4) {
        if (count > end - position || position + count != end) return fail();
      } else if (type == 0x5) {
        if (count > end - position || position + count != end ||
            std::memchr(data_ + position, '\0', count) != nullptr)
          return fail();
        value.kind = BinaryPlistValue::Kind::String;
        value.is_disable_library_validation =
            count == std::strlen(kDisableLibraryValidationEntitlement) &&
            std::memcmp(data_ + position, kDisableLibraryValidationEntitlement, count) == 0;
      } else {
        bool target = false;
        if (!parse_utf16_string(position, count, end, target)) return fail();
        value.kind = BinaryPlistValue::Kind::String;
        value.is_disable_library_validation = target;
      }
    } else if (type == 0x8) {
      const size_t width = size_t(info) + 1;
      if (width > 8 || width > end - position || position + width != end) return fail();
    } else if (type == 0xa || type == 0xc) {
      size_t count = 0;
      if (!read_count(info, position, end, count) || count > (end - position) / ref_size_ ||
          position + count * ref_size_ != end)
        return fail();
      for (size_t i = 0; i < count; ++i) {
        size_t child = 0;
        if (!read_ref(position, end, child)) return fail();
        BinaryPlistValue ignored;
        if (!parse_object(child, depth + 1, ignored)) return fail();
      }
    } else if (type == 0xd) {
      size_t count = 0;
      if (!read_count(info, position, end, count) || count > (end - position) / (2 * ref_size_) ||
          position + count * 2 * ref_size_ != end)
        return fail();
      std::vector<size_t> keys(count);
      for (size_t i = 0; i < count; ++i)
        if (!read_ref(position, end, keys[i])) return fail();
      bool disable = false;
      for (size_t i = 0; i < count; ++i) {
        size_t child = 0;
        if (!read_ref(position, end, child)) return fail();
        BinaryPlistValue key, val;
        if (!parse_object(keys[i], depth + 1, key) || key.kind != BinaryPlistValue::Kind::String ||
            !parse_object(child, depth + 1, val))
          return fail();
        if (key.is_disable_library_validation)
          disable = val.kind == BinaryPlistValue::Kind::Bool && val.bool_value;
      }
      value.kind = BinaryPlistValue::Kind::Dictionary;
      value.is_disable_library_validation = disable;
    } else {
      return fail();
    }
    state_[index] = 2;
    values_[index] = value;
    out = value;
    return true;
  }

  const uint8_t* data_ = nullptr;
  size_t length_ = 0;
  size_t object_count_ = 0;
  size_t offset_table_ = 0;
  size_t ref_size_ = 0;
  std::vector<uint64_t> offsets_;
  std::vector<uint8_t> state_;
  std::vector<BinaryPlistValue> values_;
};

bool parse_binary_entitlements(const uint8_t* data, size_t length, bool& enabled) {
  return BinaryPlistReader(data, length).parse(enabled);
}

bool parse_entitlement_blob(const uint8_t* bytes, uint32_t length, uint32_t magic,
                            bool& enabled, Plist& dict) {
  if (!bytes || length <= 8 || be32(bytes) != magic || be32(bytes + 4) != length)
    return false;
  const uint8_t* payload = bytes + 8;
  const size_t size = length - 8;
  if (size > 4 * 1024 * 1024) return false;
  const bool xml = magic == kCsMagicEmbeddedEntitlements;
  if (xml && size >= 8 && std::memcmp(payload, "bplist00", 8) == 0)
    return parse_binary_entitlements(payload, size, enabled);
  AdhocPlistVal* parsed = nullptr;
  const auto parse = xml ? adhoc_plist_parse_xml : adhoc_plist_parse_der;
  if (!parse(payload, size, &parsed) || !parsed) return false;
  dict.reset(parsed);
  const auto* value = adhoc_plist_dict_find(parsed, kDisableLibraryValidationEntitlement);
  enabled = value && value->kind == ADHOC_PLIST_BOOL && value->u.b;
  return true;
}

}  // namespace
int verify_superblob(const uint8_t* blob, size_t blob_size, uint64_t slice_offset,
                     int fd, uint64_t file_size, AttachedSignature& out) {
  if (blob_size < 12 || be32(blob) != kCsMagicEmbeddedSignature) return kDarwinEBADEXEC;
  const uint32_t super_length = be32(blob + 4);
  if (super_length < 12 || super_length > blob_size) return kDarwinEBADEXEC;
  const uint32_t count = be32(blob + 8);
  if (count > (super_length - 12) / 8) return kDarwinEBADEXEC;

  struct Slot {
    uint32_t type;
    const uint8_t* bytes;
    uint32_t length;
  };
  std::vector<Slot> slots;
  slots.reserve(count);
  ParsedCodeDirectory best;
  bool have_best = false;

  for (uint32_t i = 0; i < count; ++i) {
    const uint32_t type = be32(blob + 12 + i * 8);
    const uint32_t offset = be32(blob + 16 + i * 8);
    if (offset > super_length || super_length - offset < 8) return kDarwinEBADEXEC;
    const uint8_t* sub = blob + offset;
    const uint32_t magic = be32(sub);
    const uint32_t sub_length = be32(sub + 4);
    if (sub_length < 8 || sub_length > super_length - offset) return kDarwinEBADEXEC;

    if (type == kCsSlotCodeDirectory ||
        (type >= kCsSlotAlternateFirst && type < kCsSlotAlternateLimit)) {
      if (magic != kCsMagicCodeDirectory) return kDarwinEBADEXEC;
      ParsedCodeDirectory cd;
      if (!parse_code_directory(sub, sub_length, cd)) return kDarwinEBADEXEC;
      if (have_best && cd.hash_rank == best.hash_rank) return kDarwinEBADEXEC;
      if (!have_best || cd.hash_rank > best.hash_rank) {
        best = cd;
        have_best = true;
      }
    } else if (type == kCsSlotEntitlements) {
      if (magic != kCsMagicEmbeddedEntitlements) return kDarwinEBADEXEC;
      for (const auto& existing : slots)
        if (existing.type == type) return kDarwinEBADEXEC;
    } else if (type == kCsSlotDerEntitlements) {
      if (magic != kCsMagicEmbeddedDerEntitlements) return kDarwinEBADEXEC;
      for (const auto& existing : slots)
        if (existing.type == type) return kDarwinEBADEXEC;
    } else if (type == kCsSlotLaunchConstraintSelf ||
               type == kCsSlotLaunchConstraintParent ||
               type == kCsSlotLaunchConstraintResponsible ||
               type == kCsSlotLibraryConstraint) {
      if (magic != kCsMagicEmbeddedLaunchConstraint) return kDarwinEBADEXEC;
      for (const auto& existing : slots)
        if (existing.type == type) return kDarwinEBADEXEC;
    } else if (type == kCsSlotRequirements) {
      // Requirements blob is a hashed special slot; its magic is validated by
      // the special-slot digest below when the CodeDirectory covers it.
    } else if (type == kCsSlotSignature) {
      out.has_cms = sub_length > 8;
    }
    slots.push_back({type, sub, sub_length});
  }
  if (!have_best) return kDarwinEBADEXEC;
  if (best.code_limit > file_size - slice_offset) return kDarwinEBADEXEC;

  uint8_t digest[48]{};
  // Verify any special-slot blob present in the SuperBlob against the
  // corresponding negative CodeDirectory hash slot.
  for (const auto& slot : slots) {
    if (slot.type == 0 || slot.type > best.special_slots || slot.type > 11) continue;
    compute_hash(best.hash_type, slot.bytes, slot.length, digest);
    const uint64_t slot_offset =
        uint64_t(best.hash_offset) - uint64_t(slot.type) * best.hash_size;
    if (std::memcmp(best.bytes + slot_offset, digest, best.effective_hash_size) != 0)
      return kDarwinEBADEXEC;
  }

  // Entitlements are only trusted after their special-slot hashes have been
  // checked.  When both representations are present, require both to parse
  // and agree; a malformed or conflicting DER/XML plist never grants LV.
  const Slot* xml_entitlements = nullptr;
  const Slot* der_entitlements = nullptr;
  for (const auto& slot : slots) {
    if (slot.type == kCsSlotEntitlements) xml_entitlements = &slot;
    if (slot.type == kCsSlotDerEntitlements) der_entitlements = &slot;
  }
  Plist xml(nullptr, adhoc_plist_free), der(nullptr, adhoc_plist_free);
  bool xml_enabled = false;
  bool der_enabled = false;
  const bool xml_valid =
      !xml_entitlements ||
      (best.special_slots >= kCsSlotEntitlements &&
       parse_entitlement_blob(xml_entitlements->bytes, xml_entitlements->length,
                             kCsMagicEmbeddedEntitlements, xml_enabled, xml));
  const bool der_valid =
      !der_entitlements ||
      (best.special_slots >= kCsSlotDerEntitlements &&
       parse_entitlement_blob(der_entitlements->bytes, der_entitlements->length,
                             kCsMagicEmbeddedDerEntitlements, der_enabled, der));
  out.disable_library_validation =
      xml_valid && der_valid &&
      ((xml_entitlements && der_entitlements && xml_enabled && der_enabled) ||
       (xml_entitlements && !der_entitlements && xml_enabled) ||
       (!xml_entitlements && der_entitlements && der_enabled));

  const uint64_t page_bytes = uint64_t{1} << best.page_shift;
  const uint64_t pages_needed =
      (uint64_t(best.code_limit) + page_bytes - 1) / page_bytes;
  std::vector<uint8_t> page(static_cast<size_t>(page_bytes));
  auto verify_page = [&](uint64_t hash_slot, uint64_t page_index) -> int {
    if (hash_slot >= best.code_slots) return kDarwinEBADEXEC;
    const uint64_t page_offset = page_index * page_bytes;
    if (page_offset >= best.code_limit) return 0;
    const size_t chunk = static_cast<size_t>(
        std::min<uint64_t>(page_bytes, uint64_t(best.code_limit) - page_offset));
    if (!pread_exact(fd, slice_offset + page_offset, page.data(), chunk)) {
      return errno == EINVAL ? kDarwinEBADEXEC : d::err(errno);
    }
    uint8_t page_digest[48]{};
    compute_hash(best.hash_type, page.data(), chunk, page_digest);
    const uint8_t* expected =
        best.bytes + best.hash_offset + hash_slot * best.hash_size;
    if (std::memcmp(expected, page_digest, best.effective_hash_size) != 0)
      return kDarwinEBADEXEC;
    return 0;
  };

  if (best.scatter_offset == 0) {
    if (pages_needed > best.code_slots) return kDarwinEBADEXEC;
    for (uint64_t page_index = 0; page_index < pages_needed; ++page_index) {
      const int err = verify_page(page_index, page_index);
      if (err) return err;
    }
  } else {
    uint64_t hash_index = 0;
    size_t pos = best.scatter_offset;
    while (true) {
      if (pos + 24 > best.length) return kDarwinEBADEXEC;
      const uint32_t count = be32(best.bytes + pos);
      const uint32_t base = be32(best.bytes + pos + 4);
      if (count == 0) break;
      for (uint32_t i = 0; i < count; ++i) {
        const int err = verify_page(hash_index + i, uint64_t(base) + i);
        if (err) return err;
      }
      hash_index += count;
      pos += 24;
    }
  }

  // Evaluate queries against the signed image, never the path after exec.
  // An unverified slot or an unsupported encoding supplies no positive facts.
  if (xml_valid && der_valid && (!xml_entitlements || xml) &&
      (!xml || !der || adhoc_plist_equal(xml.get(), der.get()))) {
    out.entitlements_valid = true;
    if (const auto* dict = der ? der.get() : xml.get()) {
      for (size_t i = 0; i < dict->u.dict.count; ++i) {
        const auto& entry = dict->u.dict.entries[i];
        std::optional<bool> boolean;
        if (entry.val->kind == ADHOC_PLIST_BOOL) boolean = entry.val->u.b;
        out.entitlements.push_back({entry.key, boolean});
      }
    }
  }

  compute_hash(best.hash_type, best.bytes, best.length, digest);
  std::memcpy(out.cdhash, digest, sizeof out.cdhash);
  out.hash_type = best.hash_type;
  out.end_offset = (uint64_t(best.code_limit) + page_bytes - 1) & ~(page_bytes - 1);
  out.flags = best.flags;
  out.platform = best.platform;
  if (best.ident_offset) {
    const char* ident = reinterpret_cast<const char*>(best.bytes + best.ident_offset);
    std::strncpy(out.identifier, ident, sizeof(out.identifier) - 1);
    out.identifier[sizeof(out.identifier) - 1] = '\0';
  }
  if (best.version >= kCsVersionSupportsTeamId && best.team_offset) {
    const char* team = reinterpret_cast<const char*>(best.bytes + best.team_offset);
    std::strncpy(out.team_id, team, sizeof(out.team_id) - 1);
    out.team_id[sizeof(out.team_id) - 1] = '\0';
  }
  return 0;
}

// DER property-list envelope used by AMFI call 102. Accept only the version
// and single top-level entitlement query we can evaluate. Checking each pair
// and consuming the full sequence prevents dropping an additional condition.
using Bytes = std::span<const uint8_t>;
bool take(Bytes& bytes, uint8_t tag, Bytes& value) {
  size_t pos = 0, start = 0, length = 0;
  uint8_t actual = 0;
  if (!adhoc_der_read_tlv(bytes.data(), bytes.size(), &pos, &actual, &start, &length) ||
      actual != tag) return false;
  value = bytes.subspan(start, length);
  bytes = bytes.subspan(pos);
  return true;
}

bool pair_value(Bytes& dict, std::string_view name, uint8_t tag, Bytes& value) {
  Bytes pair, key;
  return take(dict, 0x30, pair) && take(pair, 0x0c, key) &&
         std::ranges::equal(name, key) && take(pair, tag, value) && pair.empty();
}

bool integer_pair(Bytes& dict, std::string_view name, uint8_t number) {
  Bytes value;
  return pair_value(dict, name, 2, value) && value.size() == 1 && value[0] == number;
}

bool entitlement_query(Bytes input, Bytes& query) {
  Bytes body, version, dict, reqs, entitlement;
  return take(input, 0x70, body) && input.empty() &&
         take(body, 2, version) && version.size() == 1 && version[0] == 1 &&
         take(body, 0xb0, dict) && body.empty() &&
         integer_pair(dict, "ccat", 0) && integer_pair(dict, "comp", 1) &&
         pair_value(dict, "reqs", 0xb0, reqs) &&
         integer_pair(dict, "vers", 1) && dict.empty() &&
         pair_value(reqs, "entitlements", 0xb0, entitlement) && reqs.empty() &&
         pair_value(entitlement, "$query", 0x30, query) && entitlement.empty();
}

bool query_step(Bytes& query, uint8_t opcode, uint8_t tag, Bytes& operand) {
  Bytes step, op;
  return take(query, 0x30, step) && take(step, 2, op) &&
         op.size() == 1 && op[0] == opcode &&
         take(step, tag, operand) && step.empty();
}

}  // namespace

ConstraintResult match_constraint(const AttachedSignature& signature, Bytes requirement) {
  Bytes query, key;
  if (!signature.entitlements_valid || !entitlement_query(requirement, query) ||
      !query_step(query, 1, 0x0c, key) || key.empty() ||
      !std::ranges::all_of(key, [](uint8_t c) { return c >= 0x21 && c <= 0x7e; }))
    return ConstraintResult::Invalid;
  // XPC peer requirements can follow the key lookup with an equality
  // operation. Only accept the observed boolean form and canonical DER.
  std::optional<bool> expected;
  if (!query.empty()) {
    Bytes value;
    if (!query_step(query, 5, 1, value) || !query.empty() || value.size() != 1 ||
        (value[0] != 0 && value[0] != 0xff))
      return ConstraintResult::Invalid;
    expected = value[0] != 0;
  }
  for (const auto& entry : signature.entitlements)
    if (std::ranges::equal(entry.name, key) && (!expected || entry.boolean == expected))
      return ConstraintResult::Match;
  return ConstraintResult::NoMatch;
}

int verify_attached_signature(int fd, uint64_t slice_offset, uint64_t blob_offset,
                              uint64_t blob_size, AttachedSignature& out) {
  out = AttachedSignature{};
  if (fd < 0) return d::EBADF_;
  if (blob_size > kMaxSignatureBlob) return 7;  // Darwin E2BIG
  if (blob_size < 12) return kDarwinEBADEXEC;
  struct stat st {};
  if (::fstat(fd, &st) != 0) return d::err(errno);
  if (st.st_size < 0) return kDarwinEBADEXEC;
  const uint64_t file_size = static_cast<uint64_t>(st.st_size);
  if (slice_offset > file_size || blob_offset > file_size - slice_offset)
    return kDarwinEBADEXEC;
  const uint64_t absolute_offset = slice_offset + blob_offset;
  if (blob_size > file_size - absolute_offset) return kDarwinEBADEXEC;

  std::vector<uint8_t> blob(static_cast<size_t>(blob_size));
  if (!pread_exact(fd, absolute_offset, blob.data(), blob.size()))
    return d::err(errno);
  return verify_superblob(blob.data(), blob.size(), slice_offset, fd, file_size, out);
}

int verify_macho_signature(int fd, uint64_t slice_offset, AttachedSignature& out) {
  out = AttachedSignature{};
  if (fd < 0) return d::EBADF_;
  struct stat st {};
  if (::fstat(fd, &st) != 0) return d::err(errno);
  if (st.st_size < 0) return kDarwinEBADEXEC;
  const uint64_t file_size = static_cast<uint64_t>(st.st_size);
  if (slice_offset > file_size || file_size - slice_offset < 32) return kDarwinEBADEXEC;
  uint8_t header[32]{};
  if (!pread_exact(fd, slice_offset, header, sizeof header)) return d::err(errno);
  if (be32(header) == kMachoMagic64) return kDarwinEBADEXEC;  // wrong byte order
  auto le32 = [](const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
  };
  if (le32(header) != kMachoMagic64) return kDarwinEBADEXEC;
  const uint32_t ncmds = le32(header + 16);
  const uint32_t sizeofcmds = le32(header + 20);
  if (ncmds > 65536 || sizeofcmds > 4u * 1024u * 1024u) return kDarwinEBADEXEC;
  if (slice_offset > file_size || sizeofcmds > file_size - slice_offset - 32)
    return kDarwinEBADEXEC;
  std::vector<uint8_t> cmds(sizeofcmds);
  if (sizeofcmds && !pread_exact(fd, slice_offset + 32, cmds.data(), cmds.size()))
    return d::err(errno);
  size_t off = 0;
  for (uint32_t i = 0; i < ncmds; ++i) {
    if (off + 8 > cmds.size()) return kDarwinEBADEXEC;
    const uint32_t cmd = le32(cmds.data() + off);
    const uint32_t cmdsize = le32(cmds.data() + off + 4);
    if (cmdsize < 8 || cmdsize > cmds.size() - off) return kDarwinEBADEXEC;
    if (cmd == 0x1d) {  // LC_CODE_SIGNATURE
      if (cmdsize < 16) return kDarwinEBADEXEC;
      const uint32_t dataoff = le32(cmds.data() + off + 8);
      const uint32_t datasize = le32(cmds.data() + off + 12);
      if (datasize < 12) return kDarwinEBADEXEC;
      return verify_attached_signature(fd, slice_offset, dataoff, datasize, out);
    }
    off += cmdsize;
  }
  return d::ENOENT_;
}

int probe_macho_signature(int fd, AttachedSignature& out) {
  out = AttachedSignature{};
  if (fd < 0) return d::EBADF_;
  uint8_t header[8]{};
  if (!pread_exact(fd, 0, header, sizeof header)) return d::err(errno);
  const uint32_t magic_be = be32(header);
  if (magic_be == 0xcafebabe || magic_be == 0xcafebabf) {
    const bool wide = magic_be == 0xcafebabf;
    const uint32_t count = be32(header + 4);
    if (count == 0 || count > 64) return kDarwinEBADEXEC;
    const size_t entsize = wide ? 32 : 20;
    uint64_t arm64_offset = UINT64_MAX;
    for (uint32_t i = 0; i < count; ++i) {
      uint8_t arch[32]{};
      if (!pread_exact(fd, 8 + uint64_t(i) * entsize, arch, entsize)) return d::err(errno);
      const uint32_t cputype = be32(arch);
      const uint32_t subtype = be32(arch + 4) & 0x00ffffffu;
      const uint64_t offset = wide ? be64(arch + 8) : be32(arch + 8);
      if (cputype != 0x0100000cu) continue;
      if (subtype == 2) return verify_macho_signature(fd, offset, out);
      if (arm64_offset == UINT64_MAX) arm64_offset = offset;
    }
    if (arm64_offset != UINT64_MAX) return verify_macho_signature(fd, arm64_offset, out);
    return kDarwinEBADEXEC;
  }
  return verify_macho_signature(fd, 0, out);
}

}  // namespace cider::upstream::bsd::codesign
