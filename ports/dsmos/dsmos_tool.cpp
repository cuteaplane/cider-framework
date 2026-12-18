// SPDX-License-Identifier: GPL-3.0-or-later
//
// cider-dsmos: standalone open-source DSMOS tool.
//
//   cider-dsmos verify
//   cider-dsmos decrypt <input> <output> [--key <64 ASCII or 128 hex>]
//
// `decrypt` finds the x86_64 slice of a Mach-O/FAT file, locates every
// SG_PROTECTED_VERSION_1 segment and applies the DSMOS Blowfish-CBC page
// transform to its pages after the first three pages of the slice, writing
// the result to <output>. Only SG_PROTECTED_VERSION_1 code is handled; there
// is no FairPlay/App Store support.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <string>
#include <vector>

#include "dsmos.h"

namespace {

constexpr uint32_t kFatMagic = 0xcafebabeu;  // big-endian on disk
constexpr uint32_t kFatMagic64 = 0xcafebabfu;
constexpr uint32_t kMachoMagic64 = 0xfeedfacu;
constexpr uint32_t kCpuTypeX86_64 = 0x01000007u;
constexpr uint32_t kLcSegment64 = 0x19u;

uint32_t read_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint32_t read_le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_le64(const uint8_t* p) {
  return static_cast<uint64_t>(read_le32(p)) | (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

bool read_file(const char* path, std::vector<uint8_t>* out) {
  std::FILE* f = std::fopen(path, "rb");
  if (!f) return false;
  std::fseek(f, 0, SEEK_END);
  const long n = std::ftell(f);
  if (n < 0) {
    std::fclose(f);
    return false;
  }
  std::fseek(f, 0, SEEK_SET);
  out->resize(static_cast<size_t>(n));
  const size_t got = out->empty() ? 0 : std::fread(out->data(), 1, out->size(), f);
  std::fclose(f);
  return got == out->size();
}

bool write_file(const char* path, const std::vector<uint8_t>& data) {
  std::FILE* f = std::fopen(path, "wb");
  if (!f) return false;
  const size_t put = data.empty() ? 0 : std::fwrite(data.data(), 1, data.size(), f);
  const bool ok = put == data.size() && std::fclose(f) == 0;
  return ok;
}

struct Slice {
  uint64_t offset = 0;
  uint64_t size = 0;
};

bool select_x86_64_slice(const std::vector<uint8_t>& data, Slice* out) {
  if (data.size() >= 8) {
    const uint32_t magic = read_be32(data.data());
    if (magic == kFatMagic || magic == kFatMagic64) {
      const uint32_t n = read_be32(data.data() + 4);
      const size_t arch_size = magic == kFatMagic ? 20 : 32;
      if (data.size() < 8 + static_cast<size_t>(n) * arch_size) return false;
      for (uint32_t i = 0; i < n; ++i) {
        const uint8_t* a = data.data() + 8 + static_cast<size_t>(i) * arch_size;
        const uint32_t cpu = read_be32(a);
        if (cpu != kCpuTypeX86_64) continue;
        uint64_t off = 0, sz = 0;
        if (magic == kFatMagic) {
          off = read_be32(a + 8);
          sz = read_be32(a + 12);
        } else {
          off = (static_cast<uint64_t>(read_be32(a + 8)) << 32) | read_be32(a + 12);
          sz = (static_cast<uint64_t>(read_be32(a + 16)) << 32) | read_be32(a + 20);
        }
        if (off > data.size() || sz > data.size() - off || sz < 32) return false;
        out->offset = off;
        out->size = sz;
        return true;
      }
      return false;
    }
  }
  if (data.size() >= 32 && read_le32(data.data()) == kMachoMagic64 &&
      read_le32(data.data() + 4) == kCpuTypeX86_64) {
    out->offset = 0;
    out->size = data.size();
    return true;
  }
  return false;
}

bool parse_hex_key(const char* hex, uint8_t out[cider::dsmos::kOskTotalBytes]) {
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < cider::dsmos::kOskTotalBytes; ++i) {
    const int hi = nibble(hex[2 * i]);
    const int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

bool parse_osk(const char* s, uint8_t key[cider::dsmos::kOskTotalBytes]) {
  if (!s) return false;
  const size_t n = std::strlen(s);
  if (n == cider::dsmos::kOskTotalBytes) {
    std::memcpy(key, s, n);
    return true;
  }
  if (n == cider::dsmos::kOskTotalBytes * 2) return parse_hex_key(s, key);
  return false;
}

const char* key_from_args(int argc, char** argv) {
  for (int i = 1; i + 1 < argc; ++i) {
    if (std::strcmp(argv[i], "--key") == 0) return argv[i + 1];
  }
  const char* env = std::getenv("CIDER_DSMOS_OSK");
  return env && env[0] ? env : nullptr;
}

bool init_transform(cider::dsmos::Transform* t, const char* key_arg) {
  if (key_arg == nullptr) {
    const cider::dsmos::Status st = t->init_apple_smc();
    if (st != cider::dsmos::Status::ok) {
      std::fprintf(stderr, "cider-dsmos: AppleSMC OSK digest check failed (status %d)\n",
                   static_cast<int>(st));
      return false;
    }
    return true;
  }
  uint8_t key[cider::dsmos::kOskTotalBytes];
  if (!parse_osk(key_arg, key)) {
    std::fprintf(stderr,
                 "cider-dsmos: key must be 64 ASCII bytes or 128 hex characters\n");
    return false;
  }
  const cider::dsmos::Status st = t->init(key, /*verify_digest=*/false);
  if (st != cider::dsmos::Status::ok) {
    std::fprintf(stderr, "cider-dsmos: transform init failed (status %d)\n",
                 static_cast<int>(st));
    return false;
  }
  return true;
}

int cmd_verify(const char* key_arg) {
  cider::dsmos::Transform t;
  if (key_arg == nullptr) {
    if (!init_transform(&t, nullptr)) return 1;
    std::printf("cider-dsmos: AppleSMC OSK0/OSK1 SHA-256 verified\n");
    return 0;
  }
  uint8_t key[64];
  if (!parse_osk(key_arg, key)) {
    std::fprintf(stderr,
                 "cider-dsmos: key must be 64 ASCII bytes or 128 hex characters\n");
    return 1;
  }
  uint8_t digest[32];
  cider::dsmos::sha256(key, sizeof key, digest);
  const bool apple = cider::dsmos::verify_osk(key, key + 32);
  std::printf("cider-dsmos: custom key SHA-256=%02x%02x... (%s AppleSMC key)\n", digest[0],
              digest[1], apple ? "is" : "not");
  return 0;
}

int cmd_decrypt(const char* in_path, const char* out_path, const char* key_arg) {
  std::vector<uint8_t> data;
  if (!read_file(in_path, &data)) {
    std::fprintf(stderr, "cider-dsmos: cannot read %s\n", in_path);
    return 1;
  }
  Slice slice;
  if (!select_x86_64_slice(data, &slice)) {
    std::fprintf(stderr, "cider-dsmos: no x86_64 Mach-O slice in %s\n", in_path);
    return 1;
  }
  cider::dsmos::Transform t;
  if (!init_transform(&t, key_arg)) return 1;

  uint8_t* s = data.data() + slice.offset;
  const uint32_t ncmds = read_le32(s + 16);
  const uint32_t sizeofcmds = read_le32(s + 20);
  if (32ull + sizeofcmds > slice.size) {
    std::fprintf(stderr, "cider-dsmos: truncated load commands\n");
    return 1;
  }
  uint64_t pos = 32;
  uint32_t segments = 0;
  uint64_t pages = 0;
  for (uint32_t i = 0; i < ncmds; ++i) {
    if (pos + 8 > 32ull + sizeofcmds) break;
    const uint32_t cmd = read_le32(s + pos);
    const uint32_t cmdsize = read_le32(s + pos + 4);
    if (cmdsize < 8 || pos + cmdsize > 32ull + sizeofcmds) break;
    if (cmd == kLcSegment64 && cmdsize >= 72) {
      const uint64_t fileoff = read_le64(s + pos + 40);
      const uint64_t filesize = read_le64(s + pos + 48);
      const uint32_t segflags = read_le32(s + pos + 68);
      if ((segflags & cider::dsmos::kSegmentFlagProtectedVersion1) != 0 &&
          filesize != 0) {
        if (fileoff > slice.size || filesize > slice.size - fileoff) {
          std::fprintf(stderr, "cider-dsmos: protected segment out of bounds\n");
          return 1;
        }
        ++segments;
        constexpr uint64_t kPage = cider::dsmos::kPageBytes;
        uint64_t start = std::max<uint64_t>(fileoff, cider::dsmos::kUnprotectedHeaderBytes);
        start = (start + kPage - 1) & ~(kPage - 1);
        const uint64_t end = fileoff + filesize;
        for (uint64_t off = start; off < end; off += kPage) {
          const size_t n = static_cast<size_t>(std::min<uint64_t>(kPage, end - off));
          uint8_t page[cider::dsmos::kPageBytes] = {};
          std::memcpy(page, s + off, n);
          if (!t.transform_page(page, off, cider::dsmos::kOpsBlowfish)) {
            std::fprintf(stderr, "cider-dsmos: page transform failed at %#llx\n",
                         static_cast<unsigned long long>(off));
            return 1;
          }
          std::memcpy(s + off, page, n);
          ++pages;
        }
      }
    }
    pos += cmdsize;
  }
  if (segments == 0) {
    std::fprintf(stderr, "cider-dsmos: no SG_PROTECTED_VERSION_1 segment found\n");
    return 1;
  }
  if (!write_file(out_path, data)) {
    std::fprintf(stderr, "cider-dsmos: cannot write %s\n", out_path);
    return 1;
  }
  std::printf(
      "cider-dsmos: decrypted %llu page(s) in %u protected segment(s) (Blowfish-CBC), "
      "wrote %s\n",
      static_cast<unsigned long long>(pages), segments, out_path);
  return 0;
}

void usage() {
  std::fprintf(stderr,
               "usage:\n"
               "  cider-dsmos verify [--key <64 ASCII or 128 hex>]\n"
               "  cider-dsmos decrypt <input> <output> [--key <64 ASCII or 128 hex>]\n");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    usage();
    return 2;
  }
  const char* key_arg = key_from_args(argc, argv);
  if (std::strcmp(argv[1], "verify") == 0) return cmd_verify(key_arg);
  if (std::strcmp(argv[1], "decrypt") == 0) {
    std::vector<const char*> pos;
    for (int i = 2; i < argc; ++i) {
      if (std::strcmp(argv[i], "--key") == 0) {
        ++i;
        continue;
      }
      pos.push_back(argv[i]);
    }
    if (pos.size() != 2) {
      usage();
      return 2;
    }
    return cmd_decrypt(pos[0], pos[1], key_arg);
  }
  usage();
  return 2;
}
