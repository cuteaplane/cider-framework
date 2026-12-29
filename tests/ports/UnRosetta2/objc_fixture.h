// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/exec/backend.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <openssl/sha.h>
#include <string>

#ifdef NDEBUG
#error "These fixtures require assertions (-UNDEBUG)"
#endif

namespace cider::unrosetta2::objc_test {

using Cpu = thread::CpuContext;
constexpr uint64_t header = 0x180000000, object = 0x300000000;
constexpr uint64_t cls = object + kPageSize, buckets = cls + kPageSize;
constexpr uint64_t imp = buckets + 2 * kPageSize;
constexpr uint32_t rw = Read | Write, rx = Read | Execute;
constexpr uint32_t svc = 0xd4001001;
constexpr char setting[] = "CIDER_OBJC_FIRST_HIT";

struct Site {
  uint64_t entry;
  const char* suffix;
};

// Slide-zero 26B131 copies sampled in Finder.
constexpr Site sites[]{{0x188000800, ".01"}, {0x190000800, ".03"},
                       {0x198000800, ".05"}, {0x1c8000800, ".17"}};

inline void put(uint8_t* p, uint64_t word) { std::memcpy(p, &word, sizeof(word)); }
constexpr uint64_t index(uint64_t sel, uint64_t mask) { return (sel ^ (sel >> 7)) & mask; }

struct Machine {
  Guest guest;
  std::unique_ptr<Engine> engine;

  uint8_t* page(uint64_t va) {
    uint64_t actual;
    assert(!guest.map_anonymous(va, kPageSize, rw, true, &actual) && actual == va);
    auto* p = guest.translate(va, kPageSize, Write);
    assert(p);
    return p;
  }

  void protect(uint64_t va, uint32_t mode) {
    assert(!guest.protect(va, kPageSize, mode));
  }

  // Operate only on private Guest snapshots. The external cache is read-only.
  Machine(Site site) {
    const char* path = std::getenv("CIDER_OBJC_ARM_DSC");
    if (!path || !*path) std::exit(77);
    std::ifstream main(path, std::ios::binary), sub(std::string(path) + site.suffix, std::ios::binary);
    auto* h = page(header);
    assert(main.read(reinterpret_cast<char*>(h), kPageSize));
    constexpr uint8_t uuid[]{0xc2, 0x08, 0xf2, 0xeb, 0x29, 0xb0, 0x3d, 0x9e,
                             0xba, 0x56, 0x45, 0xfd, 0x90, 0xe3, 0x7b, 0x16};
    assert(!std::memcmp(h, "dyld_v1  arm64e", 16) && !std::memcmp(h + 88, uuid, 16));
    protect(header, rx);
    auto* text = page(site.entry - 0x800);
    assert(sub.seekg(0x7c00000).read(reinterpret_cast<char*>(text), kPageSize));
    constexpr std::array<uint8_t, SHA256_DIGEST_LENGTH> expected{
        0x6b, 0xd9, 0xf8, 0xea, 0x89, 0x6c, 0xe9, 0xe2, 0xd9, 0x59, 0xdf, 0xc9, 0x68, 0xd4, 0xd8, 0x55,
        0xc2, 0x09, 0x5f, 0xd7, 0x1a, 0x03, 0x27, 0x44, 0x35, 0xff, 0x1b, 0xcc, 0x66, 0x6a, 0x5f, 0x53};
    std::array<uint8_t, SHA256_DIGEST_LENGTH> hash;
    assert(SHA256(text + 0x800, 80, hash.data()) && hash == expected);
    protect(site.entry - 0x800, rx);
  }

  void start() {
    engine = create_engine(guest);
    assert(engine);
  }
};

}  // namespace cider::unrosetta2::objc_test
