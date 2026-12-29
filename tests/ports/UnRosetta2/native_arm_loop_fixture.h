// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/native_bridge/bulk_loop.h"
#include "arch/arm64/threads/thread_scheduler.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>

namespace cider::unrosetta2::fixture {

using namespace native;
constexpr uint64_t text = 0x185554000, src = 0x210000000, dst = 0x220000000;
constexpr size_t capacity = 4 * kPageSize;
struct Site {
  uint64_t pc;
  LoopKind kind;
  unsigned cost;
  const char* rule;
};
constexpr Site sites[]{
    {text + 0x1db8, LoopKind::move, 6, "move_stnp"},
    {text + 0x1e14, LoopKind::move, 6, "move_stp"},
    {text + 0x1ad8, LoopKind::fill, 5, "fill_stnp"},
    {text + 0x1b1c, LoopKind::fill, 5, "fill_stp"},
};
constexpr auto uuid = "C208F2EB-29B0-3D9E-BA56-45FD90E37B16";

inline const char* input(const char* key) {
  const char* path = std::getenv(key);
  if (!path || !*path) std::exit(77);
  return path;
}

inline uint8_t* allocate(Guest& g, uint64_t base, size_t length) {
  uint64_t addr;
  assert(!g.map_anonymous(base, length, Read | Write, true, &addr) && addr == base);
  auto* p = g.translate(base, length, Write);
  assert(p);
  return p;
}

inline void install(Guest& g, ArmLoopRegistry& registry) {
  std::ifstream file(input("CIDER_NATIVE_ARM_DSC_01"), std::ios::binary);
  auto* page = allocate(g, text, kPageSize);
  assert(file.seekg(0x5154000).read(reinterpret_cast<char*>(page), kPageSize));
  assert(!g.protect(text, kPageSize, Read | Execute));
  assert(registry.bind(g, text, uuid));
}

inline std::shared_ptr<const IntelImage> image(LoopPath path) {
  if (path == LoopPath::libc) return {};
  std::string error;
  auto result = IntelImage::load(input("CIDER_NATIVE_INTEL_DSC"), error);
  if (!result) std::fprintf(stderr, "%s\n", error.c_str());
  assert(result);
  return result;
}

inline thread::CpuContext context(Site site, const uint8_t* data, uint64_t count) {
  thread::CpuContext c{};
  c.pc = site.pc;
  c.sp = 0x330000000;
  c.tpidr_el0 = 0x1234;
  c.tsd = c.tpidrro_el0 = 0x5678;
  c.nzcv = 0x90000000;
  c.fpcr = 0x400000;
  c.fpsr = 0x80;
  for (size_t i = 0; i < c.x.size(); ++i) c.x[i] = 0x12340000 + i;
  for (size_t i = 0; i < c.q.size(); ++i) c.q[i] = {i + 11, 999 - i};
  c.x[0] = dst;
  c.x[2] = count;
  c.x[3] = dst + 64;
  if (site.kind == LoopKind::move) {
    c.x[1] = src + 96;
    std::memcpy(c.q[0].data(), data + 64, 16);
    std::memcpy(c.q[1].data(), data + 80, 16);
  } else {
    c.x[1] = 0x5a5a5a5a5a5a5a5aULL;
    c.q[0].fill(c.x[1]);
  }
  return c;
}

inline bool same(const thread::CpuContext& a, const thread::CpuContext& b) {
  return a.x == b.x && a.q == b.q && a.pc == b.pc && a.sp == b.sp &&
         a.nzcv == b.nzcv && a.fpcr == b.fpcr && a.fpsr == b.fpsr &&
         a.tsd == b.tsd && a.tpidr_el0 == b.tpidr_el0 && a.tpidrro_el0 == b.tpidrro_el0;
}

}  // namespace cider::unrosetta2::fixture
