// SPDX-License-Identifier: GPL-3.0-or-later
//
// Validates a built cider-session Mach-O through Cider's own B2 dynamic Mach-O
// parser (cider::image::parse_dynamic_macho, the same code the loader runs).
// Compiled against the ports/arch/x86_64/image sources by the session test.

#include "arch/x86_64/image/dyld_load.h"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: validate_b2 <macho>\n");
    return 2;
  }
  std::ifstream f(argv[1], std::ios::binary);
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)),
                             std::istreambuf_iterator<char>());
  if (bytes.empty()) {
    std::fprintf(stderr, "validate_b2: cannot read %s\n", argv[1]);
    return 2;
  }
  cider::api::CpuProfile cpu{};
  cpu.arch_slice = cider::api::ArchSlice::x86_64h;  // Haswell host picks x86_64h
  cpu.capabilities = static_cast<cider::api::CpuCapability>(~uint64_t{0});
  cider::image::DynamicLoadPlan plan{};
  cider::image::DynamicLoadError err{};
  const auto st =
      cider::image::parse_dynamic_macho(bytes.data(), bytes.size(), cpu, "/loginwindow", plan, &err);
  if (st != cider::api::ImageStatus::ok) {
    std::fprintf(stderr, "FAIL B2 parse: status=%d cmd=0x%x detail=0x%llx\n", (int)st,
                 err.command, (unsigned long long)err.detail);
    return 1;
  }
  if (plan.segment_count == 0 || plan.entry_rip == 0) {
    std::fprintf(stderr, "FAIL B2 plan: segments=%u entry=%#llx\n", plan.segment_count,
                 (unsigned long long)plan.entry_rip);
    return 1;
  }
  std::printf("PASS B2 parse ok: arch=%d segments=%u entry=%#llx dylibs=%u\n",
              (int)plan.arch_slice, plan.segment_count,
              (unsigned long long)plan.entry_rip, plan.dylib_count);
  return 0;
}
