// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/native_bridge/intel_image.h"
#include "arch/arm64/native_bridge/export_trie.h"
#include "arch/arm64/native_bridge/replacement_registry.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <fstream>

using namespace cider::unrosetta2::native;

static bool sealed(uintptr_t entry) {
  std::ifstream maps("/proc/self/maps");
  std::string line;
  while (std::getline(maps, line)) {
    unsigned long lo, hi;
    char mode[5]{};
    if (std::sscanf(line.c_str(), "%lx-%lx %4s", &lo, &hi, mode) == 3 &&
        lo <= entry && entry < hi) return std::string_view(mode) == "r-xp";
  }
  return false;
}

int main(int argc, char** argv) {
  std::string error;
  if (argc > 1) {
    const char* path = std::string_view(argv[1]) == "--real"
                           ? std::getenv("CIDER_NATIVE_INTEL_DSC") : argv[1];
    if (!path || !*path) return 77;
    auto image = IntelImage::load(path, error);
    if (!image) {
      std::fprintf(stderr, "%s\n", error.c_str());
      return 1;
    }
    assert(sealed(image->move_entry()) && sealed(image->fill_entry()));
    cider::cache::DscSharedCache dsc;
    assert(cider::cache::load_shared_cache(path, dsc) == cider::cache::DscStatus::ok);
    const auto* profile = select_profile(dsc);
    assert(profile);
    for (auto [entry, leaf] : {std::pair{image->move_entry(), profile->move},
                               std::pair{image->fill_entry(), profile->fill}}) {
      assert(entry % 4096 == leaf.image_offset % 4096);
      auto* start = reinterpret_cast<const uint8_t*>(entry - entry % 4096);
      std::vector<uint8_t> bytes(start, start + leaf.bytes);
      assert(verify_pages(leaf, bytes));
      bytes.back() ^= 1;
      assert(!verify_pages(leaf, bytes));
    }
    dsc.main.header.uuid[0] ^= 1;
    assert(!select_profile(dsc));
    dsc.main.header.uuid[0] ^= 1;
    dsc.subcaches[0].header.uuid[0] ^= 1;
    assert(!select_profile(dsc));
    return 0;
  }

  assert(!IntelImage::load("/dev/null", error) && !error.empty());
  const uint8_t direct[]{0, 1, '_', 'x', 0, 6, 3, 0, 0x82, 1, 0};
  auto symbol = find_export(direct, "_x");
  assert(symbol && !symbol->reexport && symbol->value == 130);
  assert(!find_export(direct, "_y"));
  for (size_t i = 0; i < sizeof(direct); ++i)
    assert(!find_export(std::span(direct).first(i), "_x"));
  const uint8_t alias[]{0, 1, 'a', 0, 5, 4, 8, 1, 'b', 0, 0};
  auto re = find_export(alias, "a");
  assert(re && re->reexport && re->value == 1 && re->imported_name == "b");
  const uint8_t resolver[]{0, 1, 'a', 0, 5, 3, 16, 1, 2, 0};
  const uint8_t cycle[]{0, 1, 'a', 0, 0};
  const uint8_t overflow[]{0, 1, 'a', 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2};
  assert(!find_export(resolver, "a") && !find_export(cycle, "aa") &&
         !find_export(overflow, "a"));
}
