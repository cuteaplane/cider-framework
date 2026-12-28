// SPDX-License-Identifier: GPL-3.0-or-later
#include "arch/arm64/native_bridge/native_bridge.h"
#include "arch/arm64/exec/backend.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>

using namespace cider::unrosetta2;

int main(int argc, char** argv) {
  auto* path = argc > 1 ? argv[1] : std::getenv("CIDER_NATIVE_INTEL_DSC");
  if (!path || !*path) return 77;
  std::string error;
  std::shared_ptr<const native::IntelImage> image = native::IntelImage::load(path, error);
  if (!image) {
    std::fprintf(stderr, "%s\n", error.c_str());
    return 1;
  }
  Guest a, b;
  constexpr uint64_t va = 0x210000000, tagged = 0xab00000210000000;
  uint64_t addr;
  for (Guest* g : {&a, &b})
    assert(!g->map_anonymous(va, kPageSize, Read | Write, true, &addr));
  native::NativeBridge disabled(nullptr);
  assert(!disabled.ready() && disabled.fill(a, va, 1, 1).status == native::Status::declined);
  native::NativeBridge first(image);
  {
    native::NativeBridge second(image);
    image.reset();
    assert(first.ready() && second.ready());
    for (unsigned i = 0; i < 1024; ++i) {
      auto x = first.fill(a, tagged, i, 128);
      auto y = second.fill(b, va, i + 7, 128);
      assert(x.status == native::Status::completed && x.value == tagged);
      assert(y.status == native::Status::completed && y.value == va);
      assert(*a.translate(va, 1, Read) == uint8_t(i));
      assert(*b.translate(va, 1, Read) == uint8_t(i + 7));
    }
  }
  assert(!a.map_anonymous_fixed_replace(va, kPageSize, Read | Write, &addr));
  assert(first.fill(a, va, -1, 128).status == native::Status::completed);
  assert(*a.translate(va, 1, Read) == 255);
  assert(*b.translate(va, 1, Read) == 6);
  assert(!a.deallocate(va, kPageSize));
  assert(first.fill(a, va, 0, 128).status == native::Status::declined);
}
