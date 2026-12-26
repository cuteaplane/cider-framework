// SPDX-License-Identifier: GPL-3.0-or-later
#include "../threads/pthread_start_abi.h"
#include <cstdio>

namespace s = cider::upstream::pthread_start;

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (false)

static_assert(s::fits_32(UINT32_MAX) && !s::fits_32(uint64_t{UINT32_MAX} + 1));
static_assert(s::Flags{0}.upcall() == 0x10000000);
static_assert(s::Flags{0x21000000}.custom() && s::Flags{0x21000000}.suspended());
static_assert(s::Flags{0xffffffff}.upcall() == 0xdfffffff);
static_assert(s::Flags{0x890808ff}.within(0x89ffffff) &&
              !s::Flags{0x21000000}.within(0x09ffffff));

int main() {
  // Native historically truncates high bits; ARM rejects a wide argument
  // before interpreting the same flags. Test the actual raw wire values.
  for (uint32_t high : {0u, 1u, 0xffffffffu}) {
    for (uint32_t mask = 0; mask < 256; ++mask) {
      for (uint32_t low : {0u, 1u, 0x8ffu, 0xffffffu}) {
        uint64_t raw = (uint64_t(high) << 32) | (uint64_t(mask) << 24) | low;
        uint32_t flags = static_cast<uint32_t>(raw);
        s::Flags got{flags};
        CHECK(got.custom() == ((flags & 0x01000000u) != 0));
        CHECK(got.suspended() == ((flags & 0x20000000u) != 0));
        CHECK(s::fits_32(raw) == (high == 0));
        CHECK(got.within(0x09ffffffu) == (!(flags & ~0x09ffffffu)));
        const uint32_t expected_flags = (flags & ~0x20000000u) | 0x10000000u;

        CHECK(got.upcall() == expected_flags);
        // High-bit pointers and uint32_t Mach port must survive in the
        // documented slots; no sign extension of Mach port or flags.
        constexpr uint64_t pthread = 0xfeedcafe11223344ULL, func = 0x8765432112ULL,
                           arg = 0x8484848484848484ULL, stack = 0xcafe12341234ULL;
        const auto payload = s::arguments(pthread, 0xfedc0123u, func, arg, stack, got);
        CHECK((payload == s::Arguments{pthread, 0xfedc0123u, func, arg, stack, expected_flags}));
      }
    }
  }
  std::puts("PASS: 3072 cases of LP64 pthread-start flags and entry ABI");
}
