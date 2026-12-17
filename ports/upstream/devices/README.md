# K7 devices: upstream hostlink / GPU / IOSurface headless-CPU fragment

This directory owns the platform seam and CPU-only validation for the three
upstream files:

- `kernel/hostlink.cpp`
- `kernel/gpu.cpp`
- `kernel/iosurface.cpp`

## Upstream source change

`kernel/hostlink.cpp` used `__fp16` unconditionally inside `scan()` for
RGBA16F scanout frames. GCC/Clang on x86_64 do not provide `__fp16`, so the
file now selects:

- `__aarch64__`: `using Half = __fp16;` (unchanged ARM behavior)
- otherwise: `using Half = _Float16;`

Two compile-time checks guard the type: `sizeof(Half) == 2` and
`std::bit_cast<uint16_t>(Half(1.0f)) == 0x3c00` (IEEE 754 binary16).
`kernel/gpu.cpp` and `kernel/iosurface.cpp` needed no source changes for
x86_64 GCC 15 / Clang 21 compilation; both use portable `vm::kPage` /
`vm::round_up` rather than a hardcoded ARM page size, and the ARM NEON code
is already isolated behind `#ifdef __aarch64__`.

## Build fragment

`CMakeLists.txt` defines `cider_k7_devices_objects` (OBJECT library) for the
three upstream files, plus optional tests (`CIDER_K7_DEVICES_BUILD_TESTS`,
default `ON`).

Standalone configure/build/test:

```bash
cmake -S ports/upstream/devices -B build/k7
cmake --build build/k7
ctest --test-dir build/k7 --output-on-failure
```

The fragment is also safe to `add_subdirectory(ports/upstream/devices)` from
`ports/upstream/CMakeLists.txt` when `CIDER_REPO_ROOT` is defined. When
`CIDER_UPSTREAM_MOUNTED` is set (K0's main build), it only defines the
`cider_upstream_devices` INTERFACE adapter target: the three kernel sources are
already part of `cider_upstream_kernel_objs`, and no duplicate object library or
standalone test executables are added to the main build.

## Verification

- `check_symbols.sh [CXX] [REPO_ROOT]`: compiles the three kernel sources with
  `-Wall -Wextra -Wno-unused-parameter -Werror` (the suppression only covers an
  existing unused inline parameter in upstream `kernel/pidfd.h`, outside K7
  ownership) and asserts every expected strong symbol is present in the `.o`.
- `verify.sh`: runs `check_symbols.sh` and both tests under GCC 15 and Clang 21.
- `k7_devices_half_hostlink_test`: starts hostlink's panel server on a private
  Unix socket, feeds a 2x2 RGBA16F picture through `set_scanout()`, and checks
  the actual RGBA8 frame bytes sent by `hostlink.cpp`'s `scan()` path.
- `k7_devices_cpu_test`: exercises `iosurface::layout()`,
  `set_bulk_attachments()`, and `gpu.cpp`'s headless functions (`present`,
  `surface_row_alignment`, `open`, `method`, `reset`, `keep_from`,
  `allow_only`, fork helpers) without a display or GPU host.
