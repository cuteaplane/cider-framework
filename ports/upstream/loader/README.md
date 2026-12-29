# K5 — x86_64 `idroid::loader` adapter

Implementation of the upstream `idroid::loader` interface for the Intel
(x86_64) Cider kernel.  The upstream `kernel/loader.cpp` is replaced (not
compiled); all platform-specific loading work lives here while reusing the
verified Phase 1A/1B components:

| Verified component | Reused for |
|---|---|
| A5 / B2 (`ports/arch/x86_64/image/`) | x86_64/x86_64h FAT slice selection, `MH_EXECUTE` parsing (`parse_dynamic_macho`), on-disk `MH_DYLINKER` parsing (`parse_dyld_linker`) and placement (`place_dyld_linker`, `make_dyld_image_plan`) |
| D1 (`ports/arch/x86_64/image/dyld_bootstrap.*`) | XNU `KernelArgs` stack with `[main_mh][argc] argv... envp... apple...` |
| B1 (`ports/arch/x86_64/cache/dsc_parser.*`) | `dyld_shared_cache_x86_64[h]` + declared subcache parsing, UUID/subcache agreement, sparse mapping plan and `validate_mapping_plan`; dynamic data region fields (`0x1f0/0x1f8`) |
| D2 mapping contract (`ports/arch/x86_64/cache/dsc_mapper.*`) | same validated file-offset/protection/rollback placement rules, applied 1:1 into `idroid::vm` |
| K3/A4 (`idroid::vm`) | guest address-space ledger (`mark`, `is_free`, `reset`, `reset_keeping`, `set_ro_cache_ranges`, `ro_cache_dirty`) |

## Implemented symbols

- Globals: `idroid::loader::g_cache`, `idroid::loader::g_platform` (default
  `1` = macOS, updated from `LC_BUILD_VERSION`), `idroid::g_exe_path`.
- File identity: `register_file`, `known_path`.
- Shared cache: `shared_cache_dir`, `map_shared_cache`,
  `reset_and_map_shared_cache` (plus non-fatal
  `map_shared_cache_checked` for tests).
- Images: `map_executable`, `map_dylinker`, `build_stack`.
- ARM-only hooks as x86_64 no-ops: `patch_pacga`, `is_pacga_branch`,
  `rewrite_tpidrro`.

## Shared cache mapping

- `shared_cache_dir()` probes `/System/Library/dyld` (and the Cryptex/System
  fallbacks) under the guest root for `dyld_shared_cache_x86_64` /
  `dyld_shared_cache_x86_64h`.
- `map_shared_cache_checked()` parses the main cache and every declared
  subcache through B1, validates the sparse plan (`validate_mapping_plan`),
  and maps every segment 1:1 at its guest address
  (`MAP_PRIVATE | MAP_FIXED`) while recording it in the `idroid::vm` ledger
  (matching D2's file-offset/protection and full-rollback rules).
- Applies `dyld_cache_slide_info` v2 rebase chains to every segment carrying
  slide info (`delta_mask`/`value_add`/page starts, `NO_REBASE` skipped,
  page_extras rejected).  This is required on x86_64 because the on-disk cache
  still stores encoded pointers even at slide 0.
- Maps the trailing dynamic data region and writes the `dyld_data    v3`
  header: `fsid`/`fsobj_id` of the main cache file, `osCryptexPathOffset`,
  `cachePathOffset` and the guest cache path; the region is then read-only.
- Publishes `g_cache` (base, span, UUID, dyld MH/entry, dev/ino, dynamic
  offset/size, subcache metadata) and registers the cache file with
  `register_file` for `fsgetpath`.
- `reset_and_map_shared_cache()` reuses pristine read-only/RX ranges across
  exec via `vm::reset_keeping` when `vm::ro_cache_dirty()` is false, remaps
  writable segments privately from a sealed memfd containing the rebased data.
  The K5 image descriptor check protects this fd and the executable during
  guest spawn, including the high descriptors scanned by `CLOEXEC_DEFAULT`.
  The host descriptors retain `FD_CLOEXEC`. If a baseline cannot be created
  or mapped, the loader reopens raw segments and reapplies slide v2 rebases.
  A dirty read-only mapping or changed cache directory requires a full reset.

## Image and stack mapping

- `map_executable()` resolves the guest path under the root, reads the file,
  selects the x86_64/x86_64h slice with B2 (wrong/arm64-only slices return
  Darwin `ENOEXEC`), maps segments with zero-fill and final protections,
  records file identity and updates `g_platform` from `LC_BUILD_VERSION`.
  Segments parsed with `SG_PROTECTED_VERSION_1` (`kSegmentFlagProtected`) are
  mapped with write access first and decrypted in place by `ports/dsmos`:
  every 4 KiB page after the first three slice pages is an independent
  Blowfish-CBC page with a zero IV (XNU `crypt_info.crypt_ops` `0x2e69cf40`).
  The transform uses the universal AppleSMC OSK0/OSK1 pair with its SHA-256
  check; `CIDER_DSMOS_OSK` (64 ASCII bytes or 128 hex characters) overrides
  the key for fixtures or another SMC key store.
- `map_dylinker()` loads the disk `MH_DYLINKER` (`/usr/lib/dyld`), slides it
  with D1 (`0x700000000000` when linked at 0), maps its segments, locates the
  slid `__DATA/__DATA_DIRTY,__all_image_info` section, and caches the result
  for the current exec so repeated calls are idempotent.
- `build_stack()` reserves the 8 MiB main stack at `0x170000000` with a guard
  page, and builds the D1 `KernelArgs` stack (`[main_mh][argc] ...`) with
  argv, envp, `executable_path=`, `main_stack=`, file identities, thread port,
  guard and entropy entries; returns the 16-byte-aligned initial `sp`.

## Build and test

Mounted by `ports/upstream/CMakeLists.txt` when `CIDER_UPSTREAM_MOUNTED=ON`:
only `cider_upstream_loader` is defined and appended to the GLOBAL
`CIDER_KERNEL_ADAPTER_TARGETS` property.

Standalone (GCC 15 and Clang 21, `-Wall -Wextra -Wpedantic -Werror`):

```bash
cmake -S ports/upstream/loader -B build/k5-gcc -G Ninja -DCMAKE_CXX_COMPILER=g++-15
cmake --build build/k5-gcc -j
ctest --test-dir build/k5-gcc --output-on-failure

cmake -S ports/upstream/loader -B build/k5-clang -G Ninja -DCMAKE_CXX_COMPILER=clang++-21
cmake --build build/k5-clang -j
ctest --test-dir build/k5-clang --output-on-failure
```

The test covers wrong slices, cache UUID mismatch, slide_info v2 rebase,
`dyld_data v3`, stack layout, dyld idempotence, re-exec cache reuse and dirty
full remap, file identity reset, and `codesign_parse.h` FAT slice selection.
Set `K5_REAL_ROOT=/path/to/macos-rootfs` to additionally map and verify the
real x86_64 shared cache, `/usr/lib/dyld` and `/usr/bin/uname` (optional).
