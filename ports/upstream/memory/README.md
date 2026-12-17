# K3 `ports/upstream/memory` — `idroid::vm` on Linux x86_64

Upstream `kernel/vm.cpp` is a contiguous ARM bitmap allocator and is excluded
from the 34 compiled kernel units. This directory implements every
`idroid::vm` symbol referenced by those units (and the rest of the x86_64
`kernel/vm.h` interface) on top of the A4 sparse `GuestMemory` ledger
(`ports/host/linux/vm`).

## Implemented symbols

Kernel-referenced (`nm -u` of the merged G1 object):

- `after_fork`, `before_fork`, `reset_reclaim_lock_after_fork`
- `allocate`, `mark`, `is_free`, `release`, `mapped_bytes`
- `map_anon`, `protect`, `deallocate`, `is_heap_tag`
- `make_shareable`, `share_at`, `write_held`
- `note_ro_cache_write`
- `reclaim_allocate`, `reclaim_flush`, `reclaim_resize`, `reclaim_query`,
  `reclaim_update_accounting`

Additional vm.h surface for completeness: `reserve_all`, `reset`,
`reset_keeping`, `set_ro_cache_ranges`, `ro_cache_dirty`,
`clear_ro_cache_dirty`, `write_code`.

Managed hooks used by the patched `kernel/memobj.cpp` and
`kernel/bsd_proc.cpp`: `host_map_at`, `host_protect_at`, `host_move_at`,
`guest_visit_maps`, `guest_maps_for_host_pid`.

## Semantics

- x86_64 guest pages are 4096 bytes; legal addresses are `[kGuestLo, 2^47)`
  where `kGuestLo = 4 GiB` preserves the `__PAGEZERO` hole. `GuestMemory`
  enforces the 47-bit ceiling.
- Every fresh allocation/placement uses `MAP_FIXED_NOREPLACE`; a host mapping
  in the guest range (for example a sentinel page) is never replaced and is
  reported as a conflict. Replacement (`MAP_FIXED`/`MREMAP_FIXED`) is allowed
  only for ranges already fully owned by the sparse ledger. A failed range
  operation never leaves partial ledger mutations.
- `map_anon` validates page alignment/overflow/range, supports
  `VM_FLAGS_ANYWHERE` and `VM_FLAGS_OVERWRITE` (owned ranges only), and
  returns explicit kern_return_t errors rather than fabricating success.
- `protect` requires full contiguous ledger ownership and updates both host
  permissions and ledger protection; `deallocate`/`release` only unmap
  ledger-owned portions and never touch holes or unowned host mappings.
- `make_shareable` moves private bytes into a memfd and maps it MAP_SHARED at
  the same address while holding writers; `share_at` duplicates only shared
  source mappings via `MREMAP_FIXED`; `write_held` reports the post-hold
  window. Unsupported/non-shared requests fail explicitly.
- Read-only shared-cache ranges are tracked with a dirty bit; fork operations
  use a spin lock that is reset by `after_fork`. A shared per-pid mapping
  snapshot (inherited/duplicated across fork) supports remote
  `proc_pid_regionpathinfo` queries without trusting `/proc/<pid>/maps`
  address-range filtering.

## Build and test

```bash
# GCC 15
cmake -S ports/upstream/memory -B build/k3 -DCMAKE_CXX_COMPILER=g++
cmake --build build/k3 -j
ctest --test-dir build/k3 --output-on-failure

# Clang 21
cmake -S ports/upstream/memory -B build/k3-clang -DCMAKE_CXX_COMPILER=clang++-21
cmake --build build/k3-clang -j
ctest --test-dir build/k3-clang --output-on-failure
```

The standalone build also compiles the patched `kernel/memobj.cpp` and
`kernel/bsd_proc.cpp` with the production object flags. When mounted via
`CIDER_UPSTREAM_MOUNT_ADAPTERS=ON` (`CIDER_UPSTREAM_MOUNTED=ON`), only the
`cider_upstream_memory` static library is defined and registered in the GLOBAL
`CIDER_KERNEL_ADAPTER_TARGETS` property.
