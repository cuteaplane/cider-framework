# K1 (dispatch): x86_64 platform dispatch bridge

Bridges the Cider A3 trap codec contract to the upstream `idroid::trap`
implementation compiled directly from `kernel/*.cpp`:

- `dispatch_bridge.{h,cpp}` — A3 decode → checked stack-arg fetch → route to
  real `idroid::trap::bsd` / `idroid::trap::mach` → A3 encode.
  - BSD direct calls pass arguments `a[0..7]` (7th/8th fetched from guest stack
    `[rsp+8]`, `[rsp+16]` only when the generated table requires them).
  - Indirect BSD `0` removes the leading syscall-number slot (`RDI`) and shifts
    arguments; an 8-arg indirect call reads the third stack slot `[rsp+24]`.
  - Missing register/stack arguments are rejected (`EFAULT` for BSD,
    `KERN_INVALID_ADDRESS` for Mach) instead of zero-filling a valid call.
  - Mach returns `RAX = kern_return_t`, CF clear, RDX preserved.
  - machdep `3` (`thread_fast_set_cthread_self`) updates guest `%gs` and
    `ThreadHost::tsd`; failure returns Darwin `EINVAL`, missing hook `ENOSYS`.
  - BSD `sigreturn` (184) is handed to `guest_sigreturn`; on success A3 encode
    is skipped so the restored frame is never overwritten.
  - EINTR whitelist restart bookkeeping writes `ThreadHost::can_restart`,
    `restart_pc` (`resume_rip - 2`), `restart_x0` (original RAX),
    `restart_x16` (raw call number), `restart_pstate` (original RFLAGS).
- `platform_defaults.cpp` — production hooks: `idroid::trap::copy_in`,
  A6 `cider::arch::x86_64::tsd::write_gs_base`, K2 `idroid::guest_sigreturn`.
- `dispatch_entry.cpp` — defines upstream `idroid::trap::dispatch(ucontext_t*)`
  with `proc::stay_if_ending()` guards.
- `trap_names.cpp` — missing `idroid::trap::bsd_name` / `mach_name` from
  `kernel/gen/trap_names.inc` (`"?"` fallback).
- `guest_crashed.cpp` — missing `idroid::trap::guest_crashed`: upstream
  `proc::on_exit` path then re-raise.

## Build

Standalone (GCC 15 / Clang 21, `-Werror`, builds `kernel/bsd.cpp` object too):

```bash
cmake -S ports/upstream/dispatch -B build/k1 -DCMAKE_CXX_COMPILER=g++
cmake --build build/k1 -j
ctest --test-dir build/k1 --output-on-failure

cmake -S ports/upstream/dispatch -B build/k1-clang -DCMAKE_CXX_COMPILER=clang++
cmake --build build/k1-clang -j
ctest --test-dir build/k1-clang --output-on-failure
```

Mounted in the top-level ports build (`-DCIDER_UPSTREAM_MOUNT_ADAPTERS=ON`):
target `cider_upstream_dispatch` (also registered in
`CIDER_KERNEL_ADAPTER_TARGETS`); links `cider_arch_x86_64_trap` and
`cider_arch_x86_64_tsd`. Standalone-only test/`k1_bsd_object` targets are not
defined when mounted.
