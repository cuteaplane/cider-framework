# K6 (threads): upstream `idroid::threads` x86_64 adapter

Implements the `idroid::threads` symbols required by the upstream kernel objects
compiled in place from `kernel/*.cpp`, replacing the ARM-only
`kernel/threads.cpp` (excluded from the 34-unit set).

## Files

- `kernel/threads.h` (minimal neutral patch): keeps `Registration`, `g_reg`,
  `bsdthread_*`, QoS and workqueue interfaces; `GuestRegs` is split by
  `__aarch64__` / `__x86_64__`. On x86_64 `x[0..5]` are `rdi, rsi, rdx, rcx,
  r8, r9`, `x[6..7]` are `r10, r11`, `sp`/`pc` stay at words 8/9 for
  `idroid_enter_guest_regs(&r.x[0])` in `proc.cpp`, and `gs_base` replaces ARM
  `x18`. ARM `x[8]` is never interpreted on x86_64.
- `ports/upstream/threads/threads_adapter.cpp`: all `idroid::threads::*`
  symbols, reusing K2 `ThreadHost` (`thread_prepare`, `create_host_thread`,
  `thread_retire`, `guest_signals_set_mask`, `thread_registered`,
  `thread_resume_port`), A6 `%gs` TSD (`ports/arch/x86_64/tsd/guest_tsd.h`),
  A1 `call_frame` entry, K3 `vm`, IPC kernel-object ports and kevent workqueue
  hooks.
- `ports/arch/x86_64/threads/guest_thread.{h,cpp}`: x86_64 guest thread entry
  state, A1 entry with A6 `%gs` binding, and saved-`ucontext_t` restart rewrite.
- `ports/arch/x86_64/tsd/guest_tsd.h`: public A6 `%gs` interface header
  (`read_gs_base`/`write_gs_base`/`bind_guest_gs`/`restore_host_gs`).
- `ports/upstream/threads/CMakeLists.txt`: K0 mount convention. When
  `CIDER_UPSTREAM_MOUNTED=ON`, only `cider_upstream_threads` is defined and
  appended to GLOBAL `CIDER_KERNEL_ADAPTER_TARGETS`; standalone adds tests.

## Symbols

Required by `build/g1-gcc/cider-upstream-kernel-merged.o` (9):
`g_reg`, `bsdthread_create`, `bsdthread_terminate`, `workq_kernreturn`,
`kevent_request`, `workloop_request`, `qos_nice_background`,
`reset_after_fork`, `kill_others`.

Also provided for interface completeness: `spawn`, `g_qos_nice`,
`qos_nice_init`, `qos_nice_apply`, `bsdthread_register`, `bsdthread_ctl`,
`workq_open` (`bsd.cpp` currently handles 366/367/478 inline; these match its
behavior for direct callers and tests).

## Behavior notes

- `bsdthread_create` allocates a unique kThread kernel-object port, publishes
  it in `ThreadHost::thread_port` and the guest TSD slot
  (`gs_base + mach_thread_self_offset`) before returning, and enters
  `_pthread_start` through A1 `call_frame` with `%gs = gs_base` and rdi..r9
  matching Darwin's x86_64 ABI. `PTHREAD_START_SUSPENDED` holds on
  `ThreadHost::suspend_count` until K2 `thread_resume_port`.
- `bsdthread_terminate` releases the stack/port/semaphore and retires the host
  thread (main thread parks as upstream does).
- `reset_after_fork` clears worker tables, queues, manager/kevent flags, retires
  stale live-table entries and re-asserts the child's `%gs`. After
  `kill_others()` (execve), it clears `ThreadHost::tsd` and guest `%gs` so the
  new image starts with no old TSD.
- Workqueue: `kevent_request`/`workloop_request`/`WQOPS_QUEUE_REQTHREADS` start
  workers with unique ports and x86_64 upcall registers. Unknown
  `workq_kernreturn` ops return Darwin `ENOTSUP`; THREAD_RETURN from a non-worker
  returns `EINVAL`; allocation/thread-creation failure logs and does not wake a
  fake worker. THREAD_RETURN/KEVENT_RETURN/WORKLOOP_RETURN rewrite the saved
  x86_64 `ucontext_t` (RIP/RSP/RDI/RSI/RDX/RCX/R8/R9/R10/R11/RAX/RFLAGS) via
  `apply_entry_to_ucontext`.
- Integration note for K1: `dispatch_bridge` currently encodes `Sys::ok(v0,v1)`
  onto its pre-dispatch `Registers` snapshot, which overwrites a kernel-written
  `ucontext_t` restart on the K1 path. The adapter implements the kernel-side
  contract; K1 needs to honor the rewritten context (or treat workqueue returns
  as frame-restored) for live guest `_pthread_wqthread` restarts.

## Build / test

```bash
cmake -S ports/upstream/threads -B build/k6-gcc -DCMAKE_CXX_COMPILER=g++
cmake --build build/k6-gcc -j && ctest --test-dir build/k6-gcc --output-on-failure

cmake -S ports/upstream/threads -B build/k6-clang -DCMAKE_CXX_COMPILER=clang++-21
cmake --build build/k6-clang -j && ctest --test-dir build/k6-clang --output-on-failure
```

Standalone tests use `test_stubs.cpp` for K3 `vm`, IPC ports, kevent workqueue
hooks and Darwin errno; the mounted build resolves them from the real kernel
objects.
