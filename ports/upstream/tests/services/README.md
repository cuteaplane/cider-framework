# P2-1 Task C — Mach bootstrap-port tests (`ports/upstream/tests/services/`)

Owned by task C (P2-1 Mach bootstrap-port rights transfer and invalidation).
These tests link the **real** upstream kernel object library
(`cider_upstream_kernel_objs`, the same objects the G3 tests use) plus the K1–K7
adapter and runner libraries. **No kernel source is copied, stubbed, or modified;
zero old-bridge objects are used.**

## Files

| File | Purpose |
|---|---|
| `mach_bootstrap_test.cpp` | Standalone test driving `kernel/ipc.cpp` port tables. |
| `CMakeLists.txt` | Standalone CMake project (mirrors `../CMakeLists.txt`). |
| `run_mach_test.sh` | Builds outside the repo with GCC 15 and Clang 21 and runs `ctest`. |

## How it drives the real kernel

`ipc::init()` builds the shared port/task tables. The spawn paths in
`kernel/proc.cpp` call `ipc::task_create_for_spawn()` (inherits the parent's
special and registered ports, one send right each) and `ipc::become_task()`
(switches to the new task). The tests use exactly those primitives, so the
fork / `posix_spawn` / exec-in-place inheritance is exercised without forking a
real host process:

- **fork** → `task_create_for_spawn(pid, parent, inherit_vm=true)` + `become_task`.
- **posix_spawn** → `task_create_for_spawn` + the `PSPA_SPECIAL` action
  (`special_port_set(child, which, port)`) + `become_task`; `PSPA_REGISTERED_PORTS`
  is `registered_set(child, which, port)`.
- **exec-in-place** → same task/port space, no recreation; special ports persist.

## Coverage (plan §3 P2-1 bullet 1)

1. **fork / posix_spawn / exec** — parent sets `TASK_BOOTSTRAP_PORT` (special
   port 4); the child recovers a usable `TYPE_SEND` right and a **random value it
   sends actually arrives at the parent's original receive right**. Names may
   differ between tasks; arrival is the criterion.
2. **Explicit replacement** — after the parent swaps its bootstrap port, an
   already-spawned child keeps the old one and a newly-spawned child sees the new
   one (verified by which receiver gets each random value).
3. **No port** — a child of a parent with no bootstrap port recovers none, and a
   send to the null name returns `MACH_SEND_INVALID_DEST`.
4. **Receiver teardown** — the parent destroys the receive right while a client
   holds the send right; the client's name becomes a **dead name**, a send returns
   `MACH_SEND_INVALID_DEST`, and releasing the dead name frees it.
5. **Notifications** — `MACH_NOTIFY_NO_SENDERS` (id 70) armed on the receive right
   fires exactly when the last send right is released, with intermediate send
   rights observed as *not* firing; `MACH_NOTIFY_DEAD_NAME` (id 72) names the dead
   send name and holds its own reference (two releases to free).
6. **Send reference-count release** — the no-senders test observes the count cross
   to zero only after every inherited/special send right is dropped, proving no
   leak and no premature release.
7. **Isolation** — host special ports (`host_special_get/set`) and the
   `mach_ports_register` array (`registered_get/set`, slots 0–2) are distinct from
   `TASK_BOOTSTRAP_PORT`: task special 4 does not appear as host special 4, and
   each right delivers its own random value only to its own receiver.

> Note found while writing the dead-name case: a normal `special_port_get` reuses
> the port's existing send/receive name entry in that task (it only bumps
> `send_urefs`), so a *same-task* "separate send name" does not exist. Dead-name
> must therefore be armed from a **different task** (the client), which is also
> the realistic server/client case.

## Running

```bash
# Outside the repository, GCC 15 + Clang 21 clean builds and ctest
ports/upstream/tests/services/run_mach_test.sh both
# Pick a build root (default /tmp/cider-p2c-build)
ports/upstream/tests/services/run_mach_test.sh both --build-root /tmp/cider-p2c-build
```

Each run configures the real ports build with `CIDER_UPSTREAM_MOUNT_ADAPTERS=ON`
and `CIDER_BUILD_TESTS=OFF`, links `mach_bootstrap_test` against the real kernel
objects, and runs it under `ctest`.

## Integration note for `integrator-2`

`ports/upstream/tests/services/` is a **standalone CMake project**, exactly like
`ports/upstream/tests/` (the G3 tests). It does **not** require any change to
`ports/CMakeLists.txt` or `ports/upstream/CMakeLists.txt` to run:

- CI / verification: call `ports/upstream/tests/services/run_mach_test.sh both`
  next to `ports/upstream/tests/run_g3.sh both`.
- To surface it as a CTest of the main build instead, add (in the tree that
  already builds `cider_upstream_kernel_objs`):
  ```cmake
  add_executable(mach_bootstrap_test
    "${CIDER_REPO_ROOT}/ports/upstream/tests/services/mach_bootstrap_test.cpp")
  target_sources(mach_bootstrap_test PRIVATE
    $<TARGET_OBJECTS:cider_upstream_kernel_objs>)
  target_link_libraries(mach_bootstrap_test PRIVATE
    cider_kernel_adapters cider_runner_cli Threads::Threads)
  target_include_directories(mach_bootstrap_test PRIVATE
    "${CIDER_REPO_ROOT}/kernel" "${CIDER_REPO_ROOT}/ports" "${CIDER_REPO_ROOT}/ports/upstream")
  target_compile_features(mach_bootstrap_test PRIVATE cxx_std_20)
  target_compile_options(mach_bootstrap_test PRIVATE
    -fno-exceptions -fno-rtti -Wall -Wextra -Wno-unused-parameter)
  add_test(NAME mach_bootstrap_test COMMAND mach_bootstrap_test)
  ```
  (This edit belongs to `integrator-2`; task C does not touch the CMakeLists in
  `ports/`.)
