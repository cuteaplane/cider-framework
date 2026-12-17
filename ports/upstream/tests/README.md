# K8 G3 Service Tests (`ports/upstream/tests/`)

Owned by K8 (independent acceptance). These tests link the **real** upstream
kernel objects (`cider_upstream_kernel_objs`) plus the K1–K7 adapters and
platform libraries; no service is stubbed or copied.

## `g3_services_test.cpp` coverage

Runs in an ordinary host context after initializing upstream
`shm/ipc/proc/fileport/memobj/iosurface/iokit/kevent`:

1. **BSD (`idroid::trap::bsd`)**:
   - `getpid` → `100` (first guest PID from `proc::init_first`);
   - `read` on an invalid fd → Darwin `EBADF` (9);
   - `sysctl` `hw.pagesize` (MIB `6,7`) → length probe, short-buffer `ENOMEM`
     (12), full read `4096` via B3 bridge;
   - `sysctl` `hw.machine` (MIB `6,1`) → length probe, short-buffer `ENOMEM`,
     full read `"x86_64"`.
2. **`ipc::mach_msg → mig::serve`**:
   - MIG 202 `host_page_size` → reply size 44, payload `4096`;
   - MIG 206 `host_get_clock_service` → complex reply with real clock port
     send right (`kobject_of == kClock`, `TYPE_SEND`).
3. **`ipc::mach_msg → mig::serve → iokit::serve`**:
   - MIG 205 `host_get_io_main` → `HOST_IO_MAIN_PORT` send right (`kIoMain`);
   - MIG 2827 `io_registry_get_root_entry` → Registry root `kIoObject` port
     (node 0, `TYPE_SEND`);
   - MIG 2810 `io_registry_entry_get_name` → `"Root"` (empty guest root has no
     `registry.bin`);
   - `port_deallocate` releases the root entry send right and verifies the name
     is gone.
4. **`kevent`**: `kqueue_create()` + host pipe + `EV_ADD EVFILT_READ`; after
   writing one byte, `kevent` returns one event for the pipe read fd with data
   available.

## Running

```bash
# Standalone GCC 15 + Clang 21 clean builds and ctest
ports/upstream/tests/run_g3.sh both

# Optional GCC coverage proof (real source lines executed in kernel/*.cpp)
ports/upstream/tests/run_g3.sh gcc --coverage
```
