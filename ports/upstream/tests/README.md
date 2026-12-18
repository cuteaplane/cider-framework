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

## `cmnext_attr_test.cpp` coverage (getattrlist extended common attributes)

Regression for `kernel/bsd_fs.cpp::do_getattrlist` honouring
`FSOPT_ATTR_CMN_EXTENDED` (`options=0x20`), where the `forkattr` field carries
CMNEXT bits (`ATTR_CMNEXT_NOFIRMLINKPATH=0x20`, `RELPATH=0x4`). This is the
fseventsd startup crash cause. Drives the real kernel `B_getattrlist`, deref only
when an attribute is returned and in range:

- V1 fseventsd request (`common=RETURNED`, group5=`NOFIRMLINKPATH`, `opts=0x20`,
  `/`) → 36 bytes, returned fork word `0x20`, attrref@24 `{off=8,len=2}` `"/"`;
- V2 option cleared (group5 `0x20` now an invalid `ATTR_FORK`) → 24 bytes, none;
- V3 group5 cleared → 24 bytes, none;
- V4 `NAME` control → 36 bytes, attrref@24 `"/"`;
- V5 `NOFIRMLINKPATH` on `/sub` → 40 bytes, attrref `"/sub"`;
- V6 `NOFIRMLINKPATH` on symlink `/lnk` with `FSOPT_NOFOLLOW` → `"/lnk"`;
- V7 mixed `NAME` + `NOFIRMLINKPATH|RELPATH` on `/sub` → 64 bytes, order
  common(NAME) then CMNEXT(RELPATH, NOFIRMLINKPATH), returned bits `0x80000001`/`0x24`;
- V8 short buffer no `REPORT_FULLSIZE` → `total=12`; V9 with `REPORT_FULLSIZE` → `total=36`;
- V10 no host root path leaks into the reply (guest path only).

## `lsd_fault_regression_test.cpp` coverage (CoW fault hook + SUD restorer)

Regression for the two `launchservicesd`/`lsd` SIGSEGV causes:

1. **fsgsbase probes preserve `sa_restorer`**: installs a raw SIGILL/SIGSEGV
   action with handler `idroid_signal_entry` and restorer
   `cider_sud_sigreturn_restorer`, then runs `tsd::write_gs_base()` (lazy
   `features.cpp` probe) and `machine::machine_info()` (lazy `commpage.cpp`
   probe). Asserts handler/flags/restorer/mask are unchanged after both.
2. **`vm_copy` CoW write fault through `idroid_signal_dispatch`**: maps two
   128 KiB guest ranges, calls real `idroid::memobj::vm_copy`, verifies the
   destination is a write-protected CoW snapshot, dispatches a synthesized
   `SIGSEGV` (`si_addr=dst+0xc`, `SEGV_ACCERR`, guest PC), asserts no guest
   signal is queued, and verifies the destination store succeeds as a private
   CoW page while the source stays unchanged.

## Running

```bash
# Standalone GCC 15 + Clang 21 clean builds and ctest
ports/upstream/tests/run_g3.sh both

# Optional GCC coverage proof (real source lines executed in kernel/*.cpp)
ports/upstream/tests/run_g3.sh gcc --coverage
```
