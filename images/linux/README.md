# images/linux — Phase 2 task G: minimal bootable Linux image

This directory contains the Phase 2 minimal Linux prototype used by
`qemu-boot` and `qemu-guest`. Everything here is source/scripts/configuration;
**no kernel image, initrd, compiled binary, macOS material, or build output is
stored inside the repository**. All artifacts are written to an out-of-tree
directory passed with `--out-dir` (default `/tmp/cider-p2g-out`).

## Files

| File | Purpose |
|---|---|
| `build-initrd.sh` | Locates a readable x86_64 kernel (or `--kernel PATH`), builds/reuses out-of-tree `cider` + `cider_session_test`, compiles static probes, stages BusyBox/libs/overlay module/`/init`, packs `initrd.img.gz`, and writes `manifest.json` + `licenses.txt`. |
| `init` | BusyBox ash `/init` (Linux PID 1). Mounts `/proc`, `/sys`, `/dev` (devtmpfs), tmpfs `/run` and `/tmp`, prepares `/run/cider`, loads the `overlay` module, then `exec`s `/bin/cider_driver`. |
| `probes/cider_probe.c` | Static multi-probe: `sud` (`PR_SET_SYSCALL_USER_DISPATCH` + SIGSYS handler + allowed-page restorer + RAX rewrite + disable), `pagesize` (4 KiB sysconf/auxv + real guard-page SIGSEGV at +4096), `sigaltstack` (SA_ONSTACK, SS_ONSTACK, nested signal), `fork` (pipe + waitpid exit 42). |
| `probes/cider_driver.c` | Static PID 1 test driver after `/init`. Reads `cider.test=boot\|guest`, `cider.token=...` from `/proc/cmdline`, runs each test as an unprivileged child (uid/gid 1000) with captured stdout/stderr, reaps children, prints structured `CIDER_RESULT` / `CIDER_BOOT_RESULT` lines with the per-run token, and cleanly powers off (`reboot(RB_POWER_OFF)`). |
| `validate_serial.py` | Host-side structured-line validator for boot/guest modes (token match, all required tests PASS, detail assertions, guest digests). |
| `run-qemu-boot.sh` | `qemu-boot` driver: QEMU `-machine q35 -accel tcg -cpu max -m 2048 -smp 2 -nodefaults -no-reboot -display none -serial stdio -nic none -kernel ... -initrd ... -append 'console=ttyS0 rdinit=/init cider.test=boot cider.token=<random>'`; verifies QEMU rc 0 + serial results. |
| `run-qemu-guest.sh` | `qemu-guest` driver: builds (or accepts) a raw ext4 guest image, attaches `format=raw,readonly=on,if=virtio`, performs cold boots with fresh tokens, verifies OverlayFS upper/work on tmpfs, unprivileged marker writes, `uname -m`, `sh -c 'exit 7'` (both base Linux and through `cider` on the macOS guest root), second-cold-boot marker isolation, and host+guest sha256 digests unchanged. |

## Commands

Build the initramfs (out-of-tree artifacts only):

```bash
bash images/linux/build-initrd.sh \
  --out-dir /tmp/cider-p2g-out \
  --kernel /path/to/vmlinuz-7.0.0-48-generic
# or rely on auto-detection (readable /boot/vmlinuz-*, $OUT_DIR/kernel*,
# /tmp/kernel-extract/boot/vmlinuz-*, ...); override with --kernel or CIDER_KERNEL.
```

The host `/boot/vmlinuz-<release>` is typically mode `0600` owned by root. In
that case extract the matching installed image package outside the repository:

```bash
( cd /tmp && apt-get download linux-image-7.0.0-48-generic && \
  dpkg-deb -x linux-image-7.0.0-48-generic_*.deb /tmp/kernel-extract )
```

Run the two acceptance drivers (they auto-build the initrd if missing or with
`--rebuild`):

```bash
# boot mode (no guest image): TCG by default. SUD/4KiB/signal-altstack/fork
# probes, `cider --help` banner-once/empty-stdout, missing-image negative test,
# ACPI poweroff, QEMU exit 0.
bash images/linux/run-qemu-boot.sh \
  --out-dir /tmp/cider-p2g-out \
  --kernel /tmp/kernel-extract/boot/vmlinuz-7.0.0-48-generic
# same with an explicit accelerator:
bash images/linux/run-qemu-boot.sh --out-dir /tmp/cider-p2g-out --accel tcg

# guest mode (two cold boots by default): read-only virtio ext4 + OverlayFS.
# `--accel auto` (default) uses KVM with `-cpu host,+invtsc` when /dev/kvm is
# usable, otherwise TCG with `-cpu max`; override with --accel tcg|kvm and --cpu.
bash images/linux/run-qemu-guest.sh \
  --out-dir /tmp/cider-p2g-out \
  --kernel /tmp/kernel-extract/boot/vmlinuz-7.0.0-48-generic \
  --guest-root /home/cuteaplane/.gemini/antigravity/scratch/macos-rootfs
# or --guest-image PATH for an existing raw image
```

> [!IMPORTANT]
> **Why the guest driver prefers KVM with `+invtsc`.** `cider`'s Commpage
> clock only records a valid `_COMM_PAGE_NT_GENERATION` when its TSC
> calibration succeeds (`invariant_tsc` true). QEMU's `-cpu host` / `-cpu max`
> do not expose the invariant-TSC CPUID bit by default, so the guest macOS
> `uname` spins in `__commpage_gettimeofday` on a zero generation and hits a
> soft lockup. Passing `-cpu host,+invtsc` (the guest default under KVM) makes
> the guest macOS binaries run correctly; this is Cider-runtime behavior that
> `p2-runtime-abi` is separately hardening (fallback when invariant TSC is
> unavailable). `qemu-boot` still runs under TCG with `-cpu max` as required
> because it never executes a macOS guest binary. For a TCG-only environment,
> use `--allow-skip-macos`; it still runs every Linux/overlay/digest check but
> marks the two cider-on-macOS checks SKIP instead of PASS.

`run-qemu-guest.sh` defaults the guest root to `$CIDER_P2_ROOT` and then to
`/home/cuteaplane/.gemini/antigravity/scratch/macos-rootfs` when present. The
image is built at `<out-dir>/guest/cider-guest-ro.img` (cached by source-tree
stamp; `--rebuild-image` forces a rebuild) and is never written to the repo.
`mke2fs`'s root-owned `lost+found` directory is removed from the offline image
so the unprivileged guest copy can traverse the root.

## Out-of-tree artifacts (`<out-dir>`)

- `initrd.img.gz`, `initrd-root/` — packed and staged initramfs
- `manifest.json` — kernel path/version/description/sha256, kernel config sha256
  and required `CONFIG_*` checks, module list (path/sha256/license/depends),
  firmware policy (`none` needed for q35 serial+virtio), BusyBox, `cider`,
  `cider_session_test`, probes, shared libraries and initrd digest/size
- `licenses.txt` — human-readable component/license/sha256 inventory
- `build/ports/` — out-of-tree CMake build of `cider` and `cider_session_test`
- `logs/qemu-boot-<token>.serial.log` / `.qemu.err.log` / `.cmd`
- `logs/qemu-guest-boot<N>-<token>.serial.log` / `.qemu.err.log` / `.cmd`

## Structured serial protocol

Every result line is prefixed with the per-run 32-hex random token passed on
the kernel command line (`cider.token=<token>`):

```text
CIDER_RESULT token=<tok> mode=boot test=sud status=PASS detail=...
...
CIDER_BOOT_RESULT token=<tok> mode=boot status=PASS passed=7 failed=0 skipped=0 exit_code=0
CIDER_POWEROFF token=<tok>
```

Guest mode uses `mode=guest` and `CIDER_BOOT_RESULT token=... mode=guest boot=<N> ...`.
`validate_serial.py` rejects missing/duplicate tests, any different-token lines,
FAIL/SKIP results for required tests, and (guest) digest or marker mismatches.

## What each mode checks

### `boot`

1. Four independent unprivileged child processes run `cider_probe`:
   - `sud`: `prctl(PR_SET_SYSCALL_USER_DISPATCH, ON, allowed_page, 4096, &selector)`,
     SIGSYS delivered via alternate stack with `si_code == SYS_USER_DISPATCH`,
     RAX rewritten through `ucontext`, syscall from the allowed page bypasses
     dispatch, second trap works after the handler restored `SELECTOR=BLOCK`,
     `PR_SET_SYSCALL_USER_DISPATCH, OFF` restores normal syscalls.
   - `pagesize`: `sysconf(_SC_PAGESIZE)` and `AT_PAGESZ` are 4096; a `PROT_NONE`
     guard page at +4096 bytes raises SIGSEGV with `si_addr == base + 4096`.
   - `sigaltstack`: SIGUSR1 and nested SIGUSR2 run on a 64 KiB alternate stack
     with `SS_ONSTACK` set on both frames.
   - `fork`: fork + pipe byte + `waitpid` observes normal exit code 42.
2. `cider --help` (unprivileged): exit 0, **stdout empty**, stderr begins with
   the exact three-line official banner
   (`ALL Drivers OK!\nHooray!\nWelcome to Cider Framework Environment alpha 0.1.<hash> !\n`)
   and each fragment occurs exactly once (no duplicate banner in launcher,
   driver, or `/init`), followed by the usage text.
3. Explicit guest request without a guest image:
   `cider --root /run/cider/empty-root --dyld -- /sbin/launchd` must exit
   non-zero with empty stdout, print the banner once, and report an error
   (shared cache / guest image missing).
4. Driver prints `CIDER_BOOT_RESULT ... status=PASS ...`, then powers off; QEMU
   `-no-reboot` exits with status 0 (`reboot: Power down`).

### `guest`

1. `virtio-blk` (`/dev/vda`, `format=raw,readonly=on,if=virtio`) is hashed
   (`sha256sum`) and mounted read-only (ext4); `statvfs` reports `ST_RDONLY`
   and a write attempt fails with `EROFS` (30).
2. OverlayFS mounts `lowerdir=/mnt/guest-ro` (ro) with
   `upperdir=/run/cider/overlay/upper` and `workdir=/run/cider/overlay/work`
   on the `/run` tmpfs (same writable filesystem; `overlay` module loaded by
   `/init`, or built-in if present).
3. Before any writes, upper is empty and no marker is visible in merged or the
   read-only lower mount. On cold boot 2, `cider.prev_marker=<token1>` is also
   absent (marker path and content scan).
4. An unprivileged child (uid 1000) writes `.cider-marker` with the current
   token into `/run/cider/overlay/merged/cider-writable/`: the file appears in
   the tmpfs overlay upper dir, is readable through merged, and never exists
   in `/mnt/guest-ro`.
5. Base Linux checks: `/bin/busybox uname -m` → `x86_64`;
   `/bin/busybox sh -c 'exit 7'` → exit code 7.
6. Shared launcher checks (task A's `cider_session_test create` copies the
   overlay-merged guest root into a private session under `/run/cider/sessions`):
   - `cider --session-dir <sess> --dyld -- /usr/bin/uname -m` (macOS guest
     binary) → exit 0, stdout `x86_64`, banner once on stderr.
   - `cider --session-dir <sess> --dyld -- /bin/sh -c 'exit 7'` (macOS guest
     binary) → exit code **7** passed through unchanged, stdout empty, banner
     once on stderr.
7. Overlay and read-only mounts are unmounted; `/dev/vda` is hashed again and
   must equal the before digest. The host also computes `sha256sum` of the raw
   image before, after each boot, and after all boots; all must match and guest
   before/after digests must equal the host digest.

## Dependencies

Host: `qemu-system-x86_64`, `busybox` (static), `cpio`, `gzip`, `zstd`,
`gcc`, `cmake`, `readelf`/`ldd` (binutils), `file`, `mkfs.ext4`/`mke2fs`
(e2fsprogs), `python3`, `timeout`, `sha256sum`, `od`. Kernel modules for the
target release (`/lib/modules/<kver>/kernel/fs/overlayfs/overlay.ko*`) are taken
from the host's matching same-version package; `build-initrd.sh` fails clearly
if the kernel release and module directory do not match.
