# images/linux — Phase 2 task G: minimal bootable Linux image

This directory contains the Phase 2 minimal Linux prototype used by
`qemu-boot` and `qemu-guest`. Everything here is source/scripts/configuration;
**no kernel image, initrd, compiled binary, macOS material, or build output is
stored inside the repository**. All artifacts are written to an out-of-tree
directory passed with `--out-dir` (default `/tmp/cider-p2g-out`).

## Files

| File | Purpose |
|---|---|
| `cider-x86_64.config` | Custom Linux x86_64 Kconfig fragment (merged over `x86_64_defconfig` by default): initramfs, serial console, virtio-blk, ext4, ACPI/PCI, 4 KiB pages, builtin OverlayFS, plus Cider runtime/desktop options. |
| `build-kernel.sh` | Unprivileged out-of-tree kernel build entrypoint (`make O=<out-dir>/build`): takes a clean user-supplied Linux ≥ 5.11 source tree, merges/validates the config fragment, builds `bzImage` + modules, and writes `vmlinuz`, `config`, `System.map`, `release`, `modules/` and `kernel-build.json` under `--out-dir`. Never writes the source tree, `/boot` or `/lib/modules`; `--config-only` stops after config validation. |
| `check-kernel-config.py` | Standalone config validator/merger: checks the hard capabilities required by the boot/guest harness and initrd manifest (`CONFIG_OVERLAY_FS=y` builtin or `=m` module), reports recommended runtime options as warnings, and emits the manifest `required_options` TSV. |
| `build-initrd.sh` | Locates a readable x86_64 kernel (host `/boot` distro path, `--kernel PATH`, or `--kernel-build DIR`), validates the kernel config, builds/reuses out-of-tree `cider` + `cider_session_test`, compiles static probes, stages BusyBox/libs/optional overlay module/`/init`, packs `initrd.img.gz`, and writes `manifest.json` + `licenses.txt`. For `CONFIG_OVERLAY_FS=y` it stages no overlay module and needs no `/lib/modules/<kver>`. |
| `init` | BusyBox ash `/init` (Linux PID 1). Mounts `/proc`, `/sys`, `/dev` (devtmpfs), tmpfs `/run` and `/tmp`, prepares `/run/cider`, loads the `overlay` module when present (builtin overlay needs none), then `exec`s `/bin/cider_driver`. |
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

## Custom x86_64 kernel (out-of-tree, unprivileged)

The existing distro-kernel path above is unchanged. To run the same boot/guest
initrd on your own Linux x86_64 kernel, supply a **clean Linux ≥ 5.11 source
tree** (for example an extracted kernel.org tarball; `build-kernel.sh` never
downloads anything) and a writable output directory outside the repository:

```bash
# Optional first step: merge images/linux/cider-x86_64.config over x86_64_defconfig,
# resolve it with olddefconfig/syncconfig, and validate required capabilities
# without compiling a kernel.
bash images/linux/build-kernel.sh \
  --source /path/to/linux-7.x \
  --out-dir /tmp/cider-kernel-out \
  --config-only

# Full out-of-tree build: bzImage + modules (default --jobs 2).
bash images/linux/build-kernel.sh \
  --source /path/to/linux-7.x \
  --out-dir /tmp/cider-kernel-out
```

`build-kernel.sh` accepts `--config FRAGMENT` (default `cider-x86_64.config`),
`--base-config PATH` (start from a full `.config` instead of a defconfig),
`--defconfig NAME` (default `x86_64_defconfig`) and `--jobs N`. It uses
`make -C <source> O=<out-dir>/build ARCH=x86_64`; the source tree must be clean
(no `.config`/generated include dirs), is only read, and host `/boot`,
`/lib/modules` and boot entries are never touched. Run it as a normal user; no
root/sudo is required. Build dependencies are the usual kernel host tools
(`make`, `gcc`/clang, `flex`, `bison`, `bc`, `pahole`, `openssl`, `kmod`/`depmod`,
binutils).

Output of a successful build (`<out-dir>`):

- `vmlinuz` — copy of `arch/x86/boot/bzImage`
- `config` — final `.config` after fragment merge and `olddefconfig`
- `release` — kernel release string (custom fragment sets `CONFIG_LOCALVERSION="-cider"`)
- `System.map`
- `modules/lib/modules/<release>/` — `modules_install` tree (self-contained; build/source symlinks removed)
- `kernel-build.json` — source version, release, config/fragment sha256, image sha256/size, overlay mode, module count and build environment
- `build/` — Kbuild `O=` output tree; `logs/` — configure/merge/olddefconfig/syncconfig/check/build logs

For reproducible builds set `SOURCE_DATE_EPOCH` (converted to
`KBUILD_BUILD_TIMESTAMP`) and optionally `KBUILD_BUILD_USER`/`KBUILD_BUILD_HOST`/
`KBUILD_BUILD_VERSION`; the script defaults locale/timezone (`LC_ALL=C`,
`TZ=UTC`), build user/host (`cider`), build version (`1`) and parallel jobs
(`2`). The generated config and build inputs are digest-recorded in
`kernel-build.json`.

### Wiring the custom build into the initrd and QEMU drivers

`--kernel-build DIR` tells `build-initrd.sh` to take `vmlinuz`, `config`,
`release` and `modules/` from the custom build output:

```bash
bash images/linux/build-initrd.sh \
  --out-dir /tmp/cider-p2g-out \
  --kernel-build /tmp/cider-kernel-out

bash images/linux/run-qemu-boot.sh \
  --out-dir /tmp/cider-p2g-out \
  --kernel-build /tmp/cider-kernel-out \
  --rebuild

bash images/linux/run-qemu-guest.sh \
  --out-dir /tmp/cider-p2g-out \
  --kernel-build /tmp/cider-kernel-out \
  --rebuild \
  --guest-root /home/cuteaplane/.gemini/antigravity/scratch/macos-rootfs
```

You can also pass `--kernel PATH`, `--kernel-config PATH` and
`--modules-dir DIR` (a module tree root containing `lib/modules/<kver>`, not the
`<kver>` directory itself) individually to `build-initrd.sh`.

OverlayFS handling in `build-initrd.sh` follows the validated config:

- `CONFIG_OVERLAY_FS=y` (the shipped fragment): OverlayFS is builtin, **no**
  `overlay.ko` and no `/lib/modules/<kver>` are staged or required; the manifest
  records `"overlay": {"mode": "builtin", ...}` and `modules: []`. `/init`
  warns that no `modules.dep` exists and verifies the filesystem via
  `/proc/filesystems`.
- `CONFIG_OVERLAY_FS=m`: modules are taken first from `--modules-dir` /
  `--kernel-build` (`<dir>/lib/modules/<kver>/kernel/fs/overlayfs/overlay.ko*`
  and `modules.dep`), otherwise from the host `/lib/modules/<kver>` as before.
  The overlay module and its dependency closure are decompressed into the
  initrd and listed in the manifest; if `=m` but no module tree is available
  `build-initrd.sh` fails with a clear error.
- `CONFIG_OVERLAY_FS` unset/n, or any missing required capability (`X86_64`,
  4 KiB page choice, `BLK_DEV_INITRD`/`RD_GZIP`, devtmpfs/proc/sysfs/tmpfs,
  ext4, virtio-pci/blk, 8250 serial console, ACPI/PCI, ELF/script/multiuser,
  seccomp): validation fails before packaging with the per-symbol
  `KERNEL-CONFIG ERROR` lines and `manifest.json` is not replaced. Run the
  checker directly with:
  `python3 images/linux/check-kernel-config.py check --config /path/to/.config`.

Config generation also requires Linux ≥ 5.11 (SUD); `build-kernel.sh` rejects
older source trees. Recommended desktop/runtime options (`MEMFD_CREATE`,
`FUSE_FS`, `NAMESPACES`/`USER_NS`, `SECCOMP_FILTER`, `UNIX`/`NET`, tmpfs xattr)
are included in the fragment and reported as warnings only if a custom config
omits them.

## Out-of-tree artifacts (`<out-dir>`)

- `initrd.img.gz`, `initrd-root/` — packed and staged initramfs
- `manifest.json` — kernel path/version/description/sha256, origin (`host` or
  `custom-build`), optional build/modules directory, kernel config sha256 and
  required `CONFIG_*` checks, overlay mode (`builtin`/`module`), module list
  (path/sha256/license/depends; empty for builtin overlay), firmware policy
  (`none` needed for q35 serial+virtio), BusyBox, `cider`, `cider_session_test`,
  probes, shared libraries and initrd digest/size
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
(e2fsprogs), `python3`, `timeout`, `sha256sum`, `od`. Kernel modules are only
needed when the kernel config has `CONFIG_OVERLAY_FS=m`: they are taken from
`--modules-dir`/`--kernel-build` when given, otherwise from the host's matching
same-version package (`/lib/modules/<kver>/kernel/fs/overlayfs/overlay.ko*`);
`build-initrd.sh` fails clearly if the kernel release and module directory do
not match. With builtin overlay (`CONFIG_OVERLAY_FS=y`) no host module tree is
required. `build-kernel.sh` additionally needs a clean Linux ≥ 5.11 source tree
and the usual kernel build tools.
