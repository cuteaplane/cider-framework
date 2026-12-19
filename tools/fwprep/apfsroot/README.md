# apfsroot — read-only APFS FUSE mounts

`apfsroot` mounts APFS volumes read-only via FUSE so the Cider full-root harness
can assemble a complete macOS system tree from a single APFS container. It never
writes to the device: the container is opened `O_RDONLY` and one volume is
selected by rewriting `nx_fs_oid[]` **only** in the container superblock (block
0) and the checkpoint descriptor area, never in file-data blocks — so the NXSB
superblocks of nested images stored as ordinary files are left intact.

It builds on the same patched `github.com/blacktop/go-apfs` reader that `fwprep`
uses (see [`../with-apfs.sh`](../with-apfs.sh)) and
`github.com/hanwen/go-fuse/v2`.

## Build

```
./with-apfs.sh build -o apfsroot ./apfsroot
```

## Modes

Single volume by OID (multi-volume container):

```
apfsroot -dev /dev/nvme0n1p5 -oid 0x5b1 -mnt /mnt/ssv     # System (sealed)
apfsroot -dev /dev/nvme0n1p5 -oid 0x402 -mnt /mnt/data    # Data
```

Nested Cryptex image stored on the Preboot volume (raw APFS `.dmg`, read in place
without copying):

```
apfsroot -dev /dev/nvme0n1p5 -cryptex os  -mnt /mnt/crypt_os
apfsroot -dev /dev/nvme0n1p5 -cryptex app -mnt /mnt/crypt_app
```

Merged full root (recommended for the harness): System volume as the tree, with
the 18 `/usr/share/firmlinks` prefixes redirected to the Data volume, the
Cryptex OS/App images overmounted at `/System/Cryptexes/{OS,App}`, and a real
`/System/Library/dyld` exposed as a relative symlink into the Cryptex OS image
(the sealed System volume has no `dyld` directory):

```
apfsroot -fullroot -dev /dev/nvme0n1p5 -mnt /mnt/fullroot
```

For the emulated non-SEP Intel platform, add `-hide-sep-shim`. It hides
`usr/libexec/init_data_protection` **only when it is a symlink to the
arm64e-only `seputil`** (a real x86_64 program is left in place), mirroring
`fwprep`'s `dropIntelSEPBootTaskProgram`: with no SEP, launchd's
`data-protection` task has no `RequireRun` and is treated as an optional absent
task instead of exec'ing `seputil` (ENOEXEC on x86_64).

```
apfsroot -fullroot -hide-sep-shim -dev /dev/nvme0n1p5 -mnt /mnt/fullroot
```

`-fullroot` also cross-checks that the sealed System volume and the Cryptex OS
image report the same `ProductBuildVersion` and refuses to mount a mismatched
pair (it would mix `/System` from the SSV with the dyld cache/frameworks from a
different build). The Cryptex UUID directory is auto-detected from the Preboot
volume (the directory that contains `cryptex1/current/os.dmg`).

## Design notes

- **Inode identity** is `(volume << 56) | apfs-inode`, so hardlinked files in one
  volume collapse correctly while inode numbers from different volumes never
  collide. Synthesized symlinks use a distinct virtual inode namespace, so the
  `dyld` alias never shares a directory inode with the Cryptex OS tree (a FUSE
  inode must not have two directory parents).
- **`Readdir` reconciles `d_ino`/mode per child** through the same routing as
  `Lookup`, so `readdir`'s `d_ino` equals `lstat`'s `st_ino` across firmlink and
  mount redirects.
- **Per-volume mutex**: the patched reader is not safe for concurrent metadata
  access (it caches parsed nodes); each volume has one lock. File data reads use
  a per-handle lock and read the device directly.
- **Permissions**: real `uid`/`gid`/`mode` are reported from the inode. By
  default kernel permission enforcement is off (`NullPermissions`) because the
  guest runs in a user namespace where uid 0 maps to the host user, and
  `default_permissions` would then deny root-owned `0600` system files. Pass
  `-default-permissions` to enforce them where the caller is a real distinct
  uid. Access control for the guest belongs to the harness bind-set (do not bind
  real `/Users` or private records into the guest; use session copies).
- **`/System/Volumes/{Data,Preboot}`** are left as the sealed volume's native
  empty directories (not overmounted) to avoid a Data inode acquiring a second
  directory parent via `/Users` and `/System/Volumes/Data/Users`.

All mounts are read-only; writable state is provided by the harness overlay.
