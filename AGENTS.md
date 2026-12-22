# AGENTS.md

Guidance for coding agents working in the Cider Framework repository. Read this file first;
open the deeper references under `docs/` and the per-area `README.md` files only when your
task touches those areas.

## Project overview

**Cider Framework** (main command `cider`) runs unmodified Intel macOS user space natively on
`x86_64` Linux, without Apple kexts, CPU instruction emulation, or XNU:

- **`ikernel` runs in user space.** Cider compiles the upstream `ikernel` from
  [`tiann/iDroid`](https://github.com/tiann/iDroid) straight out of `kernel/` and answers
  Darwin BSD system calls, Mach traps, Mach IPC/MIG, `kqueue`/`kevent`, and IOKit requests for
  guest `x86_64` code that the host CPU executes directly.
- **Linux owns the hardware.** The standard Linux kernel and its user-space stack (DRM/KMS,
  Vulkan, PipeWire, NetworkManager) drive the GPU, network, audio, and peripherals.
- **Platform adaptation lives in `ports/`.** The `x86_64` architecture and Linux-host layers
  in `ports/` implement SUD system-call dispatch, `%gs`/`%fs` isolation, the 4 KiB sparse VM,
  commpages, and the dyld shared-cache loader beside the unmodified `kernel/*.cpp`.
- **Firmware preparation:** `tools/fwprep` (Go) prepares the dyld shared cache, builds the
  Intel IOKit registry, verifies the launchd job database, and lays out the guest root.
- **Current stage:** `alpha 0.2`. Original Intel macOS 15.8.3 binaries (`dyld`, `uname`,
  `cat`, `sh`) run in host CLI mode. Desktop display, audio, GPU acceleration, and the
  bootable Linux Base are planned; see [README.md](README.md#当前实测状态与路线图).

## Upstream reuse and porting model

Cider reuses `tiann/iDroid` as its main kernel upstream and keeps that reuse as literal as
possible:

- **Compile in place.** The default `cider` target compiles the **34** upstream `kernel/*.cpp`
  units directly from the repository-root `kernel/`. Put platform adaptation in `ports/`;
  never copy an upstream `.cpp` into `ports/`.
- **Keep direct units byte-identical.** **24** of the 34 units are "direct" and stay
  byte-for-byte identical to upstream. The other **10** carry only the minimum platform
  patches listed in the manifest. **26/34** currently match upstream byte-for-byte: the 24
  direct units plus two of the patched units.
- **Replace, do not intrude.** The **12** ARM64/Android-specific units (`entry.S`,
  `pacga.cpp`, `isa_compat.cpp`, `avc.cpp`, `commpage.cpp`, `counter.cpp`, `vm.cpp`,
  `loader.cpp`, `signals.cpp`, `threads.cpp`, `trap.cpp`, `main.cpp`) are excluded from the
  `kernel/` build and implemented by `ports/x86_64`/Linux modules. Do not move that behaviour
  back into `kernel/`.
- **Audited provenance.** `ports/upstream/manifest/upstream_manifest.json` locks the upstream
  commit and per-file blob hashes. `ports/upstream/manifest/generate_manifest.py --check`
  re-verifies them, and `ports/upstream/audit/verify_g1.sh [gcc|clang|both] --g2` re-checks
  object provenance, byte identity, and the linked ELF. Keep both green after any change near
  `kernel/`.
- **Adapt through interfaces.** Cross-layer calls go through the versioned headers in
  `ports/api/` (`exec` / `trap` / `vm` / `image` / `cpu`) and the K1–K7 adapters under
  `ports/upstream/`. Reach for an adapter before editing a `kernel/` file, and never patch a
  "direct" unit.

## Reference material and engineering judgment

- **Reference `m1ga/apfelkern` (GPL-3.0).** It carries real Intel `x86_64` macOS desktop
  experience (Intel Registry, display and service bring-up, dyld handling) worth consulting
  before writing new code. You may adapt GPL-3.0-compatible code with a source note; keep
  Cider's own design rather than importing its kernel architecture wholesale.
- **Do not rewrite working code for formal independence.** Code that already works stays.
  Keep changes to the task at hand; skip unrelated refactors.
- **Pragmatic judgment.** Judge a change by what the firmware actually does and by what the
  audits measure, not by purity about "independence".

## Repository rules

- **License compatibility ([CONTRIBUTING.md](CONTRIBUTING.md)).** Default code is
  GPL-3.0-or-later; third-party dependencies and reused code must be GPL-3.0-compatible
  (e.g. Apache-2.0, MIT, BSD, LGPL, GPL-3) and keep their copyright and license notices.
  Don't copy APSL-only code verbatim unless its license allows it; reimplement or isolate it.
- **No Apple closed-source components.** Don't commit Apple OS images, firmware, kexts,
  `dyld`/framework binaries, shared caches, device trees, private SDKs or other Apple
  closed-source components; keep them as external user-supplied inputs. Reverse engineering
  for interoperability, recording public interface constants/keys/algorithms, and writing
  OS-image compatibility logic (e.g. `ports/dsmos`) are allowed and need no blanket
  clean-room restriction. Interface names, syscall/MIG numbers, struct layouts and
  `kernel/gen/` tables (`tools/gen_*_names.py`) are normal compatibility data.
- **DRM boundary.** Do not implement or assist DRM circumvention (FairPlay, App Store app
  encryption, activation). Decrypting `SG_PROTECTED_VERSION_1` OS images to run macOS user
  space is interoperability, not DRM circumvention.
- **License header on every new source file.** Put `SPDX-License-Identifier:` on line 1 (or
  line 2 after `#!`):
  - `GPL-3.0-or-later` everywhere by default.
  - `GPL-2.0-or-later OR LGPL-3.0-or-later` under `gpu/patches/` and `gpu/bundle/compat/`.
  - `MIT` under `tools/fwprep/aea/`.
  - Code from another project under a GPL-3.0-compatible license keeps its copyright and
    license notice, and the file states where it came from. A file that reimplements logic
    from `m1ga/apfelkern` (GPL-3.0) carries a short source note naming it.
- **DCO sign-off.** Every commit includes a `Signed-off-by:` trailer (`git commit -s`).
- **Never write the read-only source root.** `cider` does not modify `--root`; it writes into a
  sibling `.<dir>.cider-view`. Tools that inspect APFS or macOS material open it read-only and
  write only outside it. Do not write to the APFS source volumes.
- **Match XNU and firmware behaviour.** Judge changes by what the firmware actually does.
  Behavior that differs from XNU needs a clear reason. A vendor- or device-specific switch on
  a product path needs evidence that a general fix is not possible.
- **GPU patches live in `gpu/patches/`,** a series per upstream source: unnumbered
  `<slug>.patch` files (one change a patch) listed in apply order in `gpu/patches/NAME/series`.
  Never commit anything under `work/` or `build/`.

## Repository map

| Path | Role |
| --- | --- |
| `kernel/` | Upstream `ikernel` (C++20) compiled in place: BSD, `sysctl`, Mach/IPC/MIG, VM, IOKit, IOSurface, host links; `kernel/gen/` holds generated tables |
| `ports/api/` | Versioned cross-layer interfaces (`exec` / `trap` / `vm` / `image` / `cpu`) |
| `ports/arch/x86_64/` | x86_64 entry, trap, TSD (`%gs`), commpage, Mach-O and shared-cache (DSC) parsing |
| `ports/host/linux/` | Linux SUD dispatch and the 4 KiB sparse VM; native panel (Wayland) and audio (PipeWire/ALSA) back ends |
| `ports/upstream/` | Manifest lock, K1–K7 adapters, the `cider` boot executable, G2 audit and G3 tests |
| `ports/session/`, `ports/runner/` | Private prepared-session handling and the host CLI front end |
| `ports/gpu/`, `gpu/` | `x86_64` GPU bundle preflight probe (`ports/gpu`); upstream `reims-vgpu`/`metal2vulkan` patches, `gpu-host` and locked config (`gpu/`, Phase 3) |
| `ports/bridge/` | Early self-written bridges, comparison-only, not linked by default |
| `tools/fwprep/` | Firmware/system preparation (Go): shared cache, Intel IOKit registry (`intel_*.go`), launchd job database verification, Data-volume layout, inventory |
| `images/linux/` | Minimal bootable Linux prototype used by `qemu-boot`/`qemu-guest` (scripts only; artifacts stay out of tree) |
| `tests/`, `ports/upstream/tests/` | Contract and unit tests, the G3 service-chain test, the G5 original-binary regression |
| `docs/` | Developer documentation for the reused upstream components |
| `work/`, `build/` | Working files and build outputs (ignored) |

## Quick commands

```sh
# Default `cider` runner + unit tests (out-of-tree build dir)
cmake -S ports -B build/ports -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build/ports
ctest --test-dir build/ports --output-on-failure
# Runner lands at build/ports/upstream/cider.

# Upstream provenance + G2 audit (GCC 15 and Clang 21, out-of-tree)
python3 ports/upstream/manifest/generate_manifest.py --check
ports/upstream/audit/verify_g1.sh both --g2 --run-tests

# G6 end-to-end acceptance: clean build + ctest + G2 + G3 + 100-round regression
ports/upstream/audit/verify_g6.sh both

# G3 upstream service-chain test
ports/upstream/tests/run_g3.sh both

# G5 original Intel macOS user-space regression
ports/upstream/tests/run_g5_regression.sh both

# fwprep (Go, vendored APFS patch; keep the module cache read-only)
cd tools/fwprep && ./with-apfs.sh vet ./... && ./with-apfs.sh test ./...

# Run original Intel macOS user space (read-only root, sibling writable view)
./build/ports/upstream/cider --root /path/to/macos-rootfs --dyld -- /usr/bin/uname -m
./build/ports/upstream/cider --root /path/to/macos-rootfs --dyld -- /bin/sh -c '/usr/bin/uname -m | /bin/cat'
```

## Notes that cost time

- **SUD is required.** The host kernel needs Syscall User Dispatch (Linux ≥ 5.11). Without it
  the guest's `syscall` cannot be redirected to `ikernel`.
- **4 KiB page size.** The sparse VM and commpage layout assume a 4 KiB host page; do not
  carry over a 16 KiB assumption from the ARM64 upstream.
- **`launchd` reads only its binary cache.** This firmware's `launchd` loads jobs from
  `/System/Library/xpc/launchd.plist`; a plist dropped in `LaunchDaemons` alone is not picked
  up. `fwprep` reconciles the two representations instead of writing either.
- **Code signing.** `dyld` refuses unsigned binaries inside the root; ad-hoc signing
  (`codesign -s -`) is enough.
- **`cider` never writes `--root`.** It materialises a sibling `.<dir>.cider-view`; put any
  writable copy you need there, not in the source root.

## Read more when needed (progressive disclosure)

| When your task involves… | Read |
| --- | --- |
| Upstream provenance lock, byte-identity policy, regeneration | [ports/upstream/manifest/README.md](ports/upstream/manifest/README.md) |
| G1/G2 audit steps and what each check proves | [ports/upstream/audit/README.md](ports/upstream/audit/README.md) |
| G3/G5 tests and the service-chain coverage | [ports/upstream/tests/README.md](ports/upstream/tests/README.md) |
| Bootable Linux base, QEMU boot/guest flows, probe checks | [images/linux/README.md](images/linux/README.md) |
| GPU acceleration (Phase 3), `reims-vgpu` / `metal2vulkan` patches | [gpu/README.md](gpu/README.md) |
| Upstream `ikernel` internals and the `fwprep` pipeline Cider reuses | [docs/architecture.md](docs/architecture.md) |
| User-facing issues, toolchain floors, status | [KNOWN-ISSUES.md](KNOWN-ISSUES.md) |
| License exceptions, DCO, interoperability/third-party policy, trademark rules | [CONTRIBUTING.md](CONTRIBUTING.md), [TRADEMARKS.md](TRADEMARKS.md) |

> [!NOTE]
> `docs/architecture.md`, `docs/building.md`, and `docs/development.md` describe the upstream
> `tiann/iDroid` components that Cider reuses. Read them for the upstream kernel, `fwprep`, and
> host-link behaviour; Cider-specific `x86_64`/Linux adaptation is documented in the
> `ports/` READMEs and [README.md](README.md).
