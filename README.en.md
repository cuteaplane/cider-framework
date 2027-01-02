<div align="center">

<img src="assets/cider-logo.svg" alt="Cider Framework" width="128" height="128" />

# Cider Framework

[中文](README.md) | English

**A macOS user-space compatibility layer for x86_64 Linux.**

Run macOS apps on x86_64 Linux. And while we're at it, let's get the whole desktop running too!

[![Stage](https://img.shields.io/badge/stage-alpha%200.2-orange.svg)](#current-status)
[![Arch](https://img.shields.io/badge/arch-x86__64%20Linux-blue.svg)](#requirements)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-green.svg)](LICENSE)

</div>

## About Cider

Want to run the copy of `/bin/sh` that ships with macOS on Linux? Give Cider a try. Want Finder, the Dock and Control Center too? Give Cider a try.

Would we use it as a daily driver? Well, hang on to your Mac for now...

## Current status

Cider is at **alpha 0.2**. We've booted both the Intel and ARM64e macOS desktops! Those are the guest architectures. You'll still need an x86_64 Linux machine to run Cider.

**Intel macOS** is what you get with the default build. We mostly test with macOS 15.8.3 (24H241). We've run Chrome and Ghostty as well as `uname`, `sh` and `cat`. To try it yourself, [build Cider](#building-cider), then [run a command](#running-macos-programs) or use the [launcher](#graphical-launcher) to start the desktop.

**ARM64e macOS** requires [UnRosetta2](docs/unrosetta2.md). We've run `echo`, `uname`, `ls` and `sh` on macOS 27.2.1. The desktop boots too, though it's still too sluggish for everyday use. We're working on it. The launcher initially selects CLI mode for ARM64e. Configure a GPU host and matching ARM graphics bundle to try the [experimental desktop](docs/unrosetta2.md#桌面实验).

If your favorite app won't run, please check the [known issues](KNOWN-ISSUES.md) and feel free to open an issue. Some of the linked guides are in Chinese.

## How does Cider work?

Take the Intel version of `/usr/bin/uname` we'll run below. Apple's dyld loads it, and your CPU executes its x86_64 instructions directly. When it makes a system call, Cider uses Linux Syscall User Dispatch to hand the call over to [iDroid](https://github.com/tiann/iDroid)'s ikernel.

For ARM64 programs, we get a little help from UnRosetta2. You can choose between Dynarmic JIT and Unicorn 2.

ikernel implements BSD system calls, Mach IPC, MIG and IOKit in user space. We compile the upstream sources directly in `kernel/`. Linux and architecture-specific code lives in `ports/`, including virtual memory, thread state, Mach-O loading, the commpage and the dyld shared cache. The [upstream manifest](ports/upstream/manifest/README.md) tracks our changes to upstream files.

Linux drives the hardware. The Intel desktop runs in a Wayland window with keyboard, mouse and scroll wheel support. With [GPU acceleration](#gpu-acceleration) enabled, reims-vgpu translates Metal calls to Vulkan. GPU Direct skips the CPU readback. You won't need to boot XNU or hunt down a macOS kext for your graphics card.

We regularly merge changes from iDroid. If a fix belongs upstream, please send them a PR. We'll get it too!

## Requirements

| Component | What you'll need |
| --- | --- |
| CPU | `x86_64`, preferably with FSGSBASE |
| Linux kernel | Intel guests need Linux 5.11 or later, Syscall User Dispatch and 4 KiB host pages |
| Compiler | GCC 15 or later, or Clang 21 or later |
| Build tools | CMake 3.22+, Ninja, Python 3, Git, pkg-config, OpenSSL and xkbcommon development files |
| Graphics | The default build needs Wayland client development files, wayland-protocols and wayland-scanner. Desktop sessions use bubblewrap. Hardware acceleration requires Vulkan |
| Guest files | Your own macOS root filesystem matching the guest architecture |

If you're only running commands, you can skip Qt 6 and Quickshell. Otherwise, check the [launcher dependencies](#graphical-launcher) too.

The repository and packages contain no macOS images. Use the launcher to download from Apple or import a system you have permission to use.

## Getting started with a Debian package

On amd64 Linux with Wayland, make sure your APT repositories provide Quickshell, Qt 6 and bubblewrap 0.11 or newer. From a directory containing one Cider package, run the following commands.

```bash
sudo apt install ./cider-framework_*_amd64.deb
cider-ui --install
```

In the system library (系统库), choose a version and click 下载并安装. The launcher downloads a UniversalMac IPSW from Apple, checks its SHA-256 digest, extracts the system and Cryptex volumes, then verifies the version, dyld and shared cache before selecting the new system. Intel uses the x86_64 components in the image. All three installation paths are experimental. Cache and desktop compatibility still need verification for each build.

| System | Guest | Download | Initial mode |
| --- | --- | --- | --- |
| 15.6.1 (24G90) | x86_64 | 16.8 GB | Desktop |
| 26.6.2 (25G83) | x86_64 | 19.8 GB | Desktop |
| 27.2.1 (26B131) | ARM64e | 25.6 GB | `uname -m` |

Allow around 60 GB per installation on a filesystem supporting Linux permissions, symlinks and extended attributes. The library defaults to `${XDG_DATA_HOME:-$HOME/.local/share}/cider-framework/systems`. Changing location uses a `Cider Systems` subdirectory and leaves the previous library in place. Successful installation clears its cached download. You can also import [listed IPSWs](ui/releases.json), merged roots and compatible Intel APFS container images (requires FUSE 3). Each installation gets its own directory.

The deb launcher replaces legacy temporary build defaults with the packaged binaries. For Intel installations on NTFS, an empty default desktop state directory is redirected to `~/.local/state/cider-framework/desktops/` on first launch. The system files stay on the original drive. Existing data and custom state paths are preserved.

Downloads prefer aria2. On NTFS, FAT and exFAT volumes, a single connection avoids large zero-filled gaps between pieces. If missing, the launcher offers to install it with system authorization or use wget (curl if wget is unavailable). Pause keeps progress. Cancel and delete removes the selected archive and its download control files after confirmation. Resume or clear previous downloads in the original library. Sequential transfers use a separate file when an incomplete segmented transfer exists.

Open Devices (设备与共享) or run `cider-ui --devices` to share a dedicated folder with an Intel guest at `/Users/Shared/Cider`. Sharing defaults to read-only. Write permission also allows deleting host files. Switching systems or restarting the launcher clears the grant. Networking starts disabled. Intel networking and audio need a DNS helper and an audio driver respectively. The ARM64e desktop needs separate GPU components.

### Keeping or removing macOS

Run `sudo apt remove cider-framework` or `sudo apt purge cider-framework` in a terminal. When Cider finds idle installations in your libraries, it asks whether to delete them and shows their count and your user ID. The default is **No**. Choosing **Yes** permanently deletes those copies and their saved data. Back up important files and stop guests first.

Upgrades, unattended removal, an unknown requesting user or no explicit answer leave the systems in place. Other users’ systems, original images, external roots, shared folders, cached downloads and launcher settings are kept. Disconnected drives and installations in use by the launcher are skipped.

### Building a Debian package

In addition to the build requirements below, install Go (see `tools/fwprep/go.mod`), CGO support, zlib development headers and dpkg-dev. Provide DCommon and its license using `CIDER_DCOMMON_DIR` and `CIDER_DCOMMON_LICENSE` if outside the default paths. The package and checksum appear in `build/deb/`.

```bash
cmake --preset arm64e
packaging/debian/build.sh
```

## Building Cider

From the repository root on x86_64 Linux, build and run the tests without Apple firmware.

```bash
cmake --preset linux
cmake --build --preset linux --parallel 4
ctest --preset linux
./build/linux/upstream/cider --help
```

Use `cmake --list-presets` to see the choices. Replace `linux` in the first three commands with the same preset name. Each preset keeps its outputs and `compile_commands.json` under `build/<preset>/`.

| Preset | Use |
| --- | --- |
| `linux` / `headless` | Intel with or without a Wayland client. Both need xkbcommon |
| `arm64e` / `unicorn` | Intel and ARM64e with Dynarmic or Unicorn 2. See [backend dependencies and offline setup](docs/unrosetta2.md) |
| `ord` | Headless Dynarmic CI build. Run all tests by default or add `-L ord` for the translation suite |
| `disp` | Build and run only the eight panel, framebuffer and display tests without a GPU or desktop |

Existing `cmake -S ports -B build/ports` builds still work. Keep their directories separate from the root presets. Store machine-specific settings in the ignored `CMakeUserPresets.json`.

We've kept our original compatibility bridge around for comparison. Add `-DCIDER_BUILD_LEGACY_BRIDGE=ON` if you'd like to build it. You can leave it off for normal use.

### Installing and packaging

```bash
cmake --install build/linux --component CiderRuntime --prefix "$PWD/build/stage"
./build/stage/bin/cider --help
cmake --build --preset linux --target cider-package
```

The `.tar.gz` and SHA-256 checksum appear in `build/linux/`. The archive contains `cider`, the audio helper, the Wayland panel when enabled, licenses and `share/cider/build.txt`. Reconfigure before packaging to refresh the recorded Git revision and working tree status. The target system needs the host shared libraries, including a loader-visible `libunicorn.so.2` for Unicorn builds. Supply the launcher, GPU bundle and macOS files separately. Extract each version into its own directory and select its `bin/cider` in the launcher to switch versions.

### UnRosetta2 (experimental ARM64 support)

The commands above build Intel support only. To run ARM64 programs, pick a backend and follow the [UnRosetta2 guide](docs/unrosetta2.md). Once you've built it, use the same `cider` command with `--arch arm64e`.

No macOS root filesystem handy? The guide includes a Hello World example you can run without Apple firmware.

## Running macOS programs

Replace `/path/to/macos-rootfs` with the path to your Intel macOS root filesystem and try `uname` first.

```bash
./build/linux/upstream/cider \
    --root /path/to/macos-rootfs \
    --dyld -- /usr/bin/uname -m
```

With any luck, you'll see this line.

```text
x86_64
```

Now try a pipe. The macOS version of `/bin/sh` runs everything inside the quotes. Even `cat` comes from macOS.

```bash
./build/linux/upstream/cider \
    --root /path/to/macos-rootfs \
    --dyld -- /bin/sh -c '/usr/bin/uname -m | /bin/cat'
```

If you spot a new directory called `.macos-rootfs.cider-view` next to `macos-rootfs`, that's the writable view these commands use. Cider leaves the original directory you passed to `--root` untouched.

## Graphical launcher

We built the launcher with Qt Quick and Quickshell, using the Material 3 Expressive controls from [dux-qml-common](https://github.com/duxlabs-dev/dux-qml-common).

Run this script from your Linux desktop.

```bash
./scripts/cider-ui.sh
```

Don't have Dux Shell installed? Just tell the launcher where to find DCommon.

```bash
CIDER_DCOMMON_DIR=/path/to/dux-qml-common/DCommon \
    ./scripts/cider-ui.sh
```

You'll need Python 3, Quickshell, Qt 6 Quick Controls, Dialogs, Layouts, Shapes, Effects and Qt SVG.

To display the macOS desktop, you'll also need Qt Wayland Compositor matching your local Qt version. Debian and Ubuntu package it as `qml6-module-qtwayland-compositor`.

Install a system from the library, or select an architecture, existing merged APFS root and runtime directly in Settings (设置) to avoid copying files.

Go back to Launch (启动台) to start the Intel desktop or run a single program. Clicked Start and nothing happened? Check Debug (调试) for logs and exit codes. You can also inspect the environment and manage your session there.

### Resolution and scaling

Say you pick 1440 × 900 and your Linux desktop uses 2× scaling. In automatic mode, macOS actually renders at 2880 × 1800. You can't change the scaling inside macOS yet, for reasons that definitely have nothing to do with me being lazy. Probably.

If you want macOS to render at exactly 1440 × 900, set Render Scale (渲染缩放) to 1×. You can leave it on Auto or pick a scale from 1× to 4×. The rendered image can't exceed 4096 × 2160.

Picked 120 Hz and only got 60 Hz? You may have hit the guest EDID pixel clock limit of 655.35 MHz. At 2880 × 1800, for example, 120 Hz exceeds that limit, so the launcher falls back to 60 Hz.

### Starting the desktop directly

Once everything's set up, you can save yourself a click.

```bash
./scripts/cider-ui.sh --desktop
```

## GPU acceleration

First, build the Linux GPU backend and the macOS graphics bundle.

```bash
./scripts/build-gpu-linux.sh
```

If you're using the regular Wayland panel, you can skip the next step. The launcher needs Qt Wayland's `linux-dmabuf-unstable-v1` compositor plugin for GPU Direct.

If your distribution doesn't ship the plugin, install the Qt 6, Wayland, libdrm, EGL and OpenGL development packages. Then build the plugin from the [Qt Wayland sources](https://github.com/qt/qtwayland) matching your installed Qt version.

```bash
./scripts/build-cider-dmabuf.sh /path/to/qtwayland
```

The source launcher loads the plugin from `build/cider-ui-qt/plugins/`. For the deb, run `./scripts/build-cider-dmabuf.sh --install-user /path/to/qtwayland` to install the plugin in `${XDG_DATA_HOME:-$HOME/.local/share}/cider-framework/qt-plugins/`, then reopen the launcher. Rebuild against matching sources after updating Qt.

## Configuration

The launcher saves its settings here by default.

```text
${XDG_CONFIG_HOME:-$HOME/.config}/cider-framework/launcher.json
```

Want to try some new settings without disturbing your usual setup? Point `CIDER_UI_CONFIG` at another file.

```bash
CIDER_UI_CONFIG=/path/to/config.json ./scripts/cider-ui.sh
```

The launcher imports your old INI configuration on first launch and leaves the original file alone. Quit the launcher before editing the JSON by hand.

Host network sharing is off by default. The launcher doesn't save command contents, verbose logging or the option to keep temporary sessions across launches.

## Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+1` | Launch |
| `Ctrl+2` | Settings |
| `Ctrl+3` | Debug |
| `Ctrl+M` | Minimize the window |
| `Ctrl+Alt+F` | Toggle fullscreen for the desktop |

Minimizing the window keeps the macOS session running.

## Development and testing

Start with the tests for whatever you changed. If you worked on the launcher, you can run its unit tests without Qt, a display or a macOS root filesystem.

```bash
python3 -B -m unittest -v ui/test_launcher.py ui/test_systems.py ui/test_removal.py
```

If you touched ikernel or the port, these commands should come in handy. See the [documentation index](docs/README.md) for what each check covers.

```bash
# Check the upstream sources and manifest
python3 ports/upstream/manifest/generate_manifest.py --check

# Clean builds, symbol checks and tests with GCC and Clang
ports/upstream/audit/verify_g1.sh both --g2 --run-tests

# Test ikernel services
ports/upstream/tests/run_g3.sh both

# Run the full regression suite
ports/upstream/audit/verify_g6.sh both
```

## Repository layout

```text
cider-framework/
├── assets/          # Project logo and assets
├── kernel/          # Upstream iDroid ikernel sources
├── ports/           # Guest architecture and Linux host ports
│   ├── api/         # Interfaces between layers
│   ├── arch/        # CPU architecture support
│   ├── host/        # Host OS support
│   ├── upstream/    # Upstream adapters, manifest and tests
│   ├── unrosetta2/  # ARM64 runtime and backend build options
│   ├── runner/      # Command-line runner
│   └── bridge/      # Original compatibility bridge
├── gpu/             # Graphics backend and upstream patches
├── ui/              # Graphical launcher
├── scripts/         # Build and launch scripts
├── tools/           # Tools for preparing guest files
└── tests/           # Tests
```

## What's next?

The ARM64e desktop boots, but boy, does it lag. We'll keep working on GPU performance, frame rates and input latency.

Plenty of Intel apps still won't run either. Alongside the missing Darwin interfaces and host services, we'd like to make Cider easier to install, configure and start.

We'd also like to try something along the lines of Brunch, booting Cider with its own minimal Linux environment so it feels at home on the hardware.

## Contributing

Issues and PRs are very welcome! If you get an app working on your machine, we'd love to hear about it. Please include your GPU model and driver version so others can compare notes.

For bug reports, include the Cider commit, Linux distribution, kernel version, macOS version, steps to reproduce and relevant logs. Now that both desktops boot, please mention whether you ran Intel or ARM64e macOS. Remember to remove personal information from your logs.

Before opening a PR, read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). AI-assisted contributions are welcome too. Please review and test what you submit.

## Acknowledgments

Cider wouldn't be here without these projects.

- [iDroid](https://github.com/tiann/iDroid) provides ikernel and much of the Darwin user-space implementation.
- [apfelkern](https://github.com/m1ga/apfelkern) helped us get the Intel macOS desktop off the ground in Cider's early days.
- [WSM](https://github.com/teamCreating/wsm) inspired our pixel-based menu latency measurements and the use of idle intervals to reclaim private JIT memory.
- reims-vgpu and metal2vulkan provide GPU virtualization and Metal translation.
- [dux-qml-common](https://github.com/duxlabs-dev/dux-qml-common) provides the launcher's Material 3 Expressive controls.

Thanks to everyone who builds and contributes to these projects!

## License

Cider Framework is licensed under the [GNU GPL, version 3 or later](LICENSE).

Third-party code and patches retain their respective licenses and copyright notices. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

Every commit needs a DCO 1.1 sign-off. Remember to use `git commit -s`.

Cider doesn't include or distribute Apple operating system images, firmware, kexts, system frameworks, dyld shared caches, private SDKs or other proprietary Apple components. Please supply your own files and comply with applicable laws and license terms.

Reverse engineering and compatibility work for interoperability are welcome. We review these contributions more closely for compliance. Please don't submit or help implement code that circumvents FairPlay, App Store encryption, activation or other DRM mechanisms.

Cider Framework is an independent open-source project. It has no affiliation with Apple Inc. and is not an official distribution of iDroid.

All trademarks belong to their respective owners. See [TRADEMARKS.md](TRADEMARKS.md).
