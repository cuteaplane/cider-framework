<div align="center">

<img src="assets/cider-logo.svg" alt="Cider Framework Logo" width="128" height="128" />

# Cider Framework

**Kext-less Intel macOS userland compatibility layer for x86_64 Linux.**

面向 `x86_64` Linux 的无 Kext Intel macOS 用户态兼容层

[![Stage](https://img.shields.io/badge/stage-alpha%200.1-orange.svg)](#当前实测状态与路线图)
[![Arch](https://img.shields.io/badge/arch-x86__64%20Linux-blue.svg)](#环境要求)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-green.svg)](#许可证与贡献约定)

</div>

---

> [!NOTE]
> **当前处于 `alpha 0.1` 硬件 GPU 加速与架构收敛阶段。**
> 已在 `x86_64` Linux 宿主上通过原版 Intel macOS 15.8.3 (`24H241`) 完整根文件系统与统一非特权 `overlayfs` 可写数据层（[`scripts/run-macos-desktop.sh`](scripts/run-macos-desktop.sh)），在 ~21 秒内点亮 `1440×900` 原版图形登录界面（热态二次登录 ~12 秒进入完整桌面），拉起原版 **`WindowServer`、`Dock`、`Finder`、`SystemUIServer`、`WindowManager`、`ControlCenter`** 等完整桌面组件。
> 现已全线打通 **Metal 3 → Vulkan 硬件 GPU 加速**（`reims-vgpu` + `gpu-host` + 原生 x86_64 `reims-graphics.bundle`）：`WindowServer` 已切入 Metal 硬件合成器 + `DisplayPipe` 事务提交，“关于本机”动态上报真实显存（`ReimsGraphics 384 MB`），并支持 **`--gpu-direct`** Linux 原生 Vulkan WSI 零拷贝窗口直出（含鼠标、滚轮、键盘完整输入桥接）。当前核心桌面与硬件直出闭环已达预期，后续聚焦帧率深度优化与通用 Darwin 语义收敛。

## 项目概述

**Cider Framework**（主命令 `cider`）用于在 `x86_64` Linux 上运行未修改的 Intel macOS 用户态程序，不依赖 Apple Kext、CPU 指令模拟或 XNU 内核：

- **Linux 管理硬件驱动**：由标准 Linux 内核及用户态组件（DRM/KMS、Vulkan、PipeWire、NetworkManager）管理显卡、网卡、声卡与外设。
- **用户态 `ikernel` 处理 Darwin 接口**：基于 [`tiann/iDroid`](https://github.com/tiann/iDroid) 的 `ikernel` 在用户态处理 Darwin BSD 系统调用、Mach IPC、MIG 与 IOKit 服务请求，客体指令直接在宿主 `x86_64` CPU 上执行。
- **运行方式**：支持在现有 Linux 桌面下通过 CLI 模式运行单个程序，以及通过 `launchd` 引导模式与内置 Wayland 面板（`cider-panel-wayland`）呈现图形会话；类 Brunch 独立可引导 Linux Base 仍在规划中。

## 启动欢迎语示例

`cider` 启动时先向 **`stderr`** 输出以下三行欢迎语，避免运行器输出混入客体程序的 **`stdout`**：

```text
ALL Drivers OK!
Hooray!
Welcome to Cider Framework Environment alpha 0.1.<short-hash> !
```

其中 `<short-hash>` 在 CMake 配置阶段通过 `git rev-parse --short HEAD` 注入为编译宏 `CIDER_GIT_HASH`；无法获取 Git 提交哈希时回退为 `dev`。

## 架构与上游源码复用方式

Cider 直接编译仓库根目录 `kernel/` 下的上游 `ikernel` 源码，并在 `ports/` 中实现 `x86_64` 架构与 Linux 宿主适配层。

```text
  未修改的 Intel macOS 用户态 (x86_64 Mach-O / usr/lib/dyld / dyld_shared_cache)
         │  原生 CPU 执行 · syscall / Mach trap
         ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  x86_64 与 Linux 宿主适配层 (ports/arch/x86_64/ · ports/host/linux/)       │
│  ├─ SUD 系统调用拦截 (每线程 selector · 动态 1 MiB altstack · fork 重启用) │
│  ├─ %gs / %fs 隔离   (保留宿主 glibc %fs · FSGSBASE/arch_prctl 切换客体 %gs)│
│  ├─ 4 KiB 稀疏 VM    ([0, 2^47) 映射表 · MAP_FIXED_NOREPLACE 原子事务与回滚)│
│  ├─ Commpage & 时钟  (0x7fffffe00000 4 KiB 只读页 · 与 sysctl/CpuProfile 同源)│
│  └─ DSC & 装载器     (x86_64/x86_64h 共享缓存 · slide_info v2 · 磁盘 dyld)  │
└────────────────────────────────────────────────────────────────────────────┘
         │  版本化接口 (ports/api/) + K1–K7 适配层 (ports/upstream/)
         ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  上游 ikernel 核心 (直接编译 kernel/*.cpp)                                 │
│  bsd · bsd_sysctl · bsd_proc · mach · mig · ipc · iokit · kevent · shm ... │
└────────────────────────────────────────────────────────────────────────────┘
```

### 上游核心复用规则与限制条件

| 项目 | 当前实现与限制条件 |
|---|---|
| **直接编译** | 默认目标 `cider` 直接编译仓库根目录 `kernel/` 下的 **41 个**上游 `ikernel` 核心 `.cpp` 文件（上游基线 `tiann/iDroid@d10d0d8f`），禁止向 `ports/` 复制实现文件 |
| **字节级一致性** | **27/41** 个 `.cpp` 与上游 `tiann/iDroid@d10d0d8f` 逐字节一致（`direct`，含已收敛回上游的 `log.cpp`）；其余 **14 个**为 `patched`（`darwin.cpp`、`bsd.cpp`、`bsd_sysctl.cpp`、`bsd_proc.cpp`、`bsd_fs.cpp`、`mig.cpp`、`ipc.cpp`、`iosurface.cpp`、`gpu.cpp`、`shm.cpp`、`proc.cpp`、`memobj.cpp`、`iokit.cpp`、`hostlink.cpp`），承载 `x86_64` 适配、Metal/DisplayPipe 硬件加速与通用 Darwin 语义修复 |
| **排除与替换** | 12 个 ARM64 / Android 专属单元（`entry.S`、`pacga.cpp`、`isa_compat.cpp`、`avc.cpp`、`commpage.cpp`、`counter.cpp`、`vm.cpp`、`loader.cpp`、`signals.cpp`、`threads.cpp`、`trap.cpp`、`main.cpp`）由 `ports/` 的 `x86_64`/Linux 模块实现 |
| **旧桥隔离** | 默认构建不链接早期对照用的自写桥（`ports/bridge/{minimal,darwin}`）；仅在显式传入 `-DCIDER_BUILD_LEGACY_BRIDGE=ON` 时构建 `cider-legacy` 对照目标 |
| **溯源校验** | `ports/upstream/manifest/upstream_manifest.json` 记录上游 SHA 与逐文件 blob 哈希，可通过脚本在 CI 与本地核验 |

## 当前实测状态与路线图

### 已实测通过的能力（`alpha 0.1`）

以下检查均在 **Linux `x86_64`** 宿主上使用 **GCC 15.2.0** 与 **Clang 21.1.8** 双工具链干净构建并运行通过：

- **上游内核构建与符号审计（G2）**：
  - `cider_upstream_kernel_objs` 41 个单元编译通过；
  - 最终 ELF 包含 `idroid::trap::{bsd,mach}`、`idroid::ipc::mach_msg`、`idroid::mig::serve`、`idroid::iokit::serve`、`idroid::kevent::kqueue_create` 强定义，未解析 `idroid::` 符号为 **0**，链接的旧桥对象为 **0**；
  - `ports` 默认核心组件与契约单元测试 **13/13 PASS**（旧自写桥 B5/D1/D3/D4/Phase1B 对照测试仅在 `-DCIDER_BUILD_LEGACY_BRIDGE=ON` 时启用）。
- **上游服务链测试（G3）**：
  - `ports/upstream/tests/g3_services_test.cpp` 在双工具链下 **36/36 checks PASS**（含源码行覆盖验证），覆盖 BSD `getpid` / `EBADF` / `sysctl`、`ipc::mach_msg → mig::serve`（MIG 202/206）、`mig::serve → iokit::serve`（Registry 根对象与名称）以及 `kevent` 管道可读事件。
- **原版 Intel macOS 15.8.3 用户态测试（G5）**：
  - 基于本地只读提取的 macOS 15.8.3 `x86_64` 根文件系统视图（装载原版 `/usr/lib/dyld` 与 `dyld_shared_cache`，执行 `slide_info v2` 重定位）：
    - `/usr/bin/uname -m` → exit `0`，`stdout` 为 `x86_64\n`
    - `/usr/bin/uname -s` → exit `0`，`stdout` 为 `Darwin\n`
    - `/bin/cat /System/Library/CoreServices/SystemVersion.plist` → exit `0`，`stdout` 与源文件 604 字节逐字节一致
    - `/bin/sh -c 'printf "cider-ok\n"'` → exit `0`，`stdout` 为 `cider-ok\n`
    - `/bin/sh -c 'exit 7'` → exit `7`，`stdout` 为空
    - `/bin/sh -c '/usr/bin/uname -m | /bin/cat'`（跨进程管道与 `fork`/`execve`）→ exit `0`，`stdout` 为 `x86_64\n`

- **原版 Intel macOS 15.8.3 完整图形桌面与基础架构优化（Phase 2 / M2–M3）**：
  - **纯 Go 只读 APFS/SSV/Cryptex 挂载（`tools/fwprep/apfsroot`）**：无需 Linux 内核 APFS 驱动，支持分卷与合并根视图（含 sealed SSV 与 Preboot Cryptex `dyld_shared_cache`），带 8192 项有界 LRU 目录缓存、`-host-uid` 非特权属主映射（支持内核 `overlayfs` 写时复制）及 1 小时正/负项 FUSE 缓存。
  - **统一非特权 `overlayfs` 桌面启动入口（[`scripts/run-macos-desktop.sh`](scripts/run-macos-desktop.sh)）**：基于 `bwrap --unshare-user --uid 0 --gid 0 --overlay` 将 `/private`、`/Library` 整体建模为可写 Darwin Data 卷，并对原盘 `/Users`、`/Library/Keychains`、`trustd`、`dslocal` 实施严格隐私隔离。
  - **DSMOS 受保护页兼容（`ports/dsmos`）**：支持解密原版 `loginwindow` 等受保护 Mach-O 页，原版登录流程可完整运行。
  - **`DATA_CONST` 重定位基线跨进程共享（`ports/upstream/loader/loader_cache.cpp`）** 与 **跨进程 `SharedTable` 死锁恢复（`ports/upstream/memory/memory_vm.cpp`）**：首次完整 slide 后将可写段封存为只读 `memfd` 基线（移至 `fileport::kPrivate` 高 fd 区），后续 `exec` 直接 `MAP_PRIVATE` 复用，全量服务运行实现 **0 jetsam**；子进程崩溃时自动原子接管遗留共享锁。
  - **三缓冲 `memfd` 零拷贝显示与精准 x86_64 HID 输入（`kernel/hostlink.cpp`、`kernel/iokit.cpp`、`ports/host/linux/panel/`）**：实现 `IONDRVFramebuffer` 204 字节完整模式描述、独立 `g_scanout_mu` 锁隔离、跨 Unix socket (`SCM_RIGHTS`) 的三缓冲 `XRGB8888` `memfd` 零拷贝直通 Wayland `wl_shm` + SSE2 逐行脏矩形 `wl_surface_damage_buffer`（面板 CPU 从 `35.9%` 降至 `0.2%–0.6%`，内存 `~5.4 MB`，`WindowServer` CPU `54.4% → ~23%`）；修复 macOS 15 x86_64 32 字节 16.16 定点 `IOHIDPointerEventData` 与连续按钮子事件 ABI，实现像素级精准指针定位与右键菜单交互。
  - **Metal 3 → Vulkan 硬件 GPU 加速与 `--gpu-direct` 直出（Phase 3 核心突破）**：
    - 通过 [`scripts/build-gpu-linux.sh`](scripts/build-gpu-linux.sh) 构建 Linux `gpu-host` 与 x86_64 原生 `reims-graphics.bundle`（配合 `gpu/bundle/compat/RgfxMac15Compat.h` 稳定 Metal 3 路径）；
    - 在 `kernel/iokit.cpp`、`kernel/gpu.cpp`、`kernel/iosurface.cpp` 实现 `RgfxDeviceControl` (AGDC)、`RgfxAccelerator type 4` (`DisplayPipe`) 事务呈现闭环、`IOClassNameOverride = "ReimsGraphicsAMD"`、16 KiB `surface RAM` 对齐与动态 `VRAM,totalMB` 上报；
    - 在 `gpu/host/display_out.hpp` 与 `gpu/host/gpu-host.cpp` 实现 Linux `--gpu-direct` 原生 Vulkan WSI 窗口直出（零 CPU readback、`SET_SCANOUT` 激活 `guest_mode`、完整 `IDPT`/`IDCR`/`IDKY` 键鼠桥接）；
    - **实测成果**：`WindowServer` 及十余个系统应用全部运行于 Metal/Vulkan 硬件管线，60s 达成 2500+ Vulkan render passes、`0 shadow copies`、`0 plane copies`、原生窗口自动弹出且键鼠精准跟随；原版 `launchd` 启动 ~21s 亮屏、热态二次登录 ~12s 进完整桌面，全程 **0 jetsam**。

### 后续路线图

| 阶段 | 计划内容 | 状态 |
|---|---|---|
| **Phase 1B 扩展** | 支持更多 Intel CLI 工具（如 `ls`、受控本地网络/`curl`）、ABI 差分回归与目标系统 profile 适配 | 已完成基础闭环 |
| **Phase 2 桌面与收敛** | `launchd` 完整图形桌面（`WindowServer` / `loginwindow` / `Dock` / `Finder`）、三缓冲 `memfd` 零拷贝面板、统一 `overlayfs` 环境层与通用 Darwin 底层语义收敛（`umask`、信号投递、AMFI、宿主联网 `--net` 与 PipeWire 音频） | 完整桌面已稳定运行（热态 12s 登录、0 jetsam） |
| **Phase 3 图形加速** | `x86_64` Metal 3 guest bundle、`reims-vgpu` Vulkan 硬件加速、`WindowServer` Metal 合成器 + `DisplayPipe` 与 Linux `--gpu-direct` 原生直出 | 核心闭环已打通，持续推进帧率与延迟优化 |
| **Phase 4 可引导系统** | 类 Brunch 可引导 Linux Base（UEFI + DRM/KMS 合成器 + 只读/可写分层本地装配工具 `cider-image`） | 规划中 |

## 环境要求

| 组件 | 要求 |
|---|---|
| **CPU 架构** | `x86_64`（建议支持 `FSGSBASE` 指令，缺失时自动回退至 `arch_prctl`） |
| **Linux 内核** | **Linux ≥ 5.11**（需启用 **Syscall User Dispatch / SUD**） |
| **编译器** | 支持 C++20 的 **GCC ≥ 15** 或 **Clang ≥ 21** |
| **构建与审计工具** | CMake ≥ 3.22、Ninja、Python 3、Git |
| **客体材料（自备）** | 用户自行合法取得并获准使用的 Intel macOS 用户态根文件系统目录（只读访问） |

## 构建、审计与运行

### 1. 构建默认 `cider` 运行器与运行单元测试

```bash
cmake -S ports -B build/ports -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build/ports
ctest --test-dir build/ports --output-on-failure
```

- 默认主运行器输出路径为 `build/ports/upstream/cider`。
- 构建旧桥对照运行器 `cider-legacy` 时传入 `-DCIDER_BUILD_LEGACY_BRIDGE=ON`（默认为 `OFF`）。

### 2. 上游源码一致性和 G2/G6 审计

```bash
# 校验 ports/upstream/manifest/upstream_manifest.json 与锁定上游 d10d0d8f 的逐文件 blob 哈希
python3 ports/upstream/manifest/generate_manifest.py --check

# 使用 GCC 15 和 Clang 21 在仓库外干净目录执行完整 G2 审计与测试
ports/upstream/audit/verify_g1.sh both --g2 --run-tests

# G6 默认目标完整验收：干净构建 + ctest + G2 审计 + G3 服务测试 + 100 轮原版回归
ports/upstream/audit/verify_g6.sh both
```

### 3. 运行 G3 上游服务链测试

```bash
ports/upstream/tests/run_g3.sh both
```

### 4. 运行自备 Intel macOS 用户态程序

`cider` 不会修改 `--root` 指向的原始根目录，而是在其同级目录下自动创建 `.<dir-name>.cider-view` 独立可写工作视图：

```bash
# 查看用法（欢迎语与用法输出至 stderr）
./build/ports/upstream/cider --help

# 通过磁盘 /usr/lib/dyld 运行原版 Intel macOS 二进制与跨进程管道
./build/ports/upstream/cider --root /path/to/macos-rootfs --dyld -- /usr/bin/uname -m
./build/ports/upstream/cider --root /path/to/macos-rootfs --dyld -- /bin/sh -c '/usr/bin/uname -m | /bin/cat'
```

### 5. 使用 Cider 图形启动器（可选）

在 Linux 图形会话中运行 `./scripts/cider-ui.sh`。启动器使用 Qt Quick、Quickshell 和
[dux-qml-common](https://github.com/duxlabs-dev/dux-qml-common) 的 Material 3 Expressive 控件，
不需要重新编译 `cider`。需要 Python 3、`qs`、Qt 6 Quick Controls / Dialogs / Layouts / Shapes / Effects
以及 Qt SVG。已安装 Dux Shell 的系统默认使用 `/usr/share/quickshell/dms/quickshell/DCommon`；
也可以直接指定共享组件目录：

```bash
CIDER_DCOMMON_DIR=/path/to/dux-qml-common/DCommon ./scripts/cider-ui.sh
```

桌面窗口还需要与 Qt 版本匹配的 **Qt Wayland Compositor**（Debian / Ubuntu：`qml6-module-qtwayland-compositor`）。仅运行命令行不需要这个模块。
要跳过启动台，直接运行 `./scripts/cider-ui.sh --desktop`。它会切换到桌面模式，必要时执行下面的只读恢复流程。配置有误时会打开设置，不会重复启动。

- **启动台**：桌面调用 `scripts/run-macos-desktop.sh`，共享宿主网络默认关闭。使用脚本默认路径时，如果环境尚未恢复且 APFS 设备可读，会显示「准备并启动」和设备路径。点击后调用 `scripts/restore-dev-env.sh` 只读挂载、准备运行器、面板和 registry，再启动桌面。设备默认 `/dev/nvme0n1p5`，可用 `CIDER_APFS_DEV` 指定。已有合并根可以直接选择，正常打开启动器时不会挂载。
- **桌面窗口**：Wayland 面板和 GPU 直出都在独立的 Cider 窗口中显示，可最小化、最大化、切换全屏（`Ctrl+Alt+F`）或返回调试页。关闭时需确认停止会话；仅最小化不会停止。
- **命令行**：适合非交互程序，不通过宿主 shell 执行。普通目录沿用 `cider --root`。根目录是挂载点时，通过 `bwrap` 的临时 overlay 和 `--session-dir` 运行，避免复制整个 APFS 卷；不共享网络或原盘的 `/Users`，退出即丢弃写入。
- **设置**：也可以直接点击启动台的环境或显示摘要，进入对应选项。
  - **运行环境**：选择只读根、运行器和独立的桌面状态目录，查看系统版本、宿主信息和启动命令。首次使用可通过 `CIDER_FULLROOT`、`CIDER_BIN`、`CIDER_STATE_DIR` 指定路径。展开「桌面组件路径」可指定面板、GPU、音频和 DNS 组件。
  - **桌面选项**：自定义分辨率、刷新率、面板标题、宿主连接、Intel 平台、种子目录和超时。3K 预设使用 2880 × 1800、GPU 直出和 60 Hz 目标刷新率。
- **调试**：复制环境诊断，搜索、筛选或复制最近约 2,000 行脚本或命令输出，查看耗时与退出码，也可以停止会话。在启动桌面前打开「桌面详细日志」可启用 GPU 详细输出和面板统计，并保留会话临时目录。通过「日志目录」查看 `boot.err`、`panel.err` 或 `gpu-host.log` 等文件。临时目录与桌面状态目录不同，保留后可能占用较多磁盘空间。

`Ctrl+1` 至 `Ctrl+3` 切换上述页面。`Ctrl+M` 最小化窗口，不会停止正在运行的会话。

**GPU 直出**：需要 `scripts/build-gpu-linux.sh` 生成的宿主和资源包，以及 Qt Wayland 的 `linux-dmabuf-unstable-v1` 合成器插件。若发行版未打包该插件，安装 Qt 6 Base、Declarative、Wayland 的开发包和私有头文件、Wayland 协议与开发工具、libdrm、EGL 和 OpenGL 开发包，然后运行 `./scripts/build-cider-dmabuf.sh /path/to/qtwayland`（传入与本机 Qt 版本一致的 [Qt Wayland 源码](https://github.com/qt/qtwayland)）。产物位于 `build/cider-ui-qt/plugins/`，启动器自动加载，无须修改系统目录。普通 Wayland 面板不需要此插件。

启动模式、主题、路径和桌面参数修改后立即保存到 `${XDG_CONFIG_HOME:-$HOME/.config}/cider-framework/launcher.json`，重启时自动恢复。在「设置 → 运行环境」可复制文件路径，也可以用 `CIDER_UI_CONFIG=/绝对路径/配置.json ./scripts/cider-ui.sh` 使用独立配置。命令内容、共享网络、详细日志和保留会话开关仅在本次运行期间有效。

首次启动时，若 JSON 文件不存在，会自动导入同目录的同名 `.ini`，不改动原文件。手动编辑 JSON 请先退出启动器；格式错误时启动器会提示并暂停写入，避免覆盖原配置。

## 目录结构

```text
cider-framework/
├── kernel/                   # 复用自 tiann/iDroid 的 ikernel 内核源码与生成表（直接编译 41 个单元）
├── ports/                    # Cider Framework x86_64 Linux 移植与上游适配层
│   ├── api/                  # 版本化跨层接口（exec / trap / vm / image / cpu）
│   ├── arch/x86_64/          # x86_64 入口汇编、寄存器编解码、TSD(%gs)、Commpage、Mach-O 与 DSC 解析
│   ├── host/linux/           # Linux SUD 系统调用分发与 4 KiB 稀疏虚拟内存管理器
│   ├── upstream/             # 上游内核构建清单(manifest)、K1–K7 适配层、boot 入口、G2 审计与 G3 测试
│   ├── runner/               # 宿主 CLI 前端（cider_runner_cli）与可选旧桥对照入口
│   ├── bridge/               # 早期 Phase 1A/1B 自写桥（仅对照用途，默认不参与构建）
│   └── gpu/                  # x86_64 GPU bundle 编译预检探针
├── tools/
│   └── fwprep/               # 固件与系统材料预处理及清点工具（含 Intel 资产清单核验 intel_inventory.go）
├── tests/                    # 契约、组件单元测试与兼容性测试套件
└── gpu/                      # 上游 reims-vgpu / metal2vulkan 补丁与锁定配置（Phase 3 使用）
```

## 致谢与法律声明

### 致谢

- 感谢 **[`tiann/iDroid`](https://github.com/tiann/iDroid)** 项目及其 **`ikernel`**，为本项目提供了核心 Darwin BSD、Mach IPC、MIG 与 IOKit 用户态内核实现。
- 感谢 **[`m1ga/apfelkern`](https://github.com/m1ga/apfelkern)**（GPL-3.0），其在 Intel `x86_64` macOS 桌面兼容、Intel Registry 与显示/服务排障方面的开源工作为本项目提供了有价值的参考。

### 合规与第三方材料说明

- **许可证**：本项目主体源码以 GPL-3.0-or-later 发布；引入的第三方依赖与复用代码须采用与 GPL-3.0 兼容的许可证并保留其版权与许可声明（如 OpenSSL 的 Apache-2.0）。
- **不含 Apple 闭源组件**：本仓库不收录、不分发 Apple 操作系统镜像、固件、kext、`dyld`/框架二进制、共享缓存、设备树、私有 SDK 或其他 Apple 闭源组件；这些材料由用户自备并在仓库外使用。
- **互操作与 DRM 边界**：为在 Cider 中运行未修改的 macOS 用户态而进行的逆向分析、接口/常量记录与兼容实现（如 DSMOS 页变换和公开的 AppleSMC OSK 常量）是允许的，不要求全盘“清洁室”；但不实现、不协助绕过 DRM（FairPlay、App Store 应用加密、激活等）。
- **用户自备材料责任**：用户自行获取和使用的 macOS/固件材料应遵守其所在地法律与授权条款；本项目的开源许可证不授予第三方专有软件的再分发权利。

### 商标声明

- 本项目遵循上游 [`TRADEMARKS.md`](TRADEMARKS.md) 规范，使用独立的项目名称（**Cider Framework**）、命令名（`cider`）与标识资产，与 `tiann/iDroid` 上游及 Apple Inc. 不存在从属或官方背书关系。
- macOS、Darwin、Apple 等名称与标识均为 Apple Inc. 的注册商标；Linux 为 Linus Torvalds 的注册商标。

### 许可证与贡献约定

- 本项目主体源码依据 **GNU General Public License v3.0 or later**（[`LICENSE`](LICENSE)，`SPDX-License-Identifier: GPL-3.0-or-later`）发布。
- 仓库内特定第三方/兼容子目录保持各自许可证：`gpu/patches/` 与 `gpu/bundle/compat/` 为 `GPL-2.0-or-later OR LGPL-3.0-or-later`，`tools/fwprep/aea/` 为 `MIT`（详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)）。
- 所有向本项目提交的变更均须遵守 [`CONTRIBUTING.md`](CONTRIBUTING.md) 中的 **Developer Certificate of Origin (DCO 1.1)**，在每次提交信息中附带 `Signed-off-by: Name <email>`。
