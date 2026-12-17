<div align="center">

# Cider Framework

**One Linux base, two ways to run — Kext-less Intel macOS userland compatibility layer for x86_64 Linux.**

面向 `x86_64` Linux 的无 Kext macOS 兼容层与类 Brunch 硬件底座框架

[![Stage](https://img.shields.io/badge/stage-alpha%200.1-orange.svg)](#当前实测状态与路线图)
[![Arch](https://img.shields.io/badge/arch-x86__64%20Linux-blue.svg)](#环境要求)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-green.svg)](#许可证与贡献约定)

</div>

---

> [!WARNING]
> **当前处于 `alpha 0.1` 早期原型阶段。**
> 目前仅在主机 CLI 模式下实测通过原版 Intel macOS 15.8.3 的动态二进制与 Shell 管道（`dyld`、`uname`、`cat`、`sh`）。**Wayland/DRM 桌面呈现、PipeWire 音频、Metal→Vulkan GPU 加速以及独立可引导 Linux Base 均处于后续规划阶段，当前尚未完成。** 本仓库不包含任何 Apple 软件、系统镜像、固件或专有 SDK。

## 项目定位

**Cider Framework**（主命令 `cider`）旨在探索一种**不依赖 Kext、不模拟 CPU 指令、不启动 XNU 内核**的 `x86_64` Linux 兼容执行方案：

- **Linux 承接全部硬件驱动**：由标准 Linux 内核及用户态基础设施（DRM/KMS、Vulkan、PipeWire、NetworkManager）直接管理显卡、网卡、声卡与外设，避开传统黑苹果对 Apple Kext 的依赖。
- **用户态 `ikernel` 承接 Darwin 语义**：通过移植与适配自 [`tiann/iDroid`](https://github.com/tiann/iDroid) 的 `ikernel`，在用户态处理 Darwin BSD 系统调用、Mach IPC、MIG 与 IOKit 服务请求，由宿主 `x86_64` CPU 原生执行未修改的 Intel macOS 用户态程序。
- **同一套底座，两种运行形态（长期目标）**：日常全屏开机进入类 Brunch 的极简可引导 Linux Base（规划中），或直接在现有 Linux 桌面与开发容器中以窗口/CLI 方式运行（当前 CLI 原型已就绪）。

## 启动欢迎语示例

`cider` 启动时始终先向 **`stderr`** 输出以下三行官方欢迎语，确保客体程序的 **`stdout`** 保持逐字节纯净（不被运行器日志污染）：

```text
ALL Drivers OK!
Hooray!
Welcome to Cider Framework Environment alpha 0.1.<short-hash> !
```

其中 `<short-hash>` 在 CMake 配置阶段自动通过 `git rev-parse --short HEAD` 注入为编译宏 `CIDER_GIT_HASH`；当无法获取 Git 提交哈希时自动回退为 `dev`。

## 架构概览与上游复用机制

Cider 采用**“上游核心语义原地复用 + 下游最小架构/宿主底座”**的接轨策略，不复制上游 `.cpp` 实现，也不维护第二套内核逻辑。

```text
  未修改的 Intel macOS 用户态 (x86_64 Mach-O / usr/lib/dyld / dyld_shared_cache)
         │  原生 CPU 执行 · syscall / Mach trap
         ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  x86_64 & Linux 宿主底座 (ports/arch/x86_64/ · ports/host/linux/)          │
│  ├─ SUD 系统调用拦截 (每线程 selector · 动态 1 MiB altstack · fork 重武装) │
│  ├─ %gs / %fs 隔离   (保留宿主 glibc %fs · FSGSBASE/arch_prctl 切换客体 %gs)│
│  ├─ 4 KiB 稀疏 VM    ([0, 2^47) 账本 · MAP_FIXED_NOREPLACE 原子事务与回滚)  │
│  ├─ Commpage & 时钟  (0x7fffffe00000 4 KiB 只读页 · 与 sysctl/CpuProfile 同源)│
│  └─ DSC & 装载器     (x86_64/x86_64h 共享缓存 · slide_info v2 · 磁盘 dyld)  │
└────────────────────────────────────────────────────────────────────────────┘
         │  版本化窄契约 (ports/api/) + K1–K7 适配层 (ports/upstream/)
         ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  上游 ikernel 核心 (直接原地编译 kernel/*.cpp，零旧桥依赖)                 │
│  34 个上游编译单元 (26/34 与 tiann/iDroid 逐字节一致)                       │
│  bsd · bsd_sysctl · bsd_proc · mach · mig · ipc · iokit · kevent · shm ... │
└────────────────────────────────────────────────────────────────────────────┘
```

### 上游核心复用约束

| 维度 | 当前实现与约束 |
|---|---|
| **原地编译复用** | 默认目标 `cider` 直接编译仓库根目录 `kernel/` 下的 **34 个**上游 `ikernel` 核心 `.cpp`（禁止向 `ports/` 拷贝实现文件） |
| **字节级一致性** | **26/34** 个 `.cpp` 与上游 `tiann/iDroid` 逐字节一致（其中清单规定的 24 个直用文件 100% 未修改，其余仅含必要的最小平台接缝补丁） |
| **排除与替换** | 12 个 ARM64 / Android 专属单元（`entry.S`、`pacga.cpp`、`isa_compat.cpp`、`avc.cpp`、`commpage.cpp`、`counter.cpp`、`vm.cpp`、`loader.cpp`、`signals.cpp`、`threads.cpp`、`trap.cpp`、`main.cpp`）由 `ports/` 的 `x86_64`/Linux 模块承接 |
| **零旧桥主链路** | 默认构建完全不链接早期对照用的自写桥（`ports/bridge/{minimal,darwin}`）；旧桥仅在显式指定 `-DCIDER_BUILD_LEGACY_BRIDGE=ON` 时作为 `cider-legacy` 对照目标构建 |
| **可审计溯源** | `ports/upstream/manifest/upstream_manifest.json` 锁定上游 SHA 与逐文件 blob 哈希，CI 与本地可通过脚本核验 |

## 当前实测状态与路线图

### 已实测验证的能力（`alpha 0.1`）

以下结果均在 **Linux `x86_64`** 宿主上，使用 **GCC 15.2.0** 与 **Clang 21.1.8** 双工具链干净构建实测通过：

- **上游内核构建与符号审计（G2）**：
  - `cider_upstream_kernel_objs` 34/34 编译通过，**26/34** `.cpp` 与上游逐字节一致；
  - 最终 ELF 完整包含 `idroid::trap::{bsd,mach}`、`idroid::ipc::mach_msg`、`idroid::mig::serve`、`idroid::iokit::serve`、`idroid::kevent::kqueue_create` 强定义，未解析 `idroid::` 符号为 **0**，旧桥对象为 **0**；
  - `ports` 默认核心组件与契约单元测试 **13/13 PASS**（旧自写桥 B5/D1/D3/D4/Phase1B 对照测试仅在 `-DCIDER_BUILD_LEGACY_BRIDGE=ON` 时挂载）。
- **上游真实服务链测试（G3）**：
  - `ports/upstream/tests/g3_services_test.cpp` 在双工具链下 **36/36 checks PASS**（含源码行覆盖验证），覆盖 BSD `getpid` / `EBADF` / `sysctl`、`ipc::mach_msg → mig::serve`（MIG 202/206）、`mig::serve → iokit::serve`（Registry 根对象与名称）以及 `kevent` 管道可读事件。
- **原版 Intel macOS 15.8.3 用户态实跑（G5）**：
  - 基于本地只读提取的 macOS 15.8.3 `x86_64` 根文件系统视图（装载原版 `/usr/lib/dyld` 与 `dyld_shared_cache`，执行 `slide_info v2` 重定位）：
    - `/usr/bin/uname -m` → exit `0`，`stdout` 精确输出 `x86_64\n`
    - `/usr/bin/uname -s` → exit `0`，`stdout` 精确输出 `Darwin\n`
    - `/bin/cat /System/Library/CoreServices/SystemVersion.plist` → exit `0`，`stdout` 与源文件 604 字节逐字节一致
    - `/bin/sh -c 'printf "cider-ok\n"'` → exit `0`，`stdout` 精确输出 `cider-ok\n`
    - `/bin/sh -c 'exit 7'` → exit `7`，`stdout` 为空
    - `/bin/sh -c '/usr/bin/uname -m | /bin/cat'`（跨进程管道与 `fork`/`execve`）→ exit `0`，`stdout` 精确输出 `x86_64\n`

### 后续路线图（规划中，尚未实现）

| 阶段 | 规划内容 | 状态 |
|---|---|---|
| **Phase 1B 深化** | 扩展更多真实 Intel CLI 工具（如 `ls`、受控本地网络/`curl`）、ABI 差分回归与目标系统 profile 适配 | 🚧 进行中 |
| **Phase 2 桌面与服务** | `launchd` 服务引导链、WindowServer / 输入与显示协议、Wayland 窗口呈现、PipeWire 音频输出 | 📋 规划中 |
| **Phase 3 图形加速** | `x86_64` Metal guest bundle 适配、`reims-vgpu` / `metal2vulkan` 驱动的 Vulkan 硬件加速与延迟调优 | 📋 规划中 |
| **Phase 4 可引导底座** | 类 Brunch 一体化可引导极简 Linux Base（UEFI + DRM/KMS 合成器 + 只读/写层本地装配工具 `cider-image`） | 📋 规划中 |

## 环境要求

| 组件 | 要求 |
|---|---|
| **CPU 架构** | `x86_64`（推荐支持 `FSGSBASE` 指令，缺失时自动回退至 `arch_prctl`） |
| **Linux 内核** | **Linux ≥ 5.11**（需启用 **Syscall User Dispatch / SUD** 支持） |
| **编译器** | 支持 C++20 的 **GCC ≥ 15** 或 **Clang ≥ 21** |
| **构建与审计工具** | CMake ≥ 3.22、Ninja、Python 3、Git |
| **客体材料（自备）** | 由用户自行合法取得并获准使用的 Intel macOS 用户态根文件系统目录（只读挂载） |

## 构建、审计与运行

### 1. 构建默认 `cider` 运行器与运行单元测试

```bash
cmake -S ports -B build/ports -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build/ports
ctest --test-dir build/ports --output-on-failure
```

- 默认主运行器输出位于 `build/ports/upstream/cider`。
- 如需构建早期自写桥对照运行器 `cider-legacy`，可额外传入 `-DCIDER_BUILD_LEGACY_BRIDGE=ON`（默认 `OFF`）。

### 2. 上游源码一致性和 G2 审计

```bash
# 校验 ports/upstream/manifest/upstream_manifest.json 与锁定上游 80d3073e 的逐文件 blob 哈希
python3 ports/upstream/manifest/generate_manifest.py --check

# 使用 GCC 15 和 Clang 21 在仓库外干净目录执行完整 G2 审计与测试
ports/upstream/audit/verify_g1.sh both --g2 --run-tests

# G6 默认目标完整验收：干净构建 + ctest + G2 审计 + G3 服务测试 + 100 轮原版回归
ports/upstream/audit/verify_g6.sh both
```

### 3. 运行 G3 上游真实服务链测试

```bash
ports/upstream/tests/run_g3.sh both
```

### 4. 运行自备 Intel macOS 用户态程序

`cider` 不会修改 `--root` 指向的原始根目录，而是在其同级旁侧自动创建 `.<dir-name>.cider-view` 独立可写工作视图：

```bash
# 查看用法（欢迎语与用法输出至 stderr）
./build/ports/upstream/cider --help

# 通过磁盘 /usr/lib/dyld 运行原版 Intel macOS 二进制与跨进程管道
./build/ports/upstream/cider --root /path/to/macos-rootfs --dyld -- /usr/bin/uname -m
./build/ports/upstream/cider --root /path/to/macos-rootfs --dyld -- /bin/sh -c '/usr/bin/uname -m | /bin/cat'
```

## 目录结构

```text
cider-framework/
├── kernel/                   # 复用自 tiann/iDroid 的 ikernel 内核源码与生成表（原地编译 34 单元）
├── ports/                    # Cider Framework x86_64 Linux 移植与上游接轨层
│   ├── api/                  # 版本化跨层契约（exec / trap / vm / image / cpu）
│   ├── arch/x86_64/          # x86_64 入口汇编、寄存器编解码、TSD(%gs)、Commpage、Mach-O 与 DSC 解析
│   ├── host/linux/           # Linux SUD 系统调用分发与 4 KiB 稀疏虚拟内存管理器
│   ├── upstream/             # 上游内核构建清单(manifest)、K1–K7 适配层、boot 入口、G2 审计与 G3 测试
│   ├── runner/               # 共享纯宿主 CLI 前端（cider_runner_cli）与可选对照旧入口
│   ├── bridge/               # 早期 Phase 1A/1B 自写桥（仅对照用途，默认不参与构建）
│   └── gpu/                  # x86_64 GPU bundle 编译预检探针
├── tools/
│   └── fwprep/               # 固件与系统材料预处理/盘点工具（含 Intel 资产清单核验 intel_inventory.go）
├── tests/                    # 契约、组件单元测试与兼容性测试套件
└── gpu/                      # 上游 reims-vgpu / metal2vulkan 补丁与锁定配置（后续 Phase 3 使用）
```

## 致谢与法律声明

### 致谢

- 由衷感谢 **[`tiann/iDroid`](https://github.com/tiann/iDroid)** 项目及其 **`ikernel`** 设计，为本项目直接提供了核心 Darwin BSD、Mach IPC、MIG 与 IOKit 用户态内核语义实现。

### 合规与无 Apple 软件声明

- **仓库不含任何 Apple 软件**：本仓库不收录、不分发任何 Apple 操作系统镜像、固件、二进制文件、`dyld` 副本、共享缓存、设备树、密钥、证书或专有 SDK。
- **清洁室原则**：所有系统接口定义仅基于公开 ABI、头文件常量与行为观察独立编写，不包含任何复制自 APSL 源码的实现。
- **用户自备材料责任**：用户须确保对本地使用的客体系统材料拥有合法获取与使用授权；本项目的开源许可证不授予任何第三方专有软件的使用或再分发权利。

### 商标声明

- 本项目遵循上游 [`TRADEMARKS.md`](TRADEMARKS.md) 规范，使用独立的项目名称（**Cider Framework**）、命令名（`cider`）与标识资产，与 `tiann/iDroid` 上游及 Apple Inc. 不存在从属或官方背书关系。
- macOS、Darwin、Apple 等名称与标识均为 Apple Inc. 的注册商标；Linux 为 Linus Torvalds 的注册商标。

### 许可证与贡献约定

- 本项目主体源码依据 **GNU General Public License v3.0 or later**（[`LICENSE`](LICENSE)，`SPDX-License-Identifier: GPL-3.0-or-later`）发布。
- 仓库内特定第三方/兼容子目录保持各自许可证：`gpu/patches/` 与 `gpu/bundle/compat/` 为 `GPL-2.0-or-later OR LGPL-3.0-or-later`，`tools/fwprep/aea/` 为 `MIT`（详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)）。
- 所有向本项目提交的变更均须遵守 [`CONTRIBUTING.md`](CONTRIBUTING.md) 中的 **Developer Certificate of Origin (DCO 1.1)**，在每次提交信息中附带 `Signed-off-by: Name <email>`。
