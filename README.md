<div align="center">

<img src="assets/cider-logo.svg" alt="Cider Framework" width="128" height="128" />

# Cider Framework

中文 | [English](README.en.md)

**A macOS user-space compatibility layer for x86_64 Linux.**

在 x86_64 Linux 上运行 macOS 程序，顺便把整个桌面也跑起来！

[![Stage](https://img.shields.io/badge/stage-alpha%200.2-orange.svg)](#当前状态)
[![Arch](https://img.shields.io/badge/arch-x86__64%20Linux-blue.svg)](#环境要求)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-green.svg)](LICENSE)

</div>

## 关于 Cider

如果你只是想在 Linux 上跑一下 macOS 自带的 `/bin/sh`，可以试试 Cider。如果你想把 Finder、Dock 和 Control Center 一起跑起来，也可以试试 Cider。

至于能不能拿来日用，建议先别急着把手里的 Mac 卖了......

## 当前状态

Cider 目前处于 **alpha 0.2** 阶段。Intel 和 ARM64e 的 macOS 桌面我们都已经跑起来了！这里说的是 macOS 的架构，运行 Cider 的电脑仍然需要是 x86_64 的。

**Intel macOS** 是默认的构建选项。我们主要使用 macOS 15.8.3（24H241）进行测试，除了 `uname`、`sh` 和 `cat`，也跑过 Chrome 和 Ghostty。想试试的话，先[构建 Cider](#构建)，然后可以[跑个命令](#运行-macos-程序)，或者用[图形启动器](#图形启动器)启动桌面。

**ARM64e macOS** 需要额外启用 [UnRosetta2](docs/unrosetta2.md)。我们在 macOS 27.2.1 上跑过 `echo`、`uname`、`ls` 和 `sh`。桌面也能启动了，不过离日用所需的流畅度还有一段距离，我们还在优化。启动器默认用命令行验证 ARM64e。配好 GPU 宿主程序和 ARM 图形资源包后，也可以从启动器进入[桌面实验](docs/unrosetta2.md#桌面实验)。

如果你常用的某个程序恰好跑不起来，欢迎提 Issue！提之前可以先看看[已知问题](KNOWN-ISSUES.md)。

## Cider 是如何工作的？

拿下面要跑的 Intel 版 `/usr/bin/uname` 举个例子。加载它的是 macOS 自带的 dyld，执行它的 x86_64 指令的是你电脑里的 CPU。等它发起系统调用时，Cider 通过 Linux 的 Syscall User Dispatch 把调用交给 [iDroid](https://github.com/tiann/iDroid) 的 ikernel 处理。

换成 ARM64 程序得麻烦 UnRosetta2。它有两个执行后端可以选，分别是 Dynarmic JIT 和 Unicorn 2。

ikernel 在用户态提供 BSD 系统调用、Mach IPC、MIG 和 IOKit 等接口。我们直接编译 `kernel/` 中的上游源码，把 Linux 和各架构的适配放在 `ports/`，包括虚拟内存、线程状态、Mach-O、Commpage 和 dyld shared cache 的处理。对上游文件做了哪些修改，可以在[源码清单](ports/upstream/manifest/README.md)里查到。

硬件还是交给 Linux 驱动。以 Intel 桌面为例，画面通过 Wayland 显示，键盘、鼠标和滚轮都可以用。开启[图形加速](#图形加速)后，reims-vgpu 将 Metal 调用转译为 Vulkan。使用 GPU Direct 还可以省去 CPU 回读画面这一步。整个过程无需启动 XNU，也不用给你的显卡找个 macOS Kext。

我们会定期合并 iDroid 的更新。适合在上游修复的问题，欢迎直接给 iDroid 提 PR，这样我们也能跟着吃到！

## 环境要求

| 组件 | 要求 |
| --- | --- |
| CPU | `x86_64`，建议支持 FSGSBASE |
| Linux 内核 | Intel 路径需要 Linux 5.11+、Syscall User Dispatch 和 4 KiB 宿主页 |
| 编译器 | GCC 15 或 Clang 21 及以上 |
| 构建工具 | CMake 3.22+、Ninja、Python 3、Git、pkg-config、OpenSSL 和 xkbcommon 开发包 |
| 图形环境 | 默认构建需要 Wayland 客户端开发包、wayland-protocols 和 wayland-scanner。桌面会话需要 bubblewrap，硬件加速需要 Vulkan |
| 系统材料 | 自备与客体架构匹配的 macOS 根文件系统 |

如果你只想跑个命令，Qt 6 和 Quickshell 都可以不用装。想用图形启动器的话，请再看一下[启动器的依赖](#图形启动器)。

仓库和软件包都不包含 macOS。你可以在启动器中选择从 Apple 下载，或导入自己有权使用的系统。

## 从 Debian 包开始

在 amd64 Linux 的 Wayland 会话里，确认 APT 源提供 Quickshell、Qt 6 和 bubblewrap 0.11 以上版本。进入只放了一个目标安装包的目录，执行以下命令。

```bash
sudo apt install ./cider-framework_*_amd64.deb
cider-ui --install
```

「系统库」提供三个实验性入口，选择版本后点击「下载并安装」。启动器会从 Apple CDN 下载完整的 UniversalMac IPSW、核验 SHA-256、提取系统卷和 Cryptex，并检查系统版本、dyld 和对应架构的共享缓存。安装通过检查后自动选中。Intel 使用系统镜像内的 x86_64 组件。不同构建的缓存和桌面兼容性仍需实机验证。

| 系统 | 架构 | 下载量 | 默认启动 |
| --- | --- | --- | --- |
| 15.6.1 (24G90) | x86_64 | 16.8 GB | 桌面 |
| 26.6.2 (25G83) | x86_64 | 19.8 GB | 桌面 |
| 27.2.1 (26B131) | ARM64e | 25.6 GB | `uname -m` |

建议每个系统预留 60 GB，使用支持 Linux 权限、符号链接和扩展属性的文件系统。默认系统库位于 `${XDG_DATA_HOME:-$HOME/.local/share}/cider-framework/systems`。「更换位置」会在所选目录使用 `Cider Systems` 子目录，原库保留。安装成功会清除本次下载缓存。本地导入支持[清单](ui/releases.json)中的 IPSW、已合并目录和兼容的 Intel APFS 容器镜像，后者需要 FUSE 3。每次安装使用独立目录。

deb 启动器会自动将旧版的临时编译路径替换为包内程序。Intel 系统库位于 NTFS 时，首次启动会将空的默认桌面状态目录改到 `~/.local/state/cider-framework/desktops/` 下。系统文件保留在原盘，自选的状态目录和已有数据保持不变。

默认使用 aria2 下载。NTFS、FAT 和 exFAT 卷采用单连接顺序写入，避免并行分片触发大范围磁盘补零。若未安装，启动器会先询问。选择「安装并下载」会通过系统认证安装 aria2，也可以直接用 wget（缺少时用 curl）。「暂停」保留进度，「取消并删除」经确认后清除该版本的镜像缓存和分片。已暂停的下载会显示在原系统库中，可单独继续或清除。aria2 的分段文件和普通下载器的缓存会分开保存。

打开「设备与共享」或运行 `cider-ui --devices`，选择一个专用文件夹。Intel 系统可在 `/Users/Shared/Cider` 访问它。默认只读，允许写入后客体也能删除宿主文件。切换系统或重启启动器需重新授权。网络默认关闭。Intel 网络和音频分别需要额外提供 DNS 桥和音频驱动，ARM64e 桌面需要匹配的 GPU 组件。

### 卸载时保留或删除 macOS

在终端运行 `sudo apt remove cider-framework` 或 `sudo apt purge cider-framework`。如果检测到你在 Cider 系统库中安装的空闲系统，卸载程序会询问是否删除，并显示数量和用户 UID。默认选「否」。只有明确选择「是」才会永久删除这些安装副本和其中的用户数据。请先备份需要的文件并关闭客体。

升级、无人值守卸载、无法确认发起用户或未获得明确答复时保留数据。其他用户的系统、原始镜像、外部根目录、共享文件夹、下载缓存和启动器配置都会保留。未挂载的系统盘和正在被启动器使用的系统会跳过。

### 自行构建 Debian 包

在下面的构建环境基础上准备 Go（版本见 `tools/fwprep/go.mod`）、CGO、zlib 开发文件、dpkg-dev、DCommon 及对应许可证。DCommon 不在默认位置时，设置 `CIDER_DCOMMON_DIR` 和 `CIDER_DCOMMON_LICENSE`。产物和校验文件位于 `build/deb/`。

```bash
cmake --preset arm64e
packaging/debian/build.sh
```

## 构建

在 x86_64 Linux 上，从仓库根目录构建并测试。编译和以下测试不需要 macOS 固件。

```bash
cmake --preset linux
cmake --build --preset linux --parallel 4
ctest --preset linux
./build/linux/upstream/cider --help
```

运行 `cmake --list-presets` 可以查看所有配置。把前三条命令里的 `linux` 换成同一个预设名，产物会写到各自的 `build/<预设名>/` 目录。编译数据库 `compile_commands.json` 也在里面。

| 预设 | 适用场景 |
| --- | --- |
| `linux` / `headless` | Intel 运行器，分别带或不带 Wayland 客户端。两者都需要 xkbcommon |
| `arm64e` / `unicorn` | 同时支持 Intel 和 ARM64e，分别使用 Dynarmic 和 Unicorn 2。[依赖及离线配置](docs/unrosetta2.md#选择后端) |
| `ord` | CI 的无窗口 Dynarmic 构建。默认跑完整回归，加 `-L ord` 可只跑翻译器测试 |
| `disp` | 只编译和运行 8 项面板、帧缓冲和显示测试，无需 GPU 或桌面 |

已有 `cmake -S ports -B build/ports` 构建可以继续使用。新预设从仓库根目录配置，请保留各自的构建目录。机器专用的路径可以放在已忽略的 `CMakeUserPresets.json` 里。

仓库里还留着我们早期自己写的兼容桥。如果你想拿它做对照测试，可以加上 `-DCIDER_BUILD_LEGACY_BRIDGE=ON`。正常使用 Cider 不需要开这个选项。

### 安装和打包

```bash
cmake --install build/linux --component CiderRuntime --prefix "$PWD/build/stage"
./build/stage/bin/cider --help
cmake --build --preset linux --target cider-package
```

`build/linux/` 下会生成 `.tar.gz` 和 SHA-256 校验文件。包中有 `cider`、音频程序、启用时的 Wayland 面板、许可证和 `share/cider/build.txt`。构建记录反映配置时的 Git 状态，打包前请重新运行配置命令。运行时仍需宿主动态库，使用 Unicorn 时需让动态链接器找到 `libunicorn.so.2`。启动器、GPU 资源包和 macOS 材料单独准备。每个版本解压到单独目录，启动器里选择对应的 `bin/cider` 就可以切换版本。

### UnRosetta2（实验性 ARM64 执行器）

上面的命令默认只编译 Intel 支持。想跑 ARM64 程序的话，请按 [UnRosetta2 指南](docs/unrosetta2.md)选一个后端重新配置。编译好以后用的还是 `cider`，加上 `--arch arm64e` 就可以了。

手头没有 macOS 根文件系统也没关系，指南里有一个不依赖 Apple 固件的 Hello World，可以先试试。

## 运行 macOS 程序

把下面的 `/path/to/macos-rootfs` 换成你准备好的 Intel macOS 根目录，先跑一下 `uname`。

```bash
./build/linux/upstream/cider \
    --root /path/to/macos-rootfs \
    --dyld -- /usr/bin/uname -m
```

顺利的话，你会看到下面这行输出。

```text
x86_64
```

再试试管道。这次我们把引号里的整条命令交给 macOS 的 `/bin/sh`，连后面的 `cat` 也是 macOS 自带的。

```bash
./build/linux/upstream/cider \
    --root /path/to/macos-rootfs \
    --dyld -- /bin/sh -c '/usr/bin/uname -m | /bin/cat'
```

如果你在 `macos-rootfs` 旁边发现多了个 `.macos-rootfs.cider-view` 目录，那就是上面两条命令用的可写视图。Cider 不会往 `--root` 指向的原始目录里写东西。

## 图形启动器

Cider 提供了一个基于 Qt Quick 和 Quickshell 的图形启动器，使用 [dux-qml-common](https://github.com/duxlabs-dev/dux-qml-common) 提供的 Material 3 Expressive 控件。

在 Linux 图形会话里运行下面的脚本就可以打开启动器。

```bash
./scripts/cider-ui.sh
```

没装 Dux Shell 也没关系，手动告诉启动器去哪里找 DCommon 就行。

```bash
CIDER_DCOMMON_DIR=/path/to/dux-qml-common/DCommon \
    ./scripts/cider-ui.sh
```

启动器需要 Python 3、Quickshell、Qt 6 Quick Controls、Dialogs、Layouts、Shapes、Effects 和 Qt SVG。

显示 macOS 桌面还需要与本机 Qt 版本匹配的 Qt Wayland Compositor。在 Debian 和 Ubuntu 上，对应的软件包为 `qml6-module-qtwayland-compositor`。

第一次打开启动器时，可在「系统库」安装系统。已有合并好的 APFS 根目录时，也可在「设置」直接选择架构、根目录和运行器，无需复制。

回到「启动台」就可以启动 Intel macOS 桌面，或者运行单个程序了。如果点了启动却没看到窗口，先去「调试」看看日志和退出码。这里也可以查看环境信息和管理当前会话。

### 分辨率和缩放

举个例子，如果你选了 1440 × 900，宿主桌面用的是 2× 缩放，自动模式下 macOS 实际会按 2880 × 1800 渲染。由于（大概绝对不是因为我懒）的原因，macOS 那边开不了缩放。

如果你就是想让 macOS 按 1440 × 900 渲染，把「渲染缩放」设为 1× 即可。除了自动模式，还可以手动选 1× 到 4×，实际渲染分辨率不能超过 4096 × 2160。

选了 120 Hz 却只跑在 60 Hz？也有可能是碰到了客体 EDID 的像素时钟上限（655.35 MHz）。比如 2880 × 1800 @ 120 Hz 就会超过这个上限，启动器会自动退回到 60 Hz。

### 直接启动桌面

配置好以后，不想每次都点一遍「启动」的话，可以直接运行下面的命令。

```bash
./scripts/cider-ui.sh --desktop
```

## 图形加速

要用 GPU 加速，先用下面的脚本编译 Linux GPU 后端和 macOS 图形资源包。

```bash
./scripts/build-gpu-linux.sh
```

如果你用的是普通 Wayland 面板，下面这一步就可以跳过了。只有在启动器里使用 GPU Direct 才需要 Qt Wayland 的 `linux-dmabuf-unstable-v1` 合成器插件。

如果发行版没有提供该插件，可以安装相应的 Qt 6、Wayland、libdrm、EGL 和 OpenGL 开发依赖，然后使用与本机 Qt 版本一致的 [Qt Wayland 源码](https://github.com/qt/qtwayland) 构建：

```bash
./scripts/build-cider-dmabuf.sh /path/to/qtwayland
```

源码版启动器会从 `build/cider-ui-qt/plugins/` 自动加载插件。使用 deb 时，运行 `./scripts/build-cider-dmabuf.sh --install-user /path/to/qtwayland` 将插件装入 `${XDG_DATA_HOME:-$HOME/.local/share}/cider-framework/qt-plugins/`，再重新打开启动器。升级 Qt 后请用匹配的源码重新构建。

## 配置文件

启动器的配置默认保存在：

```text
${XDG_CONFIG_HOME:-$HOME/.config}/cider-framework/launcher.json
```

想试试新设置，又不想动平时用的配置？可以用 `CIDER_UI_CONFIG` 另外指定一个文件。

```bash
CIDER_UI_CONFIG=/path/to/config.json ./scripts/cider-ui.sh
```

旧版 INI 配置会在首次启动时自动导入，原文件不会被修改。

如果需要手动编辑 JSON，请先退出启动器。

共享宿主网络默认关闭。命令内容、详细日志及保留临时会话等选项不会作为永久配置保存。

## 快捷键

| 快捷键 | 功能 |
| --- | --- |
| `Ctrl+1` | 启动台 |
| `Ctrl+2` | 设置 |
| `Ctrl+3` | 调试 |
| `Ctrl+M` | 最小化窗口 |
| `Ctrl+Alt+F` | 切换桌面全屏 |

最小化窗口不会停止 macOS 会话。

## 开发与测试

改了哪一部分，就先跑哪一部分的测试。如果你改的是启动器，下面这条命令就可以跑单元测试，连 Qt、图形环境和 macOS 根文件系统都不用准备。

```bash
python3 -B -m unittest -v ui/test_launcher.py ui/test_systems.py ui/test_removal.py
```

如果你改到了 ikernel 或移植层，下面几条命令应该会用得上。各项检查具体做了什么，见[开发文档索引](docs/README.md)。

```bash
# 检查上游源码和 manifest
python3 ports/upstream/manifest/generate_manifest.py --check

# 使用 GCC 和 Clang 进行干净构建、符号检查及测试
ports/upstream/audit/verify_g1.sh both --g2 --run-tests

# 测试 ikernel 服务
ports/upstream/tests/run_g3.sh both

# 跑完整回归
ports/upstream/audit/verify_g6.sh both
```

## 目录结构

```text
cider-framework/
├── assets/          # 项目标识及资源
├── kernel/          # iDroid ikernel 源码
├── ports/           # 客体架构和 Linux 宿主移植层
│   ├── api/         # 跨层接口
│   ├── arch/        # CPU 架构适配
│   ├── host/        # 宿主系统适配
│   ├── upstream/    # 上游适配、源码清单及测试
│   ├── unrosetta2/  # ARM64 运行时与后端构建配置
│   ├── runner/      # 命令行运行器
│   └── bridge/      # 早期兼容桥
├── gpu/             # 图形后端及上游补丁
├── ui/              # 图形启动器
├── scripts/         # 构建及运行脚本
├── tools/           # 系统材料处理工具
└── tests/           # 测试
```

## 接下来的计划

ARM64e 桌面已经跑起来了但是卡得要命，我们会继续优化 GPU 性能和帧率，降低输入延迟。

Intel 这边也还有不少程序跑不起来。除了继续补齐 Darwin 接口和宿主系统服务，我们也想把安装、配置和启动的步骤再简化一些。

另外，我们还想试试类似 Brunch 的做法，让 Cider 带着一个精简的 Linux 环境独立引导，实现硬件上无缝丝滑。

## 参与开发

非常欢迎大家来提 Issue 和 PR！如果你在自己的机器上跑通了某个应用，也欢迎告诉我们。尤其是显卡和驱动版本，麻烦也一起写上，方便其他人参考。

报告 Bug 时，请带上 Cider 的提交版本、Linux 发行版、内核版本、macOS 版本、复现步骤和相关日志。现在两种架构都能跑桌面了，记得顺便说一下你跑的是 Intel 还是 ARM64e。发日志前别忘了删掉个人信息。

准备提 PR 的话，请先看看[贡献指南](CONTRIBUTING.md#中文指南)和 [AGENTS.md](AGENTS.md)。用了 AI 辅助也没关系，提交之前记得自己看一遍、跑一遍。

## 致谢

没有这些项目，就不会有 Cider：

- [iDroid](https://github.com/tiann/iDroid)：Cider 使用的 ikernel 及大量 Darwin 用户态实现。
- [apfelkern](https://github.com/m1ga/apfelkern)：Cider 初期的 Intel macOS 桌面兼容及相关实现参考。
- [WSM](https://github.com/teamCreating/wsm) 的桌面测试和 IdleWindow 设计为菜单延迟的像素测量与空闲 JIT 回收提供了参考。
- reims-vgpu 和 metal2vulkan：图形虚拟化及 Metal 图形转译。
- [dux-qml-common](https://github.com/duxlabs-dev/dux-qml-common)：启动器使用的 Material 3 Expressive 控件。

感谢这些项目的开发者和贡献者！

## 许可证

Cider Framework 采用 GNU General Public License v3.0 or later 发布，详见 [LICENSE](LICENSE)。

仓库中的第三方代码及补丁保留各自的许可证和版权声明。具体说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。

每个 commit 都要签署 DCO 1.1，提交时记得用 `git commit -s`。

Cider 不包含或分发 Apple 操作系统镜像、固件、Kext、系统框架、dyld shared cache、私有 SDK 或其他 Apple 闭源组件。运行所需的系统材料由用户自行准备，并遵守适用的法律及授权条款。

欢迎为互操作性做逆向分析和兼容性方面的工作（但是为了合规，这类贡献将受到更严格的审查）。请不要提交或协助实现绕过 FairPlay、App Store 应用加密及激活等 DRM 机制的代码。

Cider Framework 是一个独立的开源项目，与 Apple Inc. 无隶属关系，也不是 iDroid 的官方发行版本。

相关商标归各自所有者所有，详见 [TRADEMARKS.md](TRADEMARKS.md)。
