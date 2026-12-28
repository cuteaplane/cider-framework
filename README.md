<div align="center">

<img src="assets/cider-logo.svg" alt="Cider Framework" width="128" height="128" />

# Cider Framework

**Kext-less Intel macOS userland compatibility layer for x86_64 Linux.**

在 Linux 上运行 Intel macOS 应用及桌面环境。

[![Stage](https://img.shields.io/badge/stage-alpha%200.2-orange.svg)](#当前状态)
[![Arch](https://img.shields.io/badge/arch-x86__64%20Linux-blue.svg)](#环境要求)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-green.svg)](LICENSE)

</div>

## 关于 Cider

Cider Framework 是一个面向 `x86_64` Linux 的 Intel macOS 用户态兼容层。

Cider 不是虚拟机，也不是传统方案黑苹果。它不运行 XNU 内核，不需要 Apple Kext，也不进行 CPU 指令模拟。macOS 程序的指令直接在宿主 CPU 上执行，Darwin 系统调用及相关服务由用户态的 ikernel 处理，硬件则交给 Linux。

Cider 基于 [iDroid](https://github.com/tiann/iDroid) 的 ikernel 开发，并通过 reims-vgpu 提供图形加速。

你可以使用 Cider 运行单个 macOS 命令行程序，也可以启动完整的 macOS 桌面。

## 当前状态

Cider 目前处于 **alpha 0.2** 阶段，主要使用 Intel macOS 15.8.3（24H241）进行开发和测试。

目前已经可以：

- 运行原版 Intel macOS Mach-O 程序，使用系统自带的 dyld 和 dyld shared cache。
- 通过 launchd 启动完整的 macOS 桌面，包括 WindowServer、loginwindow、Finder、Dock、Control Center 等系统组件。
- 通过 reims-vgpu 将 Metal 3 图形调用转译为 Vulkan，使用宿主 GPU 进行渲染。
- 在 Linux Wayland 桌面中显示 macOS 桌面，并处理键盘、鼠标及滚轮输入。
- 使用 GPU Direct 模式直接输出图形画面，无需经过 CPU 回读。
- 通过宿主网络和音频后端提供相应的系统服务。
- 以只读方式使用 APFS 系统卷，通过独立的 overlayfs 保存运行期间产生的数据。
- 使用图形启动器配置和启动 Cider。
- 运行 Google Chrome，Ghostty 等应用。

在开发环境中，1440 × 900 的 macOS 登录界面约需 21 秒启动，热态二次登录约需 12 秒。实际表现取决于宿主硬件、系统材料和启动配置。

目前仍有不少应用无法正常运行，图形性能和 Darwin 接口兼容性也有待改善。Cider 暂时不适合作为日常使用的 macOS 环境，正在朝着这个方向努力！

欢迎尝试欢迎报告问题！

## Cider 是如何工作的？

Cider 直接使用 iDroid 的 ikernel 源码，并在 `ports/` 中实现 x86_64 和 Linux 宿主所需的适配。

- CPU：直接执行 Intel macOS 程序，通过 Linux Syscall User Dispatch 处理客体系统调用。
- Darwin：由 ikernel 提供 BSD 系统调用、Mach IPC、MIG、IOKit 等接口。
- 内存与程序加载：由 x86_64 移植层处理虚拟内存、线程状态、Mach-O、Commpage 和 dyld shared cache。
- 图形：使用 reims-vgpu 和 Vulkan 提供 Metal 图形加速，通过 Wayland 或 GPU Direct 输出画面。
- 硬件：使用 Linux 已有的驱动及用户态基础设施，不需要为宿主硬件编写 macOS Kext。

Cider 尽可能复用 iDroid 已有的实现。Linux 和 x86_64 专属代码放在 `ports/` 中，需要修改的上游文件通过 manifest 记录。

我们会定期合并 iDroid 的更新。适合提交给上游的修复，也欢迎直接向 iDroid 贡献，这样我们作为下游也能吃到！

## 环境要求

| 组件 | 要求 |
| --- | --- |
| CPU | `x86_64`，建议支持 FSGSBASE |
| Linux 内核 | 5.11 或更新版本，需要 Syscall User Dispatch |
| 编译器 | GCC 15 或 Clang 21 及以上 |
| 构建工具 | CMake 3.22+、Ninja、Python 3、Git |
| 图形环境 | Wayland，硬件加速需要 Vulkan |
| 系统材料 | 自备 Intel macOS 根文件系统 |

图形启动器还需要 Qt 6 和 Quickshell。仅使用命令行时不需要安装它们。

本仓库不提供 macOS 系统镜像或 Apple 的闭源二进制文件。

## 构建

在仓库根目录执行：

```bash
cmake -S ports -B build/ports -G Ninja \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo

cmake --build build/ports
```

构建完成后，Cider 运行器位于：

```text
build/ports/upstream/cider
```

查看可用参数：

```bash
./build/ports/upstream/cider --help
```

运行单元测试：

```bash
ctest --test-dir build/ports --output-on-failure
```

早期的独立兼容桥仍保留在仓库中，主要用于开发和对照测试。如果需要构建它，请在配置 CMake 时加入 `-DCIDER_BUILD_LEGACY_BRIDGE=ON`。

### UnRosetta2（实验性 ARM64 执行器）

默认构建不启用它。启用时可在构建阶段选择一个后端，均不需要 Apple 固件或 SDK。目前有两种运行方式：

- `unrosetta2 <Mach-O> [参数...]`：执行自制的静态 ARM64 程序（薄镜像、`LC_UNIXTHREAD`）。
- `unrosetta2 --root DIR -- /bin/app [参数...]`：在只读根目录 `DIR` 中装载并运行动态 ARM64/ARM64e 程序。需要 `DIR/usr/lib/dyld`；若 `DIR/System/Library/dyld/dyld_shared_cache_arm64e` 或 `DIR/System/Cryptexes/OS/System/Library/dyld/...` 存在，则按 WSM 准备好的 slide-zero 布局映射主缓存、校验子缓存 UUID，并合成只读 v4 动态区域。主程序与 dyld 支持薄镜像、FAT 和 FAT64，优先选择 arm64e 切片（忽略架构条目中的能力位）。启动时映射 16 KiB 客体页、`0x180000000` 附近的共享缓存、`0x170000000` 顶部带 guard 的 8 MiB 栈和 ARM64 Darwin Commpage v3，并按 `[main_mh][argc][argv...][envp...][apple...]` 构造启动栈。只读文件段和共享缓存直接 `mmap`，不整块复制。

Runtime 保留 Cider ikernel 处理 `exit`、`shared_region_check_np`（支持缓存基址查询，无缓存返回 `ENOMEM`）和平台调用 `x16=0x80000000` 的 set/get cthread（x18 与 `TPIDRRO_EL0`）。新增的 Darwin 服务层包括：

- 只读 Guest VFS（`vfs.{h,cpp}` / `bsd.{h,cpp}`）：512 项 FD 表、stdio、根目录 `openat2(RESOLVE_IN_ROOT)` 路径隔离、`open/read/write/close/lseek/pread/dup/dup2/fcntl`、`stat64/fstat64/lstat64`（Darwin arm64 144 字节布局）、`access/readlink/getcwd/chdir`、`getentropy/gettimeofday`、基本身份与 `getdirentries64`；根内写入返回 `EROFS`，`/dev/null` 与随机设备单独合成。
- 受保护的文件描述符：支持 `guarded_open_np`、`guarded_open_dprotected_np`、`guarded_kqueue_np`、`change_fdguard_np`、受保护的写入和关闭。按 guard 属性限制普通写入、复制、关闭和 fileport 导出；违规返回 `EPERM`，暂不投递 XNU 的致命 `EXC_GUARD`。`fork` 和 `execve` 分别清理 `CLOFORK`、`CLOEXEC` 描述符。
- BSD 内存（`bsd_memory.{h,cpp}`、`Guest::map_file`）：匿名与只读文件型 `mmap`、`mprotect`、`munmap`、`madvise`；文件映射通过 VFS 只读 backing fd 导出与 `MAP_PRIVATE` 复制。
- Mach 服务（`mach_service.{h,cpp}`）：`_kernelrpc_mach_vm_allocate/deallocate/protect/map_trap`、端口分配/构造/引用、`mach_reply_port`、自省陷阱、`mach_timebase_info_trap`（24 MHz，125/3）；`mach_msg`/`mach_msg2` 转发到 Cider ikernel 的 IPC/MIG，并镜像 deferred reclamation buffer。
- 元数据服务（`darwin_info.{h,cpp}`）：`sysctl` / `sysctlbyname`（arm64e/macOS 27 风格值）、`csops` 状态/CDHASH、AMFI dyld policy。
- 线程/同步服务（`thread_service.{h,cpp}`、`thread_scheduler.{h,cpp}`）：`bsdthread_register/ctl`、`ulock_*`、`psynch_*` 单线程快路径、信号掩码/动作/返回帧、`workq_open`，以及最多 64 个虚拟线程的协作轮转调度；默认关闭，设置 `UNROSETTA2_ENABLE_SCHEDULER=1` 启用，后端完整保存/恢复 GPR、SP、PC、NZCV、FPCR/FPSR、Q 向量与 TLS。
- 映像替换（`exec_service.{h,cpp}`）：BSD `execve(59)` 的只读路径校验、参数/环境准备、独立 `Guest` 构建与失败回滚、CLOEXEC 关闭、原子后端/上下文切换。
- MIG 查询（`mach_query.{h,cpp}`）：经 Cider `idroid::mig::serve` 的合法端口分派路径提供 `host_kernel_version(201)`；`__mac_syscall` 的 AMFI 策略查询也在运行时处理。
- 文件枚举与可写视图：BSD `getattrlistbulk(461)` 支持目录游标与属性集；设置 `UNROSETTA2_WRITABLE_TMP=1` 时运行时新建独立的 0700 临时目录并仅映射到 guest 的 `/tmp`、`/private/tmp`，未启用时保持只读 `EROFS`。

尚未实现的 BSD/Mach 调用返回 `ENOSYS` 或 `KERN_NOT_SUPPORTED`。设置 `UNROSETTA2_TRACE_SYSCALLS=1` 可跟踪 BSD/Mach 调用与 MIG 消息编号。

已在自备的 macOS 27.2.1 ARM64e 根目录（原版 dyld、`dyld_shared_cache_arm64e` + 81 个子缓存、`/bin/echo` 等）上实际验证：`/bin/echo`、`/usr/bin/printf`、`/usr/bin/uname -a`（报告 `Darwin ... arm64e`）、`/bin/pwd`、`/usr/bin/id`、`/usr/bin/env`、`/bin/cat`、`/bin/date`、`/usr/bin/true`、`/bin/ls /`（完整枚举输出，退出 0）以及 `/bin/sh -c 'echo from_sh'`（经 `execve` 进入 `/bin/bash` 并退出 0）均正常运行；`UNROSETTA2_WRITABLE_TMP=1` 下 `/bin/sh` 可读写 guest `/tmp`，退出后临时目录被清理。Apple 固件、dyld 和缓存均放在仓库外。

**Dynarmic JIT**：参考 [WSM 的 A64 执行器](https://github.com/teamCreating/wsm/blob/main/docs/05-tradeoffs.md)，使用 [x86sim/dynarmic](https://github.com/x86sim/dynarmic) 将 ARM64 指令即时编译为 x86_64 代码。可写页走 4 KiB 页表内联快路径，只读/执行页和权限故障走受检回调；当前后端没有经过验证的真正指针认证能力；ARM64e ABI 兼容测试的成功不能作为认证或安全语义已经实现的证据。需要 Git、C 编译器和 Boost 开发头文件（如 `libboost-dev`），无需 Unicorn。首次配置会下载固定版本及所需子模块；若已有对应源码和子模块，可追加 `-DFETCHCONTENT_SOURCE_DIR_DYNARMIC=/绝对路径/dynarmic` 离线构建。

```bash
cmake -S ports -B build/arm64-jit -G Ninja -DCMAKE_CXX_COMPILER=clang++-21 \
    -DCMAKE_BUILD_TYPE=Release -DCIDER_BUILD_UNROSETTA2=ON -DCIDER_UNROSETTA2_BACKEND=dynarmic
cmake --build build/arm64-jit --target unrosetta2
python3 -B tests/ports/UnRosetta2/guest.py --out build/arm64-jit/hello.macho
build/arm64-jit/unrosetta2/unrosetta2 build/arm64-jit/hello.macho
ctest --test-dir build/arm64-jit -R '^unrosetta2_' --output-on-failure
```

**空闲调度与跨进程回复**。所有 ARM64 虚拟线程停放后，工作队列请求和延迟接收的 Mach 消息都能唤醒所属任务。调度器在客体最近期限与 2 ms 兜底时间中取较早者。收到通知后，原接收者仍需核对端口代际和接收权，已完成的发送阶段不会重放。

启用 `CIDER_BUILD_TESTS` 后，可用以下测试检查空队列、端口集合、跨进程唤醒、接收权移交和名称复用。两项测试均无需 macOS 固件。

```bash
cmake --build build/arm64-jit --target unrosetta2_idle_workloops unrosetta2_mach_msg2_vector
ctest --test-dir build/arm64-jit -R '^unrosetta2_(idle_workloops|mach_msg2_vector)$' --output-on-failure
```

**[Unicorn 2](https://github.com/unicorn-engine/unicorn)**（启用 UnRosetta2 时的默认后端）：也可直接安装带 ARM64 支持的 Unicorn 2 开发包，省略 pip 和 `CMAKE_PREFIX_PATH`。Unicorn 2.1.4 不提供可验证的 ARMv8.3 指针认证语义；它不能作为真正指针认证能力的验收后端。它作为指令级对照后端，主性能路径使用 Dynarmic。需要真正指针认证能力的调用方可指定
`--require-pointer-authentication`；当前两后端均会在客体执行前明确拒绝（退出码 2）。

```bash
python3 -m pip install --target build/unrosetta2-deps --only-binary=:all: --no-deps unicorn==2.1.4
cmake -S ports -B build/arm64-clang -G Ninja -DCMAKE_CXX_COMPILER=clang++-21 \
    -DCIDER_BUILD_UNROSETTA2=ON -DCMAKE_PREFIX_PATH="$PWD/build/unrosetta2-deps/unicorn"
cmake --build build/arm64-clang --target unrosetta2
python3 -B tests/ports/UnRosetta2/guest.py --out build/arm64-clang/hello.macho
build/arm64-clang/unrosetta2/unrosetta2 build/arm64-clang/hello.macho
ctest --test-dir build/arm64-clang -R '^unrosetta2_' --output-on-failure
```

两个示例都应输出 `Hello, UnRosetta2!`，退出码为 0。`guest.py` 覆盖静态路径；`dynamic.py` 用自制 dyld、Mach-O 与共享缓存夹具验证动态链；`file_mmap.py` 覆盖 VFS backing fd 与文件型 `mmap`；`bsd_fs.py` 验证只读 VFS 文件操作；`attr_bulk.py` 验证 `getattrlistbulk`；`services.py` 验证 Mach VM/timebase、匿名 `mmap`、`sysctl` 和 `csops`；`thread_sync.py` 验证线程注册、ulock、psynch 与信号状态；`thread_scheduler.py` 和 `exec_service.py`、`mach_query.py` 是主机侧编译回归；`runtime_sched.py` 在 `UNROSETTA2_ENABLE_SCHEDULER=1` 下验证真实后端的双线程上下文切换；`platform.py` 可跨后端验证 x18/TPIDRRO_EL0 与 arm64e 返回探针（把另一后端路径传给 `-DCIDER_UNROSETTA2_COMPARE_RUNNER=...` 可加入 CTest）。当前调度器为单宿主线程协作调度，尚未实现 `fork`/`posix_spawn`/wait、完整阻塞等待与信号交付、完整 Mach 服务或 macOS 27 桌面启动；不得把 Apple 固件、dyld 或共享缓存提交进仓库，也不支持未配对的 4 KiB 客体页。

## 运行 macOS 程序

假设你已经准备好了 Intel macOS 根文件系统，可以尝试运行：

```bash
./build/ports/upstream/cider \
    --root /path/to/macos-rootfs \
    --dyld -- /usr/bin/uname -m
```

输出应为：

```text
x86_64
```

也可以运行 shell 和使用管道：

```bash
./build/ports/upstream/cider \
    --root /path/to/macos-rootfs \
    --dyld -- /bin/sh -c '/usr/bin/uname -m | /bin/cat'
```

Cider 不会直接修改 `--root` 指向的原始目录，而是在同级目录下创建独立的 `.<dir-name>.cider-view` 可写视图。

## 图形启动器

Cider 提供了一个基于 Qt Quick 和 Quickshell 的图形启动器，使用 [dux-qml-common](https://github.com/duxlabs-dev/dux-qml-common) 提供的 Material 3 Expressive 控件。

在 Linux 图形会话中运行：

```bash
./scripts/cider-ui.sh
```

如果没有安装 Dux Shell，可以手动指定 DCommon 的位置：

```bash
CIDER_DCOMMON_DIR=/path/to/dux-qml-common/DCommon \
    ./scripts/cider-ui.sh
```

启动器需要 Python 3、Quickshell、Qt 6 Quick Controls、Dialogs、Layouts、Shapes、Effects 和 Qt SVG。

显示 macOS 桌面还需要与本机 Qt 版本匹配的 Qt Wayland Compositor。在 Debian 和 Ubuntu 上，对应的软件包为 `qml6-module-qtwayland-compositor`。

分辨率按桌面逻辑像素计；在 HiDPI 宿主（如 2× 缩放）上，启动器会为客体生成对应倍数的 backing 像素并让 macOS 以 HiDPI 模式渲染（例如逻辑 1440x900 对应 2880x1800 backing），窗口按物理像素映射显示（放得下时 1:1，超出屏幕才等比缩小），避免把低分辨率画面拉伸变糊。启动器中的“渲染缩放”可设为自动或 1×–4×：选 1× 时严格按所选逻辑分辨率直接渲染，过高倍率超出 4096×2160 会被拒绝。现有客体 EDID 像素时钟上限为 655.35 MHz，超过该上限的刷新率（如 2880x1800@120）会自动回退到 60 Hz。

启动器提供三个页面：

- 启动台：启动 macOS 桌面或运行单个命令行程序。
- 设置：配置系统路径、显示分辨率、刷新率、GPU、音频、网络及其他运行参数。
- 调试：查看运行日志、退出码和环境信息，管理当前会话。

首次使用时，请在设置中选择 macOS 根文件系统及 Cider 运行器。已有的 APFS 合并根目录可以直接使用。

如果已经配置好运行环境，可以跳过启动台，直接启动桌面：

```bash
./scripts/cider-ui.sh --desktop
```

## 图形加速

使用以下脚本构建 Linux GPU 后端及 macOS 图形资源包：

```bash
./scripts/build-gpu-linux.sh
```

GPU Direct 模式还需要 Qt Wayland 的 `linux-dmabuf-unstable-v1` 合成器插件。

如果发行版没有提供该插件，可以安装相应的 Qt 6、Wayland、libdrm、EGL 和 OpenGL 开发依赖，然后使用与本机 Qt 版本一致的 [Qt Wayland 源码](https://github.com/qt/qtwayland) 构建：

```bash
./scripts/build-cider-dmabuf.sh /path/to/qtwayland
```

生成的插件位于 `build/cider-ui-qt/plugins/`，启动器会自动加载，无需安装到系统目录。

普通 Wayland 面板不需要此插件。

## 配置文件

启动器的配置默认保存在：

```text
${XDG_CONFIG_HOME:-$HOME/.config}/cider-framework/launcher.json
```

可以通过环境变量 `CIDER_UI_CONFIG` 指定其他配置文件：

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

检查上游源码及 manifest：

```bash
python3 ports/upstream/manifest/generate_manifest.py --check
```

使用 GCC 和 Clang 进行干净构建、符号检查及测试：

```bash
ports/upstream/audit/verify_g1.sh both --g2 --run-tests
```

运行 ikernel 服务测试：

```bash
ports/upstream/tests/run_g3.sh both
```

运行完整回归测试：

```bash
ports/upstream/audit/verify_g6.sh both
```

运行启动器测试：

```bash
python3 -B -m unittest -v ui/test_launcher.py
```

启动器的单元测试不需要图形环境、Qt 或 macOS 根文件系统。

更多开发及提交要求请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 目录结构

```text
cider-framework/
├── assets/          # 项目标识及资源
├── kernel/          # iDroid ikernel 源码
├── ports/           # x86_64 和 Linux 移植层
│   ├── api/         # 跨层接口
│   ├── arch/        # CPU 架构适配
│   ├── host/        # 宿主系统适配
│   ├── upstream/    # 上游适配、源码清单及测试
│   ├── runner/      # 命令行运行器
│   └── bridge/      # 早期兼容桥
├── gpu/             # 图形后端及上游补丁
├── ui/              # 图形启动器
├── scripts/         # 构建及运行脚本
├── tools/           # 系统材料处理工具
└── tests/           # 测试
```

## 接下来的计划

- 改善 macOS 应用兼容性。
- 继续优化 GPU 性能、帧率及输入延迟。
- 完善 Darwin 接口和宿主系统服务。
- 改善安装、配置及启动体验。
- 探索类似 Brunch 的独立可引导 Linux 环境。

## 参与开发

欢迎提交 Issue、Pull Request，也欢迎分享你在不同硬件和发行版上的测试结果。

如果你遇到了问题，请尽量附上 Cider 版本、Linux 发行版、内核版本、macOS 版本、复现步骤及相关日志。

提交代码前，请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 和 [AGENTS.md](AGENTS.md)。

## 致谢

没有这些项目，就不会有 Cider：

- [iDroid](https://github.com/tiann/iDroid)：Cider 使用的 ikernel 及大量 Darwin 用户态实现。
- [apfelkern](https://github.com/m1ga/apfelkern)：Intel macOS 桌面兼容及相关实现参考。
- reims-vgpu 和 metal2vulkan：图形虚拟化及 Metal 图形转译。
- [dux-qml-common](https://github.com/duxlabs-dev/dux-qml-common)：启动器使用的 Material 3 Expressive 控件。

感谢这些项目的开发者和贡献者！

## 许可证

Cider Framework 采用 GNU General Public License v3.0 or later 发布，详见 [LICENSE](LICENSE)。

仓库中的第三方代码及补丁保留各自的许可证和版权声明。具体说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。

所有提交均须遵循 Developer Certificate of Origin 1.1，并使用 `git commit -s` 签署。

Cider 不包含或分发 Apple 操作系统镜像、固件、Kext、系统框架、dyld shared cache、私有 SDK 或其他 Apple 闭源组件。运行所需的系统材料由用户自行准备，并遵守适用的法律及授权条款。

本项目允许以互操作为目的的逆向分析和兼容性实现，但不实现或协助绕过 FairPlay、App Store 应用加密及激活等 DRM 机制。

Cider Framework 是一个独立的开源项目，与 Apple Inc. 无隶属关系，也不是 iDroid 的官方发行版本。

相关商标归各自所有者所有，详见 [TRADEMARKS.md](TRADEMARKS.md)。
