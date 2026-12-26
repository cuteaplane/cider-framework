# Cider Framework · `ports/runner/`

共享的纯宿主 CLI 前端（`cider_runner_cli`）与旧 Phase 1A/1B 自写桥运行器。
默认主运行器 `cider` 由 `ports/upstream/` 基于 34 个上游 `kernel/*.cpp` 与 K1–K7
适配层构建（`build/.../upstream/cider`）；本目录的旧自写桥 runner 仅在显式配置
`-DCIDER_BUILD_LEGACY_BRIDGE=ON` 时构建为对照目标 `cider-legacy`（默认 `OFF`，
不链接进默认构建）。以下旧 runner 说明保留作对照参考。

## ARM64e 实验入口

默认 `cider` 仍为原生 Intel 运行器。只有配置
`-DCIDER_BUILD_UNROSETTA2=ON` 才编译并链接可选的 ARM64 翻译后端；
`CIDER_UNROSETTA2_BACKEND=unicorn|dynarmic` 用于构建时选择执行引擎。

```sh
cider --arch arm64e --root /path/to/arm64e-root --dyld -- /bin/program arg
cider --arch arm64e --session-dir /path/to/cider-session --dyld -- /bin/program arg
```

这里的 `--arch arm64e` 选择实验性的 ARM 翻译入口和 ABI，不代表硬件指针认证、
系统可信启动或授权语义已经实现。现有执行后端没有可验证的真正指针认证能力。
如果程序依赖该能力，应使用 `--require-pointer-authentication`（兼容 runner
同样可将其作为首个参数）；目前会明确拒绝并返回 2，不进入客体。

单独的 `unrosetta2` 命令仍保留，并使用同一个 ARM64e CLI 启动实现。
不依赖 dyld 的自有静态程序也使用私有会话：会话目录须符合现有的
`cider-*` 命名及 0700 权限要求，并包含真实、当前用户拥有的 `root/`。
将静态程序放入该根目录后，使用客体绝对路径，例如：

```sh
cider --arch arm64e --session-dir /tmp/cider-local-fixture -- /fixture.macho
unrosetta2 --session-dir /tmp/cider-local-fixture -- /fixture.macho
```

静态入口不接受裸宿主文件、`--root` 或固件 material 标记，并沿用原有会话
锁、受限根目录装载、VFS 和 profile 初始化检查；初始化失败不会进入客体。
源根路径由翻译运行器的受限 VFS 和根目录 fd 使用；提供会话时使用已准备的
`root/` 和共享的会话互斥锁，不向 ARM64e 会话写入 Intel 设备配置。
`fwprep prepare-session -arch arm64e` 对既有的合法系统材料作 CLI
预检，并在私有会话外层写入 `guest.materials`（不改写系统材料、不生成 Intel 桌面标记），完整映射与子缓存检查仍由装载器处理。
已有的 `cider_session_test run --session DIR -- cider --arch arm64e --session-dir DIR --dyld -- PROGRAM`
会保留会话监督和日志输出；其中 `cider` 应使用实际的绝对路径。
`ui/launcher.py` CLI JSON 配置也接受可选的 `"arch": "arm64e"` 和
`"sessionDir": "/path/to/cider-session"`（提供会话时不再需要 `rootDir`）。
如果需要由已有的管理器创建一次私有 CLI 会话（以下为合法、自备的系统材料路径，
非下载或缓存修改步骤）：

```sh
SESSION=$(build/ports/session/cider_session_test create --source "$ARM64E_ROOT")
fwprep prepare-session -arch arm64e -root "$ARM64E_ROOT" -session-dir "$SESSION"
build/ports/session/cider_session_test run --session "$SESSION" -- \
  "$(realpath build/ports/upstream/cider)" --arch arm64e --session-dir "$SESSION" --dyld -- /bin/program
```

预检要求源根和私有根的系统 build、所选 dyld CPU subtype 及主缓存 UUID 一致；
不会把不同目录的缓存片段拼接，也不会为缺少的材料生成替代品。
描述符存在时，所请求架构与描述符必须一致，并由实际 CLI 装载器再次核对映射的缓存
UUID、dyld subtype 和预检过的 SystemVersion.plist 内容摘要；无标记的旧 Intel 会话仍按原方式启动。ARM64e 无标记会话仅作为
显式选择架构的 CLI 兼容模式，不视为已完成材料预检。当前 Go 材料预检
采用受限的文件打开语义，拒绝指向根外的符号链接。它不是签名或完整子缓存验收。

ARM64e 的完整 launchd、交互桌面和 GPU 加速仍未验收。宿主面板及图形传输的
独立测试通过不代表 ARM64 客体桌面已经可用；请勿把 CLI 验收当作桌面验收。

## CLI 与输出

- 用法：
  - `cider [--load-only] [--root <rootfs-dir>] <macho-path>`
  - `cider --root <rootfs-dir> --dyld [--load-only] -- <guest-path> [args...]`
  - 未指定 `--root`：Phase 1A 静态模式，行为与 Phase 1A 完全一致（A5 静态镜像 +
    最小桥接，仅支持 A7 静态夹具表面）。
  - 指定 `--root <rootfs-dir>`（或 `--root=<rootfs-dir>`）：Phase 1B 根文件系统
    模式，校验目录并规范化为绝对路径后启用 B2/B3/B4/B5 全链路。
  - 追加 `--dyld`（必须同时指定 `--root`）：真机 dyld 入口模式。第一个绝对客户路径
    之后的参数原样透传给客户（`argv[0]` 为规范客户路径）；解析客户 `LC_LOAD_DYLINKER`
    声明的磁盘 `MH_DYLINKER`，核对 `LC_ID_DYLINKER` 身份，vmaddr 0 链接的解释器整体
    slide 到 `0x700000000000`，构造带 `main_mh` 前缀的 16B 对齐 XNU `load_dylinker`
    `KernelArgs` 栈（`apple[]` 含 `executable_path=`、`ptr_munge=`、`main_stack=`、
    `executable_file=`、`dyld_file=`、`executable_cdhash=`、`executable_boothash=`、
    `th_port=`、`stack_guard=`、`malloc_entropy=`，不继承宿主环境），从解释器入口启动。
    `--load-only` 打印 `cider[dyld-preflight]` 预检摘要（主映像/dyld 头与入口、首条
    RIP 归属、缓存 UUID/就绪、映射段数与栈检查）；执行退出后向 stderr 输出
    `cider[dyld-trace]` 脱敏诊断环形缓冲（映像/相对 PC/类别/调用号/结果/CF/动作），
    handler 内仅固定数组写入 + 无锁原子计数（零分配零锁）。
- 启动时始终先向 **stderr** 输出 `ports/runner/banner.h` 的官方 3 行欢迎语
  （`ALL Drivers OK!` / `Hooray!` / `Welcome to Cider Framework Environment alpha 0.2.<CIDER_GIT_HASH> !`），
  **绝不污染客户 `stdout`**；成功运行时的 `stderr` 仅包含这 3 行，`stdout` 完全由客户 `write` 产生。
- `--load-only` 仅执行加载并校验（成功时 `stderr` 为 3 行欢迎语、`stdout` 为空、退出码 0）。
- 退出码：`0` 正常、镜像/加载错误 `1`、用法/`--root` 错误 `2`、执行/陷阱拒绝/清理失败 `4`；
  正常执行时返回客体 `SYS_exit` 退出码（或正常 `ret` 时的 `rax & 0xff`）。

## Phase 1A 静态模式（无 `--root`，保持零回归）

1. **A5**：解析静态 Mach-O、校验并构建 `ImagePlan` 与 Darwin 初始栈。
2. **A4**：`GuestMemory::reserve_batch` + `MAP_FIXED_NOREPLACE` 原子预留全部可加载段、
   栈 guard（`PROT_NONE`）、栈（RW）与客体 TSD 页（RW，`0x600000000`/24 GiB），
   `copy_out` 后应用最终权限并复核入口 `rip` 所在页可执行。失败自动回滚。
   - Darwin `__PAGEZERO` 因 Linux `mmap_min_addr` 保持未映射。
3. **A6 + A2**：`bind_guest_tsd` 绑定 `%gs`，`prepare_thread` 安装每线程 selector、
   64 KiB 备用信号栈与 `SIGSYS` handler/restorer。
4. **A1**：`enter_guest(..., EntryMode::process_start)` 严格以 `rsp == initial_rsp` 进入客体。
5. **A3 + `ports/bridge/minimal/`**：SUD 捕获 `syscall` → A3 `decode` → 最小桥接
   （`write`/`exit`/匿名 `mmap`，其余 BSD `ENOSYS`，Mach/machdep 显式拒绝）→ A3 `encode`；
   `TrapAction::Exit` 经 A1 返回桩干净返回宿主。
6. 清理：`set_selector(allow)` → A6 恢复 `%gs` → A2 `teardown_thread` → 释放 `GuestMemory`。

## Phase 1B `--root` 模式（B2 + B3 + B4 + B5）

1. **B2 装载**：先尝试 `build_dynamic_load_plan`（内含 `select_x86_64_slice` FAT/FAT_64
   切片优选与 `LC_SEGMENT_64`/`LC_MAIN`/`LC_LOAD_DYLINKER`/`LC_LOAD_DYLIB` 解析，生成
   Darwin 初始栈与 `executable_path=` apple 条目）；非动态镜像回退到 B2 切片选择 +
   A5 静态计划（支持 thin 与 FAT 中的静态 x86_64 切片）。`CpuProfile` 由 B3
   `MachineInfo` 同源构造。
2. **A4 映射**：与静态模式共享同一映射路径（按选中切片基址拷贝文件段、栈、保护与入口复核）。
   B2/B4 测试的独立 `CMakeLists.txt` 会无条件重定义 `cider_ports_api`，因此由
   `tests/ports/CMakeLists.txt` 直接挂载其测试源码。
3. **B3 Commpage + sysctl**：执行前 `install_commpage()` 以 `MAP_FIXED_NOREPLACE`
   映射 `0x7FFFFFE00000` 4 KiB 只读 Commpage（signature `"commpage 64-bit"`、version 14、
   页大小 4 KiB、CPUID 能力位、CPU/内存/时钟数据）；`SysctlCallbacks::lookup` 优先从 B3
   `machine::sysctl` 同源应答（未知键回退桥接内置表）。
4. **B4 线程生命周期**：`ThreadLifecycle::prepare` 分配独立 4 KiB TSD 页、A6 绑定 `%gs`、
   A2 注册每线程 SUD selector/备用栈与 handler；退出后按 SUD → `%gs` unbind → TSD unmap
   顺序 `teardown`。
5. **B5 `DarwinBridge`**：`BridgeConfig.host_root` 指向规范化 `--root`，接入
   `PosixHostCallbacks` 文件/进程、B3 时钟（`mach_timebase_info` 125/3）与 machdep
   `0x3000003` 的 TSD 回调（A6 `write_gs_base` 更新真实 `%gs` base，客体 `%gs:0`
   可读回）。桥接覆盖已核验 BSD 调用（`exit/read/write/open/openat/close/pread/writev/
   lseek/fcntl/ioctl/mmap/munmap/mprotect/sysctl/getpid/getuid/geteuid/getppid/getgid/
   getegid/issetugid/stat64/fstat64/lstat64/csops/bsdthread_register`）、Mach 端口与
   `mach_timebase_info`/时间桩、machdep `0x3000003`。
6. **A3 + A1**：同一 SUD 解码/编码回调通过 `dispatch_darwin_bridge` 分发；保持
   `stderr` 官方欢迎语与客体 `stdout` 严格分离。

## 接口边界

- 只依赖 `ports/api/{exec,trap,vm,image,cpu}.h`、A4 的 `host/linux/vm/layout.h`、A5 模块声明
  （`ports/runner/image_api.h`）、B2 `arch/x86_64/image/{fat,dyld_load}.h`、B3
  `arch/x86_64/machine/{commpage,sysctl}.h`、B4 `arch/x86_64/threads/thread_lifecycle.h`、
  B5 `bridge/darwin/*` 以及 A1/A2/A3 的头文件。
- 不修改上游 `kernel/` 或 `CMakeLists.txt`；不包含宿主信号帧或 ARM 寄存器定义。
