# Cider Framework · `ports/runner/`

来 `ports/runner/` 找编译好的 `cider`，结果没找到？名字确实有点误导人。这里放的是共用的命令行前端 `cider_runner_cli`，主程序由 [ports/upstream/](../upstream/boot/README.md) 把上游的 34 个 `kernel/*.cpp` 和 K1–K7 适配层一起编译、链接，最后生成 `build/.../upstream/cider`。

这里还留着我们早期写的运行器。想做对照测试，可以在配置时加上 `-DCIDER_BUILD_LEGACY_BRIDGE=ON`，编译出来的程序叫 `cider-legacy`。默认构建不会把这套旧桥接代码链接进 `cider`。

## ARM64e 实验入口

默认编译出来的 `cider` 只能跑 Intel 程序。想跑 ARM64e，记得打开 `-DCIDER_BUILD_UNROSETTA2=ON`，再用 `CIDER_UNROSETTA2_BACKEND` 选 `unicorn` 或 `dynarmic`。还没编译的话，先跟着 [UnRosetta2 指南](../../docs/unrosetta2.md) 跑一下 Hello World。

有 macOS 根目录就用第一条命令，已经准备好私有会话就用第二条。这里假设 `cider` 在你的 `PATH` 里，`/bin/program` 换成你要跑的客体程序。

```sh
cider --arch arm64e --root /path/to/arm64e-root --dyld -- /bin/program arg
cider --arch arm64e --session-dir /path/to/cider-session --dyld -- /bin/program arg
```

`--arch arm64e` 只负责选择执行后端对应的 ARM64e 入口和 ABI。程序能跑起来，并不能说明硬件指针认证、可信启动和授权机制都已经实现了。

如果你的程序依赖真正的指针认证，请加上 `--require-pointer-authentication`。用独立的 `unrosetta2` 时，把它放在第一个参数的位置。目前两个后端都无法保证这项能力，运行器会在执行客体程序前退出，返回 2。

### 跑自己写的静态程序

静态程序用不着 dyld，但还是得有个私有会话。目录名以 `cider-` 开头，权限设成 0700，里面的 `root/` 得是你自己拥有的真实目录。

比如你把程序放在了 `/tmp/cider-local-fixture/root/fixture.macho`，客体看到的路径就是 `/fixture.macho`。下面两条命令任选一条就行，两边走的是同一套 ARM64e 启动代码。

```sh
cider --arch arm64e --session-dir /tmp/cider-local-fixture -- /fixture.macho
unrosetta2 --session-dir /tmp/cider-local-fixture -- /fixture.macho
```

静态程序不能直接传宿主路径，也不能用 `--root` 或带有固件材料标记的会话。运行器会先检查会话锁、根目录、VFS 和 profile，检查没过就不会执行程序。

### 准备和复用会话

直接传 `--root` 时，运行器通过根目录文件描述符和受限 VFS 访问文件。传 `--session-dir` 时，它会用会话里准备好的 `root/`，也会和会话管理器共用同一把锁。ARM64e 会话不会写入 Intel 设备配置。

如果你已经有了会话，在 `ui/launcher.py` 使用的 CLI 配置中填上 `"arch": "arm64e"` 和 `"sessionDir": "/path/to/cider-session"` 即可。这样就不用再填 `rootDir` 了。

想从头建一个？把 `ARM64E_ROOT` 设为你自己的 macOS 根目录，确保 `fwprep` 在 `PATH` 里，下面的 `out` 指向你编译了 `cider` 和 `cider_session_test` 的目录。最后一条命令让会话管理器负责监督和记录日志，所以这里用 `realpath` 把运行器路径转成了绝对路径。

```sh
out=build/arm64-unicorn  # 指向已启用 UnRosetta2 的构建目录
SESSION=$("$out/session/cider_session_test" create --source "$ARM64E_ROOT")
fwprep prepare-session -arch arm64e -root "$ARM64E_ROOT" -session-dir "$SESSION"
"$out/session/cider_session_test" run --session "$SESSION" -- \
  "$(realpath "$out/upstream/cider")" --arch arm64e --session-dir "$SESSION" --dyld -- /bin/program
```

### 预检到底查了什么？

`fwprep prepare-session -arch arm64e` 会比较源根和会话里的系统 build、dyld CPU subtype 和主缓存 UUID。它会拒绝指向根目录外的符号链接，也不会替你拼接不同目录里的缓存或者补齐缺失的文件。

预检结果写在会话目录的 `guest.materials` 里。原始系统文件保持不变，也不会生成 Intel 桌面标记。注意，这一步只做 CLI 所需的检查。签名验证不在其中，完整映射和子缓存检查还得等装载器来做。

如果有 `guest.materials`，指定的架构必须和文件里的记录一致。实际装载时，运行器还会再核对映射的缓存 UUID、dyld subtype 和 `SystemVersion.plist` 的内容摘要。

手里还有没这个文件的老会话？Intel 会话照常启动。ARM64e 会话得显式指定架构才能按兼容模式运行，别把这当成预检已经通过了。

想试 ARM64e 桌面的话，请用[独立启动脚本](../../docs/unrosetta2.md#桌面实验)。桌面能跑起来，流畅度还得继续优化。图形启动器目前只支持 ARM64e 命令行程序。

## 旧版 cider-legacy 的 CLI 与输出

下面保留了 Phase 1A 和 1B 的实现细节，方便对照老代码。只用主运行器的话，读到这里就可以了。旧文档里的 `cider` 指现在的 `cider-legacy`。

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
