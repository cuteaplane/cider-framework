# 在 x86_64 Linux 上运行 ARM64e 程序

如果你想在 x86_64 Linux 上跑 ARM64 版的 macOS 程序，就得用到 UnRosetta2 了。编译时选一个执行后端，运行时给 `cider` 加上 `--arch arm64e`。

下面的命令都在仓库根目录下执行。手头没有 Apple 固件也没关系，前半篇只需要你自己编译出来的程序。

## 选择后端

想先跑个 Hello World，可以从 Unicorn 开始。想试试 JIT，就直接看 [Dynarmic](#dynarmic-jit)。除了[首页列出的依赖](../README.md#环境要求)，两边都得装 OpenSSL 的 libcrypto 开发包。

两个后端都要用的话建议各用一个构建目录，不然要来回改 CMake 缓存。

### Unicorn 2

启用 UnRosetta2 后默认用的 Unicorn。系统里已经装了支持 ARM64 的 Unicorn 2 开发包的话，跳过第一条 pip 命令，配置时也去掉 `CMAKE_PREFIX_PATH`。

```bash
python3 -m pip install --target build/unrosetta2-deps --only-binary=:all: --no-deps unicorn==2.1.4
out=build/arm64-unicorn
cmake -S ports -B "$out" -G Ninja -DCMAKE_CXX_COMPILER=clang++ \
    -DCIDER_BUILD_UNROSETTA2=ON -DCIDER_UNROSETTA2_BACKEND=unicorn \
    -DCMAKE_PREFIX_PATH="$PWD/build/unrosetta2-deps/unicorn"
```

### Dynarmic JIT

[Dynarmic](https://github.com/x86sim/dynarmic) 会把 ARM64 指令即时编译成 x86_64 代码，需要准备 C 编译器和 Boost 开发头文件。第一次配置时 CMake 会下载指定的版本和子模块。

如果你已经有了对应版本的源码，加上 `-DFETCHCONTENT_SOURCE_DIR_DYNARMIC=/绝对路径/dynarmic` 就能离线构建。

```bash
out=build/arm64-jit
cmake -S ports -B "$out" -G Ninja -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_BUILD_TYPE=Release -DCIDER_BUILD_UNROSETTA2=ON \
    -DCIDER_UNROSETTA2_BACKEND=dynarmic
```

看到 [NativeBridge](../ports/arch/arm64/native_bridge/README.md) 这个选项了？它有几处特定的复制和填充循环加速，默认关闭，还在完善。

## 不依赖 Apple 固件的验证

接着用刚才的终端，下面还要用到你设的 `out`。注意 `cider_session_test`，检查架构入口的 `cider_guest_arch_entry` 会调用它。

```bash
cmake --build "$out" --target cider unrosetta2 cider_session_test
ctest --test-dir "$out" --output-on-failure \
    -R '^(cider_guest_arch_entry|unrosetta2_(static_guest|dynamic_guest))$'
```

这三项测试会检查架构和会话选择、静态 Mach-O，以及用自制 dyld 和共享缓存跑动态程序的流程。

先建一个权限为 0700 的私有会话，把程序放到里面的 `root/` 下。注意最后一行，客体眼里的程序路径就是 `/hello.macho`。

```bash
session=$(mktemp -d /tmp/cider-hello-XXXXXXXX)
mkdir -m 700 "$session/root"
python3 -B tests/ports/UnRosetta2/guest.py --out "$session/root/hello.macho"
"$out/upstream/cider" --arch arm64e --session-dir "$session" -- /hello.macho
```

看到 `Hello, UnRosetta2!` 并且退出码为 0，就跑通了。你也可以把最后一行的 `"$out/upstream/cider" --arch arm64e` 换成 `"$out/unrosetta2/unrosetta2"`。两者用的是同一套会话规则，直接把宿主机上的文件路径塞给它们都不行。

## 运行 macOS 命令

从这一步开始，需要你自己准备 ARM64e macOS 根目录。请保留原来的目录结构，确认 `/usr/lib/dyld`、`dyld_shared_cache_arm64e` 和子缓存都在。缺了哪个子缓存，别从另一个系统版本里随便拿一份。。。

```bash
"$out/upstream/cider" --arch arm64e --root /path/to/arm64e-root \
    --dyld -- /usr/bin/uname -m
```

已经有私有会话的话，改用 `--session-dir` 指向会话目录就行。想知道启动时会核对哪些文件、怎么在启动器 JSON 里指定会话，可以看看[运行器说明](../ports/runner/README.md#arm64e-实验入口)。

跑通 ARM64e 程序并不能证明指针认证也正常工作。两个后端都还没通过这方面的验证。如果你的程序依赖真正的指针认证，请加上 `--require-pointer-authentication`。目前运行器会在执行客体程序前退出，返回 2。

## 桌面实验

桌面我们已经跑起来了！不过要拿来日用的话，确实是卡到爆，我们还在优化。图形启动器暂时只能跑 ARM64e 命令行程序，想看桌面请用下面的脚本。

跑 [macOS 27 ARM64e 启动脚本](../scripts/run-macos27-arm64e-desktop.sh)前，请准备好完整的系统根目录和 bubblewrap，确认宿主支持用户命名空间和 overlayfs。下面用 GPU Direct 显示桌面，还需要 Wayland、Vulkan、Linux gpu-host 和配套的 ARM64e 图形资源包。

还是用刚才编译运行器的终端，记得把两处 `/path/to/` 换成你自己的路径。

```bash
CIDER_ARM64E_BUNDLE=/path/to/reims-graphics.bundle \
    ./scripts/run-macos27-arm64e-desktop.sh --root /path/to/arm64e-root \
    --cider "$PWD/$out/upstream/cider" --gpu-direct --timeout 0
```

为什么特地写个 `--timeout 0`？脚本默认跑 90 秒就会退出，试桌面的时候大概没人希望它这么准时。只想调试 launchd 的话，可以把 `--gpu-direct --timeout 0` 换成 `--no-gpu --timeout 90`，这时不会显示桌面。

脚本默认隔离网络，系统根目录保持只读，改动写到状态目录里的覆盖层。启动日志在状态目录的 `logs/boot.log` 里。想跟踪系统调用，可以加上 `--trace`。

### 对照桌面流畅度

普通启动会沿用宿主的电源模式。在使用 `power-profiles-daemon` 的 Linux 机器上，可以接通外部电源，运行 `powerprofilesctl get` 记下当前模式。若机器支持 `performance`，可以在同一条启动命令前加上 [with-desktop-performance.sh](../scripts/with-desktop-performance.sh) 做一次对照。

```bash
CIDER_ARM64E_BUNDLE=/path/to/reims-graphics.bundle \
    ./scripts/with-desktop-performance.sh \
    ./scripts/run-macos27-arm64e-desktop.sh --root /path/to/arm64e-root \
    --cider "$PWD/$out/upstream/cider" --gpu-direct --timeout 0
```

这个可选脚本通过 `powerprofilesctl launch` 临时请求**整机**性能模式，可能增加耗电、发热和风扇噪声。其他应用已持有电源模式时，脚本不会发起新请求。若已经处于性能模式，脚本直接运行原命令。部分机器释放请求后会回到均衡模式。如果启动前是节能模式，退出时仍在使用性能模式，释放后回到均衡且没有其他请求，脚本会恢复节能。强制终止后请用 `powerprofilesctl get` 核对。

做隔离测试时，如果宿主支持 systemd 用户作用域和 cgroup v2 内存控制，可以在上面
两行脚本之间插入一行，限制整组测试进程。下面以 16 GiB 为例，实际值应给宿主和其他
应用留出足够空间。普通启动不会自动设置这些限制。

```bash
    systemd-run --user --scope -p MemoryMax=16G -p MemorySwapMax=0 -p OOMPolicy=kill \
```

达到上限可能导致整组退出，只用于可丢弃的测试会话。检查该作用域的
`memory.events` 和 `memory.pressure`，将发生持续回收或内存不足的轮次单独记录。
反复运行 [NativeBridge 探针](../ports/arch/arm64/native_bridge/README.md) 时，
可加 `--reports-only` 仅保留 JSON 报告，减少内存盘上的历史写层。

测流畅度时，请记录宿主电源模式、分辨率、刷新率、执行后端、具体操作和日志。比较 Intel 和 ARM64e 时应保持这些条件一致。首次开窗和重复开窗分开计时。拖动时按住鼠标沿同一路径移动，记录窗口边缘实际移动的次数和最长停顿。宿主显示的帧率可能包含窗口位置没有改变的画面。

更多测试与已知失败见[排查指南](../KNOWN-ISSUES.md#arm64e-回归测试)。

### 桌面会话的文件快照

ARM64e 桌面在启动 launchd 前建立一个 256 MiB 的稀疏 memfd。不同进程重复映射
同一个文件区间时，运行器才会为 2–128 MiB 的只读快照保留空间。每次仍从调用者
获准读取的文件描述符取得数据，核对整个区间和末页补零，内容相同才共用物理页。
每份映射都使用私有写时复制。源文件改写、截断、池满或发布未完成时仍可用自己的快照。
池中已发布的区间只在会话结束时回收。命令行程序不创建该池。

比较前后内存时，分别统计所有执行进程的 PSS、Private Dirty 和整个 cgroup 的
`anon`、`shmem`、`file`。`file` 已包含 `shmem`。RSS 会重复计算共享页。
可用 `UNROSETTA2_TRACE_SPAWN=1` 输出的 `host_pid` 与 `/proc/<pid>/status` 中
`NSpid` 的最后一项对应。日志里的 `pid` 是客体进程号。

### 采集 ARM64 执行线程的 CPU 样本

在 Linux x86_64 上按前面的 Dynarmic 配置另建一个 Release 构建目录，加上 `-DCIDER_UNROSETTA2_PROFILE=ON`。默认构建完全排除采样器和对应的 JIT 补丁。诊断构建还需要用环境变量指定要测的可执行文件名，区分大小写。先运行一次只采样的测试。

```bash
umask 077
state=$(mktemp -d /tmp/cider-profile-XXXXXXXX)
UNROSETTA2_PROFILE=Finder,WindowServer,Dock,ControlCenter \
  scripts/run-macos27-arm64e-desktop.sh --root "$root" --state "$state" \
    --cider "$out/upstream/cider" --gpu "$gpu_host" --gpu-direct --timeout 300
python3 scripts/unrosetta2-profile.py "$state/logs/boot.log" --dsc "$dsc" --top 10
```

`$root` 指向只读系统根，`$gpu_host` 和 `$out` 分别指向本机 GPU host 和诊断构建目录，`$dsc` 是同一固件的主缓存文件或所在目录。也可以用命令行程序的文件名采样，直接将运行器的标准错误重定向到私有日志。日志可能包含地址、进程名和其他调试信息，请留在本机。

采样器用执行线程的 CPU 时钟，每 1 ms 尝试采样一次。只在实际调度的线程上安装定时器。若 `SIGRTMIN+8` 已占用或被阻塞，就报告错误并放弃本次采样。用 `--start-us` 和 `--end-us` 按宿主单调时钟微秒截取左闭右开时间窗。用 `--name Finder`、`--pid` 或 `--thread` 筛选进程和客体线程。PID 来自运行器所在的 Linux 命名空间，线程号是客体 Mach 端口，0 代表未归属。

| 分类 | 范围 |
| --- | --- |
| `jit` | 落在已发射的热代码区间，记录块入口 PC 和宿主偏移 |
| `compile` | 编译缺失块，包括发射和诊断登记 |
| `bridge` | 原生循环请求、验证和状态交接，包括拒绝的请求 |
| `engine` | 其余引擎时间，包括分派、回调和冷代码 |
| `outside` | 执行线程在引擎外的 CPU 时间 |

`dropped` 包含定时器溢出和缓冲区丢样。线程睡眠、其他宿主线程和 GPU 执行不在采样范围内。脚本按零偏移 DSC 的可执行区、镜像和函数起点做近似归属。候选函数样本可以用来安排优化优先级，无法直接推算可节省的时间。

需要逐块数据时，再加 `UNROSETTA2_PROFILE_BLOCKS=1` 重跑。该模式会写入大量日志，单独评估其开销。报告按客体 PC 和 FPCR 统计跨进程重复编译。编译耗时是墙钟时间，不与 CPU 样本相加。不同进程内的相同 PC 仍需校验代码页和重定位。带有缓存身份的记录若与所给 DSC 的 UUID 不符，脚本会拒绝分析。

```bash
python3 scripts/unrosetta2-profile.py "$state/logs/boot.log" --guest-pc "$pc" --at-us "$time_us"
python3 scripts/unrosetta2-profile.py "$state/logs/boot.log" --pid "$pid" --host-pc "$ip" --at-us "$time_us"
```

查询地址使用十六进制，`--at-us` 包含该时刻。地址表反映发射历史，整次清空缓存或成功换入新映像时重置。单独失效的块在重新使用空间之前仍可查到。子进程可以采到继承的块，报告不推断父进程的地址映射。

在单独的诊断会话中设置 `UNROSETTA2_PROFILE_COUNTS=1`，沿用
`UNROSETTA2_PROFILE` 的进程筛选。用
`python3 scripts/unrosetta2-counts.py "$state/logs/boot.log" --top 8`
查看块入口、已记录的后继、普通页表慢路径和私有 BR/BLR 探测。计数会改变发射的代码。
分支统计排除 RET，成组访存、原子操作和原生替换也不计入该页表统计。
请另开关闭计数的会话测量交互延迟。

### 比较多个拖动区间

用同一轮运行的两个日志做时间线分析。启动时设置 `UNROSETTA2_TRACE_TIMELINE=1`，
同时给 `gpu-host` 加上 `--trace-frames`。桌面脚本的 `--gpu` 可指向一个执行
`exec /绝对路径/gpu-host --trace-frames "$@"` 的本地 shell 脚本。
记录宿主 `CLOCK_MONOTONIC` 秒数，每个文件包含一行 `down 1000.125` 和一行
`up 1004.125` 这样的实际按下、松开时间。

```bash
python3 scripts/unrosetta2-frame-report.py "$state/logs/gpu-host.log" \
  --boot-log "$state/logs/boot.log" --drag "$state/move1.txt" --drag "$state/move2.txt"
```

多个区间必须互不重叠。请求按结束时刻归入左闭右开区间，输入按进入时刻归入，
晚到的回复仍与原请求配对。频率分母为所有拖动时长之和，间隔统计排除拖动之间的停顿。
`--timeline` 额外输出逐条 JSON，多个区间的 `drag_index` 从零开始，按时间排序。
带上 `--boot-log` 和 `--adjacent` 可[比较相邻请求的等待](../tests/ports/UnRosetta2/frame_report.md)。
同一宿主进程、同一执行线程的连续 SwapEnd 还会给出上次返回到本次进入之间的线程 CPU 时间。
启用 `CIDER_UNROSETTA2_PROFILE` 构建后，时间线同时统计这个区间内引擎运行、编译和引擎外耗时，
无需开启信号采样。编译已包含在引擎时间内，线程 CPU 和墙钟的采样边界有微小偏差。
缺少计数、进程切换或计数回退时应检查各组有效样本数。引擎外耗时也包含系统调用和调度。
宿主确认间隔满 100 个时，`host_completion_1pct_low_hz` 取最慢 1% 间隔（个数向上取整）
的平均时长的倒数。确认速率不能代替窗口可见位置更新速率。
报告按 IOSurface ID 是否改变分组。表面编号相同仍可能有新的写入，编号变化也不能证明发生了绘制。
`rpc_with_peer` 只表示提交前观察到了其他可运行客体线程。要确认能否安全重叠执行，
还需检查锁、事件和表面生命周期。HID 入队和宿主确认都无法单独说明窗口实际移动时间。

在 Linux 直显窗口中，可在启动命令前设置 `CIDER_GPU_DRAG_HZ=30`，限制按住左键时的位置发送频率。
默认不限制。需要完整笔迹时请保留默认值。该选项只影响直显窗口的输入发送端。

在 Core Ultra 9 285H、接电性能模式、1440×900 直显、ARM64e 26B131 上，
测试进程通过同一套 `DisplayOut` 输入回调向专用面板发送事件，在发送端交替设置 20 和 30 Hz。
每段用 4 秒上下移动 Finder 窗口 360 个物理像素，约每 26 ms 采集一次标题栏位置。
下表取各段中位数。位置滞后按第 1–4 秒的位移差和已知速度估算。采样会漏掉两次采集之间的变化。

| 输入轨迹 | 有效配对 | 可见位置更新次数/秒，20 → 30 Hz 上限 | 位置滞后中位数，ms | 位置滞后 P90，ms |
|---|---:|---:|---:|---:|
| 30 Hz | 8 | 18.38 → 24.00 | 116.67 → 107.50 | 148.33 → 133.33 |
| 120 Hz | 4 | 19.50 → 24.12 | 105.00 → 102.22 | 132.78 → 128.89 |

标准轨迹跨两次登录，首场中断的半组已剔除并在第二场补齐。两个方向的次数相同。
12 对中 30 Hz 上限的可见更新次数均较高。另有两对高频输入比较了 30 和 60 Hz，
未观察到一致的延迟改善。没有与不限制输入的配置做对照。

### Finder 与 Intel 参考桌面

同一台机器使用相同的 GPU 宿主、设备库、分辨率、电源设置和 30 Hz 输入轨迹。
下表取 30 Hz 发送上限。每组上下拖动次数相同，ARM64e 共 8 段，Intel 共 4 段。
重开测试在 Finder 中关窗后按 Cmd+Shift+A 打开“应用程序”，各做 5 次。
从首次按键到窗口内固定区域亮度明显改变，取相邻两次采样时间各自的中位数。
这个区间包括按键注入时间，不能说明所有图标都已绘制。

| 客体与 Cider 执行器 | 可见位置更新次数/秒 | 位置滞后 P50 / P90，ms | 重开窗口，秒 |
|---|---:|---:|---:|
| ARM64e 26B131，`2e05dbe7` | 24.00 | 107.50 / 133.33 | 1.746–1.826 |
| Intel 24H241，`f13c52ae` | 27.50 | 60.56 / 81.66 | 0.567–0.641 |

ARM64e 的可见位置更新次数约为 Intel 的 87%，按重开区间中点估算，开窗速度约为 34%。
两次使用 `2e05dbe7` 启动 Intel 客体都在 `apfs_boot_util` 挂载 Preboot 时退出，
因此 Intel 采用先前可启动的执行器。ARM64e 拖动卷窗口，Intel 拖动“应用程序”窗口。
两套固件的界面内容和后台进程也有差异。这组数据只供桌面体验参考，无法分离转译开销。

### 26B131 桌面空闲负载与窗口采样

以下为 Core Ultra 9 285H、Linux、节能模式的一轮独立测量。使用 Clang 21 Release、
1440×900、60 Hz 直出和 30 Hz 面板输入。每次新建可写层，保留宿主文件缓存。
启用帧记录与进程跟踪。每个版本各运行一次，启动后约第 71 秒提交登录，
依次打开卷、拖动、重开“应用程序”窗口并测试菜单。第 265–335 秒停止输入，
读取同一批执行进程的 smaps 和整个 cgroup 的 cpu.stat。组内禁用交换，
内存上限 21 GiB。CPU 核数为 CPU 用时增量除以墙钟时间。

| ARM64e 执行器 | 进程数 | 第 265 秒 PSS，MiB | Private Dirty，MiB | 空闲 CPU 核数 |
|---|---:|---:|---:|---:|
| `85390c3f` | 169 | 16,767 | 15,493 | 5.01 |
| 共享文件快照，另带临时系统调用计数 | 169 | 13,468 | 12,023 | 5.06 |
| `beeb954f`，再修正 Unix 流可读性，移除临时计数 | 169 | 13,464 | 12,021 | 4.16 |

修正前，未连接的 Unix 流只有 POLLHUP，客体 select 却不断报告可读，随后
accept 返回 EINVAL。同一空闲时段，ssh-agent 的 CPU 占用由单核的 99.6%
降至 1.6%。已连接流的对端关闭仍会触发可读事件。窗口服务器仍占用约 77%
的单核 CPU。进程 PSS 包含 JIT 代码，三组的代码缓存各约 5.1 GiB。

拖动为上下各两次，每次 4 秒、采集画面高 1800 像素、行程 360 像素。
用 [帧报告的位移采样](../tests/ports/UnRosetta2/frame_report.md#核对实际窗口位移)
核对窗口上沿。以下为各段窗口指标的中位数，帧间隔只计各段内部的宿主完成记录。

| 执行器 | 采样间隔，ms | 位置变化/秒 | 位置滞后 P50 / P90，ms | 宿主完成/秒，平均 / 1% Low | 完成间隔 P50 / P95 / P99，ms |
|---|---:|---:|---:|---:|---:|
| ARM64e `beeb954f` | 55.3 | 9.63 | 312 / 399 | 23.50 / 9.61 | 37.4 / 72.6 / 85.1 |
| Intel `f13c52ae` | 54.2 | 17.63 | 104 / 134 | 33.12 / 12.13 | 30.5 / 48.8 / 55.1 |

ARM 拖动卷窗口，Intel 拖动“应用程序”窗口。每次相邻采样只能计一次位移，
因此高速时更容易漏帧。三次重开“应用程序”的区间中位数分别为 3.43–3.60 秒
和 1.20–1.33 秒。ARM 的 372 对相邻提交间隔累计 14.89 秒，其中执行器占
12.56 秒，编译占 83 毫秒。该数据不包含首次开窗的编译。480 次 HID 事件
全部入队，234 次入队前队列已有数据，入队时间中位数为 12 微秒。从提交到
宿主观察到 IDCP 回复的中位数为 1.37 毫秒。IDCP 允许复用源缓冲区，
无法确认 GPU 已经完成绘制。面板输入缺少源时间戳，不能从这些日志反推
每条输入被 WindowServer 或应用消费的时刻。

Intel 使用 24H241 只读 APFS 和旧执行器，曾长时间等待登录，remotemanagementd
重复退出。拖动后测试组触及 19 GiB 内存高水位，测试结束前独立的 2 GiB
共享目录耗尽，出现 SIGBUS。这组结果只作故障环境下的参考，不能据此验收
日用稳定性，也不能与前一节不同采样条件的数字直接比较。

另按 `beeb954f`、候选、`beeb954f` 的顺序对照等待策略。候选只对有通知机制的
等待，在连续超时后将兜底轮询从 2 ms 逐级延至 8 ms。第三轮的 cgroup
记录在第 301 秒中断，取三轮共有的第 265–301 秒，CPU 分别为 4.15、3.10、
4.18 核。拖动卷窗口的位置滞后中位数分别为 312、392、357 ms，位置变化
分别为每秒 9.63、8.50、9.25 次。第 301 秒 cgroup 的 file 计数分别为
1480、5266、1016 MiB，缓存状态也有差异。尚不能把全部差值归因于轮询。
候选的交互结果差于两次对照，未采用。

### 空闲执行器的私有缓存

Linux x86-64 上的 ARM64e 桌面进程在映像启动后 60 秒内进入全线程停放，
并连续保持 60 秒，才会检查私有 JIT。在启动期重新运行会打断空闲计时，
过了启动期仍在处理请求的进程保留代码。成功替换映像后重新计时，
避免沿用父进程或 xpcproxy 的启动时间。每个映像只尝试一次。
只处理有 8–64 MiB 完整代码页的私有分离页表
执行器，保留小缓存和重编译代价高的大工作集。共享翻译、解释器、Fastmem、
溢出区和执行中或嵌套的 JIT 不参与回收。

此时客体线程都已保存现场。使用原有整库失效路径同步清空返回预测、分派、
分支链接与待处理区间，然后释放索引容量，对代码区内的完整宿主页执行
`MADV_DONTNEED`。保留序言、与序言共用的页、CPU、独占监视器和页表。
下一次运行按需翻译。`UNROSETTA2_TRACE_TIMELINE` 下的 `idle-cache` 字节数
只包含成功提交回收的代码区间，实际驻留量另读 smaps。

同上节节能模式，比较两次 `beeb954f` 和一次 `11a039ee`。当时只要求连续
停放 60 秒，没有限制开始停放的时间。
三轮均有 169 个执行进程。回收版本还包含私有分派失效时跳过无关槽的改动。

| 第 335 秒，MiB | 对照一 | 对照二 | 启用回收 |
|---|---:|---:|---:|
| PSS | 13,467 | 13,448 | 9,099 |
| Private Dirty | 12,024 | 12,018 | 7,675 |
| JIT 代码 PSS | 5,254 | 5,253 | 2,177 |

共 128 个进程报告回收 3,113 MiB 代码。测试组峰值 13,049 MiB，未使用交换，
未触及内存高水位。第 265–335 秒 CPU 仍占 4.22 核。第 338 秒起在已打开的
“应用程序”窗口重复四段拖动，对照二与回收版本的位置滞后中位数分别为
361 和 357 ms，采样位置变化均为每秒 8.88 次。回收版本第 368 秒 PSS 为
9,104 MiB，再次重开该窗口用时 3.52–3.68 秒。Dock 和 SystemUIServer
也有回收记录。此次拖动主要涉及 WindowServer 和 Finder，尚未覆盖所有
被回收服务的首次唤醒，也未验证长时间使用的内存曲线。

#### 回收后的首次应用启动

在相同的 `cdb82b69` GPU 进程上，只改变执行器的回收策略。每列为一次
独立启动。保持上节的显示和供电设置，打开卷窗口后做四段拖动，重开三次
“应用程序”并分别开关苹果和 Finder 菜单三次。停止输入一段时间后从 Dock 冷开计算器，
清除显示，再依次输入五位数字。时间区间来自最后一次未变化与第一次变化的
像素样本，重复项目列出两端各自的中位数。它们包含输入工具的开销。

| 指标 | 不回收 | 空闲即回收 | 仅启动期进入空闲 |
|---|---:|---:|---:|
| 第 318 秒 PSS / Private Dirty，MiB | 13,464 / 12,019 | 9,114 / 7,671 | 11,121 / 9,677 |
| 同时刻 JIT 代码 PSS，MiB | 5,251 | 2,175 | 3,586 |
| 第 265–318 秒 CPU 核数 | 4.18 | 4.21 | 4.18 |
| 卷窗口首次出现，秒 | 9.24–9.52 | 9.24–9.52 | 9.07–9.37 |
| 重开“应用程序”，秒 | 3.56–3.72 | 3.51–3.64 | 3.59–3.75 |
| 苹果菜单展开，秒 | 1.32–1.50 | 1.27–1.43 | 1.11–1.29 |
| Finder 菜单展开，秒 | 1.11–1.33 | 1.14–1.34 | 1.13–1.32 |
| 窗口位置滞后 P50 / P90，ms | 338 / 491 | 297 / 394 | 348 / 489 |
| 采到的位置变化/秒 | 9.63 | 10.13 | 8.88 |
| 宿主完成/秒，平均 / 1% Low | 22.50 / 8.40 | 23.56 / 9.18 | 22.87 / 10.38 |
| 完成间隔 P50 / P95 / P99，ms | 39.0 / 77.8 / 112.0 | 37.5 / 77.4 / 96.8 | 40.8 / 77.0 / 95.6 |
| 计算器首次出现，秒 | 20.04–20.29 | 24.67–24.89 | 20.15–20.38 |
| 计算器按键，秒 | 0.27–0.42 | 0.31–0.47 | 0.26–0.41 |

三次均有 169 个执行进程参与第 318 秒的统计。实际运行顺序是空闲即回收、
不回收、限制启动期。点击计算器的时刻分别在第 322、347、322 秒左右。
对照组的输入较晚，且最后一次切回 Finder 的截图超时。三组都显示了
`12,345`。表中每列只有一个会话，位置采样约 17–18 Hz。限制启动期后，拖动
时采到的位置变化次数下降，宿主完成间隔的尾部缩短，不能据此断言更流畅。
首次展开苹果菜单仍需 2.35–2.58 秒。每组均观察到 WallpaperAerialsExtension
收到 SIGABRT。

空闲即回收时 Dock 释放了 52.31 MiB 代码，到第 365 秒又驻留 22.48 MiB。
启动链中的多个服务也在重新编译。以点击后相邻帧日志夹住计算器 setexec
成功记录，按表格列顺序约为 1.19–1.23、2.76–2.80 和 1.84–1.87 秒。
这些是日志顺序估计，不能归因给单一进程。限制启动期后 Dock 保留了
52.42 MiB，但 CoreServicesUIAgent 等仍需重新翻译。共 61 个进程报告
回收 1,692 MiB 代码，测试组峰值 13,226 MiB，无交换或内存高水位事件。
第 283 秒在交互之外另做一次约 2.1 秒的详细 smaps 扫描，169 个进程的
代码 PSS 与第 318 秒相差不到 1 MiB。

最后一轮拖动记录了面板测试工具到 HID 的两组有序时间戳。每段有 123 个
输入回调，包含按下和释放，四段共 492 个，全部入队，246 个入队前队列
已有数据。按顺序配对，回调到入队 P50 / P95 为 4.80 / 12.62 ms，
其中输出就绪到 HID 入口的中位数约 80 µs。362 对相邻显示提交的间隔累计
15.15 秒，执行器占 12.77 秒，编译只占 70 ms。提交到 IDCP 回复的中位数
为 1.12 ms。缺少贯穿输入、应用和扫描输出的事件标识，不能把各段中位数
相加当作输入到显示的延迟。

### 与 WSM 的实现对照

参考 [WSM 8a1045a](https://github.com/teamCreating/wsm/tree/8a1045a)
和它使用的 Dynarmic `47c2f422`。下表给出在这轮测试中影响取舍的具体差异。

| 范围 | WSM 中的实现 | Cider 中的处理 |
|---|---|---|
| 跨进程翻译 | [会话块缓存](https://github.com/teamCreating/wsm/blob/8a1045a/crates/wsm-dynarmic-sys/cpp/block_cache.inc) 用原子槽发布未链接块，恢复时复核位置描述符、序言长度和源指令，重定位分支后重建链接 | 保留私有链接。当前 [共享 RX 页验证](../ports/arch/arm64/aot/README.md) 只覆盖受限的块。序言长度不能替代寄存器约定、回调、预算和访存配置的校验。本文的共享文件快照不含可执行翻译 |
| 热点与回收 | [blocks.rs](https://github.com/teamCreating/wsm/blob/8a1045a/src/session/blocks.rs) 区分按需与推测性请求，会话结束时记录已请求的描述符，闲置判断依赖共享缓存命中数 | 私有 JIT 的预译次数不代表真实命中。清空整个执行器会让下一次交互重新编译。先对匿名私有页落实释放提示，并复用跨进程重复的只读文件区间 |
| 等待与消息 | [mailbox.rs](https://github.com/teamCreating/wsm/blob/8a1045a/src/session/mailbox.rs) 在进程间使用共享信箱和短自旋 | 保留同一进程内的虚拟线程、Mach 端口序号及任务唤醒字。消息到达使挂起的接收者重新检查端口。修正无效就绪，避免用户态接受连接的空转 |
| 显示 | [菜单测量](https://github.com/teamCreating/wsm/blob/8a1045a/docs/phase5-menu-latency.md) 关注输入后画面改变 | 记录独立窗口的像素变化区间，另算 HID、SwapEnd 和宿主确认。不同宿主、固件和采样频率下的绝对时间不作排名 |
| 登录 | [boot.rs](https://github.com/teamCreating/wsm/blob/8a1045a/src/runtime/boot.rs) 对图形会话的部分任务提前调度，并给反复失败的任务设置退避 | Cider 从固件的 launchd 任务库启动。此次保留原有服务，记录重复退出。Intel 首次登录中系统与用户 lsd 均有密集读取，未证明提前启动能缩短这段时间 |

### 26B131 调用与消息分派联合测试

Core Ultra 9 285H，接电性能模式，Clang 21 Release，Foundation 固定在 CPU 2。
独立源树从 `ae9785a7` 构建，加入 `01dd9d51` 的调用实验，作为旧消息路径对照。
合并版更新到 `1f9be80b` 的 ARM 运行时代码，包含 `9650347d` 的消息分派。
三个配置均启用首桶、libc 和共享复制。未启用采样、预译清单和条件分支合并。
使用同一套 ARM64e 测试程序，三种配置按六种顺序各跑一遍。
每进程七轮去首轮，取各进程中位数的中位数。总时间包括进程启动和首轮。

| 首桶路径 | 宿主调用 | 对象访问，ms | 排序，ms | 枚举目录，ms | 文件属性，ms | 整个进程，s |
|---|---|---:|---:|---:|---:|---:|
| 旧 | 关 | 53.97 | 42.68 | 57.37 | 42.30 | 1.644 |
| 新 | 关 | 52.96 | 41.91 | 57.23 | 42.53 | 1.626 |
| 新 | 开 | 48.71 | 40.02 | 56.03 | 39.47 | 1.565 |

在新首桶路径下，六组中开启宿主调用的总时间均较短，逐组耗时比中位数 0.958。
旧首桶路径的[独立实验](../ports/arch/arm64/translation/README.md)未出现相同的综合收益。
合并版还包含诊断用的访存编译器改动，旧版与合并版的差值不能全部归因给首桶。

同一个合并版执行器进行两次独立桌面登录，先开后关 `CIDER_COUNTED_CALLS`。
均用 1440×900 直显、60 Hz 目标、30 Hz 输入、全新写层。各双击一次卷图标，
拖动卷窗口八段，按上文方法重开“应用程序”五次。每段的采样间隔中位数约
33 ms。首次开窗使用较慢的亮度采样，区间宽约 0.22 秒。

| 宿主调用 | 首次开窗，秒 | 重开窗口，秒 | 可见位置更新次数/秒 | 位置滞后 P50 / P90，ms |
|---|---:|---:|---:|---:|
| 开 | 5.400–5.623 | 1.710–1.792 | 23.50 | 112.22 / 141.67 |
| 关 | 5.128–5.360 | 1.744–1.836 | 23.37 | 113.61 / 142.22 |

两组都完成了测试，也都记录到 `WallpaperAerialsExtension` 收到 SIGABRT。
每种配置只登录一次，重开区间重叠，首次和重复开窗变化方向相反。
目前不能确认真实桌面获益，宿主调用保持默认关闭。

同一可执行文件启动 Intel 24H241 时，使用 `5e9c6b0e` 的新注册表已通过
Preboot，但 250 秒内没有面板连接。另用只记录队列元数据的独立诊断版复现。
WindowServer 在向 logd 发送消息 11600 时等待，队列已满（6/6）。
同次运行也记录到 logd 向 notifyd 发送时队列已满（32/32）。
后续诊断发现 APFS 首次查找返回的链接数为零，存活的目录在登记监视时就产生了
`NOTE_DELETE | NOTE_LINK`，notifyd 和 logd 反复处理通知。同一执行器仅更新
APFS 挂载程序后，26 秒内观察到面板连接。此时仍是黑屏，出现了内存压力。

Intel 的第二个问题出在 `CLOEXEC_DEFAULT`。子进程清理高位描述符时丢失了
封存的 dyld 数据段，每个进程都要重新处理缓存。在两个同配置的 15 秒启动样本中，
诊断程序只记录描述符状态与重载次数。修复前 12 次重载均未复用数据段，K5 纳入
映像描述符保护后 259 次重载每次都复用了全部 14 段。两次运行的启动进度不同，
次数不能换算为提速比。没有使用这些启动样本计算交互基准。

### P6  访存代码生成开销

Linux x86-64 的私有 Dynarmic 发射器把成对的跳转标签放在一次分配中。两个标签地址
独立，最后一个引用释放后才回收。普通读写、成对加载、标量及成组访存沿用各自原有
的启用条件。没有新增运行时开关。

使用 26B131 上 Finder 和 WindowServer 的六组历史记录，分别回放双击、拖窗与重开
窗口。对照 `302445b5`，共 31,796 个块次，生成的 15,817,925 字节包括冷路径在内
逐字节相同。两版各有两次取指超出记录片段，均报告缺失。预翻译期间普通 C++
`operator new` 调用从 2,135,659 降至 2,020,883，减少 5.37%，累计申请字节减少 0.57%。

另用带切换开关的实验程序交替计时，关闭分配统计，舍弃两组预热后各取 12 对。
每轮合计六组预翻译的线程 CPU 耗时。CPU 4 和 CPU 9 的配对耗时中位变化分别为
−1.66% 和 −2.19%。这些结果只涵盖离线翻译，未测出对常驻内存或交互帧率的影响。

### P6  私有 JIT 的回调与故障出口

在 Linux x86-64 分离读写页表路径上，地址寄存器不同的访存回调现在共用保存寄存器、
调用和恢复现场的代码。短入口保留 R14 页表指针和宿主栈对齐。开启访存故障检查时，
单次及成对访存回调返回后立即检查零标志。发生故障时，调用点提供 PC 低 32 位，
公共出口补齐高 7 位，写回故障 PC 并退出执行。Fastmem、寄存器配置不兼容和超出
39 位的故障 PC 沿用各自的原处理。没有新增运行时开关。

在 26B131 的四份进程编译记录中，各自按原顺序选取共享缓存可执行段内 FPCR 为零
的不同 PC。分别用独立的 JIT 离线预翻译，对照 `17595707` 的发射器。两版均取指
8,357,844 次，第二遍均未重新取指。下表取自 Linux `smaps` 的 `a64:codecache`
映射，包含从 952 KiB 缩小至 116 KiB 的初始化代码。

| 进程记录 | 预翻译块数 | 原 PSS（KiB） | 优化后 PSS（KiB） |
| --- | ---: | ---: | ---: |
| WindowServer | 276,298 | 81,432 | 73,756 |
| Dock | 184,890 | 52,612 | 47,568 |
| ControlCenter | 582,580 | 169,836 | 155,476 |
| Finder | 651,443 | 182,568 | 167,784 |
| 分次测量合计 | 1,695,211 | 486,448 | 444,584 |

四次回放的代码缓存合计减少 8.61%。另将首次 Finder 开窗和首次打开控制中心的
记录各交替回放六对，预翻译线程 CPU 耗时的配对中位变化分别为 −1.75% 和 −1.48%。
回放不执行 Guest 指令，无法给出桌面的同时驻留量或交互延迟。

实际运行 26B131 ARM64e Foundation 命令行负载，四对进程在第六轮后的 JIT 代码
缓存 PSS 中位数从 10,790 降至 9,144 KiB。另做六对独立计时，进程总耗时中位数
从 3.570 秒变为 3.567 秒，仅两对更快，尚未测到稳定的吞吐提升。

共用回调需要额外保存地址和恢复页表指针。在强制每次都调用简化回调的合成循环中，
单个 64 位普通加载和存储的配对耗时中位数分别增加 0.46 和 0.49 ns。六对进程各取
七轮中位数。常规页表命中时不经过这段代码。

### P8  降低首次翻译的编译开销

Linux x86-64 的 Dynarmic 构建将十个处理 IR 的源文件编入同一翻译单元，
让编译器能内联指令参数读写和操作码查询。其余文件仍单独编译。显式设置
`CMAKE_UNITY_BUILD` 时沿用调用者的设置。对照原版或需要逐文件编译命令时，
配置时加 `-DCMAKE_UNITY_BUILD=OFF`，用 `-U CMAKE_UNITY_BUILD` 恢复默认。
此改动不读写持久化缓存。

Core Ultra 9 285H，Clang 21 Release，节能模式，固定 CPU 4。按 26B131 历史记录
的首次出现顺序，在独立 JIT 中预翻译 DSC 可执行段内 FPCR 为零的不同 PC。
下表列出每组线程 CPU 时间的中位数，降幅取各对耗时变化率的中位数。

| 记录 | 块数 | 对数 | 分开编译，ms | 合并编译，ms | 降幅 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 首次打开 Finder 窗口 | 183,449 | 6 | 1,991 | 1,879 | 5.79% |
| 首次打开控制中心 | 125,961 | 6 | 1,501 | 1,408 | 6.16% |
| WindowServer 全程 | 276,298 | 2 | 3,016 | 2,823 | 6.38% |

三组各自的取指次数和代码缓存 PSS 均相同。另用相同宿主地址回放双击、拖动、
重开窗口的 Finder 和 WindowServer 样本，31,796 个块次生成的 14,408,901 字节
逐字节一致。两版各有两次取指超出回放片段。上述回放不执行客体代码。

另交替运行六组真实 Foundation 命令行负载，各组含两版 ARM64e 和 Intel 24H241。
ARM64e 启用 ObjC 首桶和 libc 循环，关闭带预算调用栈与类窗口。启动到首次枚举完
256 个文件的中位墙钟时间从 413.48 降至 393.86 ms。七轮任务合计从 3.588 降至
3.561 秒。去首轮后，对象访问和排序的配对耗时变化均不足 0.1%，新版吞吐分别
为 Intel 的 21.1% 和 25.3%。Intel 系统库通过只读 APFS 挂载，ARM64e 使用已提取
的系统目录。测试组含挂载服务，禁用交换，曾触及 1,450 MiB 上限并触发回收，
没有 OOM。两者固件与挂载开销不同，未据此估算桌面开窗或拖动速度。

### P10  缩小直接跳转的链接记录

在 Linux x86-64 的 Dynarmic 构建中，`-DCIDER_UNROSETTA2_LEAN_CACHE=ON`
启用紧凑的私有链接表。默认关闭。链接表记录跳到每个目标块的宿主指令位置，
供目标翻译完成、失效和重新链接时使用。目标键包含完整的客体位置描述符。

同一个 JIT 的常见记录从 12 字节缩到 8 字节，包括带类型的相对地址和完整的
32 位链表索引。紧凑范围从首个位置之前 64 MiB 开始，到之后 448 MiB 为止，
不含上界。首次越界时为整池补齐高位。首次使用非零回退位移时另存位移列。
两列可以按任意顺序分配，已有索引保持有效。清空后重新选择基址。

Clang 21 Release 下，用 `unrosetta2/unrosetta2_lean_cache --pss` 生成
131,072 个基本块。与同样启用紧凑表的 `84cbab59` 对比，首次执行和再次执行的
链接 PSS 都从 3,852 降至 3,400 KiB，生成代码仍为 6,580 KiB。该项统计依赖
Linux 匿名映射命名。

另用 26B131 ARM64e 的 Foundation 命令行负载，按旧、新、新、旧的顺序启动
四个独立进程。运行到第六轮后读取 `smaps`，两对的链接 PSS 都从 1,888 降至
1,672 KiB，代码缓存均为 9,344 KiB。匿名映射、堆和栈合计的 PSS 中位数从
35,860 降至 35,644 KiB。尚未验证这项改动对桌面开窗或拖动的影响。

用以下命令检查地址边界、代码失效和重连。若还启用了
相邻块链接或 AOT，命令也会运行对应的用例。

```sh
ctest --test-dir "$out" --output-on-failure \
  -R '^unrosetta2_(lean_cache|translation_adjacent(_vm)?|aot_shared)$'
```

### P10  缩小间接跳转缓存

在 Linux x86-64 的 Dynarmic 构建中，启动前设置 `CIDER_COMPACT_DISPATCH=1`
可将每个 JIT 的 FastDispatch 表从 262,144 项缩至 65,536 项。默认保持 4 MiB。
进程首次创建执行引擎时读取开关，之后不再改变大小，已生成代码中的索引掩码始终
与分配的表匹配。冲突时仍须匹配完整的位置描述符，否则回到常规分派。

同一个 Clang 21 Release 执行器运行 26B131 ARM64e Foundation 负载。四对进程
在第六轮后读取 `smaps`，另用六对进程交替计时。未启用块计数的结果如下。

| 指标（中位数） | 默认 | 缩小 |
| --- | ---: | ---: |
| 跳转表 PSS，KiB | 4,012 | 1,024 |
| 匿名映射、堆和栈 PSS，KiB | 38,642 | 35,648 |
| 对象访问，ms | 113.93 | 114.06 |
| 排序，ms | 91.37 | 91.36 |
| 进程总耗时，s | 3.574 | 3.557 |

另外两对进程开启计数，每次约 1.39 亿次私有 BR/BLR 探测，未命中从每百万次
约 14 次升至 69 次。该统计不含 RET。不同进程的目标分布可能差别很大，未验证
桌面净收益。运行 `ctest --test-dir "$out" -R 'unrosetta2_(branch_budget|compact_dispatch)$'`
可对照检查两种容量下的跳转冲突、预算、FPCR 和代码失效。

### 对照可选的执行优化

下面是 Linux x86_64 的 Dynarmic 实验选项，均默认关闭。配置时使用
`-DCIDER_UNROSETTA2_名称=ON`。建议每次只改变一个选项，保留一份原始构建。

| 名称 | 范围 |
| --- | --- |
| `GROUP_MEMORY`、`SCALAR_MEMORY` | 同基址成组访存与标量地址检查，可独立开关 |
| `LEAN_CACHE` | 压缩私有链接表，运行 `unrosetta2_lean_cache --pss` 测量合成负载 |
| [`NATIVE_BRIDGE`](../ports/arch/arm64/native_bridge/README.md) | 固件匹配的循环，运行时另选后端 |
| [`AOT`](../ports/arch/arm64/aot/README.md) | 校验热点列表后在当前进程预译。跨进程装载只在独立测试中验证，支持可选的 26B131 固件样本 |
| [`OBJC`](../ports/arch/arm64/objc/README.md) | 运行时设置 `CIDER_OBJC_FIRST_HIT=1` 才尝试首桶命中优化 |
| [`ADJACENT_LINKS`](../ports/arch/arm64/translation/README.md) | 私有代码布局相邻时，检查预算后顺序进入后继 |
| [`COUNTED_PATHS`](../ports/arch/arm64/translation/README.md) | 由 `CIDER_COUNTED_PATHS` 指定条件分支与顺序后继，保留中途停点 |
| [`COUNTED_CALLS`](../ports/arch/arm64/translation/README.md) | 配合 `CIDER_COUNTED_CALLS=1` 预测私有 JIT 的调用与返回 |
| [`FASTMEM_WINDOW`](../ports/arch/arm64/fastmem/README.md) | 独立的只读加载实验，可单独构建 `unrosetta2_fastmem_survey` 统计覆盖率 |

## 想动手调试，从哪里看起？

| 调试阶段 | 代码入口 | 建议先检查 |
| --- | --- | --- |
| 命令行与会话 | [arm64e.cpp](../ports/runner/arm64e.cpp) | 架构参数、会话锁、材料描述符 |
| 加载程序 | [image](../ports/arch/arm64/image/) · [vm](../ports/arch/arm64/vm/) | Mach-O 切片、dyld、子缓存和客体页权限 |
| 执行指令 | [exec](../ports/arch/arm64/exec/) | 后端选择、寄存器状态、映像替换 |
| 系统调用与消息 | [runtime.cpp](../ports/unrosetta2/runtime.cpp) · [dispatch](../ports/arch/arm64/dispatch/) | BSD 返回值、Mach 端口、MIG 消息编号 |
| 等待与唤醒 | [threads](../ports/arch/arm64/threads/) · [回归测试](../tests/ports/UnRosetta2/) | 线程停放、等待期限、唤醒后的接收权 |

调试单条命令时，可在命令前加 `UNROSETTA2_TRACE_SYSCALLS=1` 记录系统调用，或用 `UNROSETTA2_TRACE_WORKLOOP=1` 跟踪工作循环。日志可能包含客体路径，分享前请检查内容。

如需对比后端，可在配置时通过 `-DCIDER_UNROSETTA2_COMPARE_RUNNER=/绝对路径/另一后端的unrosetta2` 指向另一份已构建的兼容运行器。[平台探针](../tests/ports/UnRosetta2/platform.py)覆盖 x18、TPIDRRO_EL0 和 arm64e 返回行为。
