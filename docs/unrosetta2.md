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

测流畅度时，请记录宿主电源模式、分辨率、刷新率、执行后端、具体操作和日志。比较 Intel 和 ARM64e 时应保持这些条件一致。首次开窗和重复开窗分开计时。拖动时按住鼠标沿同一路径移动，记录窗口边缘实际移动的次数和最长停顿。宿主显示的帧率可能包含窗口位置没有改变的画面。

更多测试与已知失败见[排查指南](../KNOWN-ISSUES.md#arm64e-回归测试)。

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
