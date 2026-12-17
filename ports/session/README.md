# ports/session — Linux 会话管理器（Phase 2 任务 A）

本目录实现 Phase 2 桌面模式与虚拟机共用的 Linux 会话启动器：

- `path_safety.h`：纯头文件路径安全/设备套接字校验（`O_NOFOLLOW` 逐级 `openat`、`..` 拒绝、`sun_path` 长度与属主/类型检查）。`ports/upstream/boot/upstream_boot.cpp` 直接 `#include "session/path_safety.h"`，**不增加任何链接依赖**（`cider` 目标已包含 `${CIDER_PORTS_DIR}`）。
- `session.h` / `session.cpp`：静态库 `cider_session`。
  - `create_session`：在基目录（默认 `$XDG_RUNTIME_DIR/cider`，其次 `/run/user/<uid>/cider`，最后 `/tmp/cider-<uid>`）创建 `cider-<16位随机十六进制>` 私有目录，权限严格 `0700`，校验属主与 canonical 路径；子目录 `root`（客体可写根副本）、`.ikernel-shm`（`idroid::path::set_shm_parent(dir)` 的位置）、`logs`、`sockets`；另在 `$XDG_STATE_HOME/cider/disk`（或 `$HOME/.local/state/cider/disk`）创建同名独立磁盘工作目录并记录 `disk.path`；记录 `owner.pid`、可选 `label`。
  - 克隆源根：`clone_tree` 优先 `ioctl(FICLONE)` reflink；不支持时先检查目标文件系统剩余空间再普通字节拷贝（`-Wunused-result` 安全循环、保留权限与时间戳）；符号链接按原样复制、特殊文件跳过；**不创建任何硬链接**（复制出的普通文件 `st_nlink == 1` 且 inode 独立）。
  - `open_session` / `destroy_session`：重新校验 0700、属主、目录名 `cider-*`、无符号链接替换；销毁只删除本会话目录与 `disk.path` 指向的属主磁盘目录，递归删除绝不跟随符号链接。
  - `cleanup_owned_sessions`：仅清理基目录下以 `cider-` 开头、属于当前用户、通过校验且 `owner.pid` 对应进程已不存在的会话；不触碰其他条目与符号链接。
  - `write_session_file`：基于 `O_NOFOLLOW` 的会话内写入。拒绝绝对路径、`..`、目录/文件符号链接、覆盖符号链接（身份文件同理）。
  - `resolve_device_links`：TCP 恒为 `0`；`--panel-socket`/`--audio-socket` 必须位于本会话目录内、`sun_path` 长度上限（108 字节含 NUL）、父目录为真实目录（非符号链接）、已存在项必须是属于当前用户的套接字。
  - `run_session_child`：独立进程组拉起子进程，`stdout/stderr` 追加到 `<session>/logs/child.out|child.err`，设置 `CIDER_SESSION_*` 环境变量，支持超时（超时强杀返回 `124`），普通退出原样返回退出值，信号退出返回 `128+sig`。启动器本身不打印任何欢迎语。
- `session_main.cpp` + `session_test.cpp`：可执行文件 `cider_session_test`，既是 CLI 工具也是自测套件（`--self-test`，CTest 用例名 `session`）。

## `cider` 参数（ports/runner/cli.{h,cpp}）

| 参数 | 行为 |
|---|---|
| `--boot-mode cli` | 默认；保留 `--root DIR --dyld [--load-only] -- PROGRAM ARGS...`，首进程客体 PID 100（`first_guest_pid(BootMode::kCli)`） |
| `--boot-mode launchd` | 仅允许 `--dyld -- /sbin/launchd`；首进程客体 PID 1（`first_guest_pid(BootMode::kLaunchd)`），同一 PID 传入 `ipc::init` 与 `proc::init_first` |
| `--session-dir DIR` | 使用启动器已准备的会话目录（`0700`、属主校验）作为会话根，跳过固定路径二次硬链接镜像（`prepare_identity_view`），身份文件通过 `O_NOFOLLOW` 写入 `<session>/root/System/Library/Caches/idroid/identity`；`clear_shm_dir` 前校验 `<session>/.ikernel-shm` 位于会话内。提供 `--session-dir` 时 `--root` 可省略 |
| `--panel-socket PATH` / `--audio-socket PATH` | 必须配合 `--session-dir`，路径位于会话目录内、长度与类型校验（cli 与 boot 双重校验） |

`upstream_boot.cpp` 在启动时总是先执行 `hostlink::g_port = 0`，并清空 `g_panel_socket`/`g_audio_socket`；省略设备参数时 TCP 面板（27042）/音频（27043）与 Unix 套接字监听均保持关闭。

## 给 integrator-2 的 CMake 接入说明

仓库内 `ports/CMakeLists.txt` 与 `ports/upstream/CMakeLists.txt` 未由本任务修改。合入时只需在 `ports/CMakeLists.txt` 的 `CIDER_VERIFIED_COMPONENT_DIRS` 中把 `session` 放在 `runner` 之后（`session` 目标依赖 `cider_ports_api` 与 `cider_runner_cli`）：

```cmake
set(CIDER_VERIFIED_COMPONENT_DIRS
  host/linux/vm
  arch/x86_64/image
  arch/x86_64/cache
  arch/x86_64/machine
  arch/x86_64/tsd
  host/linux/sud
  arch/x86_64/threads
  arch/x86_64/trap
  arch/x86_64/entry
  runner
  session      # Phase 2 task A: session manager + cider_session_test
)
```

无需其他改动：

- `ports/upstream/CMakeLists.txt`（`cider` 目标）不需要改：`upstream_boot.cpp` 只使用头文件 `session/path_safety.h`，且 `cider` 的 include 路径已含 `${CIDER_PORTS_DIR}`。
- 若希望 `cider` 本身链接 `cider_session` 以复用 `default_base_dir()` 等，可在 `ports/upstream/CMakeLists.txt` 的 `target_link_libraries(cider PRIVATE ...)` 中追加 `cider_session`（当前并非必需）。
- `ports/session/CMakeLists.txt` 在 `CIDER_BUILD_TESTS=ON`（默认）时自动注册 `add_test(NAME session COMMAND cider_session_test --self-test)`，超时 120 秒；也支持独立配置：
  `cmake -S ports/session -B /tmp/cider-p2a-build && cmake --build /tmp/cider-p2a-build && ctest --test-dir /tmp/cider-p2a-build --output-on-failure`。

## `cider_session_test` CLI

```text
cider_session_test --self-test
cider_session_test create [--base DIR] [--source DIR] [--disk-base DIR] [--label L] [--report FILE]
cider_session_test inspect DIR
cider_session_test destroy DIR
cider_session_test cleanup [--base DIR]
cider_session_test hold --base DIR --source DIR [--disk-base DIR] [--report FILE] [--seconds N]
cider_session_test run --session DIR [--timeout MS] [--stdout NAME] [--stderr NAME] -- PROGRAM [ARGS...]
cider_session_test device-plan --session DIR [--panel-socket PATH] [--audio-socket PATH] [--hold-ms MS] [--report FILE]
```

## 独立测试（CTest 用例 `session`）

`cider_session_test --self-test` 覆盖：

1. `boot-mode-pid`：`cli`/`launchd` 解析、非法模式与非法入口（`/bin/sh`、缺 `--dyld`、无 `--session-dir` 的套接字参数）返回 2；PID 选择 100 / 1；usage 文本含新参数。
2. `banner-once`：子进程调用 `prepare_cli(--help)` 时 `stderr` 开头精确三行欢迎语且仅出现一次；会话启动器自身 `stderr` 与子进程日志均无欢迎语。
3. `exit-values`：退出值 0/7 原样返回；`SIGTERM` 返回 143 且 `signaled`；超时 250 ms 强杀返回 124；exec 失败返回 127。
4. `session-isolation`：同源并发 A/B 两会话；复制文件无硬链接（`nlink==1` 且 inode 不同）；A 中原地写、截断、重命名、删除以及文件/目录符号链接逃逸、`..`、绝对路径写入全部被拒；源目录与 B 摘要不变；符号链接会话路径被拒；销毁后源目录仍不变。
5. `concurrent-kill-cleanup`：两个独立持有者进程各自创建会话；`SIGKILL` A 后 `cleanup_owned_sessions` 仅回收 A（`removed==1`），B 仍可读取并可继续写入，源目录不变；再杀 B 后回收 B。
6. `device-links`：默认设备计划 `tcp_port=0` 且无套接字，子进程应用计划后 27042/27043 无 TCP 监听；会话内 `--panel-socket`/`--audio-socket` 通过且 TCP 仍为 0；会话外、超 `sun_path`、`..`、普通文件、符号链接、缺失父目录、会话目录本身均被拒。
7. `path-safety`：非 0700 基目录被拒；符号链接会话被拒；写路径逃逸被拒；`destroy_session` 与 `cleanup_owned_sessions` 不触碰非会话目录/符号链接；0755 会话目录被 `open_session` 拒绝；`XDG_RUNTIME_DIR`/`XDG_STATE_HOME` 默认目录推导正确。
