# Cider Framework · `ports/bridge/darwin/`

Phase 1B Darwin x86_64 BSD / Mach / Machdep 系统调用桥接与翻译层。

## 模块划分

| 文件 | 职责 |
| --- | --- |
| `darwin_abi.h/.cpp` | Darwin x86_64 syscall 编号（class 0x01 Mach / 0x02 BSD / 0x03 machdep）、完整 Darwin errno 枚举与 Linux↔Darwin 双向转换、open/mmap/fcntl/ioctl 标志翻译、`DarwinStat64`（144B INODE64 布局）、`dev_from_linux` 与 `darwin_stat64_from_host`。 |
| `guest_memory_view.h` | 对任意建模 `cider::api::GuestMemory` 的内存管理器做类型擦除适配，内核仅依赖 `api/vm.h` 契约，不绑定具体运行器。 |
| `host_services.h/.cpp` | 回调接口：进程凭据 `ProcessCallbacks`、文件操作 `FileCallbacks`、TSD 更新 `ThreadCallbacks`、Mach 端口 `MachCallbacks`、时钟 `ClockCallbacks`、sysctl 扩展 `SysctlCallbacks`；提供 `PosixHostCallbacks` 默认实现。 |
| `rootfs.h/.cpp` | guest 路径词法规范化与 host rootfs 前缀映射；`..` 越过 guest 根返回 `EACCES`，防逃逸；提供 `guest_path_from_host` 反向剥离用于 `openat` 相对目录 fd 与 `F_GETPATH`。若回调提供 `FileCallbacks::canonicalize`（默认 POSIX 实现使用 `realpath`），构造时先将 root 本身规范化为 canonical root（支持 `host_root` 为符号链接），每次 open/stat 额外校验规范化路径仍位于 root 内，并拒绝悬空符号链接（`EACCES`，不会进入 `O_CREAT`）。 |
| `darwin_bridge.h/.cpp` | `DarwinBridge` 分发器：`dispatch(const api::TrapRequest&) -> BridgeDispatchResult`，实现首批 CLI BSD 调用、最小 Mach traps、`thread_fast_set_cthread_self(0x3000003)` machdep trap 与 `mach_absolute_time` 相关桩。 |

`BridgeConfig` 中空缺的 `ProcessCallbacks`/`FileCallbacks`/`ClockCallbacks` 会默认填充为 `PosixHostCallbacks`（显式回调与 context 优先）；若传入自定义文件回调且未提供 `canonicalize`，桥接层不做额外 `realpath` 校验，仅保留词法 rootfs 约束。

## BSD 调用（CF 错误约定）

已实现：`exit(1)`、`read(3)`、`write(4)`、`open(5)`、`close(6)`、`getpid(20)`、`getuid(24)`、`geteuid(25)`、`getppid(39)`、`getegid(43)`、`getgid(47)`、`ioctl(54)`、`munmap(73)`、`mprotect(74)`、`fcntl(92)`、`writev(121)`、`pread(153)`、`csops(169)`、`mmap(197)`、`lseek(199)`、`sysctl(202)`、`issetugid(327)`、`stat64(338)`、`fstat64(339)`、`lstat64(340)`、`bsdthread_register(366)`、`openat(463)`。

- 成功：`TrapResult::ok(value)`（CF=0，`rax=value`）。
- 失败：`TrapResult::fail(darwin_errno)`（CF=1，`rax=正 Darwin errno`）；所有客体缓冲区访问均经 `GuestMemory::copy_in/copy_out` 或 `find_region` 保护检查，越界/无权限返回 Darwin `EFAULT(14)`。
- 未知 BSD 调用返回 `ENOSYS(78)` 并置 CF=1。
- `mmap(197)` 经 `GuestMemory::reserve_exact`（`MAP_FIXED_NOREPLACE` 语义）映射匿名页；支持 `MAP_FIXED`、`MAP_PRIVATE`、`MAP_ANON`、`MAP_NORESERVE`、`MAP_JIT` 及私有文件映射只读填充。`munmap(73)`/`mprotect(74)` 操作稀疏区域表。
- `sysctl(202)` 提供 x86_64 Darwin 常用 MIB（`kern.ostype/osrelease/version/osversion/boottime`、`hw.machine/model/ncpu/pagesize/memsize/byteorder` 等）并支持 `SysctlCallbacks::lookup` 扩展。

## Mach 与 Machdep

- Mach traps（`TrapClass::mach`，无 CF 错误约定，返回值写入 `v0`）：
  - `mach_reply_port(26)`、`thread_self_trap(27)`、`task_self_trap(28)`、`host_self_trap(29)`：通过 `MachCallbacks` 分配/返回端口名；未提供回调时使用内部单调分配器（从 `0x100` 起）。
  - `mach_timebase_info(89)`：将 `{numer, denom}`（默认 `125/3`，可由 `ClockCallbacks` 覆盖）copy_out 到 `a0`；非法指针返回 `KERN_INVALID_ADDRESS(1)`。
  - `mach_absolute_time` / `mach_continuous_time` 相关桩：支持 mach 低 24 位 `-3`（`0xFFFFFD`）/`-4`（`0xFFFFFC`）trap 以及 `DarwinBridge::mach_absolute_time()`；优先 `ClockCallbacks::absolute_time_ticks`，否则由 `monotonic_ns` 按 timebase 换算。
  - 未知 Mach trap 返回 `KERN_NOT_SUPPORTED(46)`。
- Machdep：`thread_fast_set_cthread_self(0x3000003)`（`TrapClass::machdep`、call 3）调用 `ThreadCallbacks::set_tsd(ctx, new_base)` 更新客体 `%gs` TSD，成功返回 `v0=0`；回调缺失返回 `ENOSYS(78)`，回调拒绝返回 `EINVAL(22)`。

## 独立测试

```sh
cmake -S tests/ports/B5 -B build/b5
cmake --build build/b5
ctest --test-dir build/b5 --output-on-failure
```
