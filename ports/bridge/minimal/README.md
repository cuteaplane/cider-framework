# Cider Framework · `ports/bridge/minimal/`

Phase 1A 最小 Darwin x86_64 BSD 适配层（由集成人唯一写入）。

## 职责

在 `ports/api/` 公共契约与 A4 `GuestMemory` 之上实现 A7 静态夹具所需的最小 BSD-class 分派：

| Darwin BSD 调用 | 行为 |
| --- | --- |
| `SYS_write` (`0x2000004`) | 校验 fd 仅允许 stdout(1)/stderr(2)（否则 `EBADF=9`+CF=1）；通过 A4 `find_region` 预校验并 `copy_in` 分块读取客体缓冲区（越界/无读权限 → `EFAULT=14`+CF=1）；写入宿主对应 fd，成功返回写入字节数（`rax`）并清 CF。 |
| `SYS_exit` (`0x2000001`) | 记录客体退出码（`rdi` 低 32 位），返回 `TrapAction::Exit`；运行器将其重定向到 A1 返回桩并干净退出循环。 |
| `SYS_mmap` (`0x20000c5`) | 最小匿名私有映射（`MAP_PRIVATE|MAP_ANON`）：经 A4 `reserve_exact` 以 `MAP_FIXED_NOREPLACE` 从稀疏表预留零页，返回客体地址并清 CF（满足 A7 `six_regs` 六寄存器夹具）。 |
| 其他 BSD 调用 | 返回 `ENOSYS`（78）并置 CF=1。 |
| Mach / machdep / 未知类别 | 显式拒绝（`BridgeStatus::unsupported_trap_class` 或 A3 `decode` 的 `unknown_trap_class`）；运行器以非零错误退出，不伪造 BSD CF 结果。 |

## 接口边界

- `MinimalBridge(host::linuxvm::GuestMemory&)` 消费 A4 客体内存；`dispatch(const TrapRequest&)` 返回
  `BridgeResult { TrapResult trap; BridgeStatus status; uint64_t detail; }`，在 A2 SUD `SIGSYS` 回调
  （selector 已由 A2 置为 ALLOW）中调用，无 stdio/堆分配（write/exit 路径不分配；mmap 仅操作 A4 稀疏表）。
- 不包含宿主 `ucontext_t`、ARM 寄存器或 Wayland 对象；不直接解引用客体地址，所有客体内存访问都经 A4 受检 API。
- 构建目标：`cider_bridge_minimal` 静态库（`ports/bridge/minimal/CMakeLists.txt`），链接 `cider_ports_api` 与 `cider_host_linux_vm`。
