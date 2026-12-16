# Cider Framework · `ports/runner/`

Phase 1A 运行器（集成人唯一写入），构建产物 `build/ports/runner/cider`。

## CLI 与输出

- 用法：`cider [--load-only] <macho-path>`
- 启动时始终先向 **stderr** 输出 `ports/runner/banner.h` 的官方 3 行欢迎语
  （`ALL Drivers OK!` / `Hooray!` / `Welcome to Cider Framework Environment alpha 0.1.<CIDER_GIT_HASH> !`），
  **绝不污染客户 `stdout`**；成功运行时的 `stderr` 仅包含这 3 行，`stdout` 完全由客户 `write` 产生。
- `--load-only` 仅执行加载并校验（成功时 `stderr` 为 3 行欢迎语、`stdout` 为空、退出码 0）。
- 退出码：`0` 正常、镜像/加载错误 `1`、用法错误 `2`、执行/陷阱拒绝/清理失败 `4`；正常执行时返回客体 `SYS_exit` 退出码（或正常 `ret` 时的 `rax & 0xff`）。

## 完整执行链（Phase 1A 端到端）

1. **A5**：`ports/arch/x86_64/image/` 解析静态 Mach-O、校验并构建 `ImagePlan` 与
   Darwin 初始栈（`[argc][argv...][NULL][envp...][NULL][apple...][NULL]`，16 字节对齐与 128B red zone）。
2. **A4**：`ports/host/linux/vm/` 以 `GuestMemory::reserve_batch` + `MAP_FIXED_NOREPLACE`
   原子预留所有可加载段、栈 guard（`PROT_NONE`）、栈（RW）与客体 TSD 页（RW，8 GiB/24 GiB 低位安全区）；
   失败时 A4 自动回滚本次全部新预留。随后 `copy_out` 拷贝文件段与初始栈、`protect` 落到各段最终初始权限，
   并通过 A4 区域表复核入口 `rip` 所在页具备执行权限。
   - Darwin `__PAGEZERO`（`vm_addr=0`, `file_size=0`, 无权限）因 Linux `mmap_min_addr` 不放置宿主映射，
     保持为未映射低地址 guard（A5 已校验无段与之重叠；访问仍 fault）。
   - 客体 TSD 页位于 `0x600000000`（24 GiB），RW 零页。
3. **A6**：`ports/arch/x86_64/tsd/` `bind_guest_tsd` 将 `%gs` 绑定到客体 TSD 页并验证宿主 `%fs` 未变；
   退出后 `unbind_guest_tsd` 恢复原 `%gs`。
4. **A2**：`ports/host/linux/sud/` `prepare_thread` 安装每线程 selector、64 KiB 备用信号栈与
   `SIGSYS` handler/restorer；执行前 `set_selector(block)` 启用拦截。
5. **A1**：`ports/arch/x86_64/entry/` `enter_guest(..., EntryMode::process_start)` 保存宿主
   callee-saved/XMM/rflags 后，严格以 `rsp == initial_rsp`（16B 对齐）、`[rsp] == argc`、
   `[rsp+8] == argv[0]` 进入客体 `rip`，不写入客体栈；客体经 `SYS_exit` 退出后，SUD 回调把
   信号帧 `rip` 重定向到 A1 全局返回桩 `cider_x86_64_guest_return_stub`（`rsp` 复位到
   `initial_rsp`），干净返回宿主。A1 同时保留 `EntryMode::call_frame` 用于纯计算方法式返回测试。
6. **A3 + `ports/bridge/minimal/`**：SUD 捕获客体 `syscall` → A3 `decode`（支持 6 寄存器参数与受检栈参数）
   → `MinimalBridge::dispatch` → A3 `encode` 写回（BSD 错误 CF/errno、rax/rdx、restart/restore）。
   - BSD `SYS_write (0x2000004)`：A4 受检 `copy_in` 读取客体缓冲区写入宿主 stdout/stderr；
     非法 fd → `EBADF(9)`+CF=1，越界 → `EFAULT(14)`+CF=1。
   - BSD `SYS_exit (0x2000001)`：`TrapAction::Exit` 记录退出码，并将 SUD 信号帧重定向到 A1 返回桩，
     使 `enter_guest` 干净返回宿主。
   - BSD `SYS_mmap (0x20000c5)`：最小匿名私有映射（供 A7 `six_regs` 六寄存器夹具），经 A4 稀疏表精确预留。
   - 其他 BSD 调用：`ENOSYS(78)`+CF=1；Mach/machdep 与未知类别显式拒绝（非零退出，不伪造 BSD 结果）。
7. 退出清理顺序：`set_selector(allow)` → A6 恢复 `%gs` → A2 `teardown_thread` 关闭 SUD/恢复备用栈 →
   释放 A4 `GuestMemory`（unmap 全部映射）→ 以客体退出码退出进程。

## 接口边界

- 只依赖 `ports/api/{exec,trap,vm,image,cpu}.h`、A4 的 `host/linux/vm/layout.h`、A5 模块声明
  （`ports/runner/image_api.h`）、A6 模块声明（`ports/runner/tsd_api.h`）以及 A1/A2/A3 的头文件；
  均与各模块源文件声明逐字段一致。
- 不修改上游 `kernel/` 或 `CMakeLists.txt`；不包含宿主信号帧或 ARM 寄存器定义。
