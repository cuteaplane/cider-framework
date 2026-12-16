# Cider Framework · `ports/bridge/minimal/`

Phase 1A 最小适配层边界（由集成人唯一写入）。

## 职责

- 在 `ports/api/` 公共契约之上实现 Phase 1A 所需的最小系统调用适配：
  - `write`：通过 `GuestMemory::copy_in` 读取客户缓冲区并写到宿主 stdout/stderr。
  - `exit`：返回 `TrapResult::exit_process(code)`，触发 `TrapAction::Exit`。
  - 未识别调用：返回可识别的错误占位结果，不伪造客户输出。
- 只消费 `TrapRequest` / `TrapResult`，不接触宿主 `ucontext_t`、ARM 寄存器或 Wayland 对象。
- 上游 `kernel/` 的 BSD/Mach 语义保持原位；后续差异仅通过窄接口桥接，不复制上游源文件。

## 接口边界

| 方向 | 接口 |
| --- | --- |
| 输入 | `cider::api::TrapRequest`（由 `ports/arch/x86_64/trap/` 解码） |
| 内存访问 | `cider::api::GuestMemory::copy_in/out`（由 `ports/host/linux/vm/` 提供） |
| 输出 | `cider::api::TrapResult`（由 `ports/arch/x86_64/trap/` 编码回寄存器） |
| 退出路径 | `TrapResult::exit_process` → `ports/runner/` 收集退出码 |

## 当前状态

Phase 1A 基线占位目录，尚无实现源文件；待 A1–A7 合并后接入最小 `write/exit` 适配与独立测试目标。
