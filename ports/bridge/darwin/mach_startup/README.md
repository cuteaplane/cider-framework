# Cider Framework · `ports/bridge/darwin/mach_startup/`

Cider Framework Phase 1B **D4**：真机 `dyld` 联调所需的 Mach VM、端口与最小消息/MIG 启动服务。所有入口只依赖现有
`api/trap.h`、`api/vm.h`、`bridge/darwin/guest_memory_view.h` 与 `bridge/darwin/darwin_bridge.h`
（用于复用 `BridgeDispatchResult`），不修改 B5 的 `darwin_bridge.{h,cpp}`。

## 文件

| 文件 | 职责 |
| --- | --- |
| `mach_types.h` | `kern_return_t`（XNU 编号）、x86_64 Mach trap 编号、MIG ID（4800/4801/4802/4811、host/task info、port 3204/3205/3206/3207/3208/3214/3231/3232）、端口 right/disposition、`mach_msg` 选项与返回码、VM 保护位。 |
| `mach_ports.h/.cpp` | 单任务自身端口命名空间 `PortTable`：receive/send/send-once/port-set/dead-name 引用计数、`allocate`/`destroy`/`deallocate`/`mod_refs`/`insert_right`/`construct`/`destruct`/`get_refs`，并区分 `task_self`/`host_self`/`host_priv`/`thread_self`/`reply`/普通端口。 |
| `mach_vm.cpp` | 复用 A4 `GuestMemoryView` 的匿名 VM 实现：`vm_allocate`/`vm_map`（固定与 `VM_FLAGS_ANYWHERE` 搜索、4 KiB 页对齐、mask 对齐、冲突跳过与回写）、`vm_deallocate`（含部分映射/幂等清理）、`vm_protect`（读/写/执行权限与子区间拆分）。 |
| `mach_startup.h/.cpp` | `MachStartup` 分发器：直接陷阱 10/11/12/14/15、端口陷阱 16/18/19/21/24/25、消息陷阱 31/32/47，以及目标为 task/host 内核端口的 MIG 请求（4800/4801/4802/4811、host_info 200、host_page_size 202、task_info_from_user 3405、port MIG 操作）。 |

## 关键语义

- **Mach 返回值**：`MachStartup::dispatch()` 对所有 Mach trap（包括错误）返回
  `BridgeDispatchResult{TrapResult::ok(kern_return_t), BridgeDispatchStatus::ok, detail}`：
  `carry=0`、`errno_value=0`，`v0` 为 XNU `kern_return_t` 或 `mach_msg` 返回码，绝不套用 BSD CF/errno 规则。
- **自身任务限制**：VM/端口/VM MIG 请求的 target 必须是 `config.task_self_port` 注册的自身任务端口；
  其他端口/无效端口返回 `KERN_INVALID_TASK (16)`，不产生任何映射或端口变更。
- **VM 地址回写**：`10/15` 先经 `GuestMemoryView::copy_in` 读取 `address*`，并用同值 `copy_out` 预检可写；
  成功后写回最终地址（4 KiB 对齐）。指针为空/不可读/只读/越界返回 `KERN_INVALID_ADDRESS (1)`，
  且不会在写回失败时遗留映射。固定地址冲突（不带 `VM_FLAGS_OVERWRITE`）返回 `KERN_NO_SPACE (3)`；
  固定地址携带 `VM_FLAGS_OVERWRITE (0x4000)` 时先卸载目标范围内现有映射 chunk，再按新权限固定重映射
  （新权限与零填充内容生效，对应上游 `vm::map_anon` 跳过空闲检查并覆盖的语义）。未对齐固定地址返回
  `KERN_INVALID_ADDRESS (1)`，零长度/非法保护位返回 `KERN_INVALID_ARGUMENT (4)`。
- **端口生命周期**：`16` allocate（right 仅 1/3/4）、`18` deallocate（send→send-once→dead-name 递减，
  receive-only 报 `KERN_INVALID_RIGHT(17)`）、`19` mod_refs（SEND 增减/下溢/非法 right）、`21` insert_right
  （MAKE_SEND/COPY_SEND/MOVE_SEND/MAKE_SEND_ONCE）、`24` construct（严格 `options*` 可读 + `name*` 可写校验，
  失败返回 `KERN_INVALID_ADDRESS(1)` 且不改端口表；支持 `MPO_INSERT_SEND_RIGHT`/`MPO_REPLY_PORT`）、
  `25` destruct（负 `srdelta` 调整 send 引用并销毁 receive right）。XNU 的 `mach_port_destroy` 以 MIG 3205 实现；
  XNU x86_64 陷阱 17 本身为 `kern_invalid`；trap 24 不做任何 destruct/destroy 启发式兼容。
- **消息陷阱**：
  - `31 mach_msg_trap` 7 参数：`msg, option, send_size, rcv_size, rcv_name, timeout, notify`；
    第 7 参数 `notify` 仅在 `MACH_SEND_NOTIFY(0x80)` 置位时校验（无效返回 `MACH_SEND_INVALID_NOTIFY 0x1000000b`）。
  - `32 mach_msg_overwrite_trap` 8 参数：第 8 参数 `rcv_msg` 非零时回复写入 `rcv_msg`，发送缓冲保持不变。
  - `47 mach_msg2_trap` 8 参数标量形式：`data, options64, bits|send_size, remote|local, voucher|id,
    desc_count|rcv_name, rcv_size|priority, timeout`；`bits/send_size/remote/local/voucher/id` 以寄存器打包值为准，
    消息体从 `data+24` 开始，支持复杂描述符计数校验；`MACH64_MSG_VECTOR (1<<32)` 向量形式返回
    `MACH_SEND_INVALID_OPTIONS (0x10000013)`（carry=0）。
  - 无效目标端口 → `MACH_SEND_INVALID_DEST (0x10000003)`；无效接收端口 → `MACH_RCV_INVALID_NAME (0x10004002)`；
    过小接收缓冲（按消息大小 + trailer 8 字节计）→ `MACH_RCV_TOO_LARGE (0x10004004)`，
    `MACH_RCV_LARGE` 时保留队列消息并把所需大小写入 `rcv_buf+4`；发送长度 <24 或非 4 字节倍数 →
    `MACH_SEND_MSG_TOO_SMALL (0x10000008)`；复杂描述符越界/非法类型 → `MACH_SEND_INVALID_DATA (0x10000002)`；
    描述符引用无效端口 → `MACH_SEND_INVALID_RIGHT (0x1000000a)`。
  - MIG 请求体布局：24 字节消息头、可选复杂描述符块（4 字节 count + 端口描述符 12 字节 / OOL 描述符 16 字节）、
    8 字节 NDR `{0,0,0,0,1,0,0,0}`、随后 4 字节对齐的内联参数（x86_64 MIG）。内核对象回复为
    `header(bits=18<<8, size, remote=0, local=请求 local, id=请求 id+100)` + NDR + `int32 ret` (+ payload) + trailer。
  - 普通任务端口支持最小 FIFO 队列（最多 64 条），用于本地收发与过小缓冲边界测试。
  - MIG 4800/4801/4802/4811 分别复用 `vm_allocate`/`vm_deallocate`/`vm_protect`/`vm_map`（与直接陷阱共享同一 A4 地址空间）；
    带 memory-entry 端口描述符的 4811 请求返回 `KERN_INVALID_ARGUMENT`（当前仅匿名 VM）。host_info（1/3/5/11/12）
    与 task_info（1/2/3/4/5/7/13/15/16/17/18/19/20/21/22/23/25/26/28；24 返回 `KERN_NOT_SUPPORTED`）返回字数与数据。

## 接入方式（D1 集成）

D1 的 `BridgeConfig::extension_hooks` 在 B5 内置表之前调用。可在 `TrapClass::mach` 上按
`MachStartup::is_handled_call(request.call_number)` 认领本模块的调用：

```cpp
cider::bridge::darwin::mach_startup::MachStartupConfig mc{};
mc.task_self_port = bridge.main_thread_port;  // 实际填入 B5 的 task/thread/host/reply 端口名
mc.host_self_port = host_self;
mc.thread_self_port = thread_self;
mc.reply_port = reply_port;
mc.mmap_hint = bridge.mmap_hint();
cider::bridge::darwin::mach_startup::MachStartup mach(
    cider::bridge::darwin::make_guest_memory_view(*memory), mc);

// hook:
if (request.trap_class == cider::api::TrapClass::mach &&
    mach_startup::MachStartup::is_handled_call(request.call_number)) {
  auto r = mach.dispatch(request);
  result = r.trap;
  return true;
}
```

端口号一致性要求：
- B5 的 `mach_reply_port(26)` / `thread_self_trap(27)` / `task_self_trap(28)` / `host_self_trap(29)` 分配的端口名需通过
  `mc`/`set_*_port()` 或用 `mach.ports().install_special(name, PortKind::reply/task_self/host_self/thread_self)`
  注册到本模块（否则 `mach_msg` 的 `local`/`rcv_name` 与 MIG 目标校验会按无效端口拒绝）。
- 本模块 `PortTable` 的 `allocate` 命名空间从 `0x100` 开始且会跳过已注册名称；若 B5 仍自行从 `0x100` 单调分配，
  集成时应把这些名字共享给 `mach.ports()`，或通过 `mach.ports().set_first_name(...)` 为 D4 独立分配区段，避免重名。
- `GuestMemoryView` 必须有效（A4 稀疏页表）；所有地址均经 `copy_in/copy_out/find_region` 检查，不直接解引用客体指针。

## 独立构建/测试

```sh
cmake -S tests/ports/D4 -B build/dyld-D4
cmake --build build/dyld-D4 -j
ctest --test-dir build/dyld-D4 --output-on-failure
```
