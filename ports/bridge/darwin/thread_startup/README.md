# Cider Framework · `ports/bridge/darwin/thread_startup/`

Cider Framework Phase 1B **D4**：libSystem/线程启动所需、由 D4 独占的 BSD 编号实现：

| BSD 编号 | 名称 | 行为 |
| --- | --- | --- |
| `372` | `thread_selfid` | 返回当前宿主线程 TID（可用 `gettid_fn` 注入测试值），`TrapResult::ok(tid)`。 |
| `367` | `workq_open` | 基础初始化桩，成功返回 0。 |
| `368` | `workq_kernreturn` | 识别 `WQOPS_QUEUE_NEWSPISUPP(0x010)`、`QUEUE_REQTHREADS(0x020)`、`QUEUE_REQTHREADS2(0x030)`、`THREAD_RETURN(0x004)`、`THREAD_KEVENT_RETURN(0x040)`、`SET_EVENT_MANAGER_PRIORITY(0x080)`、`THREAD_WORKLOOP_RETURN(0x100)`、`SHOULD_NARROW(0x200)`、`SETUP_DISPATCH(0x400)` 返回 0；未知 op 返回 Darwin `ENOTSUP(45)`（CF=1）。 |
| `478` | `bsdthread_ctl` | `cmd==0x800 (BSDTHREAD_CTL_QOS_MAX_PARALLELISM)` 按 XNU 校验 `arg3==0`、flags（`0x1` logical / `0x2` realtime / `0x4` cluster-shared→`ENOTSUP(45)`）与 QoS（realtime 要求 qos==0；否则 1..6），成功返回 `ncpu`；其余命令作 oob 桩返回 0。 |
| `515` | `ulock_wait` | `operation`（低 8 位类型 1..6、高位 `ULF_*`）、`addr`、`value`、`timeout`（**微秒**，`*1000` 转 ns）。 |
| `516` | `ulock_wake` | `operation`、`addr`、`wake_value`；`ULF_WAKE_ALL(0x100)` 唤醒全部，否则唤醒 1 个；无等待者返回 Darwin `ENOENT(2)`。 |
| `544` | `ulock_wait2` | 同 `ulock_wait`，但第 4 参数 `timeout` 直接为 **纳秒**；第 5 参数 `value2` 接受并忽略。 |

## ulock 语义（基于 Linux futex）

- 类型：1 `UL_COMPARE_AND_WAIT`(32-bit)、2 `UL_UNFAIR_LOCK`(32-bit)、3 `UL_COMPARE_AND_WAIT_SHARED`(32-bit)、
  4 `UL_UNFAIR_LOCK64_SHARED`(64-bit)、5 `UL_COMPARE_AND_WAIT64`(64-bit)、6 `UL_COMPARE_AND_WAIT64_SHARED`(64-bit)。
  类型 3/4/6 使用共享 `FUTEX_WAIT/FUTEX_WAKE`，其余使用 `FUTEX_WAIT_PRIVATE/FUTEX_WAKE_PRIVATE`。
- 值校验：64-bit 类型先经 `GuestMemoryView::copy_in` 比较完整 64-bit 值，不符立即成功返回 0（不再睡眠）；
  32-bit 类型交给 Linux futex，值不符产生 `EAGAIN`，同样映射为成功返回 0（类型 2 返回剩余等待者计数 0）。
- 超时：Linux `ETIMEDOUT` 映射 Darwin `ETIMEDOUT(60)`；`ULF_NO_ERRNO(0x01000000)` 时以 CF=0 在 `v0` 返回
  `-errno`（如 `-60`）。
- 其他错误映射：`EINTR→4`、`EFAULT→14`、`EINVAL→22`、`ENOENT→2`，其他经 `darwin_errno_from_linux`。
- 参数错误：无效类型/标志、`addr==0` 或未按字长对齐 → `EINVAL(22)`；未映射/不可读 → `EFAULT(14)`；
  缺少必需参数时返回 `BridgeDispatchStatus::invalid_request` 且 `TrapResult::fail(EINVAL)`。
- 类型 2 维护每地址公平锁等待者计数（互斥保护），成功/值变化时返回离开后的剩余等待者数；类型 4 成功返回 1；
  其余类型成功返回 0。
- 约束：`ThreadStartupConfig::memory` 必须提供有效 A4 `GuestMemoryView`（用于契约式地址校验/读字），且 A4 的
  1:1 宿主映射允许 Linux futex 直接作用于同一虚拟地址（现有 A4 满足）。

## 接入方式（D1 集成）

`BridgeConfig::extension_hooks` 在 B5 内置 BSD 表之前调用。可按 `TrapClass::bsd` +
`ThreadStartup::is_handled_call(request.call_number)` 认领：

```cpp
cider::bridge::darwin::thread_startup::ThreadStartupConfig tc{};
tc.memory = cider::bridge::darwin::make_guest_memory_view(*memory);
cider::bridge::darwin::thread_startup::ThreadStartup threads(tc);

if (request.trap_class == cider::api::TrapClass::bsd &&
    thread_startup::ThreadStartup::is_handled_call(request.call_number)) {
  auto r = threads.dispatch(request);
  result = r.trap;
  return true;
}
```

D4 独占的编号（367/368/372/478/515/516/544）不会被 D3 重复实现，也不与 B5 已提供的 `bsdthread_register(366)` 冲突。

## 独立构建/测试

```sh
cmake -S tests/ports/D4 -B build/dyld-D4
cmake --build build/dyld-D4 -j
ctest --test-dir build/dyld-D4 --output-on-failure
```
