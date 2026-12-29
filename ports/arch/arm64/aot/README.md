<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# ARM64e 预翻译实验

Linux x86_64 上使用 Dynarmic 后端，配置 `-DCIDER_UNROSETTA2_AOT=ON`。
默认关闭。运行器只接受文本形式的热点列表，每个进程仍在自己的 JIT 中编译。
测试可用 `ctest --test-dir "$out" -R '^unrosetta2_aot_' --output-on-failure`。

## 私有预翻译

按[采样说明](../../../../docs/unrosetta2.md#采集-arm64-执行线程的-cpu-样本)在独立会话中设置
`UNROSETTA2_PROFILE=Finder` 和 `UNROSETTA2_PROFILE_BLOCKS=1`。
用同一固件的主共享缓存文件和该次运行的日志生成列表。输出目录应为本机私有目录。
命令中的 `$dsc` 是主文件的路径。

```bash
umask 077
python3 ports/arch/arm64/aot/hotlist.py --dsc "$dsc" --name Finder \
  --rank compile --limit 64 --report "$state/logs/boot.log" > "$state/finder.list"
```

在下一次运行的环境中设置 `CIDER_AOT_HOTLIST` 为列表的绝对路径，
`CIDER_AOT_STATS=1` 输出每次尝试的统计。采样与预译分开运行。
列表按采集时的进程名筛选。运行时如果没有设置 `CIDER_AOT_GUEST_PID`，
任何装载相同缓存且通过校验的进程都可能尝试预译。限定 PID 时使用该次运行的客体 PID。
不要把上次运行记录中的宿主 PID 用作筛选值。

| 参数 | 默认值 | 上限 |
| --- | ---: | ---: |
| `CIDER_AOT_MAX_BLOCKS` | 64 | 256 |
| `CIDER_AOT_BUDGET_US` | 2000 | 50000 |

耗时包括列表解析和校验，已开始的单个块编译可能超出时限。
`requested` 只统计发出的预译请求。通过缓存身份、映像位置与 UUID、页摘要、
代码边界等检查后才请求预译。校验失败或时间不足时，正常执行仍可按需翻译。
若后端发射抛出异常，运行器重建私有 JIT，放弃这次已有的预译结果。

### 从首次交互选择编译块

CPU 采样会漏掉编译后只运行几次的块。`--first-compile-pid` 直接读取一个会话的
`ur2p1 block` 记录。使用采集日志里的宿主 PID 和单调时钟微秒数，保留操作之前的
日志，以便排除已经编译过的块。不要混入同一 PID 被复用后的记录。

```bash
umask 077
python3 ports/arch/arm64/aot/hotlist.py --dsc "$dsc" --name Finder \
  --first-compile-pid "$host_pid" --start-us "$begin" --end-us "$end" \
  --limit 256 --report "$state/logs/boot.log" > "$state/first.list"
```

同一 PC 和 FPCR 只取最早的编译完成记录，即使随后清空过 JIT。按完成时间筛选
`[begin, end)`，按编译耗时降序、完成时间和描述符升序排列。报告列为 PC、FPCR、
完成时刻（微秒）、首次编译耗时（纳秒）和热代码字节数。此模式先筛掉在当前页、
`__text` 和 64 条指令范围内找不到已知结束指令的候选。原有采样排名不变。
运行器仍独立校验所有条目。两个模式使用相同的列表格式和运行时预算。

一次 26B131 Finder 首次打开卷窗口期间，206,171 条编译记录合计 2,515.97 ms。
用该会话的完整日志按 `--rank compile` 选 256 项，有 37 项首次编译落在这个
窗口内，合计 5.54 ms。按上述时间范围选择 256 项，合计 55.37 ms（2.20%），
其中仅 7 个 PC 在整场 Finder 的 JIT 采样中出现。用真实 DSC 分四批各 64 项
在独立测试 JIT 中回放，全部发出预译请求，第二次请求没有新增取指。
这是同一日志上的回顾统计。编译计时包括宿主调度等待，单次最大值为 11.38 ms。
尚未验证跨会话复用率、预译净收益或窗口响应时间变化。

## 共享代码计费实验

上游共享模式的宿主调用栈会改变 RSP。现有计费读取的是固定栈帧中的预算。
`dynarmic-counted-shared.patch` 在共享且计费时保留固定栈帧，
关闭宿主调用栈、块链接、返回栈缓存和快速分派。每个块回到统一的调度和预算检查。
这可能显著增加调度成本。私有 JIT 和关闭计费的共享配置沿用原路径。

`unrosetta2_aot_shared` 使用自写的短程序，检查以下边界。

- 以私有 JIT 为对照，验证按需与预译、直接和间接调用、返回、暂停、单步、计费、寄存器和故障前写入。
- 同一地址空间中的两个 JIT 串行共用一份代码，分别读取自己的 TLS，重新翻译已失效的被调块。
- 单线程测试进程在 JIT 停止时 fork。父子通过写时复制继承预译块，子进程替换代码不影响父进程。
- 同一测试进程中将四个纯计算、调用和 TLS 块写入新建的私有临时目录，校验错误身份被拒绝，
  重定位至另一份 JIT 并验证没有重新取指。文件由测试创建和删除，测试不接受外部机器码。

这些检查没有覆盖多线程并发发布、独立 exec 后的跨进程装载、真实系统框架的重定位或性能。
运行器仍然拒绝对共享配置使用热点列表，也没有持久机器码的加载入口。
