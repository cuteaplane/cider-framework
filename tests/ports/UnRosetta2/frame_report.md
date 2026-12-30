# P12 相邻 SwapEnd 的等待

要缩短拖动时的同步提交，先查**切换 IOSurface ID 后，控制环发布到宿主看到 IDCP 之间**的时间。
在 26B131 的 tline2 记录里，这一项就占相邻请求等待总量的 93.11% 和 91.74%。
宿主看到回复之后的唤醒和返回只占很小一部分。这里统计墙钟时间，无法据此推算提速比。

## 离线复现

从仓库根目录用 Bash 运行。输入是同一场会话的两个日志和按下、松开记录，时钟为
`CLOCK_MONOTONIC`。不传 `--adjacent` 时保留原有报告。

```bash
state=/tmp/cider-27-tline2-5Sp7ci
common=("$state/logs/gpu-host.log" --boot-log "$state/logs/boot.log")
for kind in boost ahigh
do
    drags=()
    for file in "$state"/"$kind"-*.txt
    do
        drags+=(--drag "$file")
    done
    python3 -B scripts/unrosetta2-frame-report.py "${common[@]}" "${drags[@]}" --adjacent
    python3 -B tests/host/gpu_frame_wait.py "${common[@]}" "${drags[@]}"
done
python3 -B scripts/unrosetta2-frame-report.py "${common[@]}" --adjacent --json
python3 -B tests/ports/UnRosetta2/frame_report.py
python3 -B tests/host/test_gpu_frame_wait.py
```

`--adjacent --json` 输出 `adjacent`，各组的 `total_ns` 用整数纳秒求和，`ms` 给出分布。
加 `--timeline` 后，只有有效对的后一条请求带有 `previous_seq`，便于按本次运行的
`seq` 和设备报告核对。

### 核对实际窗口位移

对沿竖直方向匀速拖动的记录，可增加 `--edge-travel 360`。参数是预定行程的
绝对值，单位为采集画面的像素。每段记录需要一对 `down 秒` 和 `up 秒`，以及
按时间递增的 `edge 秒 窗口上沿Y 画面高度`。按下前开始跟踪同一条水平边，
松手后继续采样至其稳定。所有时间以同一宿主的单调时钟记录。应避开光标、
阴影和其他窗口。遮挡导致反向跳变、分辨率变化或未到达目标时，报告会报错。

`edge_motion` 按拖动开始时间排序。首次变化和末次变化各给出前后两次采样的
时间范围，分别以按下和松手为零点。变化次数包含松手后的尾段，除以指令持续
时间得到 `changes_per_drag_s`。同一采样间隔内的多次位移只计一次。
`tracking_lag_ms` 在拖动的后 75% 均匀取 300 个时刻，用最近已见位置反推
指令轨迹上的时间，再与采样时刻相减。延迟估计包含采样误差，应同时报告
`sample_interval_ms`。此指标不能证明某个输入对应哪次 GPU 提交或物理扫描。

`change_interval_ms` 统计相邻两次观察到窗口位置改变的时间间隔。连续采到同一
位置会延长间隔。按下到首次变化单独计时，松手后仍移动的部分保留。
`edge_summary` 汇合各段内部的间隔，排除段间停顿。总变化次数除以总拖动时长
得到平均更新率。至少有 100 个间隔时，取最慢 1%（向上取整）的平均间隔倒数
作为 `change_1pct_low_hz`，样本不足时返回 `null`。这些量受采样速率限制。

## 配对规则

在每段拖动内按宿主请求 End 排序，先取相邻的 A、B，再验证两端。两端都要有唯一匹配的
`host=1` 调用和成功的非清屏提交，按观察到的状态选择唯一的 IDCP 或 COMPLETE，
其 `seen_ns` 必须在本次发布与观察之间。要求序号递增，A 的 RPC 返回不晚于 B 的适配器入口。
拒绝的对计入 `adjacent.counts`，不跨过失败请求或段间空隙重新配对。丢行仍可能隐藏请求，
须核对日志解析错误和覆盖范围。每段首条请求可作为 A，不能作为 B。

- `previous` 分别按 A 的两种回复在宿主被看到的时刻统计。依次为 A 返回前或同时、
  A 返回后至 B 入口（含）、B 入口后，以及缺失、重复或早于发布。
- `return_to_entry` 是 A 返回到 B 入口的间隔。`prev_post_to_seen` 属于 A，其他耗时属于 B。
  B 的 `entry_to_post`、`post_to_seen`、`seen_to_rpc_return` 之和等于 `entry_to_rpc_return`。
  `post_to_idcp` 和 `post_to_complete` 按 B 的观察状态互斥地分解 `post_to_seen`。
- `wait_share_pct` 用该组 B 的 `post_to_seen` 总和除以全部有效对 B 的同项总和。
  `consecutive_seq` 只计 `B.seq == A.seq + 1`。宿主多个控制操作共用序号，序号差不能计量 GPU 工作。

## 同一执行器的线程竞争

在开启 `CIDER_UNROSETTA2_PROFILE` 的构建中，`UNROSETTA2_TRACE_TIMELINE=1`
从执行线程首次处理 SwapEnd 起，在进入引擎前观察同进程的其他就绪线程。
读取调度器目录不会轮询等待对象或改变运行顺序。引擎执行期间只有当前线程能运行。
这项诊断每次进入引擎前都要遍历线程目录，遍历耗时落在引擎计时之外。

`--adjacent` 的 `lane.readiness` 按同一进程、同一宿主线程的相邻提交取累计值之差。
仅对两端计数完整且单调、区间内有已知就绪状态的引擎运行时间统计。

- `known_run` 是已知就绪状态的引擎墙钟，`with_peer` 是其中另有就绪线程的部分。
  两者之比以百分数表示为 `with_peer_pct`。
- `peer_sum` 把每次运行的墙钟乘以其他就绪线程数再累加，单位为线程时间。
  `mean_ready` 等于 1 加上 `peer_sum / known_run`，包含当前线程。

只在提交时读出的 `peers` 不能替代整个区间的统计。挂起和休眠线程、调度器尚未
发现的外部事件不会增加就绪计数。运行时间包含编译和宿主抢占。就绪线程可能
依赖同一把锁，这些指标不能直接预测增加执行器的收益。

## 26B131 记录

标准为 8 段 boost，高频为 4 段 ahigh。原始汇总见本地
`work/mac27-26B131-desktop-20261229/p5-comparison/tline2-{boost,ahigh}-aggregate.txt`。
两组均无配对排除。下表的间隔与等待单位为 ms。

| 轨迹与 ID | 对数 | A 等待 P50 | 返回到下次入口 P50 | B 等待 P50 / P90 | B 等待总和 | 等待占比 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 标准，相同 | 76 | 22.892 | 11.160 | 0.564 / 0.853 | 44.424 | 0.420% |
| 标准，切换 | 756 | 9.411 | 26.050 | 11.866 / 30.707 | 10529.178 | 99.580% |
| 高频，相同 | 27 | 27.033 | 10.501 | 0.549 / 0.894 | 16.263 | 0.318% |
| 高频，切换 | 396 | 9.452 | 25.491 | 10.319 / 29.733 | 5104.302 | 99.682% |

12 段逐段比较，切换 ID 的 B 等待中位数均较大。只取返回到入口间隔在 [10, 15) ms
的对，标准相同与切换分别为 0.568 和 5.407 ms（49 与 99 对），高频分别为
0.572 和 5.167 ms（18 与 49 对）。这项事后分组只检查间隔相近时差异是否仍可见。

标准和高频的返回至下一入口分别为 5.823–55.721 和 7.246–46.651 ms，中位数
23.887 和 24.218 ms。777/832 与 397/423 对的 A COMPLETE 落在这个间隔内。
所有拖动对在 B 入口前已看到 A 的两种回复。全场 12,183 个候选对中 29 对未匹配或未确认，
其余 12,154 对中有 38 对在 B 入口后才看到 A COMPLETE。记录不支持固定延迟或普遍的
COMPLETE 前置条件。拖动中没有直接记录哪个线程或事件触发了下一次提交。

另用 `gpu_frame_wait.py` 核对含每段首条的全部 840 和 427 次提交，适配器均记录零次
生产者事件等待。`post_to_seen` 占入口至返回总时间的 98.44% 和 98.58%，按入口至返回排序的
最慢一成中占 99.46% 和 99.55%。相同 ID 仍可能被改写，切换 ID 也不能证明有新绘制。
每次确认都有本次请求对应的回复，无法由此认定每次都启动或等待了新的 GPU 作业。

## 下一次最小采集

旧日志没有 `frame-ring` 和设备侧时间戳。先按同一 `seq` 和回复类型补齐
[已有的设备与宿主分段](../../../gpu/README.md#tracing-the-linux-direct-window)，重点比较
`r0jobdone → pshow → pready → r0post → read_ns → seen_ns`，区分等待就绪、显示路径和回复送达。
新版设备库在指定追踪文件后可用 `REIMS_VGPU_TRACE_PRESENTS=1` 缩小采集范围。
`pqueue` 记录入队时排在前面的请求数和依赖数，`pcheck` 只记录首次检查和首个未满足条件的变化。
用 `--timeline` 查看 `readiness.changes` 中写入队列和提交序号。每段时长包含直到下次观察的等待，
多项依赖可能同时存在。写入提交后就可能允许显示，确认 GPU 完成仍需对应的栅栏或完成事件。
IDCP 表示可复用源表面，COMPLETE 单独到达时仍需保留源，不能按表面编号跳过同步。
