# Cider Framework A9 (`bundle-check`) Probe

本目录是 Phase 3 预检产物，用于核查：

- Guest `reims-graphics.bundle`（x86_64 Mach-O）的构建条件与 Apple SDK/私有框架依赖；
- 桌面 Linux `gpu-host`（x86_64-unknown-linux-gnu）的构建条件与当前宿主工具链就绪度。

## 文件

| 文件 | 说明 |
| --- | --- |
| `probe.sh` | 只读预检脚本（不修改仓库、不下载、不联网、不需要 root） |
| `REPORT.md` | 实测输出与详细技术结论（上游锁/补丁、Guest bundle、Linux host、首个阻塞点与 Phase 3 建议） |
| `README.md` | 本文件：用法、状态与退出码约定 |

## 运行

```sh
bash ports/gpu/bundle/probe/probe.sh
bash ports/gpu/bundle/probe/probe.sh --strict
```

脚本可位于任意当前工作目录执行（按 `BASH_SOURCE` 自身定位仓库根），也可用环境变量覆盖：

- `CIDER_REPO_ROOT`：cider-framework 仓库根；
- `IDROID_GPU_SRC`：上游工作副本根（默认 `<repo>/work/src`，与 `gpu/env.sh` 一致）；
- `ANDROID_NDK`：Android NDK r29 路径（仅基线 Android arm64 构建用；桌面 Linux x86_64 host 不需要）。

## 状态与退出码

子项状态：

- `PASS`：已核实存在/可用，或该路径已满足 x86_64 要求；
- `MISSING`：依赖、源码或配置缺失，可通过安装/检出/环境配置解决；
- `BLOCKED`：当前主机/当前脚本不兼容或不可满足（需移植或合规 Mac 主机）。

退出码（**探测执行状态** 与 **子项状态** 解耦）：

- `0`：探测脚本成功执行完成（默认模式；子项可有 `MISSING`/`BLOCKED`，详见 stdout）；
- `1`：用法错误、仓库根/必需输入缺失等致命探测错误；
- `2`：仅 `--strict` 模式下，探测完成但存在任一 `MISSING` 或 `BLOCKED`。

## 只读保证与红线

- 不在仓库内写入构建产物；仅在 `$TMPDIR` 下使用临时目录做 clang smoke 测试，退出时自动清理。
- 不执行 `git commit`，不修改 `gpu/`、`scripts/`、`ports/api/`、`ports/CMakeLists.txt` 或任何上游文件。
- 不下载、不收录任何 Apple SDK 或二进制文件；Apple SDK/框架缺失以 `BLOCKED` 报告，Guest bundle 需合规 Mac 主机构建。
