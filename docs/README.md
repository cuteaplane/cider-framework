# Cider Framework 开发文档

如果你只是想把 Cider 跑起来，先看[首页的构建步骤](../README.md#构建)就好。想动手改点东西，又不知道从哪儿看起？我们把常用的几份文档列在了下面。

| 你想做什么？ | 从这里看起 |
| --- | --- |
| 看看 Intel 版的 `uname` 是怎么跑起来的，顺便弄清楚那个 `.cider-view` 目录是干什么的 | [主运行器](../ports/upstream/boot/README.md) |
| 跑个 ARM64 程序，或者看看 ARM64e 桌面为什么卡 | [UnRosetta2](unrosetta2.md) · [NativeBridge](../ports/arch/arm64/native_bridge/README.md) |
| 弄清楚什么时候用 `--root`，什么时候用 `--session-dir` | [运行器](../ports/runner/README.md#arm64e-实验入口) · [会话管理](../ports/session/README.md) |
| 配置桌面和图形输出 | [启动器](../README.md#图形启动器) · [Linux GPU 构建](../README.md#图形加速) |
| 碰到了 Bug，想先排查一下再提 Issue | [已知问题](../KNOWN-ISSUES.md) · [贡献指南](../CONTRIBUTING.md#中文指南) |
| 检查上游源码和回归测试 | [源码清单](../ports/upstream/manifest/README.md) · [G1/G2 审计](../ports/upstream/audit/README.md) · [G3/G5 测试](../ports/upstream/tests/README.md) |
| 调试 Linux 启动镜像 | [Linux Base 与 QEMU](../images/linux/README.md) |

## iDroid 上游参考

往下读，你会看到 Android 和 iOS。放心，没走错仓库。我们直接用了 iDroid 的 ikernel，也把上游的文档留了下来。想了解 ikernel 和 fwprep 的实现，可以接着看。要在 Linux 上编译 Cider 的话，用上面的命令就好，Android 的部署步骤可以跳过。

- [Architecture & layout](architecture.md) — how `ikernel`, the Android app, firmware
  preparation (`fwprep`), and the panel/audio links work, plus the full repository layout.
- [Building & staging](building.md) — build toolchains, building every component, deploying
  from a computer (`scripts/demo.sh`), and host-side `work/` firmware paths.
- [Development & debugging](development.md) — `IDROID_TARGET` (`shell`, `app` or
  `local`), running tests, `ikernel` CLI options, `tools/panel.py`, `fwprep data`/`cache`
  workflows, and common debugging pitfalls.
- [PACGA without a signal](pacga.md) — how `ikernel` rewrites the shared cache's trapping
  `pacga` to stubs on cores without pointer authentication.
- [GPU engineering notes](gpu/README.md) — deep-dive investigations and Vulkan driver
  workarounds (for GPU architecture, build, tests, and benchmarks, see
  [gpu/README.md](../gpu/README.md)).
