# Contributing

[English](#contributing) | [中文](#中文指南)

## Issues, discussions and pull requests

Every issue, discussion and pull request is read; an automated review reads each pull
request first. A mention of the maintainer does not move anything ahead, and replies come
in batches, not as notifications arrive; asking again, in the same thread or another, does
not either. Mention the maintainer when it is needed: a disagreement, a decision that is
theirs to make, or work in several issues or pull requests to coordinate. Say what is
needed in that comment. Otherwise, what helps is what the forms ask for: the logs for a
bug, and for a pull request what you ran and what you saw.

## Upstream iDroid changes

We merge upstream iDroid changes from time to time. Contributions made upstream are
picked up when we merge those changes, so fixes that belong in shared iDroid code should
stay easy to contribute upstream instead of being isolated here. Keep the Linux and
x86_64 port in `ports/` and use the interfaces in `ports/api/` and the K1-K7 adapters
rather than copying upstream units. Upstream "direct" `kernel/` units stay byte-identical,
and intentional patches tracked by the manifest follow the provenance rules in `AGENTS.md`.
Do not rewrite working code solely for formal independence.

## Cider launcher, desktop, and GPU changes

The graphical launcher lives in `ui/` and starts through `scripts/cider-ui.sh`. Its
Python backend and helper tests need neither a display, Qt, nor a macOS root:

```bash
python3 -B -m unittest -v ui/test_launcher.py
python3 -B -m unittest -v tests/host/test_run_macos_desktop.py
for f in scripts/cider-ui.sh scripts/build-cider-dmabuf.sh scripts/run-macos-desktop.sh scripts/restore-dev-env.sh; do
    bash -n "$f"
done
```

QML changes should include a screenshot of the affected screen, including light/dark or
narrow-window states where relevant, and say which Linux/Wayland environment was used.
Do not commit personal launcher configuration (`${XDG_CONFIG_HOME:-$HOME/.config}/cider-framework/launcher.json`),
macOS roots, overlay/state directories, `build/`, or `work/`. Use `CIDER_UI_CONFIG` with a
temporary path for tests, and keep the JSON preference schema backward-compatible with
read-only `.ini` imports and the pause-on-error behavior.

GPU changes to `reims-vgpu` or `metal2vulkan` belong in `gpu/patches/<source>/` as
unnumbered `<slug>.patch` files, listed in apply order in `series`, with their
`Upstream-Status:` trailer; see [gpu/README.md](gpu/README.md). Do not modify `work/`
sources directly or commit generated build products. Check the series with
`scripts/test-gpu-patches.sh series`; a patch must apply and survive
`scripts/gpu-sources.sh save` unchanged.

CI runs DCO/SPDX and GPU-patch hygiene plus `scripts/test_*.py`; the Test workflow selects
launcher tests for `ui/` and `scripts/cider-ui.sh` changes, host Python tests for desktop
and restore script changes, shell syntax checks for shell scripts, and the relevant
host/guest builds. When you add a new test path, update the `plan` job in
`.github/workflows/test.yml` and cover it in `scripts/test_ci_plan.py`.

## Android settings and translations

For a new setting, a change to user-facing text or a translation-only pull request,
see [Settings and translations](docs/settings-and-translations.md). Run
`python3 scripts/check-translations.py` from the repository root to check the resources.
To see what's missing in a language, add e.g. `--missing values-es`.

## License

iDroid is under the GNU GPL, version 3 or later ([LICENSE](LICENSE)). What you contribute
is under the license of the file it goes into, the GPL unless the file says otherwise:
you keep your copyright, and the project and everyone else receive your work under that
license. Each source file says its license on its first line (or the line after `#!`):

```
// SPDX-License-Identifier: GPL-3.0-or-later
```

A new file carries that line. The exceptions are the files that are part of other
projects' work, under those projects' licenses:

| Path | License |
| --- | --- |
| `gpu/patches/`, `gpu/bundle/compat/` | changes to reims-vgpu and metal2vulkan, and what their build uses: `GPL-2.0-or-later OR LGPL-3.0-or-later`, as theirs |
| `tools/fwprep/aea/` | MIT, its authors' ([its LICENSE](tools/fwprep/aea/LICENSE)) |

## Sign-off (Developer Certificate of Origin)

Every commit carries a `Signed-off-by:` line with a name and an address you can be reached
at. The name may be your real name or a pseudonym you use consistently, such as your
GitHub username; the address may be your GitHub noreply address
(`<id>+<username>@users.noreply.github.com`, shown under Settings → Emails). No anonymous
sign-offs. The line says that you certify the Developer Certificate of Origin below for
that commit: that you may contribute it under the project's license. `git commit -s`
adds the line:

```
Signed-off-by: Your Name <you@example.com>
```

A pull request whose commits are not all signed off cannot be merged. To sign off the
commits of a branch afterwards: `git rebase --signoff main`.

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## Interoperability, DRM and third-party material

Cider is GPL-3.0-or-later and interoperates with user-supplied macOS system materials.
Do not commit:

- Apple OS images, firmware binaries, kexts, `dyld`/framework binaries, shared caches,
  device trees, private SDKs or other Apple closed-source components; keep them as external
  user-supplied inputs;
- code under a license the GPL, version 3, does not allow to be combined with it.

Reverse engineering for interoperability, documenting observed interface constants, public
keys or algorithms, and writing OS-image compatibility logic (for example the DSMOS page
transform and the public AppleSMC OSK values in `ports/dsmos`) are allowed; no blanket
clean-room rule applies. Do not implement or assist DRM circumvention (FairPlay, App Store
app encryption, activation). Interface names, syscall/MIG numbers, structure layouts and
generated tables such as `kernel/gen/` are compatibility data, not copied code.

Code from another project under a compatible license (MIT, BSD, Apache-2.0, LGPL, GPL)
keeps its copyright notice and license, and the commit says where it came from.

---

## 中文指南

### 问题、讨论和 Pull Request

每个 issue、discussion 和 pull request 都会被阅读；每个 Pull Request 会先经过自动审查。
@ 维护者不会让事情提前，回复是批量处理的，不会随通知到达而立即回复；在同一个或另一个
thread 中再次催促也不会。仅在确实需要时提及维护者：存在分歧、需要维护者做决定，或需要
协调多个 issue 或 Pull Request。并在评论中说明需要什么。其他情况下，有帮助的是表单要求
的内容：bug 的日志，以及 Pull Request 中你运行了什么、看到了什么。

### 上游 iDroid 改动

我们会不定期合入 upstream iDroid 的改动；向上游提交的贡献也会在合并时被一并引入。
因此，属于共享 iDroid 代码的修复应保持易于提交到上游，而不是只隔离在本仓库里。请将
Linux 与 x86_64 移植放在 `ports/`，通过 `ports/api/` 的接口和 K1–K7 适配层实现，不要
复制上游单元。上游的 "direct" `kernel/` 单元必须保持逐字节一致；有意修改并纳入 manifest
的补丁遵循 `AGENTS.md` 中的来源规则。不要仅为形式上的独立而重写已经工作的代码。

### Cider 启动器、桌面与 GPU 改动

图形启动器位于 `ui/`，通过 `scripts/cider-ui.sh` 启动。它的 Python 后端和辅助测试不需要
显示器、Qt 或 macOS 根目录：

```bash
python3 -B -m unittest -v ui/test_launcher.py
python3 -B -m unittest -v tests/host/test_run_macos_desktop.py
for f in scripts/cider-ui.sh scripts/build-cider-dmabuf.sh scripts/run-macos-desktop.sh scripts/restore-dev-env.sh; do
    bash -n "$f"
done
```

QML 改动应附带受影响界面的截图，在相关情况下包括浅色/深色或窄窗口状态，并说明所使用的
Linux/Wayland 环境。不要提交个人启动器配置
（`${XDG_CONFIG_HOME:-$HOME/.config}/cider-framework/launcher.json`）、macOS 根目录、
overlay/状态目录、`build/` 或 `work/`。测试时使用 `CIDER_UI_CONFIG` 指向临时路径，并保持
JSON 配置格式向后兼容只读 `.ini` 导入和读取失败时暂停保存的行为。

针对 `reims-vgpu` 或 `metal2vulkan` 的 GPU 改动应放在 `gpu/patches/<source>/` 下，使用
无编号的 `<slug>.patch` 文件，按应用顺序列入 `series`，并带有 `Upstream-Status:` trailer；
参见 [gpu/README.md](gpu/README.md)。不要直接修改 `work/` 中的源码，也不要提交构建产物。
用 `scripts/test-gpu-patches.sh series` 检查补丁序列；补丁必须能够应用，并在执行
`scripts/gpu-sources.sh save` 后保持不变。

CI 会运行 DCO/SPDX 和 GPU 补丁规范检查以及 `scripts/test_*.py`；Test workflow 会在
`ui/` 和 `scripts/cider-ui.sh` 变更时选择启动器测试，在桌面和恢复脚本变更时选择宿主
Python 测试，对 shell 脚本做语法检查，并运行相关的宿主/客体构建。新增测试路径时，请更新
`.github/workflows/test.yml` 中的 `plan` job，并在 `scripts/test_ci_plan.py` 中覆盖它。

### Android 设置与翻译

新增设置、修改用户可见文本或提交仅翻译的 Pull Request 时，参见
[Settings and translations](docs/settings-and-translations.md)。在仓库根目录运行
`python3 scripts/check-translations.py` 检查资源。要查看某种语言缺少哪些条目，例如添加
`--missing values-es`。

### 许可证

iDroid 使用 GNU GPL 第 3 版或更高版本（[LICENSE](LICENSE)）。你的贡献适用所在文件的
许可证；除非文件另有说明，否则为 GPL：你保留版权，项目和其他所有人依据该许可证获得
你的作品。每个源文件都在第一行（或 `#!` 之后的第二行）标明许可证：

```
// SPDX-License-Identifier: GPL-3.0-or-later
```

新增文件必须带有这一行。例外是属于其他项目工作的文件，适用这些项目的许可证：

| 路径 | 许可证 |
| --- | --- |
| `gpu/patches/`、`gpu/bundle/compat/` | 针对 reims-vgpu 和 metal2vulkan 的改动及其构建所用内容：按其上游许可证 `GPL-2.0-or-later OR LGPL-3.0-or-later` |
| `tools/fwprep/aea/` | MIT，归其作者所有（[其 LICENSE](tools/fwprep/aea/LICENSE)） |

### 签署（Developer Certificate of Origin）

每个 commit 都带有 `Signed-off-by:` 行，包含可联系到你的姓名和地址。姓名可以是你的真实
姓名，也可以是持续使用的化名（例如 GitHub 用户名）；地址可以是 GitHub noreply 地址
（`<id>+<username>@users.noreply.github.com`，可在 Settings → Emails 中查看）。不接受匿名
签署。该行表示你为对应 commit 认证 Developer Certificate of Origin 的条款，确认你有权
依据项目许可证贡献它。`git commit -s` 会自动添加这一行：

```
Signed-off-by: Your Name <you@example.com>
```

提交没有全部签署的 Pull Request 不能被合并。如需事后为分支上的提交补签：
`git rebase --signoff main`。完整的 Developer Certificate of Origin 1.1 英文条款见本文件
上方的 [Sign-off (Developer Certificate of Origin)](#sign-off-developer-certificate-of-origin)，
英文原文具有正式效力。

### 互操作性、DRM 与第三方材料

Cider 使用 GPL-3.0-or-later，并与用户自行提供的 macOS 系统材料进行互操作。不要提交：

- Apple 操作系统镜像、固件二进制、kext、`dyld`/framework 二进制、共享缓存、device tree、
  私有 SDK 或其他 Apple 闭源组件；请将它们作为外部用户提供的输入；
- GPL 第 3 版不允许与其组合的许可证下的代码。

允许为互操作性进行逆向工程、记录观察到的接口常量、公钥或算法，以及编写 OS 镜像兼容逻辑
（例如 `ports/dsmos` 中的 DSMOS 页转换和公开的 AppleSMC OSK 值）；没有一刀切的净室限制。
不要实现或协助 DRM 规避（FairPlay、App Store 应用加密、激活）。接口名称、syscall/MIG 编号、
结构布局以及 `kernel/gen/` 等生成表属于兼容性数据，不属于复制的代码。

采用兼容许可证（MIT、BSD、Apache-2.0、LGPL、GPL）的其他项目代码需保留其版权声明和许可证，
并在 commit 中说明来源。
