# Contributing

[English](#contributing) | [中文](#中文指南)

## Issues and pull requests

Issues and PRs are very welcome!

Before opening an issue, check whether someone has already reported the same problem. For bug reports, include the Cider commit, host distribution, kernel version, macOS version, steps to reproduce, and relevant logs. Remember to remove personal information from the logs.

For a PR, briefly explain what you changed, why, and how you tested it. Keep unrelated changes in separate PRs. Vibe coding and AI-assisted contributions are welcome too, but you are responsible for what you submit. Review and test your work before contributing. Letting the AI loose and taking a completely hands-off approach usually ends badly...

PRs go through automated review first. Maintainers handle issues, discussions, and PRs in batches. Repeated reminders are unlikely to speed things up (and may even annoy us!). If you need a maintainer to make a decision or coordinate several pieces of work, feel free to tag them directly.

## Working with upstream iDroid

Cider uses [iDroid](https://github.com/tiann/iDroid)'s ikernel. Fixes that belong upstream will make their way into Cider when we merge upstream changes.

Keep Linux and x86_64-specific code in `ports/`. Do not copy upstream implementation files into the port. Files marked as `direct` in the upstream manifest should stay as close as possible to their corresponding upstream versions. Record necessary changes in the manifest and follow the provenance rules in [AGENTS.md](AGENTS.md).

There is no need to rewrite code that already works just to make Cider independent of iDroid. If you use vibe coding, keep this in mind when directing the AI.

## Launcher and GPU

The launcher lives in `ui/`. For QML changes, include screenshots and mention the desktop environment used for testing. Check light and dark themes and narrow-window layouts where applicable.

Keep launcher settings backward-compatible. Use a temporary configuration for testing rather than your usual configuration.

The launcher unit tests do not require a display, Qt, or a macOS root filesystem:

```bash
python3 -B -m unittest -v ui/test_launcher.py
```

GPU patches belong in `gpu/patches/<source>/`. Use unnumbered `<slug>.patch` filenames, add them to `series`, and include an `Upstream-Status:` trailer. See [gpu/README.md](gpu/README.md) for the conventions. Do not modify dependency sources checked out in `work/` directly.

## Tests and CI

Run the tests relevant to your changes before opening a PR. Add regression tests when practical for bug fixes. If you lack the necessary hardware, simply state that you haven't tested it on hardware.

CI checks DCO sign-offs, SPDX identifiers and GPU patches. Linux host, launcher and fwprep checks are selected in `.github/workflows/test.yml`; synthetic ARM64e and display checks use `.github/workflows/ports.yml` and `scripts/ci/ports_paths.py`. Update the corresponding path filters and `scripts/test_ci_plan.py` when adding coverage. CI does not download Apple firmware or boot a real desktop.

Do not commit `build/`, `work/`, personal configuration, local system materials, or session data.

## License

Cider is licensed under the GNU GPL, version 3 or later ([LICENSE](LICENSE)). Contributions follow the license of the file they go into, and contributors retain their copyright.

New source files must carry the appropriate SPDX identifier, usually:

```cpp
// SPDX-License-Identifier: GPL-3.0-or-later
```

The following directories use different licenses:

- `gpu/patches/`, `gpu/bundle/compat/`: GPL-2.0-or-later OR LGPL-3.0-or-later
- `tools/fwprep/aea/`: MIT

When using code from another project, check that its license is compatible, retain the original copyright and license notices, and identify the source in the commit.

Do not submit Apple OS images, firmware, private SDKs, system binaries, or other closed-source components. Make sure you have the right to contribute the material. Interoperability contributions are welcome, but they will receive closer review to ensure compliance.

No DRM circumvention, please. We'd rather not die that soon.

## Developer Certificate of Origin (DCO)

Every commit must be signed off. This is a tradition we inherited from upstream.

You can use your real name or a pseudonym you use consistently, along with a reachable email address. A GitHub noreply address is fine.

Use:

```bash
git commit -s
```

The commit message will contain:

```text
Signed-off-by: Your Name <you@example.com>
```

PRs containing unsigned commits cannot be merged. If you forgot to sign off earlier commits, you can use `git rebase --signoff main` before pushing.

## 中文指南

### Issue 和 Pull Request

我们非常欢迎 Issues 和 PR！

提交 Issue 前，请先确认是否已有相同的问题。报告 Bug 时，请注明 Cider 的提交版本、宿主发行版、内核版本、macOS 版本及复现步骤，并附上相关日志。请记得删去日志中的个人信息。

提交 PR 时，简单说明一下改了什么、为什么要改，以及如何测试。无关的修改请分开提交。使用了 Vibe Coding 和 AI 辅助的贡献同样受到欢迎，但是这意味着你对自己的贡献负责，请在做出贡献前加以审视和测试，放任 AI，自己当甩手掌柜，一般会出现很糟糕的结果......

PR 会先经过自动审查。维护者会集中处理 Issue、Discussion 和 PR，重复提醒大概率没办法加快处理速度（甚至可能引起反感！）。如果有需要维护者决定的事情，或者需要协调几项工作，可以直接 @ 维护者。

### 与 iDroid 上游的关系

Cider 使用 [iDroid](https://github.com/tiann/iDroid) 的 ikernel。适合提交到上游的修复，会在合并中被我们一并吃到。

Linux 和 x86_64 专属代码放在 `ports/`，不要将上游实现文件复制到移植层。上游清单中标记为 `direct` 的文件应尽量与对应的上游版本保持一致。必要的修改应记录在清单中，并遵循 [AGENTS.md](AGENTS.md) 中的源码溯源规则。

没有必要为了让 Cider 独立于 iDroid 而重写已经正常工作的代码，如果你使用 Vibe Coding，在 AI 处理时，请注意这一点。

### 启动器和 GPU

启动器位于 `ui/`。修改 QML 界面时，请附上截图，注明测试所用的桌面环境，并根据需要检查亮色、暗色主题及窄窗口下的显示效果。

启动器配置应保持向后兼容。测试时使用临时配置，不要使用自己的日常配置。

启动器的单元测试不需要显示环境、Qt 或 macOS 根文件系统：

```bash
python3 -B -m unittest -v ui/test_launcher.py
```

GPU 相关补丁放在 `gpu/patches/<source>/`，采用不带编号的 `<slug>.patch` 文件名，添加到 `series`，并注明 `Upstream-Status:`。具体规范见 [gpu/README.md](gpu/README.md)。不要直接修改 `work/` 中检出的依赖源码。

### 测试与 CI

提交 PR 前，请运行与修改相关的测试。修复 Bug 时，条件允许的话应补充回归测试。如果缺少必要的硬件，请直接注明未实测。

CI 会检查 DCO 签署、SPDX 标识及 GPU 补丁。Linux 宿主、启动器和 fwprep 检查由 `.github/workflows/test.yml` 选择；ARM64e 和显示合成测试由 `.github/workflows/ports.yml` 及 `scripts/ci/ports_paths.py` 选择。新增测试时，请同步更新相应路径规则及 `scripts/test_ci_plan.py`。CI 不下载 Apple 固件，也不启动真实桌面。

不要提交 `build/`、`work/`、个人配置、本地系统材料或会话数据。

### 许可证

Cider 采用 GNU GPL 第 3 版或更高版本发布，详见 [LICENSE](LICENSE)。贡献代码沿用所在文件的许可证，贡献者保留自己的著作权。

新建源文件须包含相应的 SPDX 标识，通常为：

```cpp
// SPDX-License-Identifier: GPL-3.0-or-later
```

以下目录采用不同的许可证：

- `gpu/patches/`、`gpu/bundle/compat/`：GPL-2.0-or-later OR LGPL-3.0-or-later
- `tools/fwprep/aea/`：MIT

使用其他项目的代码时，请确认许可证兼容，保留原有版权及许可证声明，并在提交中注明来源。

请勿提交 Apple 系统镜像、固件、私有 SDK、系统二进制文件及其他闭源组件。提交的材料须具有相应授权。可以有互操作性方面的贡献，但是这种贡献会受到更严格的审查，以确保合规性。

不接受 DRM 绕过，我们不想死那么快呢还

### 开发者来源证明（DCO）

每个 commit 都必须签署 DCO，这个规定来自于上游传统。

可以使用真实姓名或长期使用的网名，以及能够联系到你的邮箱。GitHub 的 noreply 邮箱也可以。

提交时使用：

```bash
git commit -s
```

commit message 中将包含：

```text
Signed-off-by: Your Name <you@example.com>
```

含有未签署 commit 的 PR 无法合并。如果之前忘记签署，可以在推送前使用 `git rebase --signoff main` 补签。

DCO 1.1 正文见下方英文原文。中文大意是：贡献者保证自己创作或有权提交相关代码，遵守对应许可证，并知晓贡献内容和签署信息将公开保存。

---

## Developer Certificate of Origin 1.1 (original text)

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
