# Contributing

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
