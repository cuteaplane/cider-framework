#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Select the Ports (ORD / DISP) CI suites from changed repository paths.

ORD selects the ordinary guest/regression CTest group (``ctest -L ord``) in a
ports build with ``CIDER_BUILD_UNROSETTA2=ON``. DISP selects the synthetic
display tests: the headless host panel tests and the integrated Intel
display/surface tests, built without an ARM engine. Desktop acceptance (DESK)
paths are intentionally not selected; this script never enables desktop,
Wayland, GPU, or Apple service tests.

Input is a list of changed paths, either as positional arguments or one path
per line on stdin. Output is written as ``ord=<true|false>`` and
``disp=<true|false>`` lines; ``--github-output`` also appends them to the file
named by ``$GITHUB_OUTPUT``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

# Shared build/registration inputs that can affect both suites.
SHARED_PREFIXES = (
    "kernel/",
    "ports/api/",
    "ports/cmake/",
    "ports/arch/arm64/contract/",
    "ports/arch/arm64/vm/",
    "guest/installer/",
    "ports/host/linux/vm/",
    "ports/upstream/memory/",
    "scripts/ci/",
)
SHARED_EXACT = (
    "CMakeLists.txt",
    "CMakePresets.json",
    ".github/workflows/ports.yml",
    "ports/CMakeLists.txt",
    "ports/host/linux/platform_clock.h",
    "ports/upstream/CMakeLists.txt",
    "ports/upstream.lock",
)

# ORD ordinary guest/regression sources and tests.
ORD_PREFIXES = (
    "ports/arch/arm64/",
    "ports/arch/x86_64/",
    "ports/dsmos/",
    "ports/host/linux/audio/",
    "ports/host/linux/image/",
    "ports/host/linux/sud/",
    "ports/runner/",
    "ports/session/",
    "ports/unrosetta2/",
    "ports/upstream/audit/",
    "ports/upstream/boot/",
    "ports/upstream/bsd/",
    "ports/upstream/dispatch/",
    "ports/upstream/loader/",
    "ports/upstream/machine/",
    "ports/upstream/manifest/",
    "ports/upstream/signal/",
    "ports/upstream/tests/",
    "ports/upstream/threads/",
    "tests/ports/",
)
ORD_EXACT = (
    "ports/upstream/devices/CMakeLists.txt",
)

# DISP synthetic display sources and tests.
DISP_PREFIXES = (
    "ports/host/linux/panel/",
    "ports/upstream/devices/display/",
)
DISP_EXACT = (
    "ports/upstream/devices/CMakeLists.txt",
    "ports/upstream/tests/CMakeLists.txt",
)

IGNORED_SUFFIXES = (".md",)
IGNORED_PREFIXES = ("build/", "work/")


def matches(path: str, prefixes: tuple[str, ...], exact: tuple[str, ...]) -> bool:
    return path in exact or path.startswith(prefixes)


def classify(path: str) -> tuple[bool, bool, str]:
    if path.endswith(IGNORED_SUFFIXES):
        return False, False, "documentation"
    if path.startswith(IGNORED_PREFIXES):
        return False, False, "local build/work tree"
    shared = matches(path, SHARED_PREFIXES, SHARED_EXACT)
    ord_selected = shared or matches(path, ORD_PREFIXES, ORD_EXACT)
    disp_selected = shared or matches(path, DISP_PREFIXES, DISP_EXACT)
    if ord_selected or disp_selected:
        return ord_selected, disp_selected, "selected"
    return False, False, "disabled/ignored path"


def emit(ord_selected: bool, disp_selected: bool, github_output: Path | None) -> None:
    lines = [
        f"ord={'true' if ord_selected else 'false'}",
        f"disp={'true' if disp_selected else 'false'}",
    ]
    for line in lines:
        print(line)
    if github_output is not None:
        with github_output.open("a", encoding="utf-8") as out:
            for line in lines:
                out.write(line + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--github-output",
        type=Path,
        metavar="FILE",
        help="append ord/disp outputs to this file (for $GITHUB_OUTPUT)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--all", action="store_true", help="select both suites")
    group.add_argument("--none", action="store_true", help="select neither suite")
    parser.add_argument("paths", nargs="*", help="changed paths (default: stdin)")
    args = parser.parse_args()

    if args.all:
        ord_selected = disp_selected = True
        print("plan: all suites selected")
    elif args.none:
        ord_selected = disp_selected = False
        print("plan: no suites selected")
    else:
        paths = args.paths
        if not paths:
            if sys.stdin.isatty():
                parser.error("no changed paths given on the command line or stdin")
            paths = [line.strip() for line in sys.stdin if line.strip()]
        ord_selected = False
        disp_selected = False
        for path in paths:
            ord_path, disp_path, reason = classify(path)
            ord_selected = ord_selected or ord_path
            disp_selected = disp_selected or disp_path
            print(
                f"plan: {path}: ord={'true' if ord_path else 'false'} "
                f"disp={'true' if disp_path else 'false'} ({reason})"
            )
        print(
            f"plan: selected ord={'true' if ord_selected else 'false'} "
            f"disp={'true' if disp_selected else 'false'}"
        )

    emit(ord_selected, disp_selected, args.github_output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
