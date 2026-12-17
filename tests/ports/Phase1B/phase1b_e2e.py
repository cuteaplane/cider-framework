#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Phase 1B end-to-end integration test for the Cider `cider` runner.

Exercises one real x86_64 guest Mach-O against `cider --root <tmp_rootfs>`:
  1. Commpage signature read from 0x7FFFFFE00000 (B3),
  2. BSD sysctl(CTL_HW, HW_MACHINE) == "x86_64" served from the same B3
     MachineInfo snapshot,
  3. machdep 0x3000003 (thread_fast_set_cthread_self) + %gs:0 readback (B4/B5),
  4. open/read/fstat64/close of /payload.txt inside the virtual rootfs (B5),
  5. BSD write(1, ...) output and exit(0).

Positive runs cover a thin dynamic Mach-O and a FAT universal (arm64 decoy +
x86_64 dynamic slice), plus --load-only. Negative runs cover arm64-only FAT
rejection under --root and the unchanged Phase 1A static-mode rejection when
--root is omitted.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
MAKE_GUEST = SCRIPT_DIR / "make_guest.py"

ROOTFS_FILE = "payload.txt"
ROOTFS_CONTENT = b"cider-phase1b-rootfs"
EXPECTED_STDOUT = (
    b"cp:commpage 64-bit\n"
    b"sysctl:x86_64\n"
    b"tsd:OK\n"
    b"file:" + ROOTFS_CONTENT + b"\n"
)

BANNER_RE = re.compile(
    r"^ALL Drivers OK!\n"
    r"Hooray!\n"
    r"Welcome to Cider Framework Environment alpha 0\.1\.([0-9a-f]+|dev) !\n$"
)


def is_official_banner(stderr: bytes) -> bool:
    try:
        text = stderr.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return BANNER_RE.match(text) is not None


class CaseFailure(RuntimeError):
    pass


def run_cider(cider: str, args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [cider, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def check(condition: bool, message: str) -> None:
    if not condition:
        raise CaseFailure(message)


def expect_success(
    cider: str, args: list[str], expected_stdout: bytes, case_name: str
) -> None:
    proc = run_cider(cider, args)
    if proc.returncode != 0 or proc.stdout != expected_stdout or not is_official_banner(proc.stderr):
        raise CaseFailure(
            f"{case_name} failed:\n"
            f"  args: {args}\n"
            f"  exit: {proc.returncode}\n"
            f"  stdout: {proc.stdout!r}\n"
            f"  stderr: {proc.stderr!r}\n"
            f"  expected stdout: {expected_stdout!r}"
        )


def expect_rejected(
    cider: str, args: list[str], case_name: str, require_banner: bool = True
) -> None:
    proc = run_cider(cider, args)
    if proc.returncode == 0 or proc.stdout != b"":
        raise CaseFailure(
            f"{case_name} should be rejected:\n"
            f"  args: {args}\n"
            f"  exit: {proc.returncode}\n"
            f"  stdout: {proc.stdout!r}\n"
            f"  stderr: {proc.stderr!r}"
        )
    if require_banner and not proc.stderr.startswith(b"ALL Drivers OK!\n"):
        raise CaseFailure(
            f"{case_name}: expected startup banner on stderr, got {proc.stderr!r}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cider", required=True, help="path to built cider runner")
    parser.add_argument(
        "--work-dir",
        default=None,
        help="directory for generated rootfs and fixtures (default: temp dir)",
    )
    args = parser.parse_args(argv)

    if not Path(args.cider).is_file():
        print(f"phase1b_e2e: cider runner not found: {args.cider}", file=sys.stderr)
        return 2

    if args.work_dir:
        work_dir = Path(args.work_dir)
        if work_dir.exists():
            shutil.rmtree(work_dir)
        work_dir.mkdir(parents=True)
    else:
        work_dir = Path(__import__("tempfile").mkdtemp(prefix="cider_phase1b_"))

    rootfs = work_dir / "rootfs"
    fixtures_dir = work_dir / "fixtures"
    rootfs.mkdir()
    (rootfs / ROOTFS_FILE).write_bytes(ROOTFS_CONTENT)

    proc = subprocess.run(
        [sys.executable, str(MAKE_GUEST), "--out-dir", str(fixtures_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        print(
            f"phase1b_e2e: fixture generation failed: "
            f"{proc.stderr.decode('utf-8', errors='replace')}",
            file=sys.stderr,
        )
        return 1
    print(proc.stdout.decode("utf-8", errors="replace").strip())

    thin = fixtures_dir / "guest_dynamic_thin.macho"
    fat = fixtures_dir / "guest_dynamic_fat.macho"
    arm_only_fat = fixtures_dir / "guest_arm64_only_fat.macho"

    cases = [
        (
            "thin-dynamic-e2e",
            lambda: expect_success(
                args.cider,
                ["--root", str(rootfs), str(thin)],
                EXPECTED_STDOUT,
                "thin-dynamic-e2e",
            ),
        ),
        (
            "fat-universal-e2e",
            lambda: expect_success(
                args.cider,
                ["--root", str(rootfs), str(fat)],
                EXPECTED_STDOUT,
                "fat-universal-e2e",
            ),
        ),
        (
            "root-equals-form",
            lambda: expect_success(
                args.cider,
                [f"--root={rootfs}", str(thin)],
                EXPECTED_STDOUT,
                "root-equals-form",
            ),
        ),
        (
            "load-only",
            lambda: expect_success(
                args.cider,
                ["--load-only", "--root", str(rootfs), str(thin)],
                b"",
                "load-only",
            ),
        ),
        (
            "arm64-only-fat-rejected",
            lambda: expect_rejected(
                args.cider,
                ["--root", str(rootfs), str(arm_only_fat)],
                "arm64-only-fat-rejected",
            ),
        ),
        (
            "static-mode-rejects-dynamic",
            lambda: expect_rejected(
                args.cider,
                [str(thin)],
                "static-mode-rejects-dynamic",
            ),
        ),
    ]

    failed = 0
    for name, fn in cases:
        try:
            fn()
        except CaseFailure as exc:
            failed += 1
            print(f"FAIL {name}: {exc}", file=sys.stderr)
        else:
            print(f"PASS {name}")

    # Verify --help advertises --root.
    help_proc = run_cider(args.cider, ["--help"])
    if (
        help_proc.returncode != 0
        or b"--root <rootfs-dir>" not in help_proc.stderr
        or not help_proc.stderr.startswith(b"ALL Drivers OK!\n")
    ):
        failed += 1
        print(f"FAIL help-shows-root: {help_proc.stderr!r}", file=sys.stderr)
    else:
        print("PASS help-shows-root")

    if failed:
        print(f"phase1b_e2e: FAILED ({failed} failure(s))", file=sys.stderr)
        return 1
    print(f"phase1b_e2e: PASSED ({len(cases) + 1} case(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
