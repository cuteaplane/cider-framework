#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""D1 end-to-end test: `cider --root <dir> --dyld -- <guest> [args...]`.

Builds synthetic MH_DYLINKER / MH_EXECUTE fixtures, creates temporary rootfs
trees, and verifies:
  - --load-only preflight diagnostics (main_mh, first RIP ownership, stack);
  - entry lands on the disk MH_DYLINKER (marker + exit 42) rather than the
    main image's LC_MAIN (which would print a bad marker and exit 77);
  - KernelArgs main_mh/argc/argv/apple[] are verified inside the interpreter;
  - FAT universal main executable works through B2 slice selection;
  - missing interpreter, wrong LC_ID_DYLINKER identity and non-MH_DYLINKER
    interpreter are rejected before entering guest code;
  - --dyld CLI errors return usage exit code 2.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
MAKE_FIXTURES = SCRIPT_DIR / "make_d1_fixtures.py"

SUCCESS_STDOUT = b"D1-DYLINKER-MARKER main_mh=0x100000000 argc=3\n"
BANNER_RE = re.compile(
    r"^ALL Drivers OK!\n"
    r"Hooray!\n"
    r"Welcome to Cider Framework Environment alpha 0\.1\.([0-9a-f]+|dev) !\n"
)


class CaseFailure(RuntimeError):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise CaseFailure(msg)


def run_cider(cider: str, args: list[str], timeout: float = 20.0):
    return subprocess.run(
        [cider, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def check_banner_prefix(stderr: bytes, label: str) -> str:
    text = stderr.decode("utf-8", errors="replace")
    match = BANNER_RE.match(text)
    check(match is not None, f"{label}: missing/malformed 3-line banner: {text[:200]!r}")
    return text[match.end():]


def write_rootfs(root: Path, main_src: Path, dyld_src: Path | None) -> None:
    (root / "usr" / "bin").mkdir(parents=True, exist_ok=True)
    (root / "usr" / "lib").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(main_src, root / "usr" / "bin" / "d1-main")
    if dyld_src is not None:
        shutil.copyfile(dyld_src, root / "usr" / "lib" / "dyld")


def case_load_only(cider: str, rootfs: Path) -> None:
    proc = run_cider(
        cider,
        ["--root", str(rootfs), "--dyld", "--load-only", "--", "/usr/bin/d1-main", "alpha", "-m"],
    )
    check(proc.returncode == 0, f"load-only exit {proc.returncode} stderr={proc.stderr!r}")
    check(proc.stdout == b"", f"load-only polluted stdout: {proc.stdout!r}")
    rest = check_banner_prefix(proc.stderr, "load-only")
    required = [
        "cider[dyld-preflight]: guest=/usr/bin/d1-main interpreter=/usr/lib/dyld",
        "main_image=MH_EXECUTE main_mh=0x100000000 main_entry=0x100000400",
        "interpreter_image=MH_DYLINKER dyld_mh=0x700000000000 "
        "first_rip=0x700000000400 first_rip_image=dyld first_rip_rel=0x400",
        "cache_ready=0",
        "mapped_segments=3 stack_check=ok",
        "argc=3 apple_count=10",
    ]
    for needle in required:
        check(needle in rest, f"load-only missing {needle!r} in:\n{rest}")


def case_run(cider: str, rootfs: Path, label: str) -> None:
    proc = run_cider(
        cider,
        ["--root", str(rootfs), "--dyld", "--", "/usr/bin/d1-main", "alpha", "-m"],
    )
    check(
        proc.returncode == 42,
        f"{label}: expected exit 42 from dyld marker, got {proc.returncode}; "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}",
    )
    check(
        proc.stdout == SUCCESS_STDOUT,
        f"{label}: stdout mismatch: got {proc.stdout!r}",
    )
    rest = check_banner_prefix(proc.stderr, label)
    check(
        b"D1-MAIN-ENTRY-SHOULD-NOT-RUN" not in proc.stdout
        and "D1-MAIN-ENTRY-SHOULD-NOT-RUN" not in rest,
        f"{label}: main LC_MAIN entry was executed instead of dyld",
    )
    check(
        "cider[dyld-trace]: first_rip=0x700000000400 first_rip_image=dyld "
        "first_rip_rel=0x400 guest=/usr/bin/d1-main" in rest,
        f"{label}: trace header missing dyld first-RIP ownership:\n{rest}",
    )
    check(
        "img=dyld+0x" in rest and "class=bsd call=4" in rest and "class=bsd call=1" in rest,
        f"{label}: trace ring did not record dyld write/exit traps:\n{rest}",
    )


def case_rejected(
    cider: str, args: list[str], label: str, expected_rc: int, needle: str = ""
) -> None:
    proc = run_cider(cider, args)
    check(
        proc.returncode == expected_rc,
        f"{label}: expected exit {expected_rc}, got {proc.returncode}; "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}",
    )
    check(proc.stdout == b"", f"{label}: expected empty stdout, got {proc.stdout!r}")
    rest = check_banner_prefix(proc.stderr, label)
    if needle:
        check(needle in rest, f"{label}: missing {needle!r} in stderr:\n{rest}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cider", required=True)
    parser.add_argument("--work-dir", default=None)
    args = parser.parse_args(argv)

    if not Path(args.cider).is_file():
        print(f"d1_e2e: cider not found: {args.cider}", file=sys.stderr)
        return 2

    if args.work_dir:
        work = Path(args.work_dir)
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
    else:
        work = Path(__import__("tempfile").mkdtemp(prefix="cider_d1_"))

    fixtures = work / "fixtures"
    gen = subprocess.run(
        [sys.executable, str(MAKE_FIXTURES), "--asm-dir", str(SCRIPT_DIR),
         "--out-dir", str(fixtures)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if gen.returncode != 0:
        print(
            f"d1_e2e: fixture generation failed: "
            f"{gen.stderr.decode('utf-8', errors='replace')}",
            file=sys.stderr,
        )
        return 1
    print(gen.stdout.decode("utf-8", errors="replace").strip())

    rootfs = work / "rootfs"
    rootfs_fat = work / "rootfs_fat"
    rootfs_missing = work / "rootfs_missing"
    rootfs_bad_id = work / "rootfs_bad_id"
    rootfs_not_dyld = work / "rootfs_not_dyld"
    write_rootfs(rootfs, fixtures / "main_bad.macho", fixtures / "dyld_thin.macho")
    write_rootfs(rootfs_fat, fixtures / "main_bad_fat.macho", fixtures / "dyld_thin.macho")
    write_rootfs(rootfs_missing, fixtures / "main_bad.macho", None)
    write_rootfs(rootfs_bad_id, fixtures / "main_bad.macho", fixtures / "dyld_bad_id.macho")
    write_rootfs(rootfs_not_dyld, fixtures / "main_bad.macho", fixtures / "main_bad.macho")

    cases = [
        ("load-only-preflight", lambda: case_load_only(args.cider, rootfs)),
        ("dyld-thin-entry", lambda: case_run(args.cider, rootfs, "dyld-thin-entry")),
        ("dyld-fat-main", lambda: case_run(args.cider, rootfs_fat, "dyld-fat-main")),
        (
            "missing-interpreter",
            lambda: case_rejected(
                args.cider,
                ["--root", str(rootfs_missing), "--dyld", "--", "/usr/bin/d1-main"],
                "missing-interpreter",
                1,
                "guest path is not a regular file: /usr/lib/dyld",
            ),
        ),
        (
            "bad-id-dylinker",
            lambda: case_rejected(
                args.cider,
                ["--root", str(rootfs_bad_id), "--dyld", "--", "/usr/bin/d1-main"],
                "bad-id-dylinker",
                1,
                "interpreter identity mismatch",
            ),
        ),
        (
            "not-a-dylinker",
            lambda: case_rejected(
                args.cider,
                ["--root", str(rootfs_not_dyld), "--dyld", "--", "/usr/bin/d1-main"],
                "not-a-dylinker",
                1,
                "interpreter rejected",
            ),
        ),
        (
            "dyld-without-root",
            lambda: case_rejected(
                args.cider, ["--dyld", "--", "/usr/bin/d1-main"],
                "dyld-without-root", 2, "--dyld requires --root",
            ),
        ),
        (
            "relative-guest-path",
            lambda: case_rejected(
                args.cider, ["--root", str(rootfs), "--dyld", "--", "usr/bin/d1-main"],
                "relative-guest-path", 2, "absolute guest path",
            ),
        ),
        (
            "missing-guest-path",
            lambda: case_rejected(
                args.cider, ["--root", str(rootfs), "--dyld"],
                "missing-guest-path", 2, "missing guest path",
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

    help_proc = run_cider(args.cider, ["--help"])
    if (
        help_proc.returncode != 0
        or b"--dyld" not in help_proc.stderr
        or b"--root <rootfs-dir>" not in help_proc.stderr
    ):
        failed += 1
        print(f"FAIL help-shows-dyld: {help_proc.stderr!r}", file=sys.stderr)
    else:
        print("PASS help-shows-dyld")

    if failed:
        print(f"d1_e2e: FAILED ({failed} failure(s))", file=sys.stderr)
        return 1
    print(f"d1_e2e: PASSED ({len(cases) + 1} case(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
