#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the read-only guest VFS through a synthetic dynamic ARM64 image."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import dynamic  # noqa: E402
import guest  # noqa: E402

SYS_READ = 3
SYS_OPEN = 5
SYS_CLOSE = 6
SYS_READLINK = 58
SYS_LSEEK = 199
SYS_STAT64 = 338
SYS_FSTAT64 = 339
SYS_GETENTROPY = 500


def sub_imm(a: guest.Arm64, rd: int, rn: int, imm: int) -> None:
    if not 0 <= imm <= 0xFFF:
        raise ValueError(imm)
    a.emit(0xD1000000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))


def call(a: guest.Arm64, number: int) -> None:
    a.mov_const(16, number)
    a.svc()


def build_app() -> bytes:
    content = b"vfs-ok!\n"
    a = guest.Arm64()
    sub_imm(a, 31, 31, 176)  # stack: data @ +0, stat64 @ +16

    # open("/test.txt", O_RDONLY)
    a.adr(0, "path")
    a.movz(1, 0)
    a.movz(2, 0)
    call(a, SYS_OPEN)
    a.b_cond(guest.COND_CS, "fail")
    a.mov_reg(19, 0)

    # read(fd, sp, 8)
    a.mov_reg(0, 19)
    a.add_imm(1, 31, 0)
    a.movz(2, len(content))
    call(a, SYS_READ)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, len(content))
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 0)
    a.mov_const(10, int.from_bytes(content, "little"))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    # fstat64(fd, sp + 16): size is at offset 96 in Darwin stat64.
    a.mov_reg(0, 19)
    a.add_imm(1, 31, 16)
    call(a, SYS_FSTAT64)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 16 + 96)
    a.movz(10, len(content))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    # lseek(fd, 0, SEEK_SET) and close(fd).
    a.mov_reg(0, 19)
    a.movz(1, 0)
    a.movz(2, 0)
    call(a, SYS_LSEEK)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")
    a.mov_reg(0, 19)
    call(a, SYS_CLOSE)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")

    # Opening a root file for write must fail with EROFS.
    a.adr(0, "path")
    a.movz(1, 1)
    a.movz(2, 0)
    call(a, SYS_OPEN)
    a.b_cond(guest.COND_CC, "fail")
    a.cmp_imm(0, 30)
    a.b_cond(guest.COND_NE, "fail")

    # stat64("/test.txt", sp + 16) and readlink("/link", sp, 16).
    a.adr(0, "path")
    a.add_imm(1, 31, 16)
    call(a, SYS_STAT64)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 16 + 96)
    a.movz(10, len(content))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    a.adr(0, "link")
    a.add_imm(1, 31, 0)
    a.movz(2, 16)
    call(a, SYS_READLINK)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, len(b"/test.txt"))
    a.b_cond(guest.COND_NE, "fail")
    a.ldr64(9, 31, 0)
    a.mov_const(10, int.from_bytes(b"/test.tx", "little"))
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "fail")

    # getentropy(sp, 8) succeeds.
    a.add_imm(0, 31, 0)
    a.movz(1, 8)
    call(a, SYS_GETENTROPY)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(guest.COND_NE, "fail")

    guest.emit_exit(a, 0)
    a.label("fail")
    guest.emit_exit(a, 41)
    a.label("path")
    a.raw(b"/test.txt\x00")
    a.label("link")
    a.raw(b"/link\x00")
    return a.assemble()


def build_root(root: Path) -> None:
    code = build_app()
    main = dynamic.build_macho_image(
        code,
        [dynamic._lc_dylinker(dynamic.LC_LOAD_DYLINKER), dynamic._lc_main(dynamic.CODE_OFF)],
        filetype=dynamic.MH_EXECUTE,
        base=dynamic.MAIN_BASE,
        subtype=dynamic.CPU_SUBTYPE_ARM64E,
    )
    trampoline = guest.Arm64()
    trampoline.mov_const(16, dynamic.MAIN_BASE + dynamic.CODE_OFF)
    dynamic._br(trampoline, 16)
    dyld = dynamic.build_dyld_macho((), code=trampoline.assemble())
    for rel, blob in (
        ("bin/app", main),
        ("usr/lib/dyld", dyld),
        ("test.txt", b"vfs-ok!\n"),
    ):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(blob)
    os.symlink("/test.txt", root / "link")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="unrosetta2-bsd-fs-") as tmp:
        root = Path(tmp)
        build_root(root)
        try:
            proc = subprocess.run(
                [str(args.runner), "--root", str(root), "--", "/bin/app"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=args.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            print("FAIL bsd_fs: timed out")
            return 1
        if proc.returncode != 0 or proc.stdout:
            print(
                f"FAIL bsd_fs: exit={proc.returncode} stdout={proc.stdout!r} "
                f"stderr={proc.stderr[-400:]!r}"
            )
            return 1
        print("PASS bsd_fs: open/read/fstat64/lseek/close/EROFS/stat64/readlink/getentropy")
        return 0


if __name__ == "__main__":
    sys.exit(main())
