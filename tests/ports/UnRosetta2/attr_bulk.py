#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check Darwin getattrlistbulk records and cursor behavior on a synthetic root."""
from __future__ import annotations

import argparse
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import guest  # noqa: E402
import dynamic  # noqa: E402

SYS_OPEN, SYS_CLOSE, SYS_WRITE, SYS_DUP, SYS_LSEEK = 5, 6, 4, 41, 199
SYS_BULK = 461
CMN = 0x80000001 | 0x8 | 0x02000000 | 0x08000000
DIR = 1
FILE = 0x200
EXT = 0x4 | 0x10
CAP = 112


def store(a: guest.Arm64, base: int, offset: int, value: int) -> None:
    a.mov_const(9, value)
    a.emit(0xF9000000 | ((offset // 8) << 10) | (base << 5) | 9)


def syscall(a: guest.Arm64, n: int, *args: int | tuple[int, int]) -> None:
    for reg, arg in enumerate(args):
        if isinstance(arg, tuple):
            a.add_imm(reg, *arg)
        else:
            a.mov_const(reg, arg)
    a.mov_const(16, n)
    a.svc()


def expect(a: guest.Arm64, value: int, fail: str, error: bool = False) -> None:
    a.b_cond(guest.COND_CC if error else guest.COND_CS, fail)
    a.mov_const(10, value)
    a.cmp_reg(0, 10)
    a.b_cond(guest.COND_NE, fail)


def attrs(a: guest.Arm64, *, count: int = 5, common: int = CMN,
          volume: int = 0, fork: int = EXT) -> None:
    store(a, 19, 0, count | (common << 32))
    store(a, 19, 8, volume | (DIR << 32))
    store(a, 19, 16, FILE | (fork << 32))


def bulk(a: guest.Arm64, fd: int, cap: int, out: int | tuple[int, int] = (19, 128),
         options: int = 0) -> None:
    syscall(a, SYS_BULK, (fd, 0), (19, 0), out, cap, options)


def emit_record(a: guest.Arm64) -> None:
    a.add_imm(1, 19, 128)
    a.emit(0xB9400022)  # ldr w2, [x1] : record length
    a.movz(0, 1)
    a.movz(16, SYS_WRITE)
    a.svc()
    a.b_cond(guest.COND_CS, "emit")


def build_app() -> bytes:
    a = guest.Arm64()
    a.emit(0xD10803FF)  # sub sp, sp, #512
    a.add_imm(19, 31, 0)
    a.adr(0, "dir")
    a.mov_const(1, 0x100000)
    a.movz(2, 0)
    a.movz(16, SYS_OPEN)
    a.svc()
    a.b_cond(guest.COND_CS, "open")
    a.mov_reg(20, 0)
    # Rejected requests and insufficient capacity may not consume a record.
    attrs(a, count=4)
    bulk(a, 20, CAP)
    expect(a, 22, "invalid", True)
    attrs(a, common=CMN & ~1)
    bulk(a, 20, CAP)
    expect(a, 22, "invalid", True)
    attrs(a, volume=1)
    bulk(a, 20, CAP)
    expect(a, 22, "invalid", True)
    attrs(a, fork=1)
    bulk(a, 20, CAP)
    expect(a, 22, "invalid", True)
    attrs(a)
    bulk(a, 20, CAP, 0x1000)
    expect(a, 14, "invalid", True)
    bulk(a, 20, 8)
    expect(a, 34, "small", True)
    # Cross-mapping output: a readonly second page must be detected before
    # the first eight bytes or directory cursor are modified.
    syscall(a, 197, 0, 0x8000, 3, 0x1002, -1, 0)
    a.b_cond(guest.COND_CS, "crossmap")
    a.mov_reg(22, 0)
    a.mov_const(9, 0x3ff8)
    a.emit(0x8B0902D7)  # add x23, x22, x9
    store(a, 23, 0, 0xABCD)
    syscall(a, 74, (23, 8), 0x4000, 1)
    expect(a, 0, "crossmap")
    bulk(a, 20, CAP, (23, 0))
    expect(a, 14, "crossmap", True)
    a.ldr64(9, 23, 0)
    a.mov_const(10, 0xABCD)
    a.cmp_reg(9, 10)
    a.b_cond(guest.COND_NE, "crossmap")
    syscall(a, 73, (22, 0), 0x8000)
    expect(a, 0, "crossmap")
    # Duplicate aliases share the directory offset. Each buffer fits one
    # entry, so the unread part of a host getdents batch must be retained.
    syscall(a, SYS_DUP, (20, 0))
    a.b_cond(guest.COND_CS, "dup")
    a.mov_reg(21, 0)
    for fd in (20, 21, 20):
        bulk(a, fd, CAP)
        expect(a, 1, "count")
        emit_record(a)
    bulk(a, 21, CAP)
    expect(a, 0, "eof")
    syscall(a, SYS_LSEEK, (21, 0), 0, 0)
    expect(a, 0, "seek")
    bulk(a, 20, CAP)
    expect(a, 1, "seek")
    emit_record(a)
    # An unsupported ACL is present as a zero-length reference under
    # PACK_INVAL_ATTRS, but the returned bitmap must not claim it is valid.
    syscall(a, SYS_LSEEK, (21, 0), 0, 0)
    expect(a, 0, "seek")
    attrs(a, common=CMN | 0x400000)
    bulk(a, 20, 160, options=8)
    expect(a, 1, "packed")
    emit_record(a)
    # Source modes stay read-only without explicitly enabling a new private view.
    a.adr(0, "newfile")
    a.mov_const(1, 0x201)  # O_CREAT|O_WRONLY
    a.movz(2, 0o600)
    a.movz(16, SYS_OPEN)
    a.svc()
    expect(a, 30, "readonly", True)
    for reg in (20, 21):
        syscall(a, SYS_CLOSE, (reg, 0))
        expect(a, 0, "close")
    guest.emit_exit(a, 0)
    for idx, fail in enumerate(("open", "invalid", "small", "dup", "count", "emit",
                                "eof", "seek", "readonly", "close", "crossmap", "packed"), 41):
        a.label(fail)
        guest.emit_exit(a, idx)
    a.label("dir")
    a.raw(b"/list\x00")
    a.label("newfile")
    a.raw(b"/tmp/check\x00")
    return a.assemble()


def build_images(code: bytes) -> dict[str, bytes]:
    trampoline = guest.Arm64()
    trampoline.mov_const(16, dynamic.MAIN_BASE + dynamic.CODE_OFF)
    dynamic._br(trampoline, 16)
    return {
        "bin/app": dynamic.build_macho_image(
            code, [dynamic._lc_dylinker(dynamic.LC_LOAD_DYLINKER),
                   dynamic._lc_main(dynamic.CODE_OFF)],
            filetype=dynamic.MH_EXECUTE, base=dynamic.MAIN_BASE,
            subtype=dynamic.CPU_SUBTYPE_ARM64E),
        "usr/lib/dyld": dynamic.build_dyld_macho((), code=trampoline.assemble()),
        "list/file": b"hello",
    }


def parse_records(data: bytes) -> list[tuple[str, int, int, int]]:
    records = []
    pos = 0
    while pos < len(data):
        assert len(data) - pos >= 24, "truncated header"
        n, c, v, d, f, k = struct.unpack_from("<6I", data, pos)
        assert n >= 32 and n % 8 == 0 and n <= len(data) - pos
        rec = data[pos:pos+n]
        assert (c, v, k) == (CMN, 0, EXT), (c, v, k)

        def ref(at: int) -> str:
            offset, length = struct.unpack_from("<iI", rec, at)
            start = at + offset
            assert offset > 0 and length > 0 and start + length <= n
            assert rec[start + length - 1] == 0
            return rec[start:start+length-1].decode()

        name = ref(24)
        kind = struct.unpack_from("<I", rec, 32)[0]
        packed = len(records) == 4
        extra = 8 if packed else 0
        if packed:
            assert struct.unpack_from("<II", rec, 36) == (0, 0)
        inode = struct.unpack_from("<Q", rec, 36 + extra)[0]
        assert name not in (".", "..") and ref(44 + extra) == "/list/" + name
        if kind == 2:
            assert (d, f) == (DIR, 0)
            field = struct.unpack_from("<I", rec, 52 + extra)[0]
            nxt = 56 + extra
        else:
            assert (d, f) == (0, FILE)
            field = struct.unpack_from("<Q", rec, 52 + extra)[0]
            nxt = 60 + extra
        assert ref(nxt) == "/list/" + name
        assert struct.unpack_from("<Q", rec, nxt + 8)[0] == inode != 0
        records.append((name, kind, inode, field))
        pos += n
    assert pos == len(data)
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="unrosetta2-attrbulk-") as tmp:
        root = Path(tmp)
        for rel, blob in build_images(build_app()).items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
        (root / "list/sub").mkdir()
        (root / "tmp").mkdir()
        os.symlink("/missing", root / "list/link")
        try:
            p = subprocess.run([str(args.runner.resolve()), "--root", str(root),
                                "--", "/bin/app"], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=args.timeout, check=False)
        except subprocess.TimeoutExpired:
            print("FAIL attr_bulk: timed out")
            return 1
        try:
            assert p.returncode == 0, (p.returncode, p.stderr[-400:])
            rows = parse_records(p.stdout)
            assert len(rows) == 5 and rows[3] == rows[4] == rows[0], rows
            found = {r[0]: r for r in rows[:3]}
            assert set(found) == {"file", "sub", "link"}, found
            assert found["file"][1] == 1 and found["file"][3] == 5
            assert found["sub"][1] == 2 and found["sub"][3] >= 1
            assert found["link"][1] == 5 and found["link"][3] == len("/missing")
            assert not (root / "tmp/check").exists()
        except (AssertionError, struct.error, UnicodeDecodeError) as e:
            print("FAIL attr_bulk:", repr(e))
            return 1
        print("PASS attr_bulk: fields, bounds, invalid requests, dup cursor, rewind, read-only")
        return 0


if __name__ == "__main__":
    sys.exit(main())
