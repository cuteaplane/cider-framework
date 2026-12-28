#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""BSD file mmap regression on a synthetic guest root.

Run against each integrated runner:
    python3 -B file_mmap.py --runner /path/to/unrosetta2
No system runtime materials are needed.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import dynamic  # noqa: E402
import guest  # noqa: E402

PAGE = 0x4000
READ, WRITE = 1, 2
PRIVATE, SHARED, FIXED = 2, 1, 0x10
NOCACHE, UNIX03 = 0x400, 0x40000
SYS_READ, SYS_WRITE, SYS_OPEN, SYS_CLOSE = 3, 4, 5, 6
SYS_MUNMAP, SYS_MPROTECT, SYS_MMAP, SYS_LSEEK = 73, 74, 197, 199
EBADF, EACCES, EFAULT, ENODEV, EINVAL, EROFS, ENOTSUP = 9, 13, 14, 19, 22, 30, 45
FIRST = b"first000"
SECOND = b"map-ok!!"
DATA = FIRST + b"F" * (PAGE - len(FIRST)) + SECOND + b"end"
HINT = 0x240004000
FAULT_MARKER = b"readonly store follows\n"


def call(a: guest.Arm64, number: int) -> None:
    a.mov_const(16, number)
    a.svc()


def equals(a: guest.Arm64, reg: int, value: int, fail: str) -> None:
    a.mov_const(10, value)
    a.cmp_reg(reg, 10)
    a.b_cond(guest.COND_NE, fail)


def success(a: guest.Arm64, fail: str, value: int | None = 0) -> None:
    a.b_cond(guest.COND_CS, fail)
    if value is not None:
        equals(a, 0, value, fail)


def error(a: guest.Arm64, errno: int, fail: str) -> None:
    a.b_cond(guest.COND_CC, fail)
    equals(a, 0, errno, fail)


def open_path(a: guest.Arm64, label: str = "path", mode: int = 0) -> None:
    a.adr(0, label)
    a.movz(1, mode)
    a.movz(2, 0)
    call(a, SYS_OPEN)


def mmap(a: guest.Arm64, *, size: int = PAGE, prot: int = READ,
         flags: int = PRIVATE, addr: int = 0, offset: int = 0,
         address_reg: int | None = None, fd_reg: int = 19,
         invalid_fd: int | None = None) -> None:
    if address_reg is None:
        a.mov_const(0, addr)
    else:
        a.mov_reg(0, address_reg)
    a.mov_const(1, size)
    a.mov_const(2, prot)
    a.mov_const(3, flags)
    if invalid_fd is None:
        a.mov_reg(4, fd_reg)
    else:
        a.mov_const(4, invalid_fd)
    a.mov_const(5, offset)
    call(a, SYS_MMAP)


def vm_range(a: guest.Arm64, number: int, reg: int, size: int, prot: int = 0) -> None:
    a.mov_reg(0, reg)
    a.mov_const(1, size)
    a.mov_const(2, prot)
    call(a, number)


def store(a: guest.Arm64, base: int, value: int, offset: int = 0) -> None:
    assert 0 <= offset <= 32760 and offset % 8 == 0
    a.mov_const(9, value)
    a.emit(0xF9000000 | ((offset // 8) << 10) | (base << 5) | 9)


def check_word(a: guest.Arm64, base: int, offset: int, expected: int, fail: str) -> None:
    a.ldr64(9, base, offset)
    equals(a, 9, expected, fail)


def finish(a: guest.Arm64, labels: tuple[str, ...]) -> bytes:
    for status, label in enumerate(labels, 41):
        a.label(label)
        guest.emit_exit(a, status)
    a.label("path")
    a.raw(b"/data.bin\x00")
    a.label("device")
    a.raw(b"/dev/null\x00")
    a.label("marker")
    a.raw(FAULT_MARKER)
    return a.assemble()


def roundtrip() -> bytes:
    a = guest.Arm64()
    open_path(a)
    success(a, "open_fail", None)
    a.mov_reg(19, 0)

    # The hint is rounded to a 16 KiB guest page. The requested image includes
    # the final partial file page and a full page beyond EOF.
    mmap(a, size=PAGE + 9, addr=HINT - 1, offset=PAGE)
    success(a, "file_data", HINT)
    a.mov_reg(20, 0)
    check_word(a, 20, 0, int.from_bytes(SECOND, "little"), "file_data")
    check_word(a, 20, 8, int.from_bytes(b"end", "little"), "file_data")
    check_word(a, 20, PAGE - 8, 0, "zero_fill")
    check_word(a, 20, PAGE, 0, "zero_fill")
    check_word(a, 20, PAGE * 2 - 8, 0, "zero_fill")
    # eligibility.plist uses MAP_NOCACHE on a regular file. Its contents
    # must still come from the VFS, and an anonymous tag is not a file fd.
    mmap(a, size=PAGE - 1, flags=PRIVATE | UNIX03 | NOCACHE)
    success(a, "file_data", None)
    a.mov_reg(22, 0)
    check_word(a, 22, 0, int.from_bytes(FIRST, "little"), "file_data")
    vm_range(a, SYS_MUNMAP, 22, PAGE)
    success(a, "unmap_fail")
    mmap(a, flags=PRIVATE | UNIX03 | NOCACHE, invalid_fd=0x4B000002)
    error(a, EBADF, "bad_fd")
    # Entirely beyond EOF.
    mmap(a, offset=PAGE * 3)
    success(a, "zero_fill", None)
    a.mov_reg(22, 0)
    check_word(a, 22, 0, 0, "zero_fill")
    check_word(a, 22, PAGE - 8, 0, "zero_fill")
    vm_range(a, SYS_MUNMAP, 22, PAGE)
    success(a, "zero_fill")

    # A read-only mapped destination must not be modified by read(2).
    a.mov_reg(0, 19)
    a.mov_reg(1, 20)
    a.movz(2, 8)
    call(a, SYS_READ)
    error(a, EFAULT, "protection")
    # mmap (pread) and a failed read must leave the open-file offset alone.
    a.mov_reg(0, 19)
    a.movz(1, 0)
    a.movz(2, 1)
    call(a, SYS_LSEEK)
    success(a, "file_data")

    # MAP_PRIVATE permits private writes, but no change to the root file.
    vm_range(a, SYS_MPROTECT, 20, PAGE, READ | WRITE)
    success(a, "protection")
    store(a, 20, 0x123456)
    check_word(a, 20, 0, 0x123456, "protection")
    # Mark the adjacent page to verify that fixed replacement is local.
    a.mov_const(9, PAGE)
    a.emit(0x8B090295)  # add x21, x20, x9
    vm_range(a, SYS_MPROTECT, 21, PAGE, READ | WRITE)
    success(a, "protection")
    store(a, 21, 0xABCD)
    check_word(a, 21, 0, 0xABCD, "protection")

    # Failed fixed mmap must not destroy the original bytes.
    mmap(a, address_reg=20, flags=PRIVATE | FIXED, offset=1)
    error(a, EINVAL, "bad_offset")
    check_word(a, 20, 0, 0x123456, "bad_offset")
    mmap(a, address_reg=20, flags=PRIVATE | FIXED, invalid_fd=511)
    error(a, EBADF, "bad_fd")
    check_word(a, 20, 0, 0x123456, "bad_fd")

    mmap(a, address_reg=20, flags=PRIVATE | FIXED, offset=0)
    success(a, "fixed", HINT)
    check_word(a, 20, 0, int.from_bytes(FIRST, "little"), "fixed")
    check_word(a, 21, 0, 0xABCD, "fixed")
    # The fd is not consumed, and the mapping survives closing it.
    a.mov_reg(0, 19)
    call(a, SYS_CLOSE)
    success(a, "close_fail")
    check_word(a, 20, 0, int.from_bytes(FIRST, "little"), "close_fail")
    mmap(a)
    error(a, EBADF, "bad_fd")
    vm_range(a, SYS_MUNMAP, 20, PAGE * 2)
    success(a, "unmap_fail")
    a.movz(0, 1)
    a.mov_reg(1, 20)
    a.movz(2, 8)
    call(a, SYS_WRITE)
    error(a, EFAULT, "unmap_fail")

    open_path(a, mode=1)
    error(a, EROFS, "readonly")
    open_path(a)
    success(a, "readonly", None)
    a.mov_reg(19, 0)
    mmap(a, flags=SHARED, prot=READ | WRITE)
    error(a, EACCES, "readonly")
    # A read-only shared mapping exposes the file contents, not a blank page.
    mmap(a, flags=SHARED)
    success(a, "readonly", None)
    a.mov_reg(20, 0)
    check_word(a, 20, 0, int.from_bytes(FIRST, "little"), "readonly")
    vm_range(a, SYS_MUNMAP, 20, PAGE)
    success(a, "unmap_fail")
    mmap(a, flags=SHARED, size=0)
    error(a, EINVAL, "readonly")
    mmap(a, flags=SHARED, prot=8)
    error(a, EINVAL, "protection")
    for offset in (-PAGE, 1):
        mmap(a, flags=SHARED, offset=offset)
        error(a, EINVAL, "bad_offset")
    mmap(a, flags=SHARED, offset=PAGE)
    error(a, ENOTSUP, "bad_offset")
    mmap(a, offset=-PAGE)
    error(a, EINVAL, "bad_offset")
    a.mov_reg(0, 19)
    call(a, SYS_CLOSE)
    success(a, "close_fail")
    open_path(a, label="device")
    success(a, "device_fail", None)
    a.mov_reg(19, 0)
    mmap(a)
    error(a, ENODEV, "device_fail")
    guest.emit_exit(a, 0)
    return finish(a, ("open_fail", "file_data", "zero_fill", "protection",
                      "bad_offset", "bad_fd", "fixed", "close_fail",
                      "unmap_fail", "readonly", "device_fail"))


def readonly_store() -> bytes:
    a = guest.Arm64()
    open_path(a)
    success(a, "open_fail", None)
    a.mov_reg(19, 0)
    # Downgrading an existing writable page exercises the observer update,
    # including removing its entry from Dynarmic's inline translation table.
    mmap(a, prot=READ | WRITE)
    success(a, "protection", None)
    a.mov_reg(20, 0)
    store(a, 20, 0x5678)
    check_word(a, 20, 0, 0x5678, "protection")
    vm_range(a, SYS_MPROTECT, 20, PAGE, READ)
    success(a, "protection")
    guest.emit_write_imm(a, 1, "marker", len(FAULT_MARKER))
    success(a, "protection", len(FAULT_MARKER))
    # A store to the now read-only *guest* page must be rejected by the CPU
    # backend. If it survives, the sentinel exit distinguishes false passes.
    store(a, 20, 0xBAD)
    guest.emit_exit(a, 99)
    return finish(a, ("open_fail", "protection"))


def build_images(code: bytes) -> dict[str, bytes]:
    app = dynamic.build_macho_image(
        code, [dynamic._lc_dylinker(dynamic.LC_LOAD_DYLINKER),
               dynamic._lc_main(dynamic.CODE_OFF)],
        filetype=dynamic.MH_EXECUTE, base=dynamic.MAIN_BASE,
        subtype=dynamic.CPU_SUBTYPE_ARM64E,
    )
    trampoline = guest.Arm64()
    trampoline.mov_const(16, dynamic.MAIN_BASE + dynamic.CODE_OFF)
    dynamic._br(trampoline, 16)
    return {"bin/app": app, "usr/lib/dyld": dynamic.build_dyld_macho(
        (), code=trampoline.assemble()), "data.bin": DATA}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)

    failed = False
    for name, build, status, stdout in (
        ("file_roundtrip", roundtrip, 0, b""),
        ("readonly_store_fault", readonly_store, 4, FAULT_MARKER),
    ):
        with tempfile.TemporaryDirectory(prefix=f"unrosetta2-{name}-") as tmp:
            root = Path(tmp)
            for rel, blob in build_images(build()).items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(blob)
            (root / "data.bin").chmod(0o444)
            try:
                proc = subprocess.run(
                    [str(args.runner.resolve()), "--root", str(root), "--", "/bin/app"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=args.timeout, check=False,
                )
            except subprocess.TimeoutExpired:
                print(f"FAIL {name}: timed out")
                failed = True
                continue
            unmodified = (root / "data.bin").read_bytes() == DATA
            fault_ok = status != 4 or b"write" in proc.stderr.lower()
            ok = (proc.returncode == status and proc.stdout == stdout
                  and fault_ok and unmodified)
            if ok:
                print(f"PASS {name}")
            else:
                failed = True
                print(f"FAIL {name}: exit={proc.returncode}, stdout={proc.stdout!r}, "
                      f"stderr={proc.stderr[-400:]!r}, source_unmodified={unmodified}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
