#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Probe the synthetic Darwin Mach/BSD service layer through the runner.

Each image is a static ARM64 Mach-O that exits 0 on success. The probes cover
Mach self/timebase/VM traps, BSD anonymous mmap/mprotect/munmap/madvise,
sysctlbyname, and csops. They intentionally avoid host firmware files.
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
import guest  # noqa: E402

MACH_TASK_SELF = 28
MACH_TIME_BASE_INFO = 89
MACH_VM_ALLOCATE = 10
MACH_VM_DEALLOCATE = 12

BSD_MUNMAP = 73
BSD_MPROTECT = 74
BSD_MADVISE = 75
BSD_MMAP = 197
BSD_SYSCTLByname = 274
BSD_CSOPS = 169

COND_EQ = guest.COND_EQ
COND_NE = guest.COND_NE
COND_CS = guest.COND_CS
COND_CC = guest.COND_CC


def store64(a: guest.Arm64, rt: int, rn: int, offset: int = 0) -> None:
    if offset < 0 or offset > 32760 or offset % 8:
        raise ValueError(f"invalid STR offset: {offset}")
    a.emit(0xF9000000 | ((offset // 8) << 10) | ((rn & 31) << 5) | (rt & 31))


def call(a: guest.Arm64, number: int) -> None:
    a.mov_const(16, number & 0xFFFFFFFFFFFFFFFF)
    a.svc()


def fail_exit(a: guest.Arm64, code: int) -> None:
    guest.emit_exit(a, code)


def build_mach_timebase() -> bytes:
    a = guest.Arm64()
    a.emit(0xD10043FF)  # sub sp, sp, #16
    a.add_imm(0, 31, 0)
    call(a, -MACH_TIME_BASE_INFO)
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    # mach_timebase_info writes two u32 values {numer=125, denom=3}.
    a.ldr64(9, 31, 0)
    a.mov_const(10, (3 << 32) | 125)
    a.cmp_reg(9, 10)
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 30)
    return guest.build_padded_arm64(a.assemble())


def build_mach_vm_allocate() -> bytes:
    a = guest.Arm64()
    a.emit(0xD10043FF)  # sub sp, sp, #16
    a.movz(5, 0)
    store64(a, 5, 31, 0)
    a.mov_const(0, 0x103)
    a.add_imm(1, 31, 0)
    a.movz(2, 0x4000)
    a.movz(3, 1)  # VM_FLAGS_ANYWHERE
    call(a, -MACH_VM_ALLOCATE)
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    a.ldr64(19, 31, 0)
    a.movz(9, 0)
    a.cmp_reg(19, 9)
    a.b_cond(COND_EQ, "fail")
    a.movz(5, 0x1234)
    store64(a, 5, 19, 0)
    a.ldr64(6, 19, 0)
    a.cmp_reg(5, 6)
    a.b_cond(COND_NE, "fail")
    a.mov_const(0, 0x103)
    a.mov_reg(1, 19)
    a.movz(2, 0x4000)
    call(a, -MACH_VM_DEALLOCATE)
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 31)
    return guest.build_padded_arm64(a.assemble())


def build_mmap_roundtrip() -> bytes:
    a = guest.Arm64()
    a.movz(0, 0)
    a.mov_const(1, 0x4000)
    a.movz(2, 1)  # PROT_READ
    a.mov_const(3, 0x1002)  # MAP_PRIVATE | MAP_ANON
    a.mov_const(4, 0xFFFFFFFFFFFFFFFF)  # fd = -1
    a.movz(5, 0)
    call(a, BSD_MMAP)
    a.b_cond(COND_CS, "fail")
    a.mov_reg(19, 0)
    a.movz(9, 0)
    a.cmp_reg(19, 9)
    a.b_cond(COND_EQ, "fail")
    # Add write permission, then store/load through the mapping.
    a.mov_reg(0, 19)
    a.mov_const(1, 0x4000)
    a.movz(2, 3)  # PROT_READ | PROT_WRITE
    call(a, BSD_MPROTECT)
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    a.movz(5, 0x1234)
    store64(a, 5, 19, 0)
    a.ldr64(6, 19, 0)
    a.cmp_reg(5, 6)
    a.b_cond(COND_NE, "fail")
    a.mov_reg(0, 19)
    a.mov_const(1, 0x4000)
    a.movz(2, 0)
    call(a, BSD_MADVISE)
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    a.mov_reg(0, 19)
    a.mov_const(1, 0x4000)
    call(a, BSD_MUNMAP)
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 32)
    return guest.build_padded_arm64(a.assemble())


def build_sysctl() -> bytes:
    a = guest.Arm64()
    a.emit(0xD10083FF)  # sub sp, sp, #32
    a.movz(5, 8)
    store64(a, 5, 31, 16)
    a.adr(0, "name")
    a.add_imm(1, 31, 0)
    a.add_imm(2, 31, 16)
    a.movz(3, 0)
    a.movz(4, 0)
    call(a, BSD_SYSCTLByname)
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    a.ldr64(6, 31, 0)
    a.mov_const(7, 16384)
    a.cmp_reg(6, 7)
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 33)
    a.label("name")
    a.raw(b"hw.pagesize\x00")
    return guest.build_padded_arm64(a.assemble())


def build_csops() -> bytes:
    a = guest.Arm64()
    a.emit(0xD10043FF)  # sub sp, sp, #16
    a.movz(0, 100)
    a.movz(1, 0)  # CS_OPS_STATUS
    a.add_imm(2, 31, 0)
    a.movz(3, 4)
    call(a, BSD_CSOPS)
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    a.ldr64(6, 31, 0)
    a.mov_const(7, 0x26007B01)
    a.cmp_reg(6, 7)
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 34)
    return guest.build_padded_arm64(a.assemble())


CASES = (
    ("mach_timebase", build_mach_timebase, "Mach timebase writes 125/3"),
    ("mach_vm_allocate", build_mach_vm_allocate, "Mach VM allocate/write/deallocate"),
    ("mmap_roundtrip", build_mmap_roundtrip, "BSD anonymous mmap/mprotect/madvise/munmap"),
    ("sysctl_pagesize", build_sysctl, "sysctlbyname hw.pagesize returns 16384"),
    ("csops_status", build_csops, "csops status flags are readable"),
)


def run_case(runner: Path, root: Path, name: str, image: bytes, timeout: float) -> str | None:
    session = root / "cider-services"
    session.mkdir(mode=0o700, exist_ok=True)
    session.chmod(0o700)
    guest_root = session / "root"
    guest_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    guest_root.chmod(0o700)
    path = guest_root / f"{name}.macho"
    path.write_bytes(image)
    try:
        proc = subprocess.run(
            [str(runner), "--session-dir", str(session), "--", f"/{name}.macho"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"timed out after {timeout:g}s"
    if proc.returncode != 0:
        return f"exit {proc.returncode}, stderr={proc.stderr[-300:]!r}"
    if proc.stdout:
        return f"unexpected stdout {proc.stdout[:120]!r}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    if not args.timeout > 0:
        parser.error("--timeout must be positive")
    with tempfile.TemporaryDirectory(prefix="unrosetta2-services-") as tmp:
        root = Path(tmp)
        failed = 0
        for name, builder, description in CASES:
            problem = run_case(args.runner, root, name, builder(), args.timeout)
            if problem is None:
                print(f"PASS {name}: {description}")
            else:
                failed += 1
                print(f"FAIL {name}: {description} -- {problem}")
        passed = len(CASES) - failed
        print(f"{passed}/{len(CASES)} cases passed")
        return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
