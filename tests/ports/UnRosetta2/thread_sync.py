#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Single-thread BSD service probes using synthetic static ARM64 Mach-O images."""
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
import guest  # noqa: E402

EINTR, ESRCH, EBADF, EDEADLK, ENOMEM, EFAULT = 4, 3, 9, 11, 12, 14
EINVAL, ENOENT, EAGAIN, ENOTSUP, ETIMEDOUT = 22, 2, 35, 45, 60
PAGE = 0x4000


def setup() -> guest.Arm64:
    a = guest.Arm64()
    a.emit(0xD10803FF)  # sub sp, sp, #512
    a.add_imm(19, 31, 0)
    for off in range(0, 512, 8):
        store(a, 19, off, 0)
    return a


def store(a: guest.Arm64, base: int, off: int, value: int) -> None:
    a.mov_const(9, value)
    a.emit(0xF9000000 | ((off // 8) << 10) | (base << 5) | 9)


def equals(a: guest.Arm64, reg: int, value: int, fail: str) -> None:
    a.mov_const(10, value)
    a.cmp_reg(reg, 10)
    a.b_cond(guest.COND_NE, fail)


def word(a: guest.Arm64, base: int, off: int, value: int, fail: str) -> None:
    a.ldr64(9, base, off)
    equals(a, 9, value, fail)


def call(a: guest.Arm64, n: int, *args: int | tuple[int, int]) -> None:
    for reg in range(8):
        arg = args[reg] if reg < len(args) else 0
        if isinstance(arg, tuple):
            base, off = arg
            a.add_imm(reg, base, off)
        else:
            a.mov_const(reg, arg)
    a.mov_const(16, n)
    a.svc()


def result(a: guest.Arm64, fail: str, value: int = 0, error: bool = False) -> None:
    a.b_cond(guest.COND_CC if error else guest.COND_CS, fail)
    equals(a, 0, value, fail)


def finish(a: guest.Arm64, labels: tuple[str, ...]) -> bytes:
    guest.emit_exit(a, 0)
    for idx, label in enumerate(labels, 41):
        a.label(label)
        guest.emit_exit(a, idx)
    a.label("entry")
    a.emit(0xD65F03C0)  # ret; a valid registered entry, never called by this test
    return guest.build_padded_arm64(a.assemble())


def registration() -> bytes:
    a = setup()
    # Check that a bad registration buffer does not consume the registration.
    a.adr(0, "entry")
    a.adr(1, "entry")
    a.mov_const(2, PAGE)
    a.movz(3, 8)
    a.movz(4, 56)
    a.movz(5, 0)
    a.movz(16, 366)
    a.svc()
    result(a, "bad_address", EFAULT, True)
    store(a, 19, 0, 56)
    store(a, 19, 8, 16)
    for label, expect, err in (("register", 0x400000DF, False),
                               ("register_twice", EINVAL, True)):
        a.adr(0, "entry")
        a.adr(1, "entry")
        a.mov_const(2, PAGE)
        a.mov_reg(3, 19)
        a.movz(4, 56)
        a.movz(5, 0)
        a.movz(16, 366)
        a.svc()
        result(a, label, expect, err)
    word(a, 19, 0, 56, "register")
    word(a, 19, 8, 16, "register")
    word(a, 19, 16, 0x8FF, "register")
    # packed registration data: hint at 36, mutex policy at 44.
    word(a, 19, 40, 0x100 << 32, "register")
    call(a, 478, 0x800, 4, 0, 0)
    result(a, "ctl", 1)
    call(a, 478, 0x100, 0x8FF, 0, 1)
    result(a, "ctl")
    call(a, 478, 0x100, 0, 0, 2)
    result(a, "unsupported", ENOTSUP, True)
    call(a, 360)
    result(a, "unsupported", ENOTSUP, True)
    call(a, 361)
    result(a, "unsupported", ENOTSUP, True)
    call(a, 367)
    result(a, "workq")
    call(a, 368, 0x20, 0, 1, 0)
    result(a, "workq", ENOTSUP, True)
    return finish(a, ("bad_address", "register", "register_twice", "ctl",
                      "unsupported", "workq"))


def vouchers() -> bytes:
    a = setup()
    # BANK_CREATE for this task. The trap writes a 32-bit send right.
    store(a, 19, 0, (610 << 32) | 3)
    call(a, -70, 0x203, (19, 0), 16, (19, 32))
    equals(a, 0, 0, "create")
    a.ldr64(2, 19, 32)
    a.movz(10, 0)
    a.cmp_reg(2, 10)
    a.b_cond(guest.COND_EQ, "create")
    a.movz(0, 0x100)
    a.movz(1, 0x8FF)
    a.movz(3, 3)  # SET_SELF QoS and voucher
    a.movz(16, 478)
    a.svc()
    result(a, "adopt")
    for name in (0x203, 0xffffffff):  # wrong kobject and MACH_PORT_DEAD
        call(a, 478, 0x100, 0, name, 2)
        result(a, "invalid", ENOENT, True)
    call(a, 478, 0x100, 0, 0xffffffff, 3)
    result(a, "both", 94, True)  # EBADMSG when both operations fail
    call(a, 478, 0x100, 0x8FF, 0xffffffff, 1)
    result(a, "ignored")
    call(a, 478, 0x100, 0, 0, 2)
    result(a, "clear")
    return finish(a, ("create", "adopt", "invalid", "both", "ignored", "clear"))


def synchronization() -> bytes:
    a = setup()
    # Mismatch must return without a sleep, while matching waits genuinely time out.
    store(a, 19, 0, 0x12345678)
    call(a, 515, 1, (19, 0), 0, 0)
    result(a, "ulock")
    call(a, 515, 1, (19, 0), 0x12345678, 1000)
    result(a, "timeout", ETIMEDOUT, True)
    call(a, 515, 1, (19, 0), 0x12345678, 0)
    result(a, "timeout", EDEADLK, True)
    store(a, 19, 8, 0x123456789ABCDEF0)
    call(a, 544, 5, (19, 8), 0x9ABCDEF0, 0)
    result(a, "ulock64")
    call(a, 544, 5, (19, 8), 0x123456789ABCDEF0, 1_000_000)
    result(a, "ulock64", ETIMEDOUT, True)
    call(a, 516, 0x01000001, (19, 0), 0)
    result(a, "no_errno", -ENOENT)
    call(a, 515, 1, (19, 1), 0, 0)
    result(a, "bad_address", EINVAL, True)
    call(a, 515, 1, 0x1000, 0, 0)
    result(a, "bad_address", EFAULT, True)
    # No peer is waiting on these pthread objects. The service must not
    # claim a contended mutex or rwlock was granted.
    call(a, 302, (19, 64), 0x100, 0x100, 0, 0)
    result(a, "mutex")
    call(a, 301, (19, 64), 0x200, 0x100, 0, 0)
    result(a, "mutex", EDEADLK, True)
    call(a, 308, (19, 128), 0x100, 0x100, 0, 0)
    result(a, "rwlock", 0x100)  # preposted unlock returns lgen
    call(a, 307, (19, 128), 0x200, 0x100, 0, 0)
    result(a, "rwlock", ENOTSUP, True)  # no cooperative scheduler in this fixture
    call(a, 303, (19, 256), 0, 0, 0, 0, 0, 0)
    result(a, "cv")
    call(a, 304, (19, 256), 0, 0, 0, 0, 0, 0, 0)
    result(a, "cv")
    call(a, 305, (19, 256), 0, 1, 0, 0, 0, 0, 0)
    result(a, "cv", EINTR, True)
    call(a, 305, (19, 256), 0, 0, 0, 0, 0, 0, 1_000_000)
    result(a, "cv", ETIMEDOUT, True)
    call(a, 305, (19, 256), 0, 0, 0, 0, 0, 0, 1_000_000_000)
    result(a, "cv", EINVAL, True)
    call(a, 334, 0, 0, 1, 1, 0, 1_000_000)
    result(a, "semwait", ETIMEDOUT, True)
    call(a, 423, 1, 0, 1, 1, 0, 0)
    result(a, "semwait", ETIMEDOUT, True)  # zero relative timeout
    return finish(a, ("ulock", "timeout", "ulock64", "no_errno", "bad_address",
                      "mutex", "rwlock", "cv", "semwait"))


def signals() -> bytes:
    a = setup()
    usr1 = 1 << 29
    # KILL cannot be blocked. Query via NULL input and retrieve old mask.
    store(a, 19, 0, usr1 | (1 << 8))
    call(a, 48, 1, (19, 0), (19, 8))
    result(a, "mask")
    word(a, 19, 8, 0, "mask")
    call(a, 329, 0, 0, (19, 16))
    result(a, "mask")
    word(a, 19, 16, usr1, "mask")
    call(a, 20)
    a.b_cond(guest.COND_CS, "kill")
    a.mov_reg(20, 0)
    call(a, 37, (20, 1), 0, 1)
    result(a, "kill", ESRCH, True)
    call(a, 37, (20, 0), 0, 1)
    result(a, "kill")
    call(a, 37, (20, 0), 30, 1)
    result(a, "pending")
    call(a, 52, (19, 24))
    result(a, "pending")
    word(a, 19, 24, usr1, "pending")
    store(a, 19, 0, usr1)
    call(a, 48, 2, (19, 0), 0)
    result(a, "pending", ENOTSUP, True)
    # SIG_IGN discards a pending signal; subsequent delivery is also ignored.
    store(a, 19, 32, 1)
    call(a, 46, 30, (19, 32), (19, 56))
    result(a, "action")
    word(a, 19, 56, 0, "action")
    call(a, 52, (19, 24))
    result(a, "pending")
    word(a, 19, 24, 0, "pending")
    call(a, 48, 2, (19, 0), 0)
    result(a, "mask")
    call(a, 37, (20, 0), 30, 1)
    result(a, "action")
    call(a, 37, (20, 0), 9, 1)
    result(a, "kill", ENOTSUP, True)
    call(a, 46, 9, (19, 32), 0)
    result(a, "action", EINVAL, True)
    # Default alternative stack and too-small replacement.
    call(a, 53, 0, (19, 80))
    result(a, "altstack")
    word(a, 19, 96, 4, "altstack")
    call(a, 53, (19, 112), 0)
    result(a, "altstack", ENOMEM, True)
    # Spanning a readonly mapping must fail before writing any old-action bytes.
    call(a, 197, 0, PAGE * 2, 3, 0x1002, -1, 0)
    a.b_cond(guest.COND_CS, "crossmap")
    a.mov_reg(21, 0)
    a.mov_const(9, PAGE - 8)
    a.emit(0x8B0902B6)  # add x22, x21, x9
    store(a, 22, 0, 0xF00D)
    call(a, 74, (22, 8), PAGE, 1)
    result(a, "crossmap")
    call(a, 46, 30, 0, (22, 0))
    result(a, "crossmap", EFAULT, True)
    word(a, 22, 0, 0xF00D, "crossmap")
    call(a, 73, (21, 0), PAGE * 2)
    result(a, "crossmap")
    return finish(a, ("mask", "kill", "pending", "action", "altstack", "crossmap"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    failed = False
    with tempfile.TemporaryDirectory(prefix="cider-thread-sync-") as tmp:
        root = Path(tmp) / "root"
        root.mkdir(mode=0o700)
        for build in (registration, vouchers, synchronization, signals):
            path = root / (build.__name__ + ".macho")
            path.write_bytes(build())
            try:
                proc = subprocess.run(
                    [str(args.runner.resolve()), "--session-dir", tmp, "--", "/" + path.name], stdin=subprocess.DEVNULL,
                    env={**os.environ, "UNROSETTA2_ENABLE_SCHEDULER": "1" if build is vouchers else "0"},
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=args.timeout,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                print(f"FAIL {build.__name__}: timed out")
                failed = True
                continue
            if proc.returncode or proc.stdout:
                print(f"FAIL {build.__name__}: exit={proc.returncode}, stdout={proc.stdout!r}, "
                      f"stderr={proc.stderr[-400:]!r}")
                failed = True
            else:
                print(f"PASS {build.__name__}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
