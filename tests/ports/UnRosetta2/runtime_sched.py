#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run a synthetic two-thread guest through the real runner with the opt-in scheduler."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guest


def add_reg(a: guest.Arm64, rd: int, rn: int, rm: int) -> None:
    a.emit(0x8B000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31))


def str64(a: guest.Arm64, rt: int, rn: int, offset: int = 0) -> None:
    a.emit(0xF9000000 | (((offset // 8) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31))


def call(a: guest.Arm64, number: int) -> None:
    a.mov_const(16, number)
    a.svc()


def build(*, worker_fork: bool = False) -> bytes:
    a = guest.Arm64()
    # Allocate one private anonymous region for child stack, pthread storage,
    # and the bsdthread registration block.
    a.movz(0, 0)
    a.mov_const(1, 0x10000)
    a.movz(2, 3)
    a.mov_const(3, 0x1002)  # MAP_PRIVATE | MAP_ANON
    a.mov_const(4, (1 << 64) - 1)
    a.movz(5, 0)
    call(a, 197)
    a.b_cond(guest.COND_CS, "fail")
    a.mov_reg(19, 0)  # region base

    # registration_data = base + 0x2000, registration size 56.
    a.mov_const(6, 0x2000)
    add_reg(a, 20, 19, 6)
    a.movz(6, 56)
    str64(a, 6, 20, 0)

    # bsdthread_register(thread_start, NULL, 0x100, registration_data, 56, 0)
    a.adr(0, "child_start")
    a.movz(1, 0)
    a.movz(2, 0)
    a.mov_const(2, 0x100)
    a.mov_reg(3, 20)
    a.movz(4, 56)
    a.movz(5, 0)
    call(a, 366)
    a.b_cond(guest.COND_CS, "fail")

    # pthread storage = base + 0x1000, child stack top = base + 0xfff0.
    a.mov_const(6, 0x1000)
    add_reg(a, 21, 19, 6)
    a.mov_const(6, 0xFFF0)
    add_reg(a, 2, 19, 6)
    a.adr(0, "child_start")
    a.movz(1, 0)
    a.mov_reg(3, 21)
    a.mov_const(4, 0x01000000)  # _PTHREAD_CREATE_CUSTOM
    a.movz(5, 0)
    call(a, 360)
    a.b_cond(guest.COND_CS, "fail")
    a.cmp_reg(0, 21)
    a.b_cond(guest.COND_NE, "fail")

    if worker_fork:
        # The worker issued fork before this first rotation back to main.
        # Reap the child before the parent can tear down the guest task.
        a.mov_const(0, -1)
        for reg in (1, 2, 3):
            a.movz(reg, 0)
        call(a, 7)
        a.b_cond(guest.COND_CS, "fail")

    # Main runs after the child has exited (the scheduler rotates on boundary).
    a.movz(0, 1)
    a.adr(1, "main_msg")
    a.movz(2, 1)
    call(a, 4)
    a.movz(0, 7)
    call(a, 1)

    a.label("child_start")
    if worker_fork:
        call(a, 2)
        a.b_cond(guest.COND_CS, "fail")
        a.movz(9, 1)
        a.cmp_reg(1, 9)
        a.b_cond(guest.COND_NE, "worker_exit")
        # The child's main port can have the same name as the parent's.
        # Clearing a voucher validates the thread key in the child's IPC space.
        a.movz(0, 0x100)
        a.movz(1, 0)
        a.movz(2, 0)
        a.movz(3, 2)
        call(a, 478)
        a.b_cond(guest.COND_CS, "fail")
    a.movz(0, 1)
    a.adr(1, "child_msg")
    a.movz(2, 1)
    call(a, 4)
    a.label("worker_exit")
    a.movz(0, 0)
    call(a, 1)
    a.b("child_start")

    a.label("fail")
    guest.emit_exit(a, 9)

    a.label("main_msg")
    a.raw(b"M")
    a.label("child_msg")
    a.raw(b"C")
    return guest.build_padded_arm64(a.assemble())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", required=True, type=Path)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="cider-runtime-sched-") as tmp:
        root = Path(tmp) / "root"
        root.mkdir(mode=0o700)
        image = root / "sched.macho"
        for worker_fork in (False, True):
            image.write_bytes(build(worker_fork=worker_fork))
            env = dict(os.environ)
            env["UNROSETTA2_ENABLE_SCHEDULER"] = "1"
            proc = subprocess.run(
                [str(args.runner.resolve()), "--session-dir", tmp, "--", "/sched.macho"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=20,
                check=False, stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 7 or proc.stdout != b"CM" or proc.stderr:
                print(f"FAIL runtime_sched fork={worker_fork}: rc={proc.returncode} out={proc.stdout!r} "
                      f"err={proc.stderr[-400:]!r}")
                return 1
            print("PASS runtime_sched: worker fork and child voucher" if worker_fork else
                  "PASS runtime_sched: child/main context switch and exit status")
        return 0


if __name__ == "__main__":
    sys.exit(main())
