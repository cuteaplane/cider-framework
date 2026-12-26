#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded six-thread ordinary scheduler stress on real static guest runners.

Uses generated ARM64 programs in disposable private sessions, no firmware,
dynamic loader, external guest processes, Mach traps, or platform services.
Every worker operates on self-owned anonymous memory. Each invocation snapshots
the specified already-built runner into a temp directory, so a concurrently
linked build elsewhere cannot change the tested executable.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import time

import guest as g

WORKERS = 6
DEFAULT_ROUNDS = 128
STRIDE = 0x8000
STACKS = 0x4000
REGION = STACKS + WORKERS * STRIDE
REG = 0x2000
META = 0x3000
READY = 0x100
COUNT = 0x200
DONE = 0x300
TURN = 0x400
LOG = 0x1000
SEQ = 0
GATE = 8
EARLY = 16
STARTED = 0x500
TIMEOUT_US = 2_000_000
ENOENT = 2
ETIMEDOUT = 60
MASK64 = (1 << 64) - 1
IDS = b"ABCDEF"


def call(a: g.Arm64, number: int) -> None:
    a.mov_const(16, number)
    a.svc()


def add_reg(a: g.Arm64, rd: int, rn: int, rm: int) -> None:
    a.emit(0x8B000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31))


def subtract(a: g.Arm64, rd: int, rn: int, imm: int) -> None:
    a.emit(0xD1000000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))


def str64(a: g.Arm64, rt: int, rn: int, offset: int = 0) -> None:
    assert offset % 8 == 0 and 0 <= offset < 32768
    a.emit(0xF9000000 | ((offset // 8) << 10) | ((rn & 31) << 5) | (rt & 31))


def strb(a: g.Arm64, rt: int, rn: int) -> None:
    a.emit(0x39000000 | ((rn & 31) << 5) | (rt & 31))


def addr(a: g.Arm64, rd: int, rn: int, offset: int) -> None:
    if offset <= 0xFFF:
        a.add_imm(rd, rn, offset)
    else:
        a.mov_const(17, offset)
        add_reg(a, rd, rn, 17)


def check_reg(a: g.Arm64, reg: int, value: int) -> None:
    a.mov_const(11, value)
    a.cmp_reg(reg, 11)
    a.b_cond(g.COND_NE, "fail")


def success(a: g.Arm64, value: int = 0) -> None:
    a.b_cond(g.COND_CS, "fail")
    check_reg(a, 0, value)


def wait(a: g.Arm64, address: int, compare_reg: int | None = None) -> None:
    a.movz(0, 1)  # ordinary private compare-word wait
    a.mov_reg(1, address)
    if compare_reg is None:
        a.movz(2, 0)
    else:
        a.mov_reg(2, compare_reg)
    a.mov_const(3, TIMEOUT_US)
    call(a, 515)
    success(a)


def wake(a: g.Arm64, address: int, label: str, *, all_: bool = False,
         allow_early: bool = False, record_early: bool = False) -> None:
    a.mov_const(0, 0x101 if all_ else 1)
    a.mov_reg(1, address)
    a.movz(2, 0)
    call(a, 516)
    if not allow_early:
        success(a)
        return
    # A producer may win before its peer parks. The stored mailbox word
    # remains authoritative; only that ordinary no-waiter result is accepted.
    a.b_cond(g.COND_CC, label + "_woken")
    check_reg(a, 0, ENOENT)
    if record_early:
        a.ldr64(9, 19, EARLY)
        a.add_imm(9, 9, 1)
        str64(a, 9, 19, EARLY)
    a.b(label + "_done")
    a.label(label + "_woken")
    check_reg(a, 0, 0)
    a.label(label + "_done")


def create_workers(a: g.Arm64, mode: str) -> None:
    # Shared metadata and separate, ordinary private stacks/pthread storage.
    a.movz(0, 0)
    a.mov_const(1, REGION)
    a.movz(2, 3)
    a.mov_const(3, 0x1002)
    a.mov_const(4, MASK64)
    a.movz(5, 0)
    call(a, 197)
    a.b_cond(g.COND_CS, "fail")
    a.mov_reg(19, 0)
    if mode == "ring_early":
        # First token predates worker creation. At least one next-worker
        # notification must have no waiter; its stored word carries the token.
        a.movz(6, 1)
        str64(a, 6, 19, TURN)

    addr(a, 20, 19, REG)
    a.movz(6, 56)
    str64(a, 6, 20)
    a.adr(0, "worker")
    a.movz(1, 0)
    a.mov_const(2, 0x100)
    a.mov_reg(3, 20)
    a.movz(4, 56)
    a.movz(5, 0)
    call(a, 366)
    a.b_cond(g.COND_CS, "fail")

    for i in range(WORKERS):
        addr(a, 20, 19, META + 64 * i)
        str64(a, 19, 20, 0)
        a.movz(6, i)
        str64(a, 6, 20, 8)
        for slot, off in (
                (16, TURN + 8 * i),
                (24, TURN + 8 * ((i + 1) % WORKERS)),
                (32, READY + 8 * i),
                (40, COUNT + 8 * i),
                (48, DONE + 8 * i)):
            addr(a, 6, 19, off)
            str64(a, 6, 20, slot)
        addr(a, 21, 19, STACKS + STRIDE * i + 0x1000)
        addr(a, 2, 19, STACKS + STRIDE * (i + 1) - 16)
        a.adr(0, "worker")
        a.mov_reg(1, 20)
        a.mov_reg(3, 21)
        a.mov_const(4, 0x01000000)
        a.movz(5, 0)
        call(a, 360)
        a.b_cond(g.COND_CS, "fail")
        a.cmp_reg(0, 21)
        a.b_cond(g.COND_NE, "fail")

    # Let anybody not yet scheduled reach its wait. Bounded yield count
    # makes a starvation/creation failure explicit instead of busy looping.
    for i in range(WORKERS):
        a.mov_const(25, 1024)
        a.label("ready" + str(i))
        a.ldr64(6, 19, READY + i * 8)
        a.cmp_imm(6, 1)
        a.b_cond(g.COND_EQ, "ready_ok" + str(i))
        a.cmp_imm(25, 0)
        a.b_cond(g.COND_EQ, "fail")
        subtract(a, 25, 25, 1)
        call(a, 20)  # getpid: ordinary scheduling boundary
        success(a, 100)
        a.b("ready" + str(i))
        a.label("ready_ok" + str(i))


def coordinator(a: g.Arm64, mode: str, rounds: int) -> None:
    create_workers(a, mode)
    if mode != "ring_early":
        addr(a, 22, 19, TURN if mode == "ring" else GATE)
        a.movz(6, 1)
        str64(a, 6, 22)
        wake(a, 22, "start", all_=mode != "ring")
    # Wait on each worker's independent completion word. This also checks
    # notification-before-wait without using an unsynchronized shared counter.
    for i in range(WORKERS):
        addr(a, 22, 19, DONE + i * 8)
        a.label("join" + str(i))
        a.ldr64(6, 22)
        a.cmp_imm(6, 1)
        a.b_cond(g.COND_EQ, "join_ok" + str(i))
        a.cmp_imm(6, 0)
        a.b_cond(g.COND_NE, "fail")
        wait(a, 22)
        a.b("join" + str(i))
        a.label("join_ok" + str(i))
        a.ldr64(6, 19, COUNT + i * 8)
        check_reg(a, 6, rounds)
    a.ldr64(6, 19, SEQ)
    check_reg(a, 6, WORKERS * rounds)
    if mode == "ring_early":
        a.ldr64(6, 19, EARLY)
        a.cmp_imm(6, 0)
        a.b_cond(g.COND_EQ, "fail")
    a.movz(0, 1)
    addr(a, 1, 19, LOG)
    a.mov_const(2, WORKERS * rounds)
    call(a, 4)
    success(a, WORKERS * rounds)
    g.emit_exit(a, 0)


def worker_start(a: g.Arm64, mode: str) -> None:
    a.label("worker")
    a.mov_reg(28, 3)  # synthetic pthread function argument
    for r, off in ((19, 0), (20, 8), (21, 16), (22, 24),
                   (24, 32), (26, 40), (25, 48)):
        a.ldr64(r, 28, off)
    a.movz(6, 1)
    str64(a, 6, 24)
    a.movz(23, 1)  # this worker's completed round, 1-based
    if mode not in ("ring", "ring_early"):
        addr(a, 27, 19, GATE)
        a.label("gate")
        a.ldr64(6, 27)
        a.cmp_imm(6, 1)
        a.b_cond(g.COND_EQ, "gate_open")
        a.cmp_imm(6, 0)
        a.b_cond(g.COND_NE, "fail")
        wait(a, 27)
        a.b("gate")
        a.label("gate_open")


def append_log(a: g.Arm64, mode: str, rounds: int) -> None:
    # Each sequence update is within one short guest quantum, no intervening
    # syscall. The ring additionally checks explicit order before publication.
    a.ldr64(6, 19, SEQ)
    if mode in ("ring", "ring_early"):
        subtract(a, 7, 23, 1)
        a.movz(8, WORKERS)
        a.mul(7, 7, 8)
        add_reg(a, 7, 7, 20)
        a.cmp_reg(6, 7)
        a.b_cond(g.COND_NE, "fail")
    a.mov_const(7, WORKERS * rounds)
    a.cmp_reg(6, 7)
    a.b_cond(g.COND_CS, "fail")
    addr(a, 7, 19, LOG)
    add_reg(a, 7, 7, 6)
    a.add_imm(8, 20, ord("A"))
    strb(a, 8, 7)
    a.add_imm(6, 6, 1)
    str64(a, 6, 19, SEQ)
    str64(a, 23, 26)


def worker_finish(a: g.Arm64) -> None:
    a.label("worker_finish")
    a.movz(6, 1)
    str64(a, 6, 25)
    wake(a, 25, "completion", allow_early=True)
    g.emit_exit(a, 0)
    a.b("fail")


def build(mode: str, rounds: int) -> bytes:
    a = g.Arm64()
    coordinator(a, mode, rounds)
    worker_start(a, mode)
    if mode in ("ring", "ring_early"):
        a.label("turn")
        a.ldr64(6, 21)
        a.cmp_reg(6, 23)
        a.b_cond(g.COND_EQ, "turn_ready")
        subtract(a, 7, 23, 1)
        a.cmp_reg(6, 7)
        a.b_cond(g.COND_NE, "fail")
        wait(a, 21, 7)
        a.b("turn")
        a.label("turn_ready")
        append_log(a, mode, rounds)
        # Ordinary handoff records the next round before issuing wake.
        a.mov_reg(6, 23)
        a.cmp_imm(20, WORKERS - 1)
        a.b_cond(g.COND_NE, "handoff")
        a.cmp_imm(23, rounds)
        a.b_cond(g.COND_EQ, "worker_finish")
        a.add_imm(6, 23, 1)
        a.label("handoff")
        str64(a, 6, 22)
        wake(a, 22, "turn_wake", allow_early=True, record_early=mode == "ring_early")
        a.cmp_imm(23, rounds)
        a.b_cond(g.COND_EQ, "worker_finish")
        a.add_imm(23, 23, 1)
        a.b("turn")
    elif mode == "fair":
        a.label("fair_round")
        append_log(a, mode, rounds)
        call(a, 20)
        success(a, 100)
        a.cmp_imm(23, rounds)
        a.b_cond(g.COND_EQ, "worker_finish")
        a.add_imm(23, 23, 1)
        a.b("fair_round")
    elif mode == "quantum":
        # Every worker must start even if the first has no syscall for two
        # million guest instructions. Check a finite arithmetic result and
        # every peer's start marker before any worker can complete.
        a.movz(6, 8)
        a.mul(6, 20, 6)
        addr(a, 7, 19, STARTED)
        add_reg(a, 7, 7, 6)
        a.movz(6, 1)
        str64(a, 6, 7)
        a.mov_const(6, 500_000)
        a.movz(7, 0)
        a.label("compute")
        a.add_imm(7, 7, 1)
        subtract(a, 6, 6, 1)
        a.cmp_imm(6, 0)
        a.b_cond(g.COND_NE, "compute")
        check_reg(a, 7, 500_000)
        for i in range(WORKERS):
            a.ldr64(6, 19, STARTED + 8 * i)
            check_reg(a, 6, 1)
        append_log(a, mode, rounds)
        a.b("worker_finish")
    elif mode == "deadline":
        # Shared gate lets all workers begin independent, finite waits.
        # No producer changes these words; all live workers must time out.
        a.movz(0, 1)
        a.mov_reg(1, 21)
        a.movz(2, 0)
        a.add_imm(3, 20, 1)
        a.mov_const(6, 40_000)
        a.mul(3, 3, 6)
        call(a, 515)
        a.b_cond(g.COND_CC, "fail")
        check_reg(a, 0, ETIMEDOUT)
        a.cmp_reg(1, 21)
        a.b_cond(g.COND_NE, "fail")
        append_log(a, mode, rounds)
        a.b("worker_finish")
    else:
        raise ValueError(mode)
    worker_finish(a)
    a.label("fail")
    g.emit_write_imm(a, 1, "failure", 1)
    g.emit_exit(a, 91)
    a.b("fail")
    a.label("failure")
    a.raw(b"!")
    return g.build_padded_arm64(a.assemble())


def output_matches(mode: str, rounds: int, out: bytes) -> bool:
    if mode in ("ring", "ring_early", "deadline"):
        return out == IDS * rounds
    if mode == "quantum":
        return len(out) == WORKERS and sorted(out) == list(IDS)
    first = out[:WORKERS]
    return (len(out) == WORKERS * rounds and sorted(first) == list(IDS)
            and out == first * rounds)


def snapshot(runner: pathlib.Path, destination: pathlib.Path) -> str:
    with runner.open("rb") as f:
        before = os.fstat(f.fileno())
        data = f.read()
        after = os.fstat(f.fileno())
    if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            or len(data) != before.st_size):
        raise OSError("runner changed during snapshot; retry when build is stable")
    destination.write_bytes(data)
    destination.chmod(0o700)
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=pathlib.Path, required=True)
    parser.add_argument("--entry", choices=("cider", "wrapper"), default="cider")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--repeat", type=int, default=3)
    opts = parser.parse_args()
    if not 32 <= opts.rounds <= 256 or not 1 <= opts.repeat <= 5:
        parser.error("rounds must be 32..256 and repeat 1..5")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CIDER_", "UNROSETTA2_"))}
    env["UNROSETTA2_ENABLE_SCHEDULER"] = "1"
    failures = 0
    cases = [(m, 1 if m in ("deadline", "quantum") else opts.rounds)
             for m in ("ring", "ring_early", "fair", "quantum", "deadline")]
    with tempfile.TemporaryDirectory(prefix="deowt-scheduler-runner-") as tmp:
        runner = pathlib.Path(tmp) / opts.runner.name
        digest = snapshot(opts.runner.resolve(), runner)
        print("runner sha256", digest, flush=True)
        for mode, rounds in cases:
            blob = build(mode, rounds)
            for rep in range(1, opts.repeat + 1):
                with tempfile.TemporaryDirectory(prefix="cider-deowt-sched-") as session:
                    root = pathlib.Path(session) / "root"
                    root.mkdir(mode=0o700)
                    fixture = root / "stress.macho"
                    fixture.write_bytes(blob)
                    cmd = [str(runner)]
                    if opts.entry == "cider":
                        cmd.extend(("--arch", "arm64e"))
                    cmd.extend(("--session-dir", session, "--", "/stress.macho"))
                    start = time.monotonic()
                    try:
                        proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL,
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                              timeout=20, check=False)
                    except subprocess.TimeoutExpired:
                        print(f"FAIL {mode}/{rep}: host watchdog expired", flush=True)
                        failures += 1
                        continue
                    stderr_ok = not proc.stderr
                    if opts.entry == "cider":
                        lines = proc.stderr.splitlines()
                        stderr_ok = (len(lines) == 3 and lines[0] == b"ALL Drivers OK!"
                                     and lines[1] == b"Hooray!"
                                     and lines[2].startswith(b"Welcome to Cider Framework"))
                    unchanged = list(root.iterdir()) == [fixture] and fixture.read_bytes() == blob
                    ok = (proc.returncode == 0 and stderr_ok and unchanged
                          and output_matches(mode, rounds, proc.stdout))
                    print(f"{'PASS' if ok else 'FAIL'} {mode}/{rep}: rc={proc.returncode} "
                          f"log={len(proc.stdout)} expected={WORKERS * rounds} "
                          f"first={proc.stdout[:WORKERS]!r} root_unchanged={unchanged} "
                          f"elapsed={time.monotonic()-start:.3f}s", flush=True)
                    if not ok:
                        print(f"  stdout prefix={proc.stdout[:96]!r} stderr={proc.stderr[-500:]!r}",
                              flush=True)
                        failures += 1
    print(f"{len(cases) * opts.repeat - failures}/{len(cases) * opts.repeat} cases passed",
          flush=True)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
