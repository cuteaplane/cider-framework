#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Private ulock, workloop and Mach waits through the real runtime on synthetic ARM64 code.

No firmware, Apple libraries, external processes or host synchronization
objects are used by the fixtures. Run against each translated backend:

    python3 -B tests/ports/UnRosetta2/runtime_wait.py --runner PATH
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import guest
from runtime_sched import add_reg, call, str64

PAGE = 0x4000
ETIMEDOUT, EFAULT, EINTR, ENOENT = 60, 14, 4, 2
NOERRNO = 0x01000000
WORD = 0x12345678
MASK64 = (1 << 64) - 1


def equal(a: guest.Arm64, reg: int, value: int) -> None:
    a.mov_const(11, value)
    a.cmp_reg(reg, 11)
    a.b_cond(guest.COND_NE, "fail")


def same(a: guest.Arm64, first: int, second: int) -> None:
    a.cmp_reg(first, second)
    a.b_cond(guest.COND_NE, "fail")


def result(a: guest.Arm64, value: int = 0, *, error: bool = False) -> None:
    a.b_cond(guest.COND_CC if error else guest.COND_CS, "fail")
    equal(a, 0, value)


def message(a: guest.Arm64, label: str) -> None:
    a.movz(0, 1)
    a.adr(1, label)
    a.movz(2, 1)
    call(a, 4)
    result(a, 1)


def finish(a: guest.Arm64) -> bytes:
    a.label("fail")
    # A child failure must show up even if the main guest has already exited.
    a.movz(0, 1)
    a.adr(1, "fail_msg")
    a.movz(2, 1)
    call(a, 4)
    guest.emit_exit(a, 91)
    a.label("main_msg")
    a.raw(b"M")
    a.label("child_msg")
    a.raw(b"C")
    a.label("fail_msg")
    a.raw(b"!")
    return guest.build_padded_arm64(a.assemble())


def mapping(a: guest.Arm64, size: int, *, fixed_reg: int | None = None) -> None:
    if fixed_reg is None:
        a.movz(0, 0)
    else:
        a.mov_reg(0, fixed_reg)
    a.mov_const(1, size)
    a.movz(2, 3)
    a.mov_const(3, 0x1002 if fixed_reg is None else 0x1012)
    a.mov_const(4, MASK64)
    a.movz(5, 0)
    call(a, 197)
    a.b_cond(guest.COND_CS, "fail")


def wait(a: guest.Arm64, addr_reg: int, compare: int, usec: int, *, no_errno: bool = False) -> None:
    a.mov_const(0, NOERRNO | 1 if no_errno else 1)
    a.mov_reg(1, addr_reg)
    a.mov_const(2, compare)
    a.mov_const(3, usec)
    call(a, 515)


def wake(a: guest.Arm64, addr_reg: int) -> None:
    a.movz(0, 1)
    a.mov_reg(1, addr_reg)
    a.movz(2, 0)
    call(a, 516)


def prepare_threads(a: guest.Arm64, *, signals: bool = False) -> None:
    # Independent wait mapping; replacing it cannot affect either stack,
    # the pthread object, or any output buffer.
    mapping(a, 0x10000)
    a.mov_reg(19, 0)
    mapping(a, PAGE)
    a.mov_reg(22, 0)
    a.mov_const(6, WORD)
    str64(a, 6, 22)
    str64(a, 22, 19)
    if signals:
        call(a, (-27) & MASK64)  # guest Mach thread_self_trap
        a.cmp_imm(0, 0)
        a.b_cond(guest.COND_EQ, "fail")
        str64(a, 0, 19, 8)
        # Darwin LP64 sigaction(input) = handler,trampoline,mask,flags.
        a.mov_const(6, 0x3000)
        add_reg(a, 23, 19, 6)
        a.adr(6, "handler")
        str64(a, 6, 23, 0)
        a.adr(6, "trampoline")
        str64(a, 6, 23, 8)
        a.mov_const(6, 64 << 32)  # SA_SIGINFO
        str64(a, 6, 23, 16)
        a.movz(0, 30)  # guest SIGUSR1
        a.mov_reg(1, 23)
        a.movz(2, 0)
        call(a, 46)
        result(a)

    a.mov_const(6, 0x2000)
    add_reg(a, 20, 19, 6)
    a.movz(6, 56)
    str64(a, 6, 20, 0)
    a.adr(0, "child_start")
    a.movz(1, 0)
    a.mov_const(2, 0x100)
    a.mov_reg(3, 20)
    a.movz(4, 56)
    a.movz(5, 0)
    call(a, 366)
    a.b_cond(guest.COND_CS, "fail")
    a.mov_const(6, 0x1000)
    add_reg(a, 21, 19, 6)
    a.mov_const(6, 0xFFF0)
    add_reg(a, 2, 19, 6)
    a.adr(0, "child_start")
    a.mov_reg(1, 19)  # pthread function arg = metadata, passed in child x3
    a.mov_reg(3, 21)
    a.mov_const(4, 0x01000000)
    a.movz(5, 0)
    call(a, 360)
    a.b_cond(guest.COND_CS, "fail")
    same(a, 0, 21)


def child_entry(a: guest.Arm64) -> None:
    a.label("child_start")
    a.mov_reg(19, 3)
    a.ldr64(22, 19, 0)
    # Create returns by rotating to the child. Yield once at a benign
    # syscall before it can wake/remap, so the main first parks its CPU.
    call(a, 20)
    result(a, 100)


def main_child_finish(a: guest.Arm64, tag: str) -> None:
    message(a, tag)
    guest.emit_exit(a, 0)
    a.b("fail")


def wake_case() -> bytes:
    a = guest.Arm64()
    prepare_threads(a)
    # Park immediately after child creation/yield.
    wait(a, 22, WORD, 500_000)
    result(a)
    equal(a, 1, 0)
    a.ldr64(6, 22)
    equal(a, 6, WORD + 1)
    main_child_finish(a, "main_msg")
    child_entry(a)
    a.mov_const(6, WORD + 1)
    str64(a, 6, 22)
    wake(a, 22)
    result(a)
    wake(a, 22)
    result(a, ENOENT, error=True)
    same(a, 1, 22)
    main_child_finish(a, "child_msg")
    return finish(a)


def workloop_case() -> bytes:
    # The waiter and worker submit kevent_id changes with a shared event
    # buffer, as in libdispatch. A successful wake-and-drop returns no error
    # event. A second delete must see ENOENT, not another successful wake.
    a = guest.Arm64()

    def change(flags: int, notes: int, errors: int = 0) -> None:
        a.mov_const(6, 0xffef | (flags << 16))  # EVFILT_WORKLOOP
        str64(a, 6, 22, 8)
        a.movz(6, notes)
        str64(a, 6, 22, 24)
        a.mov_reg(0, 22)
        a.mov_reg(1, 22)
        a.movz(2, 1)
        a.mov_reg(3, 22)
        a.movz(4, 1)
        a.movz(5, 0)
        a.movz(6, 0)
        a.movz(7, 0x403)
        call(a, 375)
        result(a, errors)

    prepare_threads(a)
    call(a, (-27) & MASK64)  # main thread_self_trap
    str64(a, 0, 22)
    change(0x9, 0x4)  # EV_ADD | EV_DISABLE, SYNC_WAIT
    main_child_finish(a, "main_msg")
    child_entry(a)
    call(a, 20)  # let main park after thread_self_trap
    change(0x6, 0x28)  # EV_DELETE | EV_ENABLE, SYNC_WAKE | END_OWNERSHIP
    change(0x6, 0x28, 1)
    a.ldr64(6, 22, 32)
    equal(a, 6, ENOENT)
    main_child_finish(a, "child_msg")
    return finish(a)


def timeouts_case() -> bytes:
    a = guest.Arm64()
    prepare_threads(a)
    wait(a, 22, WORD, 150_000, no_errno=True)
    result(a, (-ETIMEDOUT) & MASK64)
    equal(a, 1, 0)
    main_child_finish(a, "main_msg")
    child_entry(a)
    wait(a, 22, WORD, 300_000)
    result(a, ETIMEDOUT, error=True)
    same(a, 1, 22)
    main_child_finish(a, "child_msg")
    return finish(a)


def replacement_case() -> bytes:
    a = guest.Arm64()
    prepare_threads(a)
    wait(a, 22, WORD, 500_000)
    result(a, EFAULT, error=True)
    same(a, 1, 22)
    # Child used MAP_FIXED to replace the *wait word only*. A different
    # mapping at the same VA is now empty and cannot claim the old waiter.
    a.ldr64(6, 22)
    equal(a, 6, 0)
    wake(a, 22)
    result(a, ENOENT, error=True)
    main_child_finish(a, "main_msg")
    child_entry(a)
    mapping(a, PAGE, fixed_reg=22)
    same(a, 0, 22)
    main_child_finish(a, "child_msg")
    return finish(a)


def mach_wait(a: guest.Arm64, deadline_ns: int) -> None:
    # Absolute ARM timebase 125/3 on the same monotonic epoch.
    a.mov_const(0, (deadline_ns * 3 + 124) // 125)
    a.mov_reg(1, 22)
    a.cmp_reg(1, 1)  # Z and C set
    call(a, -90)
    a.b_cond(guest.COND_NE, "fail")
    a.b_cond(guest.COND_CC, "fail")
    same(a, 1, 22)


def mach_deadline_case(deadline_ns: int) -> bytes:
    a = guest.Arm64()
    a.mov_const(22, WORD)
    mach_wait(a, 0)
    equal(a, 0, 0)
    mach_wait(a, deadline_ns)
    equal(a, 0, 0)
    main_child_finish(a, "main_msg")
    return finish(a)


def signal_case(*, mach: bool = False) -> bytes:
    a = guest.Arm64()
    prepare_threads(a, signals=True)
    if mach:
        mach_wait(a, time.monotonic_ns() + 5_000_000_000)
        equal(a, 0, 14)  # KERN_ABORTED
    else:
        wait(a, 22, WORD, 500_000)
        result(a, EINTR, error=True)
    same(a, 1, 22)
    main_child_finish(a, "main_msg")
    child_entry(a)
    a.ldr64(0, 19, 8)  # target is a real guest Mach thread port
    a.movz(1, 30)
    call(a, 328)  # guest pthread_kill, never host kill
    result(a)
    main_child_finish(a, "child_msg")
    a.label("handler")
    a.emit(0xD65F03C0)  # ret; synthetic trampoline checks args itself
    a.label("trampoline")
    # ARM64 signal frame must already carry the completed wait return
    # (interrupted with the appropriate ABI status and original x1).
    a.mov_reg(24, 4)  # ucontext
    a.ldr64(6, 4, 48)  # mcontext
    a.ldr64(7, 6, 16)  # ARM threadstate x0
    equal(a, 7, 14 if mach else EINTR)
    a.ldr64(7, 6, 24)  # x1: original waiting address
    same(a, 7, 22)
    a.mov_reg(0, 24)
    a.movz(1, 30)  # UC_FLAVOR
    a.movz(2, 0)
    call(a, 184)
    a.b("fail")  # successful sigreturn restores the interrupted context
    return finish(a)


def sole_idle_case() -> bytes:
    a = guest.Arm64()
    mapping(a, PAGE)
    a.mov_reg(22, 0)
    a.mov_const(6, WORD)
    str64(a, 6, 22)
    wait(a, 22, WORD + 1, 0)
    result(a)  # mismatch never parks, even without a deadline
    wait(a, 22, WORD, 20_000)
    result(a, ETIMEDOUT, error=True)
    same(a, 1, 22)
    wait(a, 22, WORD, 10_000, no_errno=True)
    result(a, (-ETIMEDOUT) & MASK64)
    equal(a, 1, 0)
    main_child_finish(a, "main_msg")
    return finish(a)


def stream_readiness_case() -> bytes:
    # A new Unix stream has no pending connection. A disconnected peer,
    # on the other hand, must remain readable so the guest can see EOF.
    a = guest.Arm64()
    mapping(a, PAGE)
    a.mov_reg(19, 0)
    for syscall in (97, 135):  # socket, socketpair
        a.movz(0, 1)
        a.movz(1, 1)
        a.movz(2, 0)
        a.mov_reg(3, 19)
        call(a, syscall)
        result(a, 3 if syscall == 97 else 0)
    a.ldr64(6, 19)
    equal(a, 6, (5 << 32) | 4)
    for syscall, ready in ((93, 0), (407, 1)):
        if ready:
            a.movz(0, 5)
            call(a, 6)
            result(a)
        a.movz(6, (1 << 3) | (1 << 4))
        str64(a, 6, 19)
        a.movz(6, 2000)
        str64(a, 6, 19, 16)  # timeval.tv_usec, seconds are initially zero
        a.movz(0, 5)
        a.mov_reg(1, 19)
        a.movz(2, 0)
        a.movz(3, 0)
        a.add_imm(4, 19, 8)
        call(a, syscall)
        result(a, ready)
        a.ldr64(6, 19)
        equal(a, 6, ready << 4)
    main_child_finish(a, "main_msg")
    return finish(a)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--ordinary-only", action="store_true",
                        help="run only ordinary private-word waits, without signals or workloops")
    args = parser.parse_args()
    env = dict(os.environ)
    cases = [
        ("wake", wake_case, (b"MC", b"CM")),
        ("workloop_wake_delete", workloop_case, (b"MC",)),
        ("all_idle_deadlines", timeouts_case, (b"MC", b"CM")),
        ("mapping_replacement", replacement_case, (b"MC", b"CM")),
        ("signal_before_resume", signal_case, (b"MC", b"CM")),
        ("mach_interrupt", lambda: signal_case(mach=True), (b"MC", b"CM")),
        ("mach_deadline", mach_deadline_case, (b"M",)),
        ("mach_single", mach_deadline_case, (b"M",)),
        ("sole_idle", sole_idle_case, (b"M",)),
        ("stream_readiness", stream_readiness_case, (b"M",)),
    ]
    failures = 0
    for name, make, outputs in cases:
        if args.ordinary_only and (name.startswith("mach_") or
                                   name in ("signal_before_resume", "workloop_wake_delete")):
            print(f"SKIP runtime_wait/{name}")
            continue
        with tempfile.TemporaryDirectory(prefix="cider-runtime-wait-") as tmp:
            root = Path(tmp) / "root"
            root.mkdir(mode=0o700)
            path = root / (name + ".macho")
            deadline_ns = time.monotonic_ns() + 200_000_000 if make is mach_deadline_case else 0
            path.write_bytes(make(deadline_ns) if deadline_ns else make())
            env["UNROSETTA2_ENABLE_SCHEDULER"] = "0" if name == "mach_single" else "1"
            try:
                proc = subprocess.run(
                    [str(args.runner.resolve()), "--session-dir", tmp, "--", "/" + path.name], env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=20, check=False,
                )
            except subprocess.TimeoutExpired:
                print(f"FAIL runtime_wait/{name}: host test deadline expired")
                failures += 1
                continue
            if time.monotonic_ns() < deadline_ns:
                print(f"FAIL runtime_wait/{name}: returned before absolute guest deadline")
                failures += 1
            elif proc.returncode != 0 or proc.stdout not in outputs or proc.stderr:
                failures += 1
                print(f"FAIL runtime_wait/{name}: rc={proc.returncode} out={proc.stdout!r} "
                      f"err={proc.stderr[-800:]!r}")
            else:
                print(f"PASS runtime_wait/{name}")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
