#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Ordinary self-authored GPR preservation through real static thread switches."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guest as g
from runtime_sched import add_reg, str64, call

ROUNDS = 64
MASK64 = (1 << 64) - 1
def expected(who, reg):
    return (0x1234000000000000 | (who << 32) | reg)

def checks(a, who, priority):
    tag = "child" if who == 1 else "main"
    # Reserve independent stack scratch. All 31 GPRs are stored using SP as
    # base immediately after each scheduling boundary, before any checks.
    a.emit(0xD10403FF)  # sub sp,sp,#0x100
    a.movz(6, ROUNDS)
    str64(a, 6, 31, 248)
    a.label(tag + "_round")
    for reg in range(31):
        a.mov_const(reg, expected(who, reg))
    call(a, 20)  # getpid -- ordinary scheduling boundary, no external input
    a.b_cond(g.COND_CS, "setup_fail")
    for reg in range(31):
        str64(a, reg, 31, reg*8)
    for reg in [priority]+[i for i in range(31) if i!=priority]:
        a.ldr64(6, 31, reg*8)
        value = 100 if reg == 0 else 0 if reg == 1 else 20 if reg == 16 else expected(who, reg)
        a.mov_const(7, value)
        a.cmp_reg(6, 7)
        a.b_cond(g.COND_NE, tag + "_reg_" + str(reg))
    a.ldr64(6, 31, 248)
    a.emit(0xD10004C6)  # sub x6,x6,#1
    str64(a, 6, 31, 248)
    a.cmp_imm(6, 0)
    a.b_cond(g.COND_NE, tag + "_round")
    a.add_imm(31, 31, 256)
    g.emit_write_imm(a, 1, tag + "_marker", 1)
    g.emit_exit(a, 0 if who == 1 else 7)
    a.b("setup_fail")

def build(priority):
    a=g.Arm64()
    # Reuse the same ordinary anonymous memory and virtual thread-start ABI
    # as runtime_sched.py. No dynamic loader, OS image or real platform data.
    a.movz(0, 0)
    a.mov_const(1, 0x10000)
    a.movz(2, 3)
    a.mov_const(3, 0x1002)
    a.mov_const(4, MASK64)
    a.movz(5, 0)
    call(a, 197)
    a.b_cond(g.COND_CS, "setup_fail")
    a.mov_reg(19, 0)
    a.mov_const(6, 0x2000)
    add_reg(a, 20, 19, 6)
    a.movz(6, 56)
    str64(a, 6, 20)
    a.adr(0, "child")
    a.movz(1, 0)
    a.mov_const(2, 0x100)
    a.mov_reg(3, 20)
    a.movz(4, 56)
    a.movz(5, 0)
    call(a, 366)
    a.b_cond(g.COND_CS, "setup_fail")
    a.mov_const(6, 0x1000)
    add_reg(a, 21, 19, 6)
    a.mov_const(6, 0xfff0)
    add_reg(a, 2, 19, 6)
    a.adr(0, "child")
    a.movz(1, 0)
    a.mov_reg(3, 21)
    a.mov_const(4, 0x01000000)
    a.movz(5, 0)
    call(a, 360)
    a.b_cond(g.COND_CS, "setup_fail")
    a.cmp_reg(0, 21)
    a.b_cond(g.COND_NE, "setup_fail")
    checks(a, 2, priority)
    a.label("child")
    checks(a, 1, priority)
    a.label("setup_fail")
    g.emit_exit(a, 9)
    for tag, start in (("main", 40), ("child", 80)):
        for reg in range(31):
            a.label(tag + "_reg_" + str(reg))
            g.emit_write_imm(a, 1, tag + "_diag_" + str(reg), 3)
            g.emit_exit(a, start + reg)
    for tag in ("main", "child"):
        for reg in range(31):
            a.label(tag + "_diag_" + str(reg))
            a.raw(f"{tag[0]}{reg:02d}".encode("ascii"))
    a.label("main_marker")
    a.raw(b"M")
    a.label("child_marker")
    a.raw(b"C")
    return g.build_padded_arm64(a.assemble())

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--runner", type=Path, required=True)
    p.add_argument("--priority",type=int,choices=(29,30),default=29)
    args=p.parse_args()
    runner=args.runner.resolve()
    env={k:v for k,v in os.environ.items() if not k.startswith("UNROSETTA2_")}
    env["UNROSETTA2_ENABLE_SCHEDULER"]="1"
    with tempfile.TemporaryDirectory(prefix="cider-gpr-static-") as tmp:
        root=Path(tmp)/"root"
        root.mkdir(mode=0o700)
        image=root/"gpr.macho"
        image.write_bytes(build(args.priority))
        result=subprocess.run([str(runner),"--session-dir",tmp,"--","/gpr.macho"],
                              stdin=subprocess.DEVNULL, capture_output=True,
                              env=env, timeout=20)
    if result.returncode==7 and sorted(result.stdout)==[67,77] and not result.stderr:
        print(f"PASS: {ROUNDS} rounds x 2 threads, 31 GPR per round, ordinary getpid ABI")
        return 0
    rc=result.returncode
    if 40<=rc<=70:
        print(f"FAIL main x{rc-40}")
    elif 80<=rc<=110:
        print(f"FAIL child x{rc-80}")
    print(f"runner rc={rc}, out={result.stdout!r}, err={result.stderr[-300:]!r}")
    return 1

if __name__=="__main__":
    sys.exit(main())
