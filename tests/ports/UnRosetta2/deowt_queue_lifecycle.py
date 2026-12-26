#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-owned ordinary kqueue + private worker lifecycle on the actual runner."""
import argparse
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import guest as g
from deowt_scheduler_stress import addr, call, str64, success, check_reg, wake, wait, snapshot, subtract
from runtime_wait import wait as timed_wait
Q, ALIAS, DONE, TIMER = 0, 8, 16, 24
CHANGE, EVENT, TIME, WORKER_CHANGE, REGISTER = 0x200, 0x300, 0x400, 0x500, 0x2000
IDENT=0x771
COOKIE=0x3937
# Darwin legacy event layout: ident; filter/flags/fflags; data; udata.
def change(a, off, flags, fflags):
    for i, v in enumerate((IDENT, (fflags<<32)|(flags<<16)|0xfff6, 0, COOKIE)):
        a.mov_const(6,v); str64(a,6,19,off+i*8)
def kev(a, fd_off, change_off, output, ms):
    a.ldr64(0,19,fd_off)
    if change_off: addr(a,1,19,change_off)
    else: a.movz(1,0)
    a.movz(2, int(bool(change_off)))
    if output: addr(a,3,19,EVENT)
    else: a.movz(3,0)
    a.movz(4,int(output))
    a.movz(6,0); str64(a,6,19,TIME)
    a.mov_const(6,ms*1_000_000); str64(a,6,19,TIME+8)
    addr(a,5,19,TIME)
    call(a,363)
    a.b_cond(g.COND_CS,"fail")
def verify_event(a):
    a.ldr64(6,19,EVENT); check_reg(a,6,IDENT)
    a.ldr64(6,19,EVENT+24); check_reg(a,6,COOKIE)
def select_pipe(a):
    # An empty pipe must time out and clear the result word. After a write,
    # the same guest descriptor is immediately readable via select_nocancel.
    call(a, 42)
    success(a, 3)
    check_reg(a, 1, 4)
    for syscall, usec, ready in ((93, 2000, 0), (407, 0, 1)):
        a.movz(6, 8)
        str64(a, 6, 19, EVENT)
        a.movz(6, 0)
        str64(a, 6, 19, TIME)
        a.movz(6, usec)
        str64(a, 6, 19, TIME + 8)
        a.movz(0, 4)
        addr(a, 1, 19, EVENT)
        a.movz(2, 0)
        a.movz(3, 0)
        addr(a, 4, 19, TIME)
        call(a, syscall)
        success(a, ready)
        a.ldr64(6, 19, EVENT)
        check_reg(a, 6, 8 * ready)
        if not ready:
            a.movz(0, 4)
            addr(a, 1, 19, TIME)
            a.movz(2, 1)
            call(a, 4)
            success(a, 1)
    for fd in (3, 4):
        a.movz(0, fd)
        call(a, 6)
        success(a)

def psynch(a, number, offset=0x600):
    addr(a, 0, 19, offset)
    for reg in range(1, 8):
        a.movz(reg, 0)
    if number == 305:
        a.mov_const(7, 2000000)
    call(a, number)
    if number == 305:
        a.b_cond(g.COND_CC, "fail")
        check_reg(a, 0, 60)  # ETIMEDOUT
    else:
        success(a)

def watcher(a):
    # Queue fds 3 and 4 are already live. FSEVENTS_CLONE writes the new
    # descriptor into the caller-supplied output slot.
    a.adr(0, "fsevents")
    a.movz(1, 0)
    a.movz(2, 0)
    call(a, 5)
    success(a, 5)
    addr(a, 6, 19, 0x840)
    str64(a, 6, 19, 0x800)
    a.mov_const(6, (16 << 32) | 1)
    str64(a, 6, 19, 0x808)
    addr(a, 6, 19, 0x820)
    str64(a, 6, 19, 0x810)
    # Repeated clone/close must release the writer with the last alias.
    a.movz(26, 40)
    a.label("clone_watcher")
    a.movz(0, 5)
    a.mov_const(1, 0x80187301)
    addr(a, 2, 19, 0x800)
    call(a, 54)
    success(a)
    a.ldr64(6, 19, 0x820)
    check_reg(a, 6, 6)
    subtract(a, 26, 26, 1)
    a.cmp_imm(26, 0)
    a.b_cond(g.COND_EQ, "keep_watcher")
    a.movz(0, 6)
    call(a, 6)
    success(a)
    a.b("clone_watcher")
    a.label("keep_watcher")
    a.movz(0, 5)
    call(a, 6)
    success(a)
    for flags in (4, 0):
        a.movz(0, 6)
        a.movz(1, 4)
        a.movz(2, flags)
        call(a, 92)
        success(a)
        if flags:
            a.movz(0, 6)
            addr(a, 1, 19, 0x850)
            a.movz(2, 16)
            call(a, 396)
            a.b_cond(g.COND_CC, "fail")
            check_reg(a, 0, 35)  # EAGAIN

def build(block):
    a=g.Arm64()
    a.movz(0,0); a.mov_const(1,0x10000); a.movz(2,3); a.mov_const(3,0x1002); a.mov_const(4,(1<<64)-1); a.movz(5,0); call(a,197)
    a.b_cond(g.COND_CS,"fail"); a.mov_reg(19,0)
    select_pipe(a)
    # CREATE2 must publish an id into translated guest memory. Non-joinable
    # intervals need no Mach space in this standalone fixture.
    a.movz(0, 4)
    a.movz(1, 0)
    addr(a, 2, 19, 0x700)
    a.movz(3, 16)
    call(a, 499)
    success(a)
    a.ldr64(6, 19, 0x700)
    a.cmp_imm(6, 0)
    a.b_cond(g.COND_EQ, "fail")
    a.ldr64(6, 19, 0x708)
    check_reg(a, 6, 0)
    psynch(a, 302)  # drop before wait
    psynch(a, 301)
    psynch(a, 305, 0x680)  # condvar timeout
    call(a,362); a.b_cond(g.COND_CS,"fail"); str64(a,0,19,Q)
    call(a,41); a.b_cond(g.COND_CS,"fail"); str64(a,0,19,ALIAS)
    if block: watcher(a)
    change(a,CHANGE,1|32,0); kev(a,Q,CHANGE,False,0); success(a)
    addr(a,20,19,REGISTER); a.movz(6,56); str64(a,6,20)
    a.adr(0,"worker"); a.movz(1,0); a.mov_const(2,0x100); a.mov_reg(3,20); a.movz(4,56); a.movz(5,0); call(a,366); a.b_cond(g.COND_CS,"fail")
    addr(a,21,19,0x1000); addr(a,2,19,0xfff0)
    a.adr(0,"worker"); a.mov_reg(1,19); a.mov_reg(3,21); a.mov_const(4,0x0302003f if block else 0x01000000); a.movz(5,0); call(a,360); a.b_cond(g.COND_CS,"fail")
    a.cmp_reg(0,21); a.b_cond(g.COND_NE,"fail")
    psynch(a, 301)  # the worker must hand this lock back
    a.movz(25,0)
    if block:
        # Only the worker can close the empty watcher. A host-blocking
        # read would stop that worker and hit the fixture watchdog.
        a.movz(0, 6)
        addr(a, 1, 19, 0x850)
        a.movz(2, 16)
        call(a, 3)
        a.b_cond(g.COND_CC, "fail")
        check_reg(a, 0, 9)  # EBADF after close
        kev(a,Q,0,True,150)
        a.cmp_imm(0,1); a.b_cond(g.COND_EQ,"consumed")
        check_reg(a,0,0)
        a.movz(25,1) # host wait timed out; join and demonstrate eventual delivery
        a.b("join")
    else:
        a.movz(24,128)
        a.label("poll")
        kev(a,Q,0,True,0)
        a.cmp_imm(0,1); a.b_cond(g.COND_EQ,"consumed")
        check_reg(a,0,0)
        a.cmp_imm(24,0); a.b_cond(g.COND_EQ,"fail")
        subtract(a,24,24,1)
        addr(a,22,19,TIMER+8)
        timed_wait(a,22,0,1000)
        a.b_cond(g.COND_CC,"fail"); check_reg(a,0,60)
        a.b("poll")
    a.label("consumed")
    verify_event(a)
    a.label("join")
    addr(a,22,19,DONE)
    a.label("join_wait")
    a.ldr64(6,22); a.cmp_imm(6,1); a.b_cond(g.COND_EQ,"joined")
    wait(a,22); a.b("join_wait")
    a.label("joined")
    a.cmp_imm(25,0); a.b_cond(g.COND_EQ,"quiet")
    kev(a,Q,0,True,0); success(a,1); verify_event(a)
    a.label("quiet")
    kev(a,Q,0,True,0); success(a,0)
    a.ldr64(0,19,Q); call(a,6); success(a)
    a.cmp_imm(25,0); a.b_cond(g.COND_EQ,"worked")
    g.emit_write_imm(a,1,"late",len(b"TIMEOUT_THEN_DELIVERY\n"))
    g.emit_exit(a,71)
    a.label("worked")
    g.emit_write_imm(a,1,"ok",len(b"DELIVERED_THEN_QUIET\n"))
    g.emit_exit(a,0)
    a.label("worker"); a.mov_reg(19,3)
    call(a,20); success(a,100)
    psynch(a, 302)
    addr(a,22,19,TIMER); timed_wait(a,22,0,20_000)
    a.b_cond(g.COND_CC,"fail"); check_reg(a,0,60)
    if block:
        a.movz(0, 6)
        call(a, 6)
        success(a)
    change(a,WORKER_CHANGE,0,0x01000000)
    kev(a,ALIAS,WORKER_CHANGE,False,0); success(a,0)
    a.ldr64(0,19,ALIAS); call(a,6); success(a)
    addr(a,22,19,DONE); a.movz(6,1); str64(a,6,22); wake(a,22,"worker_done",allow_early=True)
    a.movz(0,0); a.movz(1,0); a.movz(2,0); a.movz(3,0); call(a,361)
    a.b("fail")
    a.label("fail"); g.emit_write_imm(a,1,"bad",len(b"FIXTURE_FAILURE\n")); g.emit_exit(a,91); a.b("fail")
    a.label("late"); a.raw(b"TIMEOUT_THEN_DELIVERY\n")
    a.label("ok"); a.raw(b"DELIVERED_THEN_QUIET\n")
    a.label("bad"); a.raw(b"FIXTURE_FAILURE\n")
    if block:
        a.label("fsevents"); a.raw(b"/dev/fsevents\0")
    return g.build_padded_arm64(a.assemble())
def runner_command(runner, entry, session):
    args = [str(runner)]
    if entry == "cider":
        args.extend(("--arch", "arm64e"))
    args.extend(("--session-dir", session, "--", "/queue.macho"))
    return args

def stderr_matches(entry, stderr):
    if entry == "wrapper":
        return not stderr
    lines = stderr.splitlines()
    return (len(lines) == 3 and lines[0] == b"ALL Drivers OK!"
            and lines[1] == b"Hooray!"
            and lines[2].startswith(b"Welcome to Cider Framework"))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runner", type=pathlib.Path, required=True)
    p.add_argument("--entry", choices=("cider", "wrapper"), default="cider")
    p.add_argument("--repeat", type=int, default=1)
    opts = p.parse_args()
    if not 1 <= opts.repeat <= 5:
        p.error("repeat must be 1..5")
    env={k:v for k,v in os.environ.items() if not k.startswith(("CIDER_","UNROSETTA2_"))}
    env["UNROSETTA2_ENABLE_SCHEDULER"]="1"
    failures=0
    with tempfile.TemporaryDirectory(prefix="deowt-queue-runner-") as t:
        runner = pathlib.Path(t) / opts.runner.name
        digest = snapshot(opts.runner.resolve(), runner)
        print("runner sha256", digest, flush=True)
        for block in (False,True):
            data=build(block)
            for i in range(opts.repeat):
                with tempfile.TemporaryDirectory(prefix="cider-deowt-queue-") as session:
                    root=pathlib.Path(session)/"root"; root.mkdir(mode=0o700); image=root/"queue.macho"; image.write_bytes(data)
                    start=time.monotonic()
                    try: r=subprocess.run(runner_command(runner, opts.entry, session), env=env,
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, timeout=8)
                    except subprocess.TimeoutExpired: print("FAIL","blocking" if block else "poll", "watchdog",flush=True); failures+=1; continue
                    unchanged=list(root.iterdir())==[image] and image.read_bytes()==data
                    good = (r.returncode == 0 and r.stdout == b"DELIVERED_THEN_QUIET\n"
                            and unchanged and stderr_matches(opts.entry, r.stderr))
                    failures+=not good
                    print("PASS" if good else "FAIL", "blocking" if block else "poll", f"rc={r.returncode} ms={(time.monotonic()-start)*1000:.1f} output={r.stdout!r} root_unchanged={unchanged}",flush=True)
                    if not good: print("stderr",r.stderr[-700:],flush=True)
    return int(bool(failures))
if __name__=="__main__": sys.exit(main())
