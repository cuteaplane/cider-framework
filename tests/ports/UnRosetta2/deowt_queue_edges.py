#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Ordinary kqueue continuation checks in static and synthetic dyld images."""
import argparse
import os
import pathlib
import subprocess
import sys
import tempfile
import time

import guest as g
import bsd_fs
from deowt_scheduler_stress import addr, call, str64, success, check_reg, wake, wait, snapshot
from runtime_wait import wait as timed_wait
from deowt_queue_lifecycle import (
    Q, ALIAS, DONE, TIMER, CHANGE, EVENT, TIME, WORKER_CHANGE, REGISTER,
    IDENT, COOKIE, change, verify_event, runner_command, stderr_matches,
)
def new_mapping(a,size=0x10000, fixed=None):
    if fixed is None: a.movz(0,0)
    else: a.mov_reg(0,fixed)
    a.mov_const(1,size); a.movz(2,3); a.mov_const(3,0x1002 if fixed is None else 0x1012)
    a.mov_const(4,(1<<64)-1); a.movz(5,0); call(a,197); a.b_cond(g.COND_CS,"fail")
def event_call(a,fd_off,change_off,output,ms,which,buffer=None,error=None):
    a.ldr64(0,19,fd_off)
    # A nonzero changelist pointer with zero count is legal and verifies
    # preserved x1 on deferred error.
    addr(a,1,19,change_off or CHANGE)
    a.movz(2,int(bool(change_off)))
    if output:
        if buffer is None: addr(a,3,19,EVENT)
        else: a.mov_reg(3,buffer)
    else: a.movz(3,0)
    a.movz(4,int(output))
    a.movz(6,0); str64(a,6,19,TIME)
    a.mov_const(6,(ms or 0)*1_000_000); str64(a,6,19,TIME+8)
    if which==369: a.movz(5,0); t=6
    else: t=5
    if ms is None: a.movz(t,0)
    else: addr(a,t,19,TIME)
    call(a,which)
    a.b_cond(g.COND_CC if error else g.COND_CS,"fail")
    if error:
        check_reg(a,0,error); addr(a,6,19,CHANGE); a.cmp_reg(1,6); a.b_cond(g.COND_NE,"fail")
def setup(a):
    new_mapping(a); a.mov_reg(19,0)
    call(a,362); a.b_cond(g.COND_CS,"fail"); str64(a,0,19,Q)
def create_child(a):
    a.ldr64(0,19,Q); call(a,41); a.b_cond(g.COND_CS,"fail"); str64(a,0,19,ALIAS)
    addr(a,20,19,REGISTER); a.movz(6,56); str64(a,6,20)
    a.adr(0,"worker"); a.movz(1,0); a.mov_const(2,0x100); a.mov_reg(3,20); a.movz(4,56); a.movz(5,0); call(a,366); a.b_cond(g.COND_CS,"fail")
    addr(a,21,19,0x1000); addr(a,2,19,0xfff0)
    a.adr(0,"worker"); a.mov_reg(1,19); a.mov_reg(3,21); a.mov_const(4,0x01000000); a.movz(5,0); call(a,360); a.b_cond(g.COND_CS,"fail")
    a.cmp_reg(0,21); a.b_cond(g.COND_NE,"fail")
def read_ticks(a, reg):
    # gettimeofday's third output uses the guest's Mach clock.
    a.movz(0,0); a.movz(1,0); addr(a,2,19,TIMER)
    call(a,116); success(a); a.ldr64(reg,19,TIMER)

def qos_timer(a):
    # The 72-byte kevent_qos_s layout has fflags at +24 and data at +32.
    for i,v in enumerate((IDENT,(17<<16)|0xfff9,COOKIE,0x100,1_920_000,0,0,0,0)):
        a.mov_const(6,v); str64(a,6,19,CHANGE+i*8)
    read_ticks(a,24)
    a.mov_const(23,1_920_000); a.emit(0x8b170318)  # add x24,x24,x23
    a.ldr64(0,19,Q); addr(a,1,19,CHANGE); a.movz(2,1)
    addr(a,3,19,EVENT); a.movz(4,1)
    a.movz(5,0); a.movz(6,0); a.movz(7,0)
    call(a,374); success(a,1)
    read_ticks(a,25)
    a.cmp_reg(25,24); a.b_cond(g.COND_CC,"fail")
    for offset,value in ((EVENT,IDENT),(EVENT+16,COOKIE),(EVENT+32,1),(CHANGE+32,1_920_000)):
        a.ldr64(6,19,offset); check_reg(a,6,value)

def build_case(mode, *, dynamic=False):
    a=g.Arm64(); setup(a); which=369 if mode in ("abi64","mach_absolute") else 363
    if mode=="mach_qos":
        qos_timer(a)
    elif mode in ("mach_relative","mach_absolute"):
        # NOTE_MACHTIME, with and without NOTE_ABSOLUTE. Check elapsed
        # guest ticks so runner startup cannot hide an early expiry.
        absolute = mode == "mach_absolute"
        flags = 0x100 | (8 if absolute else 0)
        for i,v in enumerate((IDENT,(flags<<32)|(17<<16)|0xfff9,0,COOKIE)):
            a.mov_const(6,v); str64(a,6,19,CHANGE+i*8)
        a.mov_const(23,1_920_000)  # 80 ms at 24 MHz
        read_ticks(a,24)
        a.emit(0x8b170318)  # add x24,x24,x23
        str64(a,24 if absolute else 23,19,CHANGE+16)
        event_call(a,Q,CHANGE,True,500,which); success(a,1); verify_event(a)
        read_ticks(a,25)
        a.cmp_reg(25,24); a.b_cond(g.COND_CC,"fail")
        event_call(a,Q,0,True,0,which); success(a,0)
    elif mode in ("timer", "timer_edge"):
        # A one-shot may become ready in the same scheduler tick as timeout.
        interval, deadline = (1, 2) if mode == "timer_edge" else (20, 150)
        for i,v in enumerate((IDENT,(17<<16)|0xfff9,interval,COOKIE)):
            a.mov_const(6,v); str64(a,6,19,CHANGE+i*8)
        event_call(a,Q,CHANGE,True,deadline,which); success(a,1); verify_event(a)
        event_call(a,Q,0,True,0,which); success(a,0)
    else:
        if mode == "filesystem":
            # EVFILT_FS has no descriptor to translate. A worker waiting
            # forever must not prevent another thread from closing its fd.
            for i, v in enumerate((0, (33 << 16) | 0xfff7, 0, COOKIE)):
                a.mov_const(6, v)
                str64(a, 6, 19, CHANGE + 8*i)
        else:
            change(a,CHANGE,1|32,0)
        event_call(a,Q,CHANGE,False,0,which); success(a)
        if mode=="deadline":
            a.mov_const(6,0xdead); str64(a,6,19,EVENT)
            event_call(a,Q,0,True,40,which); success(a,0)
            a.ldr64(6,19,EVENT); check_reg(a,6,0xdead)
        else:
            if mode=="remap":
                new_mapping(a,0x4000); a.mov_reg(23,0); str64(a,23,19,0x80)
            create_child(a)
            closing = mode in ("close", "filesystem")
            event_call(a,Q,0,True,None if mode in ("indefinite", "filesystem") else 150,which,
                       buffer=23 if mode=="remap" else None,
                       error=9 if closing else 14 if mode=="remap" else None)
            if mode == "mixed":
                success(a, 1)
                a.ldr64(6, 19, EVENT)
                a.ldr64(7, 19, 0x80)
                a.cmp_reg(6, 7)
                a.b_cond(g.COND_NE, "fail")
                a.ldr64(6, 19, EVENT+24)
                check_reg(a, 6, COOKIE)
            elif not closing and mode!="remap": success(a,1); verify_event(a)
            addr(a,22,19,DONE); a.label("join")
            a.ldr64(6,22); a.cmp_imm(6,1); a.b_cond(g.COND_EQ,"joined"); wait(a,22); a.b("join")
            a.label("joined")
            if closing:
                # Worker reopened a fresh queue at the same numeric fd.
                event_call(a,Q,0,True,0,which); success(a,0)
            elif mode=="remap":
                # New mapping has untouched sentinel; pending notification
                # remains in the queue, not silently consumed on failed copyout.
                a.ldr64(6,23); check_reg(a,6,0xdad)
                event_call(a,Q,0,True,0,which); success(a,1); verify_event(a)
                event_call(a,Q,0,True,0,which); success(a,0)
            else: event_call(a,Q,0,True,0,which); success(a,0)
    a.ldr64(0,19,Q); call(a,6); success(a)
    g.emit_write_imm(a,1,"ok",len(b"OK\n")); g.emit_exit(a,0)
    if mode not in ("timer","timer_edge","mach_relative","mach_absolute","mach_qos","deadline"):
        a.label("worker"); a.mov_reg(19,3)
        call(a,20); success(a,100)
        addr(a,22,19,TIMER); timed_wait(a,22,0,20_000)
        a.b_cond(g.COND_CC,"fail"); check_reg(a,0,60)
        if mode in ("close", "filesystem"):
            a.ldr64(0,19,Q); call(a,6); success(a)
            call(a,362); a.b_cond(g.COND_CS,"fail")
            a.ldr64(6,19,Q); a.cmp_reg(0,6); a.b_cond(g.COND_NE,"fail")
        elif mode=="remap":
            a.ldr64(23,19,0x80); new_mapping(a,0x4000,23)
            a.cmp_reg(0,23); a.b_cond(g.COND_NE,"fail")
            a.mov_const(6,0xdad); str64(a,6,23)
        if mode == "mixed":
            # Invalid and then valid EVFILT_READ through dup while Q waits.
            # The waiter must still receive the original guest pipe id.
            for i, v in enumerate((500, (17 << 16) | 0xffff, 0, COOKIE)):
                a.mov_const(6, v)
                str64(a, 6, 19, CHANGE + 8*i)
            event_call(a, ALIAS, CHANGE, False, 0, which, error=9)
            call(a, 42)
            a.b_cond(g.COND_CS, "fail")
            a.mov_reg(24, 1)
            str64(a, 0, 19, 0x80)
            str64(a, 0, 19, CHANGE)
            event_call(a, ALIAS, CHANGE, False, 0, which)
            success(a)
            a.mov_reg(0, 24)
            addr(a, 1, 19, CHANGE)
            a.movz(2, 1)
            call(a, 4)
            success(a, 1)
        elif mode != "filesystem":
            change(a,WORKER_CHANGE,0,0x01000000)
            event_call(a,ALIAS,WORKER_CHANGE,False,0,which); success(a)
        a.ldr64(0,19,ALIAS); call(a,6); success(a)
        addr(a,22,19,DONE); a.movz(6,1); str64(a,6,22); wake(a,22,"done",allow_early=True)
        a.movz(0,0); a.movz(1,0); a.movz(2,0); a.movz(3,0); call(a,361); a.b("fail")
    a.label("fail"); g.emit_write_imm(a,1,"bad",len(b"FAIL\n")); g.emit_exit(a,91); a.b("fail")
    a.label("ok"); a.raw(b"OK\n"); a.label("bad"); a.raw(b"FAIL\n")
    return (bsd_fs.image if dynamic else g.build_padded_arm64)(a.assemble())

def pipe_case(mode):
    # The only writer is another virtual thread on the same executor.
    reader, writer, dest, source = 0x80, 0x88, 0x90, 0x98
    a = g.Arm64()
    setup(a)
    call(a, 42)
    a.b_cond(g.COND_CS, "fail")
    str64(a, 0, 19, reader)
    str64(a, 1, 19, writer)
    a.movz(6, 0x53)
    str64(a, 6, 19, source)

    def read_one(expected, err=False, remapped=False):
        a.ldr64(0, 19, reader)
        if remapped:
            a.mov_reg(1, 25)
        else:
            addr(a, 1, 19, dest)
        a.movz(2, 1)
        call(a, 396 if mode == "pipe_eof" else 3)
        a.b_cond(g.COND_CC if err else g.COND_CS, "fail")
        check_reg(a, 0, expected)

    # EAGAIN must still be reported immediately for O_NONBLOCK. Undo the
    # flag through the alias before the actual cooperative blocking read.
    a.ldr64(0, 19, reader)
    call(a, 41)
    a.b_cond(g.COND_CS, "fail")
    a.mov_reg(23, 0)
    for flags in (4, 0):
        a.mov_reg(0, 23)
        a.movz(1, 4)
        a.movz(2, flags)
        call(a, 92)
        success(a)
        if flags:
            read_one(35, err=True)
    if mode == "pipe_remap":
        new_mapping(a, 0x4000)
        a.mov_reg(25, 0)
        str64(a, 25, 19, 0xa8)
    create_child(a)
    if mode == "pipe_reuse":
        read_one(9, err=True)
    elif mode == "pipe_eof":
        read_one(0)
    else:
        if mode == "pipe_remap":
            read_one(14, err=True, remapped=True)
            a.ldr64(6, 25)
            check_reg(a, 6, 0xdad)
            # The failed copy must leave the byte available.
        read_one(1)
    a.ldr64(6, 19, dest)
    check_reg(a, 6, 0x53 if mode in ("pipe_read", "pipe_remap") else 0)
    a.mov_reg(0, 23)
    a.movz(1, 3)
    call(a, 92)
    success(a, 0)
    g.emit_write_imm(a, 1, "ok", 3)
    g.emit_exit(a, 0)
    a.label("worker")
    a.mov_reg(19, 3)
    addr(a, 22, 19, TIMER)
    timed_wait(a, 22, 0, 20_000)
    a.b_cond(g.COND_CC, "fail")
    check_reg(a, 0, 60)
    if mode == "pipe_reuse":
        # Replace the read descriptor atomically with another pipe.
        call(a, 42)
        a.b_cond(g.COND_CS, "fail")
        a.ldr64(1, 19, reader)
        call(a, 90)
        a.b_cond(g.COND_CS, "fail")
    elif mode == "pipe_eof":
        a.ldr64(0, 19, writer)
        call(a, 6)
        success(a)
    else:
        if mode == "pipe_remap":
            a.ldr64(25, 19, 0xa8)
            new_mapping(a, 0x4000, 25)
            a.cmp_reg(0, 25)
            a.b_cond(g.COND_NE, "fail")
            a.mov_const(6, 0xdad)
            str64(a, 6, 25)
        a.ldr64(0, 19, writer)
        addr(a, 1, 19, source)
        a.movz(2, 1)
        call(a, 4)
        success(a, 1)
    for i in range(4):
        a.movz(i, 0)
    call(a, 361)
    a.label("fail")
    g.emit_exit(a, 93)
    a.label("ok")
    a.raw(b"OK\n")
    return bsd_fs.image(a.assemble())

def exec_queue():
    # Start with an ordinary queue, then replace the image. The replacement
    # must be able to park on a fresh queue even if it reuses the same fd.
    a = g.Arm64()
    call(a, 362)
    success(a, 3)
    bsd_fs.sub_imm(a, 31, 31, 16)
    a.adr(0, "target")
    a.emit(0xF90003E0)  # argv[0]
    a.emit(0xF90007FF)  # argv[1] = NULL
    a.add_imm(1, 31, 0)
    a.movz(2, 0)
    call(a, bsd_fs.SYS_EXECVE)
    a.label("fail")
    g.emit_exit(a, 92)
    a.label("target")
    a.raw(b"/bin/queue\0")
    return bsd_fs.image(a.assemble())

def check_dynamic(runner, entry, env):
    failures = 0
    with tempfile.TemporaryDirectory(prefix="queue-dyld-") as tmp:
        root = pathlib.Path(tmp)
        bsd_fs.build_root(root)
        launch = root / "bin/launch"
        launch.write_bytes(exec_queue())
        launch.chmod(0o755)
        app = root / "bin/queue"
        cmd = [str(runner)] + (["--arch", "arm64e", "--dyld"] if entry == "cider" else [])
        for start, mode in (("queue", "abi64"), ("launch", "indefinite"),
                            ("launch", "close"), ("launch", "remap"),
                            ("launch", "filesystem"), ("launch", "timer_edge"),
                            ("launch", "mixed"), ("launch", "pipe_read"),
                            ("launch", "pipe_eof"), ("launch", "pipe_reuse"),
                            ("launch", "pipe_remap")):
            app.write_bytes(pipe_case(mode) if mode.startswith("pipe_") else
                            build_case(mode, dynamic=True))
            app.chmod(0o755)
            try:
                r = subprocess.run([*cmd, "--root", tmp, "--", "/bin/" + start], env=env,
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            except subprocess.TimeoutExpired:
                print("FAIL dyld", start, mode, "watchdog", flush=True)
                failures += 1
                continue
            ok = r.returncode == 0 and r.stdout == b"OK\n" and stderr_matches(entry, r.stderr)
            print("PASS" if ok else "FAIL", "dyld", start, mode, r.returncode, r.stdout,
                  "" if ok else r.stderr[-400:], flush=True)
            failures += not ok
    return failures

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runner", type=pathlib.Path, required=True)
    p.add_argument("--entry", choices=("cider", "wrapper"), default="cider")
    opts = p.parse_args()
    env={k:v for k,v in os.environ.items() if not k.startswith(("CIDER_","UNROSETTA2_"))}; env["UNROSETTA2_ENABLE_SCHEDULER"]="1"
    failures=0
    with tempfile.TemporaryDirectory(prefix="deowt-queue-edge-runner-") as t:
        runner = pathlib.Path(t) / opts.runner.name
        print("runner sha256", snapshot(opts.runner.resolve(), runner), flush=True)
        failures += check_dynamic(runner, opts.entry, env)
        for mode in ("timer","mach_relative","mach_absolute","mach_qos","deadline","abi64","indefinite","close","remap"):
            data=build_case(mode)
            with tempfile.TemporaryDirectory(prefix="cider-deowt-queue-edge-") as session:
                root=pathlib.Path(session)/"root"; root.mkdir(mode=0o700); image=root/"queue.macho"; image.write_bytes(data)
                start=time.monotonic()
                try: r=subprocess.run(runner_command(runner, opts.entry, session), env=env,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, timeout=8)
                except subprocess.TimeoutExpired:
                    print("FAIL",mode,"watchdog",flush=True); failures+=1; continue
                elapsed=time.monotonic()-start; unchanged=list(root.iterdir())==[image] and image.read_bytes()==data
                ok = (r.returncode == 0 and r.stdout == b"OK\n" and unchanged
                      and stderr_matches(opts.entry, r.stderr)
                      and (mode != "deadline" or elapsed >= 0.04))
                failures+=not ok
                print("PASS" if ok else "FAIL",mode,f"rc={r.returncode} ms={elapsed*1000:.1f} output={r.stdout!r} root_unchanged={unchanged}",flush=True)
                if not ok: print("stderr",r.stderr[-700:],flush=True)
    return bool(failures)
if __name__=="__main__": sys.exit(main())
