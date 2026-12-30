#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Probe the synthetic Darwin Mach/BSD service layer through the runner.

Each image is a static ARM64 Mach-O that exits 0 on success. The probes cover
Mach self/timebase/VM traps, BSD anonymous mmap/mprotect/munmap/madvise/mincore,
sysctlbyname, csops, and Sandbox. They intentionally avoid host firmware files.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import guest  # noqa: E402

MACH_TASK_SELF = 28
MACH_TIME_BASE_INFO = 89
MACH_VM_ALLOCATE = 10
MACH_VM_DEALLOCATE = 12

BSD_MSYNC = 65
BSD_MSYNC_NOCANCEL = 405
BSD_MUNMAP = 73
BSD_MPROTECT = 74
BSD_MADVISE = 75
BSD_MINCORE = 78
BSD_MMAP = 197
BSD_SYSCTLByname = 274
BSD_CSOPS = 169
BSD_MAC_SYSCALL = 381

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


def build_fp16_compare() -> bytes:
    a = guest.Arm64()
    # Low lanes: (-1, +0, +Inf, qNaN) vs (-2, -0, +1, +1).
    # Swap the operands in the high half, exercise Q=0 clearing it.
    a.mov_const(9, 0x7E007C000000BC00)
    a.mov_const(10, 0x3C003C008000C000)
    a.emit(0x9E67012C)  # fmov d12,x9
    a.emit(0x9E67014A)  # fmov d10,x10
    a.emit(0x4E181D4C)  # mov v12.d[1],x10
    a.emit(0x4E181D2A)  # mov v10.d[1],x9
    for op, low, high, flags in (
        (0x6E4A2580, 0x0000FFFFFFFFFFFF, 0x00000000FFFF0000, 1),  # fcmge .8h
        (0x6ECA2D80, 0x0000FFFF00000000, 0x000000000000FFFF, 1),  # facgt .8h
        (0x2ECA2580, 0x0000FFFF0000FFFF, 0, 1),  # fcmgt v0.4h,v12.4h,v10.4h
        (0x0EF8E980, 0xFFFF, 0, 1),  # fcmlt v0.4h,v12.4h,#0
        (0x5F3A9180, 0xBC00, 0, 0),  # fmul h0,h12,v10.h[3]
        (0x5F0A9980, 0x3C00, 0, 0),  # fmul h0,h12,v10.h[4]
        (0x5F1A9980, 0x8000, 0, 0),  # fmul h0,h12,v10.h[5] (-1 * +0)
        (0x5E30D980, 0xBC00, 0, 0),  # faddp h0,v12.2h
    ):
        a.emit(0xD51B443F)  # msr fpsr,xzr
        a.emit(op)
        a.emit(0x4E083C09)  # mov x9,v0.d[0]
        a.emit(0x4E183C0A)  # mov x10,v0.d[1]
        a.emit(0xD53B442B)  # mrs x11,fpsr
        for reg, expected in ((9, low), (10, high), (11, flags)):
            a.mov_const(8, expected)
            a.cmp_reg(reg, 8)
            a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 37)
    return guest.build_padded_arm64(a.assemble())


def build_fp16_integer() -> bytes:
    a = guest.Arm64()
    # Integer conversion uses FPCR.RMode, preserves sticky FPSR flags and
    # zeroes every destination bit above H0. Source 31 means ZR, never SP.
    cases = (
        (0x9EE302C0, 3, 0, 0x4200, 0),  # ucvtf h0,x22
        (0x1EE302C0, 0x100000001, 0, 0x3C00, 0),  # ucvtf h0,w22
        (0x1EE202C0, 0xFFFFFFFD, 0, 0xC200, 0),  # scvtf h0,w22
        (0x9EE203E0, 0, 0, 0, 0),  # scvtf h0,xzr
        (0x9EE302C0, 2049, 0, 0x6800, 0x10),  # halfway, ties to even
        (0x9EE302C0, 2049, 1, 0x6801, 0x10),
        (0x9EE202C0, (1 << 64) - 2049, 2, 0xE801, 0x10),
        (0x9EE302C0, 65504, 0, 0x7BFF, 0),
        (0x9EE302C0, 65520, 0, 0x7C00, 0x14),
        (0x9EE202C0, 1 << 63, 0, 0xFC00, 0x14),
        (0x9EE302C0, (1 << 64) - 1, 3, 0x7BFF, 0x14),
    )
    for i, (op, value, rounding, half, flags) in enumerate(cases):
        a.mov_const(22, value)
        a.mov_const(9, rounding << 22)
        a.emit(0xD51B4409)  # msr fpcr,x9
        a.movz(9, 1)
        a.emit(0xD51B4429)  # msr fpsr,x9
        a.emit(0x4E181D20)  # mov v0.d[1],x9
        a.emit(op)
        a.emit(0x4E083C09)  # mov x9,v0.d[0]
        a.emit(0x4E183C0A)  # mov x10,v0.d[1]
        a.emit(0xD53B442B)  # mrs x11,fpsr
        for reg, expected in ((9, half), (10, 0), (11, flags | 1)):
            a.mov_const(8, expected)
            a.cmp_reg(reg, 8)
            a.b_cond(COND_NE, f"fail{i}")
    guest.emit_exit(a, 0)
    for i in range(len(cases)):
        a.label(f"fail{i}")
        fail_exit(a, 40 + i)
    return guest.build_padded_arm64(a.assemble())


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


def build_mach_timers() -> bytes:
    a = guest.Arm64()
    a.emit(0xD10403FF)  # sub sp, sp, #256
    # A second, immediately due timer acts as a barrier for the IPC timer
    # scan. A raw ARM deadline mistaken for ns expires in that same scan.
    for reg in (19, 20):
        call(a, -91)
        a.cmp_imm(0, 0)
        a.b_cond(COND_EQ, "fail")
        a.mov_reg(reg, 0)
    future = (time.monotonic_ns() + 1_000_000_000) * 3 // 125 + 1
    for arm in (93, 95):
        a.mov_reg(0, 19)
        a.mov_const(1, future if arm == 93 else 0)
        a.mov_const(2, future)
        a.movz(3, 0)
        call(a, -arm)
        a.cmp_imm(0, 0)
        a.b_cond(COND_NE, "fail")
        a.mov_reg(0, 20)
        a.movz(1, 0)
        call(a, -93)
        a.cmp_imm(0, 0)
        a.b_cond(COND_NE, "fail")
        a.add_imm(0, 31, 0)
        a.movz(1, 0x102)  # MACH_RCV_MSG | MACH_RCV_TIMEOUT
        a.movz(2, 0)
        a.movz(3, 256)
        a.mov_reg(4, 20)
        a.movz(5, 500)  # bounded receive, not a guest polling loop
        call(a, -31)
        a.cmp_imm(0, 0)
        a.b_cond(COND_NE, "fail")
        for expected in (future, 0):
            a.mov_reg(0, 19)
            a.add_imm(1, 31, 0)
            call(a, -94)
            a.cmp_imm(0, 0)
            a.b_cond(COND_NE, "fail")
            a.ldr64(9, 31)
            a.mov_const(10, expected)
            a.cmp_reg(9, 10)
            a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 35)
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
    # Exercise the runner's syscall routing as well as the VM adapter.
    # SQLite passes a pointer-sized range inside an already touched page.
    a.add_imm(0, 19, 8)
    a.movz(1, 8)
    a.add_imm(2, 19, 16)
    call(a, BSD_MINCORE)
    a.b_cond(COND_CS, "fail")
    a.ldrb(6, 19, 16)
    a.cmp_imm(6, 1)
    a.b_cond(COND_NE, "fail")
    for syscall in (BSD_MSYNC, BSD_MSYNC_NOCANCEL):
        a.mov_reg(0, 19)
        a.movz(1, 8)
        a.movz(2, 0x10)  # Darwin MS_SYNC
        call(a, syscall)
        a.b_cond(COND_CS, "fail")
        a.cmp_imm(0, 0)
        a.b_cond(COND_NE, "fail")
    a.movz(5, 0x1234)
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


def build_audit_sessions() -> bytes:
    a = guest.Arm64()
    a.emit(0xD100C3FF)  # sub sp, sp, #48
    for off in range(0, 48, 8):
        store64(a, 31, 31, off)
    call(a, 428)  # audit_session_self: retain a right to the original session
    a.b_cond(COND_CS, "fail")
    a.mov_reg(19, 0)
    a.movz(9, 0x20)
    store64(a, 9, 31, 40)
    a.add_imm(0, 31, 0)
    a.movz(1, 48)
    call(a, 358)  # setaudit_addr: assign a new ASID
    a.b_cond(COND_CS, "fail")
    a.ldr64(20, 31, 32)
    a.cmp_imm(20, 0)
    a.b_cond(COND_EQ, "fail")
    a.mov_reg(0, 19)
    call(a, 429)  # audit_session_join
    a.b_cond(COND_CS, "fail")
    a.add_imm(0, 31, 0)
    a.movz(1, 48)
    call(a, 357)  # getaudit_addr must now see the original ASID
    a.b_cond(COND_CS, "fail")
    a.ldr64(9, 31, 32)
    a.cmp_reg(9, 20)
    a.b_cond(COND_EQ, "fail")
    store64(a, 20, 31, 32)
    store64(a, 31, 31, 40)
    a.movz(0, 32)  # auditon(A_GETSINFO_ADDR) looks up the other session
    a.add_imm(1, 31, 0)
    a.movz(2, 48)
    call(a, 351)
    a.b_cond(COND_CS, "fail")
    a.ldr64(9, 31, 40)
    a.cmp_imm(9, 0x20)
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 35)
    return guest.build_padded_arm64(a.assemble())


def build_host_uuid() -> bytes:
    a = guest.Arm64()
    a.emit(0xD10103FF)  # sub sp,sp,#64
    for offset in range(0, 64, 8):
        store64(a, 31, 31, offset)
    for offset in (0, 16):
        a.add_imm(0, 31, offset)
        a.add_imm(1, 31, 32)  # zero timeout
        call(a, 142)
        a.b_cond(COND_CS, "fail")
        a.cmp_imm(0, 0)
        a.b_cond(COND_NE, "fail")
    for offset in (0, 8):
        a.ldr64(9, 31, offset)
        a.ldr64(10, 31, offset + 16)
        a.cmp_reg(9, 10)
        a.b_cond(COND_NE, "fail")
    a.cmp_imm(9, 0)
    a.b_cond(COND_EQ, "fail")
    a.movz(0, 0)
    a.add_imm(1, 31, 32)
    call(a, 142)
    a.b_cond(COND_CC, "fail")
    a.cmp_imm(0, 14)  # EFAULT for inaccessible output
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 38)
    return guest.build_padded_arm64(a.assemble())


def build_deny_attach() -> bytes:
    a = guest.Arm64()
    a.movz(0, 31)  # PT_DENY_ATTACH, as requested by SecurityAgent
    a.movz(1, 100)
    a.movz(2, 0)
    a.movz(3, 0)
    call(a, 26)
    a.b_cond(COND_CS, "fail")
    a.cmp_imm(0, 0)
    a.b_cond(COND_NE, "fail")
    a.movz(0, 0)  # other tracing operations remain forbidden
    call(a, 26)
    a.b_cond(COND_CC, "fail")
    a.cmp_imm(0, 1)  # EPERM
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 36)
    return guest.build_padded_arm64(a.assemble())


def build_sandbox() -> bytes:
    a = guest.Arm64()
    a.emit(0xD12403FF)  # sub sp, sp, #0x900: arguments, size, output, token
    call(a, 20)  # getpid
    a.mov_reg(19, 0)
    a.add_imm(20, 31, 64)  # size_t *
    a.add_imm(21, 31, 80)  # query output
    a.add_imm(22, 31, 128)  # extension token
    a.adr(23, "path")
    a.adr(24, "class")
    a.adr(25, "short_path")
    a.adr(27, "other_class")
    a.adr(18, "empty_class")
    a.adr(16, "class_long")

    def expect(reg: int, value: int) -> None:
        a.cmp_imm(reg, value)
        a.b_cond(COND_NE, "fail")

    def sandbox(op: int, *fields: int | str, error: int = 0) -> None:
        for i, field in enumerate(fields):
            if isinstance(field, str):
                reg = int(field[1:])
            else:
                a.mov_const(9, field)
                reg = 9
            store64(a, reg, 31, i * 8)
        a.adr(0, "policy")
        a.movz(1, op)
        a.add_imm(2, 31, 0)
        call(a, BSD_MAC_SYSCALL)
        a.b_cond(COND_CC if error else COND_CS, "fail")
        expect(0, error)

    def sandbox_ptr(op: int, arg: int, error: int = 0) -> None:
        a.adr(0, "policy")
        a.movz(1, op)
        a.mov_const(2, arg)
        call(a, BSD_MAC_SYSCALL)
        a.b_cond(COND_CC if error else COND_CS, "fail")
        expect(0, error)

    def length(n: int) -> None:
        a.movz(9, n)
        store64(a, 9, 20)

    def check_path() -> None:
        a.ldr64(9, 21)
        a.ldr64(10, 25)
        a.cmp_reg(9, 10)  # includes the terminating NUL
        a.b_cond(COND_NE, "fail")

    def open_fd(label: str, reg: int) -> None:
        a.adr(0, label)
        a.movz(1, 0)
        a.movz(2, 0)
        call(a, 5)  # open
        a.b_cond(COND_CS, "fail")
        a.mov_reg(reg, 0)

    def check_protection(fd: int, expected: int) -> None:
        length(0xFF)
        sandbox(0x4D, f"x{fd}", "x20")
        a.ldrb(9, 20)
        expect(9, expected)

    # A process starts uncontainerized. A query may not mutate that state.
    sandbox(2, "x20", "x19", 0, 0, 0, 0, 0, 0)
    a.ldr64(9, 20)
    expect(9, 0)
    length(40)
    sandbox(0x33, 0, "x19", 1, "x21", "x20", error=2)  # no profile name
    sandbox(0x33, 1, "x19", 1, "x21", "x20", error=45)
    sandbox(0x33, 2, "x19", 1, "x21", "x20", error=22)
    sandbox(0x33, 1, "x19", 1, "x21", 1, error=14)
    sandbox(0x42, "x19", 1, "x24", error=22)  # relative path
    sandbox(0x42, "x19", 1, 1, error=14)
    sandbox(0x42, "x19", 99, "x25", error=3)  # stale audit token
    # libsecinit registers its open Data directory before consuming the
    # container extension. Protection survives another open of that inode.
    sandbox(0x4B, -1, error=9)
    open_fd("regular", 26)
    sandbox(0x4B, "x26", error=22)
    # Storage classes are vnode metadata, not directory-only protection.
    sandbox(0x105, "x26", "x24")
    sandbox(0x108, "x26", "x24")
    sandbox(0x108, "x26", "x27", error=1)
    a.adr(16, "class_long")
    sandbox(0x105, "x26", "x16", error=63)  # ENAMETOOLONG
    open_fd("path", 26)
    sandbox(0x4B, "x26", error=1)  # metadata directory, not Data
    open_fd("data", 28)
    # Check-before-set is a real xattr lookup: an unmarked vnode is ENOATTR.
    sandbox(0x108, "x28", "x24", error=93)
    sandbox(0x108, "x28", 0, error=22)
    sandbox(0x108, "x28", "x18", error=22)
    sandbox(0x108, "x28", 1, error=14)
    sandbox_ptr(0x108, 0, error=14)
    sandbox(0x105, "x28", -1, error=14)
    sandbox(0x105, "x28", 0, error=22)
    sandbox(0x105, "x28", 1, error=14)
    sandbox_ptr(0x105, 0, error=14)
    sandbox(0x105, -1, "x24", error=9)
    sandbox(0x105, "x28", "x24")
    sandbox(0x108, "x28", "x24")
    sandbox(0x108, "x28", "x27", error=1)
    sandbox(0x105, "x28", "x27")
    sandbox(0x108, "x28", "x24", error=1)
    sandbox(0x108, "x28", "x27")
    sandbox(0x108, -1, "x24", error=9)
    check_protection(28, 0)
    sandbox(0x4D, "x28", 1, error=14)
    sandbox(0x4B, "x28")
    sandbox(0x4B, "x28")
    open_fd("data", 26)
    check_protection(26, 1)
    sandbox(0x4C, "x26")
    check_protection(28, 0)
    sandbox(0x4C, "x28", error=2)
    open_fd("root_data", 26)
    sandbox(0x4B, "x26")
    check_protection(26, 1)
    check_protection(28, 0)
    sandbox(5, "x24", 0, "x23", 0x30000, "x22", "x19", 1)
    sandbox(4, "x19", 0, "x21", 40, 0, error=45)
    # Match sandbox_extension_consume: measure the issued string, including NUL.
    a.mov_reg(10, 22)
    a.movz(26, 0)
    a.label("scan")
    a.cmp_imm(26, 2048)
    a.b_cond(COND_EQ, "fail")
    a.ldrb(9, 10)
    a.add_imm(26, 26, 1)
    a.add_imm(10, 10, 1)
    a.cmp_imm(9, 0)
    a.b_cond(COND_NE, "scan")
    sandbox(6, "x22", 1, "x20", error=22)  # invalid token
    sandbox(6, "x22", "x26", "x20")
    a.ldr64(27, 20)
    sandbox(4, "x19", 1, "x21", 40, 1)
    a.ldr64(9, 21, 24)
    a.ldr64(10, 23, 24)
    a.cmp_reg(9, 10)
    a.b_cond(COND_NE, "fail")
    sandbox(7, "x27")
    sandbox(7, "x27", error=2)

    sandbox(0x42, "x19", 1, "x25")
    sandbox(4, "x19", 0, "x21", 7, 0, error=12)  # ENOMEM
    sandbox(4, "x19", 99, "x21", 8, 1, error=3)
    sandbox(4, "x19", 1, 1, 8, 1, error=14)
    sandbox(4, "x19", 0, "x21", 8, 0)
    check_path()
    length(7)
    sandbox(0x33, 1, "x19", 1, "x21", "x20", error=34)  # ERANGE
    a.ldr64(9, 20)
    expect(9, 8)
    length(40)
    sandbox(0x33, 1, "x19", 99, "x21", "x20", error=3)
    sandbox(0x33, 1, "x19", 1, 1, "x20", error=14)
    a.mov_const(9, 0xFFFFFFFFFFFFFFFF)
    store64(a, 9, 21)
    sandbox(0x33, 1, "x19", 1, "x21", "x20")
    a.ldr64(9, 20)
    expect(9, 8)
    check_path()
    a.movz(0, 501)
    call(a, 23)  # setuid
    a.b_cond(COND_CS, "fail")
    sandbox(0x4B, "x28", error=1)
    open_fd("root_data", 26)
    sandbox(0x4C, "x26", error=1)
    check_protection(26, 1)
    sandbox(0x42, "x19", 1, "x23", error=1)
    sandbox(5, "x24", 0, "x23", 0x30000, "x22", "x19", 1, error=1)
    sandbox(4, "x19", 1, "x21", 8, 1)
    check_path()
    sandbox(0)
    sandbox(2, "x20", "x19", 0, 0, 0, 0, 0, 0)
    a.ldr64(9, 20)
    expect(9, 1)
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 39)
    a.label("policy")
    a.raw(b"Sandbox\0")
    a.label("path")
    a.raw(b"/Users/test/Library/Containers/probe\0")
    a.label("class")
    a.raw(b"com.apple.sandbox.container\0")
    a.label("other_class")
    a.raw(b"com.apple.rootless.storage.other\0")
    a.label("empty_class")
    a.raw(b"\0")
    a.label("class_long")
    a.raw(b"x" * 256 + b"\0")
    a.label("short_path")
    a.raw(b"/probe1\0")
    a.label("data")
    a.raw(b"/Users/test/Library/Containers/probe/Data\0")
    a.label("root_data")
    a.raw(b"/private/var/root/Library/Containers/probe/Data\0")
    a.label("regular")
    a.raw(b"/sandbox.macho\0")
    return guest.build_padded_arm64(a.assemble())


def build_amfi_constraint() -> bytes:
    a = guest.Arm64()
    a.emit(0xD12403FF)  # sub sp, sp, #0x900
    for offset in range(0, 64, 8):
        store64(a, 31, 31, offset)
    a.add_imm(19, 31, 64)
    a.adr(20, "invalid")
    store64(a, 20, 31, 32)
    store64(a, 19, 31, 48)

    def query(size: int, capacity: int, errno: int) -> None:
        for off, value in ((40, size), (56, capacity)):
            a.mov_const(9, 0xAAAAAAAA00000000 | value)  # nonzero ABI padding
            store64(a, 9, 31, off)
        a.adr(0, "amfi")
        a.movz(1, 102)
        a.add_imm(2, 31, 0)
        call(a, BSD_MAC_SYSCALL)
        a.b_cond(COND_CC if errno else COND_CS, "fail")
        a.cmp_imm(0, errno)
        a.b_cond(COND_NE, "fail")

    a.movz(9, 42)
    store64(a, 9, 19)
    query(1, 0x403, 22)
    query(0, 0x404, 22)
    query(16385, 0x404, 22)
    store64(a, 31, 31, 32)
    query(1, 0x404, 14)
    a.ldr64(9, 19, 0)
    a.cmp_imm(9, 42)
    a.b_cond(COND_NE, "fail")
    store64(a, 20, 31, 32)
    query(1, 0x404, 0)
    a.ldr64(9, 19, 0)
    a.cmp_imm(9, 5)  # invalid token and requirement must never match
    a.b_cond(COND_NE, "fail")
    guest.emit_exit(a, 0)
    a.label("fail")
    fail_exit(a, 35)
    a.label("amfi")
    a.raw(b"AMFI\0")
    a.label("invalid")
    a.raw(b"\xff")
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
    ("mach_timers", build_mach_timers, "Mach arm/leeway expire and cancel in guest ticks"),
    ("mach_vm_allocate", build_mach_vm_allocate, "Mach VM allocate/write/deallocate"),
    ("mmap_roundtrip", build_mmap_roundtrip, "BSD anonymous mmap/mprotect/mincore/msync/madvise/munmap"),
    ("sysctl_pagesize", build_sysctl, "sysctlbyname hw.pagesize returns 16384"),
    ("audit_sessions", build_audit_sessions, "audit ports, membership and session flags agree"),
    ("sandbox", build_sandbox, "Sandbox audit targets, container registration, extensions and queries"),
    ("amfi_constraint", build_amfi_constraint, "AMFI result, length and fault handling"),
    ("csops_status", build_csops, "csops status flags are readable"),
    ("host_uuid", build_host_uuid, "stable platform UUID and checked guest copyout"),
    ("deny_attach", build_deny_attach, "ikernel permits deny-attach but rejects tracing"),
)


def run_case(runner: Path, root: Path, name: str, image: bytes, timeout: float) -> str | None:
    session = root / "cider-services"
    session.mkdir(mode=0o700, exist_ok=True)
    session.chmod(0o700)
    guest_root = session / "root"
    guest_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    guest_root.chmod(0o700)
    if name == "sandbox":
        for home in ("Users/test", "private/var/root"):
            (guest_root / home / "Library/Containers/probe/Data").mkdir(mode=0o700, parents=True)
        (guest_root / "readonly").mkdir(mode=0o555)
    path = guest_root / f"{name}.macho"
    path.write_bytes(image)
    try:
        proc = subprocess.run(
            [str(runner), "--session-dir", str(session), "--", f"/{name}.macho"],
            env={**os.environ, "UNROSETTA2_ENABLE_SCHEDULER": "1"} if name == "mach_timers" else None,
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
    parser.add_argument("--fp16-compare", action="store_true")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    if not args.timeout > 0:
        parser.error("--timeout must be positive")
    with tempfile.TemporaryDirectory(prefix="unrosetta2-services-") as tmp:
        root = Path(tmp)
        failed = 0
        cases = (
            ("fp16_compare", build_fp16_compare, "ordered FP16 masks and IOC"),
            ("fp16_integer", build_fp16_integer, "integer to FP16 rounding and FPSR"),
        ) if args.fp16_compare else CASES
        for name, builder, description in cases:
            problem = run_case(args.runner, root, name, builder(), args.timeout)
            if problem is None:
                print(f"PASS {name}: {description}")
            else:
                failed += 1
                print(f"FAIL {name}: {description} -- {problem}")
        passed = len(cases) - failed
        print(f"{passed}/{len(cases)} cases passed")
        return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
